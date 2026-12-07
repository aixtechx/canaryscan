"""MCP connection wrapper (streamable HTTP, SSE, stdio) with call logging, timeouts and a scope guard."""
from __future__ import annotations
import asyncio
import ipaddress
import json
import shlex
import socket
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client


class ScopeError(Exception):
    pass


def is_local_host(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_loopback:
            return False
    return True


def check_scope(url: str, authorized: bool) -> None:
    """Refuse to attack anything that is not loopback unless the operator asserts written authorization."""
    host = urlparse(url).hostname or ""
    if not is_local_host(host) and not authorized:
        raise ScopeError(
            f"Refusing to scan non-local host '{host}'. Only scan systems you own or have written permission to test; "
            "re-run with --authorized to confirm.")


@dataclass
class CallRecord:
    tool: str
    args: dict
    text: str
    is_error: bool
    raw_text: str = ""
    elapsed_ms: int = 0
    phase: str = ""


@dataclass
class MCPTarget:
    url: str | None = None
    stdio: str | None = None
    transport: str = "auto"          # auto | http | sse | stdio
    headers: dict = field(default_factory=dict)
    timeout: float = 15.0
    verify: object = True             # True | False | path to CA bundle (for self-signed local TLS)
    rate: float = 5.0                 # max requests per second (hard cap 10)
    calls: list[CallRecord] = field(default_factory=list)

    async def __aenter__(self):
        self._stack = AsyncExitStack()
        await self._stack.__aenter__()
        if self.stdio:
            parts = shlex.split(self.stdio)
            # minimal environment (SDK default allow-list: HOME, PATH, USER, ...); no inherited tokens
            params = StdioServerParameters(command=parts[0], args=parts[1:])
            r, w = await self._stack.enter_async_context(stdio_client(params))
            self.kind = "stdio"
        else:
            kind = self.transport
            if kind == "auto":
                kind = "sse" if urlparse(self.url).path.rstrip("/").endswith("/sse") else "http"
            verify = self.verify

            def factory(headers=None, timeout=None, auth=None):
                return httpx.AsyncClient(headers=headers, timeout=timeout or httpx.Timeout(30, read=300), auth=auth,
                                         follow_redirects=True, verify=verify)
            if kind == "sse":
                r, w = await self._stack.enter_async_context(sse_client(self.url, headers=self.headers or None, httpx_client_factory=factory))
            else:
                r, w, _ = await self._stack.enter_async_context(streamablehttp_client(self.url, headers=self.headers or None, httpx_client_factory=factory))
            self.kind = kind
        self.session = await self._stack.enter_async_context(ClientSession(r, w))
        init = await self.session.initialize()
        self.server_info = {"name": init.serverInfo.name, "version": init.serverInfo.version,
                            "protocol": init.protocolVersion,
                            "instructions": getattr(init, "instructions", None) or ""}
        self.capabilities = init.capabilities
        return self

    async def __aexit__(self, *exc):
        await self._stack.__aexit__(*exc)

    @property
    def label(self) -> str:
        return self.url or f"stdio: {self.stdio}"

    async def list_tools(self):
        return (await self.session.list_tools()).tools

    async def list_resources(self):
        if not getattr(self.capabilities, "resources", None):
            return []
        try:
            return (await self.session.list_resources()).resources
        except Exception:
            return []

    async def list_prompts(self):
        if not getattr(self.capabilities, "prompts", None):
            return []
        try:
            return (await self.session.list_prompts()).prompts
        except Exception:
            return []

    async def read_resource(self, uri) -> str:
        try:
            res = await asyncio.wait_for(self.session.read_resource(uri), self.timeout)
            return "\n".join(getattr(c, "text", "") or "" for c in res.contents)
        except Exception as e:
            return f"<error reading resource: {e}>"

    async def _throttle(self):
        rate = min(max(self.rate or 5.0, 0.1), 10.0)
        last = getattr(self, "_last", 0.0)
        wait = last + 1.0 / rate - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()

    async def call(self, tool: str, args: dict, phase: str) -> CallRecord:
        await self._throttle()
        t0 = time.monotonic()
        raw = ""
        try:
            res = await asyncio.wait_for(self.session.call_tool(tool, args), self.timeout)
            parts = []
            for c in res.content:
                if getattr(c, "text", None) is not None:
                    parts.append(c.text)
                elif getattr(c, "resource", None) is not None:
                    parts.append(getattr(c.resource, "text", "") or "")
            raw = "\n".join(parts)
            if getattr(res, "structuredContent", None):
                parts.append(json.dumps(res.structuredContent))
            text, err = "\n".join(parts), bool(res.isError)
        except asyncio.TimeoutError:
            text, err = f"<timeout after {self.timeout}s>", True
        except Exception as e:
            text, err = f"<call failed: {type(e).__name__}: {e}>", True
        rec = CallRecord(tool, args, text, err, raw or text, int((time.monotonic() - t0) * 1000), phase)
        self.calls.append(rec)
        return rec
