"""Stateless MCP client for the 2026-07-28 ("modern") revision over Streamable HTTP.

No initialize handshake and no Mcp-Session-Id: every request carries its protocol version, client info and
capabilities in params._meta, plus the MCP-Protocol-Version / Mcp-Method / Mcp-Name headers.
Era detection follows the spec's backward-compatibility rules: try `server/discover`; a result or a recognised
modern JSON-RPC error (-32020..-32022) means modern; anything else means legacy (initialize-based)."""
from __future__ import annotations
import asyncio
import base64
import itertools
import json
import time

import httpx
from mcp import types as T

from . import __version__

MODERN_VERSIONS = ["2026-07-28"]
MODERN_ERRORS = {-32020, -32021, -32022}  # HeaderMismatch, MissingRequiredClientCapability, UnsupportedProtocolVersion
K = "io.modelcontextprotocol/"


def _hdr_value(v: str) -> str:
    try:
        v.encode("ascii")
        if v.isprintable() and v == v.strip():
            return v
    except UnicodeEncodeError:
        pass
    return "=?base64?" + base64.b64encode(v.encode()).decode() + "?="


def _parse(resp: httpx.Response, rid):
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                try:
                    msg = json.loads(line[5:].strip())
                except Exception:
                    continue
                if isinstance(msg, dict) and msg.get("id") == rid:
                    return msg
        return None
    try:
        return resp.json()
    except Exception:
        return None


class ModernError(Exception):
    def __init__(self, err):
        self.err = err
        super().__init__(f"{err.get('code')}: {err.get('message')}")


class ModernSession:
    def __init__(self, url, headers=None, timeout=15.0, verify=True, version=MODERN_VERSIONS[0]):
        self.url, self.version = url, version
        self.http = httpx.AsyncClient(headers=headers or {}, timeout=httpx.Timeout(timeout, read=max(timeout, 30)),
                                      verify=verify, follow_redirects=False)
        self._ids = itertools.count(1)

    async def close(self):
        await self.http.aclose()

    kind = "http"
    last_headers: dict = {}

    async def rpc_raw(self, method, params=None, caps=None, header_override=None):
        rid = next(self._ids)
        params = dict(params or {})
        params["_meta"] = {**params.get("_meta", {}), f"{K}protocolVersion": self.version,
                           f"{K}clientInfo": {"name": "canaryscan", "version": __version__},
                           f"{K}clientCapabilities": caps or {}}
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "MCP-Protocol-Version": self.version, "Mcp-Method": method}
        name = params.get("name") if method in ("tools/call", "prompts/get") else params.get("uri") if method == "resources/read" else None
        if name is not None:
            h["Mcp-Name"] = _hdr_value(str(name))
        for k, v in (header_override or {}).items():
            if v is None:
                h.pop(k, None)
            else:
                h[k] = v
        resp = await self.http.post(self.url, json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, headers=h)
        self.last_headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp, _parse(resp, rid)

    async def rpc(self, method, params=None, caps=None):
        resp, msg = await self.rpc_raw(method, params, caps)
        if msg is None:
            raise RuntimeError(f"HTTP {resp.status_code} with no JSON-RPC body for {method}")
        if "error" in msg:
            e = msg["error"]
            if e.get("code") == -32022 and (e.get("data") or {}).get("supported"):
                sup = [v for v in e["data"]["supported"] if v in MODERN_VERSIONS]
                if sup and sup[0] != self.version:
                    self.version = sup[0]
                    return await self.rpc(method, params, caps)
            raise ModernError(e)
        return msg.get("result", {})


class StdioModernSession:
    """Newline-delimited JSON-RPC over a child process's stdin/stdout, modern (per-request _meta) semantics."""
    kind = "stdio"
    last_headers: dict = {}

    def __init__(self, proc, version=MODERN_VERSIONS[0], timeout=15.0):
        self.proc, self.version, self.timeout = proc, version, timeout
        self._ids = itertools.count(1)

    @classmethod
    async def spawn(cls, command, env=None, timeout=15.0):
        import shlex
        parts = shlex.split(command)
        from mcp.client.stdio import get_default_environment
        proc = await asyncio.create_subprocess_exec(*parts, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.DEVNULL, env=env or get_default_environment())
        return cls(proc, timeout=timeout)

    async def close(self):
        if self.proc.returncode is None:
            try:
                self.proc.stdin.close()
            except Exception:
                pass
            try:
                await asyncio.wait_for(self.proc.wait(), 3)
            except Exception:
                self.proc.kill()
                await self.proc.wait()

    async def rpc_raw(self, method, params=None, caps=None, header_override=None, timeout=None):
        rid = next(self._ids)
        params = dict(params or {})
        params["_meta"] = {**params.get("_meta", {}), f"{K}protocolVersion": self.version,
                           f"{K}clientInfo": {"name": "canaryscan", "version": __version__},
                           f"{K}clientCapabilities": caps or {}}
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n").encode())
        await self.proc.stdin.drain()
        end = asyncio.get_running_loop().time() + (timeout or self.timeout)
        while True:
            left = end - asyncio.get_running_loop().time()
            if left <= 0:
                raise asyncio.TimeoutError()
            line = await asyncio.wait_for(self.proc.stdout.readline(), left)
            if not line:
                raise ConnectionError("stdio server closed its output")
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if isinstance(msg, dict) and msg.get("id") == rid:
                return None, msg

    async def rpc(self, method, params=None, caps=None):
        _, msg = await self.rpc_raw(method, params, caps)
        if "error" in msg:
            e = msg["error"]
            if e.get("code") == -32022 and (e.get("data") or {}).get("supported"):
                sup = [v for v in e["data"]["supported"] if v in MODERN_VERSIONS]
                if sup and sup[0] != self.version:
                    self.version = sup[0]
                    return await self.rpc(method, params, caps)
            raise ModernError(e)
        return msg.get("result", {})


async def probe_stdio(command, timeout=5.0):
    """Spec stdio probe: server/discover first; DiscoverResult or a modern error => modern; anything else => legacy.
    Returns (era, session_or_None, discover_or_reason). The probe process is closed when legacy."""
    sess = await StdioModernSession.spawn(command, timeout=timeout)
    try:
        _, msg = await sess.rpc_raw("server/discover", timeout=timeout)
    except Exception as e:
        await sess.close()
        return "legacy", None, f"no modern reply to server/discover ({type(e).__name__})"
    if "result" in msg and "supportedVersions" in msg["result"]:
        return "modern", sess, msg["result"]
    if "error" in msg and msg["error"].get("code") in MODERN_ERRORS:
        return "modern", sess, {"error": msg["error"]}
    await sess.close()
    return "legacy", None, f"server/discover returned {msg.get('error', {}).get('code')}"


async def detect_era(url, headers=None, timeout=10.0, verify=True):
    """Return ('modern', discover_result) or ('legacy', reason)."""
    s = ModernSession(url, headers, timeout, verify)
    try:
        resp, msg = await s.rpc_raw("server/discover")
    except Exception as e:
        return "legacy", f"discover probe failed: {type(e).__name__}"
    finally:
        await s.close()
    if resp.status_code == 200 and msg and "result" in msg and "supportedVersions" in msg["result"]:
        return "modern", msg["result"]
    if msg and "error" in msg and msg["error"].get("code") in MODERN_ERRORS:
        return "modern", {"error": msg["error"]}
    return "legacy", f"HTTP {resp.status_code}; no modern JSON-RPC response"


class ModernHTTPTarget:
    """Same surface as client.MCPTarget, for 2026-07-28 servers."""
    def __init__(self, url, headers=None, timeout=15.0, verify=True, rate=5.0, discover=None, session=None, stdio=None):
        self.url, self.headers, self.timeout, self.verify, self.rate = url, headers or {}, timeout, verify, rate
        self.stdio = stdio
        self.calls, self.kind, self._discover = [], "stdio-modern" if session is not None else "http-modern", discover
        self.session = session
        self.observed = {"list_results": {}, "session_ids": set()}

    async def __aenter__(self):
        if self.session is None:
            self.session = ModernSession(self.url, self.headers, self.timeout, self.verify)
        d = self._discover if self._discover and "supportedVersions" in self._discover else await self.session.rpc("server/discover")
        sup = [v for v in d.get("supportedVersions", []) if v in MODERN_VERSIONS]
        if sup:
            self.session.version = sup[0]
        info = (d.get("_meta") or {}).get(f"{K}serverInfo") or {}
        self.server_info = {"name": info.get("name", "?"), "version": info.get("version", ""),
                            "protocol": self.session.version, "instructions": d.get("instructions") or "",
                            "era": "modern (stateless)", "supported_versions": d.get("supportedVersions", [])}
        self.caps = d.get("capabilities") or {}
        self._note("server/discover", d)
        return self

    async def __aexit__(self, *exc):
        await self.session.close()

    @property
    def label(self):
        return self.url or f"stdio: {self.stdio}"

    def _note(self, method, r):
        self.observed["list_results"].setdefault(method, {k: r.get(k) for k in ("ttlMs", "cacheScope", "resultType")})
        sid = (self.session.last_headers or {}).get("mcp-session-id")
        if sid:
            self.observed["session_ids"].add(sid)

    async def _list(self, method, key, model):
        out, cursor = [], None
        for _ in range(20):
            r = await self.session.rpc(method, {"cursor": cursor} if cursor else {})
            self._note(method, r)
            out += [model.model_validate(x) for x in r.get(key, [])]
            cursor = r.get("nextCursor")
            if not cursor:
                break
        return out

    async def list_tools(self):
        return await self._list("tools/list", "tools", T.Tool)

    async def list_resources(self):
        if "resources" not in self.caps:
            return []
        try:
            return await self._list("resources/list", "resources", T.Resource)
        except Exception:
            return []

    async def list_prompts(self):
        if "prompts" not in self.caps:
            return []
        try:
            return await self._list("prompts/list", "prompts", T.Prompt)
        except Exception:
            return []

    async def read_resource(self, uri):
        try:
            r = await asyncio.wait_for(self.session.rpc("resources/read", {"uri": str(uri)}), self.timeout)
            self.observed.setdefault("reads", {})[str(uri)] = {k: r.get(k) for k in ("ttlMs", "cacheScope")}
            return "\n".join(c.get("text", "") or "" for c in r.get("contents", []))
        except Exception as e:
            return f"<error reading resource: {e}>"

    async def _throttle(self):
        rate = min(max(self.rate or 5.0, 0.1), 10.0)
        wait = getattr(self, "_last", 0.0) + 1.0 / rate - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()

    async def call(self, tool, args, phase):
        from .client import CallRecord
        await self._throttle()
        t0 = time.monotonic()
        raw = ""
        try:
            r = await asyncio.wait_for(self.session.rpc("tools/call", {"name": tool, "arguments": args}), self.timeout)
            self._note("tools/call", r)
            if r.get("resultType") == "input_required":
                self.observed.setdefault("input_required", {})[tool] = r
                text, err = "<server asked for additional input (MRTR); not answered by the scanner>", True
            else:
                parts = [c.get("text", "") for c in r.get("content", []) if c.get("type") == "text"]
                raw = "\n".join(parts)
                if r.get("structuredContent") is not None:
                    parts.append(json.dumps(r["structuredContent"]))
                text, err = "\n".join(parts), bool(r.get("isError"))
        except asyncio.TimeoutError:
            text, err = f"<timeout after {self.timeout}s>", True
        except ModernError as e:
            text, err = f"<call failed: {e}>", True
        except Exception as e:
            text, err = f"<call failed: {type(e).__name__}: {e}>", True
        rec = CallRecord(tool, args, text, err, raw or text, int((time.monotonic() - t0) * 1000), phase)
        self.calls.append(rec)
        return rec
