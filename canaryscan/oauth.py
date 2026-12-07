"""OAuth 2.1 client for MCP over HTTP, following the MCP 2026-07-28 authorization spec.

Discovery: 401 WWW-Authenticate resource_metadata (else well-known path form, then root form) -> RFC9728 Protected
Resource Metadata (resource must match the canonical server URI) -> authorization server metadata (RFC8414 / OIDC, in
the spec's priority order; issuer must match). Registration: pre-registered client_id, else Dynamic Client
Registration (deprecated, application_type=native). Grants: authorization_code + PKCE S256 + state + resource (RFC8707)
with a loopback redirect listener and RFC9207 iss validation; client_credentials; or a supplied token.
Tokens are kept in memory only and sent only in the Authorization header."""
from __future__ import annotations
import asyncio
import base64
import hashlib
import re
import secrets
import sys
import threading
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

import httpx


class OAuthError(Exception):
    pass


@dataclass
class OAuthOptions:
    token: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    grant: str = "authorization_code"          # authorization_code | client_credentials
    scope: str | None = None
    no_browser: bool = False
    follow: bool = False                       # testing: follow the authorize redirect directly (loopback AS only)
    timeout: float = 180.0


@dataclass
class AuthInfo:
    resource: str = ""
    www_authenticate: str = ""
    prm_url: str = ""
    prm: dict = field(default_factory=dict)
    issuer: str = ""
    as_meta_url: str = ""
    as_meta: dict = field(default_factory=dict)
    issuer_ok: bool | None = None
    registration: str = ""
    client_id: str = ""
    scope: str = ""
    token: str | None = None
    notes: list = field(default_factory=list)
    unauth_status: int | None = None


def canonical(url: str) -> str:
    u = urlparse(url)
    return urlunparse((u.scheme.lower(), u.netloc.lower(), u.path.rstrip("/") if u.path not in ("", "/") else "", "", "", ""))


def parse_www_authenticate(h: str) -> dict:
    return {k.lower(): v for k, v in re.findall(r'(\w+)="([^"]*)"', h or "")}


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def as_metadata_urls(issuer: str) -> list[str]:
    u = urlparse(issuer)
    base = f"{u.scheme}://{u.netloc}"
    p = u.path.rstrip("/")
    if p:
        return [f"{base}/.well-known/oauth-authorization-server{p}", f"{base}/.well-known/openid-configuration{p}",
                f"{base}{p}/.well-known/openid-configuration"]
    return [f"{base}/.well-known/oauth-authorization-server", f"{base}/.well-known/openid-configuration"]


async def probe_unauth(http: httpx.AsyncClient, url: str):
    body = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "canaryscan", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {}}}}
    return await http.post(url, json=body, headers={"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
                                                    "Mcp-Method": "server/discover"})


async def discover(url: str, http: httpx.AsyncClient) -> AuthInfo:
    info = AuthInfo(resource=canonical(url))
    r = await probe_unauth(http, url)
    info.unauth_status = r.status_code
    info.www_authenticate = r.headers.get("www-authenticate", "")
    wa = parse_www_authenticate(info.www_authenticate)
    cands = [wa["resource_metadata"]] if wa.get("resource_metadata") else []
    u = urlparse(url)
    base = f"{u.scheme}://{u.netloc}"
    if u.path.strip("/"):
        cands.append(f"{base}/.well-known/oauth-protected-resource{u.path.rstrip('/')}")
    cands.append(f"{base}/.well-known/oauth-protected-resource")
    for c in cands:
        try:
            pr = await http.get(c)
        except httpx.HTTPError:
            continue
        if pr.status_code == 200 and "json" in pr.headers.get("content-type", ""):
            info.prm_url, info.prm = c, pr.json()
            break
    if not info.prm:
        return info
    servers = info.prm.get("authorization_servers") or []
    if not servers:
        info.notes.append("protected resource metadata lists no authorization_servers")
        return info
    info.issuer = servers[0]
    for mu in as_metadata_urls(info.issuer):
        try:
            mr = await http.get(mu)
        except httpx.HTTPError:
            continue
        if mr.status_code == 200:
            try:
                info.as_meta_url, info.as_meta = mu, mr.json()
            except Exception:
                continue
            break
    if info.as_meta:
        info.issuer_ok = info.as_meta.get("issuer") == info.issuer
    info.scope = wa.get("scope") or " ".join(info.prm.get("scopes_supported") or [])
    return info


class _Callback:
    def __init__(self):
        self.result = None
        self.event = threading.Event()
        cb = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                q = parse_qs(urlparse(self.path).query)
                cb.result = {k: v[0] for k, v in q.items()}
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
                self.wfile.write(b"CanaryScan: authorization received, you can close this tab.")
                cb.event.set()

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.uri = f"http://127.0.0.1:{self.httpd.server_address[1]}/callback"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


async def _register(http, info: AuthInfo, redirect_uri: str, opts: OAuthOptions) -> str:
    if opts.client_id:
        info.registration = "pre-registered"
        return opts.client_id
    if info.as_meta.get("client_id_metadata_document_supported"):
        info.notes.append("AS supports Client ID Metadata Documents; CanaryScan has no HTTPS-hosted client document, falling back")
    reg = info.as_meta.get("registration_endpoint")
    if not reg:
        raise OAuthError("no client_id given and the authorization server offers no registration_endpoint: pass --oauth-client-id")
    r = await http.post(reg, json={"client_name": "CanaryScan", "redirect_uris": [redirect_uri], "grant_types": ["authorization_code"],
                                   "response_types": ["code"], "token_endpoint_auth_method": "none", "application_type": "native"})
    if r.status_code not in (200, 201):
        raise OAuthError(f"dynamic client registration failed: HTTP {r.status_code}")
    info.registration = "dynamic (DCR, deprecated)"
    return r.json()["client_id"]


async def token_request(http, info: AuthInfo, data: dict) -> dict:
    te = info.as_meta.get("token_endpoint")
    if not te:
        raise OAuthError("authorization server metadata has no token_endpoint")
    r = await http.post(te, data=data, headers={"Accept": "application/json"})
    if r.status_code != 200:
        raise OAuthError(f"token request failed: HTTP {r.status_code} {r.text[:160]}")
    return r.json()


async def client_credentials(http, info: AuthInfo, opts: OAuthOptions, resource: str | None = None) -> str:
    if not (opts.client_id and opts.client_secret):
        raise OAuthError("client_credentials needs --oauth-client-id and --oauth-client-secret")
    d = {"grant_type": "client_credentials", "client_id": opts.client_id, "client_secret": opts.client_secret,
         "resource": resource or info.resource}
    if info.scope:
        d["scope"] = info.scope
    info.registration = info.registration or "pre-registered"
    return (await token_request(http, info, d))["access_token"]


async def authorization_code(http, info: AuthInfo, opts: OAuthOptions, resource: str | None = None, log=print) -> str:
    meta = info.as_meta
    methods = meta.get("code_challenge_methods_supported")
    if not methods or "S256" not in methods:
        raise OAuthError(f"authorization server does not advertise PKCE S256 (code_challenge_methods_supported={methods}); "
                         "refusing to authorize per the MCP spec")
    cb = _Callback()
    try:
        cid = await _register(http, info, cb.uri, opts)
        info.client_id = cid
        verifier = _b64(secrets.token_bytes(48))
        state = _b64(secrets.token_bytes(16))
        q = {"response_type": "code", "client_id": cid, "redirect_uri": cb.uri, "state": state,
             "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
             "resource": resource or info.resource}
        if info.scope:
            q["scope"] = info.scope
        auth_url = meta["authorization_endpoint"] + ("&" if "?" in meta["authorization_endpoint"] else "?") + urlencode(q)
        if opts.follow:
            if urlparse(auth_url).hostname not in ("127.0.0.1", "localhost", "::1"):
                raise OAuthError("--oauth-follow is only for loopback test authorization servers")
            r = await http.get(auth_url, follow_redirects=False)
            loc = r.headers.get("location")
            if not loc:
                raise OAuthError(f"authorization endpoint did not redirect (HTTP {r.status_code})")
            await http.get(loc)
        else:
            print(f"[auth] open this URL to authorize CanaryScan:\n  {auth_url}", file=sys.stderr)
            if not opts.no_browser:
                try:
                    webbrowser.open(auth_url)
                except Exception:
                    pass
        ok = await asyncio.get_running_loop().run_in_executor(None, cb.event.wait, opts.timeout)
        if not ok or not cb.result:
            raise OAuthError("timed out waiting for the authorization redirect")
        res = cb.result
    finally:
        cb.close()
    if res.get("error"):
        raise OAuthError(f"authorization denied: {res.get('error')} {res.get('error_description', '')}")
    if res.get("state") != state:
        raise OAuthError("state mismatch in authorization response")
    iss = res.get("iss")
    if meta.get("authorization_response_iss_parameter_supported") and not iss:
        raise OAuthError("authorization server advertises RFC9207 iss but the response has none (possible mix-up)")
    if iss is not None and iss != meta.get("issuer"):
        raise OAuthError(f"iss {iss!r} does not match issuer {meta.get('issuer')!r} (possible mix-up attack)")
    tok = await token_request(http, info, {"grant_type": "authorization_code", "code": res["code"], "redirect_uri": cb.uri,
                                           "client_id": cid, "code_verifier": verifier, "resource": resource or info.resource})
    return tok["access_token"]


async def obtain(url: str, opts: OAuthOptions, verify=True, log=print) -> AuthInfo:
    async with httpx.AsyncClient(timeout=20, verify=verify) as http:
        info = await discover(url, http)
        try:
            return await _obtain(http, url, info, opts, log)
        except OAuthError as e:
            e.info = info
            raise


async def _obtain(http, url, info, opts, log):
        if opts.token:
            info.token = opts.token; info.registration = "token supplied"
            return info
        if not info.prm:
            raise OAuthError("server did not expose OAuth protected resource metadata (RFC9728)")
        if not info.as_meta:
            raise OAuthError(f"could not fetch authorization server metadata for {info.issuer}")
        if info.issuer_ok is False:
            raise OAuthError(f"authorization server metadata issuer {info.as_meta.get('issuer')!r} != {info.issuer!r}; rejected per spec")
        if opts.grant == "client_credentials":
            info.token = await client_credentials(http, info, opts)
        else:
            info.token = await authorization_code(http, info, opts, log=log)
        log(f"[auth] token obtained from {info.issuer} ({opts.grant}, client registration: {info.registration})")
        return info


async def mint_other_audience(url: str, info: AuthInfo, opts: OAuthOptions, verify=True) -> str | None:
    """Mint a token for a DIFFERENT resource with the same client (for the audience check). None if not possible."""
    other = "http://127.0.0.1:1/canaryscan-other-resource"
    async with httpx.AsyncClient(timeout=20, verify=verify) as http:
        try:
            if opts.grant == "client_credentials" and opts.client_id and opts.client_secret:
                return await client_credentials(http, info, opts, resource=other)
            if opts.follow and not opts.token:
                return await authorization_code(http, info, opts, resource=other, log=lambda m: None)
        except OAuthError:
            return None
    return None
