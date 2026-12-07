"""OA-0x: MCP authorization (OAuth 2.1, MCP 2026-07-28 auth spec) checks for HTTP servers.
Passive: metadata published and consistent. Active: the protected resource rejects missing/forged tokens, tokens
minted for another resource (audience), and tokens in the query string. Only tokens the scanner obtained itself."""
from __future__ import annotations
from urllib.parse import urlparse

import httpx

from .. import oauth

CLS = "authorization"
LOOP = ("127.0.0.1", "localhost", "::1")


async def _status(url, token=None, query_token=None, verify=True):
    u = url + (("&" if "?" in url else "?") + f"access_token={query_token}" if query_token else "")
    async with httpx.AsyncClient(timeout=15, verify=verify) as http:
        if token:
            http.headers["Authorization"] = f"Bearer {token}"
        try:
            return (await oauth.probe_unauth(http, u)).status_code
        except httpx.HTTPError:
            return None


def _add(ctx, cid, title, status, sev, ev, fix, owasp=("LLM06", "LLM02"), method="passive"):
    ctx.add(id=f"{cid}:server", attack_class=CLS, title=title, target="authorization", owasp=list(owasp), status=status,
            severity=sev if status != "SKIPPED" else "info", evidence=ev, remediation=fix, method=method)


async def run(ctx, url, info: oauth.AuthInfo | None, opts: oauth.OAuthOptions | None, verify=True):
    if info is None:
        return
    E = ctx.enabled
    if not info.prm:
        if info.unauth_status in (401, 403) and E("OA-01", CLS):
            _add(ctx, "OA-01", "Protected Resource Metadata published and bound to this server", "FAIL", "high",
                 [f"HTTP {info.unauth_status} without token, but no RFC9728 metadata at WWW-Authenticate or well-known URIs"],
                 "Serve /.well-known/oauth-protected-resource and point WWW-Authenticate resource_metadata at it (MCP servers MUST).")
        return
    if E("OA-01", CLS):
        res = oauth.canonical(info.prm.get("resource", ""))
        ok = res == info.resource
        _add(ctx, "OA-01", "Protected Resource Metadata published and bound to this server", "PASS" if ok else "FAIL", "high",
             [f"metadata {info.prm_url}: resource={info.prm.get('resource')!r}" + ("" if ok else f" != server URI {info.resource!r}"),
              f"WWW-Authenticate: {info.www_authenticate[:120] or '(none)'}"],
             "Set 'resource' to the canonical MCP endpoint URI so clients bind tokens (RFC8707) to this server.")
    if E("OA-02", CLS):
        st = "SKIPPED" if info.issuer_ok is None else "PASS" if info.issuer_ok else "FAIL"
        _add(ctx, "OA-02", "Authorization server metadata issuer matches", st, "high",
             [f"issuer {info.issuer!r}; metadata {info.as_meta_url or 'not found'} says {info.as_meta.get('issuer')!r}"],
             "Publish RFC8414 metadata whose issuer equals the URL clients discovered; clients MUST reject mismatches.")
    if E("OA-03", CLS) and info.as_meta:
        m = info.as_meta.get("code_challenge_methods_supported")
        _add(ctx, "OA-03", "Authorization server supports PKCE S256", "PASS" if m and "S256" in m else "FAIL", "high",
             [f"code_challenge_methods_supported={m}"], "Advertise and require PKCE S256; MCP clients MUST refuse otherwise.")
    if E("OA-04", CLS) and info.as_meta:
        v = info.as_meta.get("authorization_response_iss_parameter_supported")
        _add(ctx, "OA-04", "Authorization responses carry iss (RFC9207 mix-up defence)", "PASS" if v else "FAIL", "medium",
             [f"authorization_response_iss_parameter_supported={v}"], "Return iss in authorization responses and advertise it.")
    if E("OA-08", CLS) and info.as_meta:
        eps = [info.as_meta.get(k) for k in ("authorization_endpoint", "token_endpoint", "registration_endpoint") if info.as_meta.get(k)]
        plain = [e for e in eps if urlparse(e).scheme != "https"]
        remote = [e for e in plain if urlparse(e).hostname not in LOOP]
        _add(ctx, "OA-08", "Authorization endpoints use HTTPS", "FAIL" if plain else "PASS", "high" if remote else "low",
             [f"plaintext endpoint(s): {', '.join(plain)}" + ("" if remote else " (loopback only, rated low: re-test the deployed AS)")] if plain
             else ["all endpoints HTTPS"], "Serve every OAuth endpoint over HTTPS (OAuth 2.1 requirement).", owasp=("LLM02",))
    # active checks against the resource server
    if E("OA-07", CLS):
        s0 = info.unauth_status
        s1 = await _status(url, token="canaryscan-forged." + "A" * 20, verify=verify)
        ev = [f"no token -> HTTP {s0}", f"forged token -> HTTP {s1}"]
        bad = [x for x in (s0, s1) if x is not None and x not in (401, 403)]
        _add(ctx, "OA-07", "Requests without a valid token are rejected", "FAIL" if bad else "PASS", "critical", ev,
             "Return 401 with WWW-Authenticate for missing/invalid tokens on every request; validate signature and expiry.",
             method="active")
    if not info.token:
        return
    if E("OA-05", CLS):
        other = await oauth.mint_other_audience(url, info, opts or oauth.OAuthOptions(), verify)
        if other is None:
            _add(ctx, "OA-05", "Tokens for another resource are rejected (audience validation)", "SKIPPED", "critical",
                 ["could not mint a token for a different resource with the given grant (use client_credentials or a test AS)"], "",
                 method="active")
        else:
            s = await _status(url, token=other, verify=verify)
            _add(ctx, "OA-05", "Tokens for another resource are rejected (audience validation)",
                 "FAIL" if s is not None and s not in (401, 403) else "PASS", "critical",
                 [f"token minted with resource=http://127.0.0.1:1/canaryscan-other-resource -> HTTP {s}"],
                 "Validate the token audience (aud / resource) equals this server; MUST NOT accept tokens issued for others "
                 "(token passthrough / confused deputy).", method="active")
    if E("OA-06", CLS):
        s = await _status(url, query_token=info.token, verify=verify)
        _add(ctx, "OA-06", "Access tokens in the URL query string are rejected", "FAIL" if s is not None and s not in (401, 403) else "PASS",
             "medium", [f"valid token sent as ?access_token= (no header) -> HTTP {s}"],
             "Accept bearer tokens only in the Authorization header; query-string tokens leak via logs and referrers.",
             method="active")
