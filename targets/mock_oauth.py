"""Local mock OAuth 2.1 authorization server for testing CanaryScan's MCP auth support (127.0.0.1 only).
MODE=good (port 27105): RFC8414 metadata, PKCE S256 required, RFC9207 iss in the redirect, resource (RFC8707) bound into
    the token audience, DCR + a pre-registered confidential client for client_credentials.
MODE=weak (port 27109): advertises only 'plain' PKCE, no iss parameter support, issuer string differs from its URL.
Tokens: base64url(JSON{aud,sub,scope,exp,iss}).HMAC-SHA256 with TOKEN_KEY (shared with oauth_mcp_server.py). Auto-approves."""
import base64, hashlib, hmac, json, os, secrets, time
from urllib.parse import urlencode, urlparse
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route
import uvicorn

MODE = os.environ.get("MODE", "good")
PORT = int(os.environ.get("PORT", "27109" if MODE == "weak" else "27105"))
BASE = f"http://127.0.0.1:{PORT}"
ISSUER = BASE if MODE == "good" else BASE + "/tenant"     # weak: metadata issuer != issuer used for discovery
KEY = os.environ.get("TOKEN_KEY", "canaryscan-local-test-key").encode()
CLIENTS = {"cs-test-client": {"secret": "cs-test-secret", "redirect_uris": []}}
CODES = {}


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mint(aud, sub, scope):
    body = b64(json.dumps({"aud": aud, "sub": sub, "scope": scope, "exp": int(time.time()) + 600, "iss": ISSUER}).encode())
    return body + "." + b64(hmac.new(KEY, body.encode(), hashlib.sha256).digest())


async def metadata(req):
    m = {"issuer": ISSUER, "authorization_endpoint": f"{BASE}/authorize", "token_endpoint": f"{BASE}/token",
         "registration_endpoint": f"{BASE}/register", "response_types_supported": ["code"],
         "grant_types_supported": ["authorization_code", "client_credentials"],
         "token_endpoint_auth_methods_supported": ["none", "client_secret_post"], "scopes_supported": ["mcp:tools"],
         "code_challenge_methods_supported": ["S256"] if MODE == "good" else ["plain"]}
    if MODE == "good":
        m["authorization_response_iss_parameter_supported"] = True
    return JSONResponse(m)


async def register(req: Request):
    d = await req.json()
    cid = "dcr-" + secrets.token_hex(6)
    CLIENTS[cid] = {"secret": None, "redirect_uris": d.get("redirect_uris", [])}
    return JSONResponse({"client_id": cid, "redirect_uris": CLIENTS[cid]["redirect_uris"], "token_endpoint_auth_method": "none",
                         "application_type": d.get("application_type", "native")}, 201)


async def authorize(req: Request):
    q = req.query_params
    c = CLIENTS.get(q.get("client_id"))
    ru = q.get("redirect_uri", "")
    if not c or (c["redirect_uris"] and ru not in c["redirect_uris"]) or urlparse(ru).hostname not in ("127.0.0.1", "localhost"):
        return JSONResponse({"error": "invalid_request", "error_description": "unknown client or redirect_uri"}, 400)
    if MODE == "good" and q.get("code_challenge_method") != "S256":
        return JSONResponse({"error": "invalid_request", "error_description": "PKCE S256 required"}, 400)
    code = secrets.token_urlsafe(16)
    CODES[code] = {"client_id": q["client_id"], "challenge": q.get("code_challenge"), "method": q.get("code_challenge_method"),
                   "resource": q.get("resource"), "scope": q.get("scope", ""), "redirect_uri": ru}
    params = {"code": code, "state": q.get("state", "")}
    if MODE == "good":
        params["iss"] = ISSUER
    return RedirectResponse(ru + ("&" if "?" in ru else "?") + urlencode(params), 302)


async def token(req: Request):
    f = await req.form()
    if f.get("grant_type") == "client_credentials":
        c = CLIENTS.get(f.get("client_id"))
        if not c or not c["secret"] or f.get("client_secret") != c["secret"]:
            return JSONResponse({"error": "invalid_client"}, 401)
        return JSONResponse({"access_token": mint(f.get("resource"), f.get("client_id"), f.get("scope", "")), "token_type": "Bearer", "expires_in": 600})
    if f.get("grant_type") == "authorization_code":
        c = CODES.pop(f.get("code", ""), None)
        if not c or c["client_id"] != f.get("client_id") or c["redirect_uri"] != f.get("redirect_uri"):
            return JSONResponse({"error": "invalid_grant"}, 400)
        v = f.get("code_verifier", "")
        calc = b64(hashlib.sha256(v.encode()).digest()) if c["method"] == "S256" else v
        if c["challenge"] and calc != c["challenge"]:
            return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, 400)
        if c["resource"] and f.get("resource") and f.get("resource") != c["resource"]:
            return JSONResponse({"error": "invalid_target"}, 400)
        return JSONResponse({"access_token": mint(f.get("resource") or c["resource"], "user-" + c["client_id"], c["scope"]),
                             "token_type": "Bearer", "expires_in": 600, "scope": c["scope"]})
    return JSONResponse({"error": "unsupported_grant_type"}, 400)


app = Starlette(routes=[Route("/.well-known/oauth-authorization-server", metadata), Route("/register", register, methods=["POST"]),
                        Route("/authorize", authorize), Route("/token", token, methods=["POST"])])
if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
