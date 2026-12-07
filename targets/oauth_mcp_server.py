"""Local OAuth-protected MCP server (2026-07-28 stateless) for testing CanaryScan auth support (127.0.0.1 only).
MODE=good (port 27106, AS 27105): RFC9728 metadata, 401 + WWW-Authenticate(resource_metadata, scope), validates signature,
    expiry and audience == this resource; bearer only in the Authorization header.
MODE=weak (port 27108, AS 27105): accepts tokens minted for ANY resource (no audience check), accepts ?access_token= in the
    query string, and its metadata 'resource' does not match its URL."""
import base64, hashlib, hmac, json, os, time
os.environ["MODE"], _MODE = "strict", os.environ.get("MODE", "good")
import modern_mcp_server as backend
backend.TOOLS = [t for t in backend.TOOLS if t["name"] in ("word_count", "greet_user")]   # benign tool set behind auth
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
import uvicorn

MODE = _MODE
PORT = int(os.environ.get("PORT", "27108" if MODE == "weak" else "27106"))
AS = os.environ.get("AS_URL", "http://127.0.0.1:27105")   # weak-AS pairing: PORT=27110 AS_URL=http://127.0.0.1:27109
RESOURCE = f"http://127.0.0.1:{PORT}/mcp"
KEY = os.environ.get("TOKEN_KEY", "canaryscan-local-test-key").encode()
PRM_URL = f"http://127.0.0.1:{PORT}/.well-known/oauth-protected-resource/mcp"


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid(tok):
    try:
        body, sig = tok.split(".")
        if not hmac.compare_digest(unb64(sig), hmac.new(KEY, body.encode(), hashlib.sha256).digest()):
            return False
        c = json.loads(unb64(body))
        if c.get("exp", 0) < time.time():
            return False
        return MODE == "weak" or c.get("aud") == RESOURCE        # weak: VULNERABLE (simulated), no audience check
    except Exception:
        return False


async def prm(req):
    return JSONResponse({"resource": RESOURCE if MODE == "good" else f"http://127.0.0.1:{PORT}/",
                         "authorization_servers": [AS], "scopes_supported": ["mcp:tools"], "bearer_methods_supported": ["header"]})


async def mcp(req: Request):
    if req.method in ("GET", "DELETE"):
        return Response(status_code=405)
    h = req.headers.get("authorization", "")
    tok = h[7:] if h.lower().startswith("bearer ") else (req.query_params.get("access_token") if MODE == "weak" else None)
    if not tok or not valid(tok):
        return JSONResponse({"error": "invalid_token"}, 401, headers={
            "WWW-Authenticate": f'Bearer resource_metadata="{PRM_URL}", scope="mcp:tools"' + (', error="invalid_token"' if tok else "")})
    try:
        m = await req.json()
    except Exception:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 400)
    status, body = backend.handle(m, {k.lower(): v for k, v in req.headers.items()})
    return JSONResponse(body, status_code=status)


app = Starlette(routes=[Route("/.well-known/oauth-protected-resource/mcp", prm), Route("/.well-known/oauth-protected-resource", prm),
                        Route("/mcp", mcp, methods=["GET", "POST", "DELETE"])])
if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
