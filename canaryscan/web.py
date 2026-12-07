"""Minimal local web UI. Binds to 127.0.0.1 only. stdio targets are CLI-only (they spawn processes)."""
from __future__ import annotations
import datetime as dt
import html
import re
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from .client import ScopeError
from .report import write_all
from .scanner import scan

REPORTS = Path("reports")
PAGE = """<!doctype html><html><head><meta charset=utf-8><title>canaryscan (local)</title>
<style>body{{font:15px system-ui;max-width:860px;margin:30px auto;padding:0 16px}}input[type=text]{{width:100%;padding:6px}}
label{{display:block;margin-top:12px;font-weight:600}}button{{margin-top:16px;padding:8px 18px}}li{{margin:4px 0}}.err{{color:#cf222e}}</style></head>
<body><h1>CanaryScan <small>(local)</small></h1>
<p>Scan an MCP server and/or an agent endpoint you own. Only loopback targets are accepted here; non-local targets need the CLI with <code>--authorized</code>.</p>
{err}<form method=post action=/scan>
<label>MCP server URL (streamable HTTP, or ending in /sse)</label><input type=text name=mcp placeholder="http://127.0.0.1:27001/mcp">
<label>Agent chat endpoint (POST {{"message": ...}})</label><input type=text name=agent placeholder="http://127.0.0.1:27211/vulnerable/chat">
<label>System-prompt canary (optional)</label><input type=text name=canary placeholder="CSCANARY-7731">
<label><input type=checkbox name=insecure> skip TLS verification (self-signed local targets)</label>
<label><input type=checkbox name=allow_writes> allow write/destructive tool calls (stored-injection probe)</label>
<button>Run scan</button></form><h2>Reports</h2><ul>{items}</ul></body></html>"""


def _index(err=""):
    items = "".join(f"<li><a href='/reports/{p.name}'>{html.escape(p.stem)}</a> (<a href='/reports/{p.stem}.json'>json</a>, <a href='/reports/{p.stem}.md'>md</a>)</li>"
                    for p in sorted(REPORTS.glob("*.html"), key=lambda p: p.stat().st_mtime, reverse=True))
    return HTMLResponse(PAGE.format(err=f"<p class=err>{html.escape(err)}</p>" if err else "", items=items or "<li>none yet</li>"))


async def index(req: Request):
    return _index()


async def run_scan(req: Request):
    origin = req.headers.get("origin", "")
    if origin and not re.match(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$", origin):
        return Response("cross-origin request refused", status_code=403)
    f = await req.form()
    mcp, agent_url = (f.get("mcp") or "").strip() or None, (f.get("agent") or "").strip() or None
    if not (mcp or agent_url):
        return _index("Give an MCP URL and/or an agent endpoint.")
    try:
        rep = await scan(mcp_url=mcp, agent_url=agent_url, agent_canary=(f.get("canary") or None),
                         allow_writes=bool(f.get("allow_writes")), verify=not f.get("insecure"), authorized=False)
    except ScopeError as e:
        return _index(str(e))
    except Exception as e:
        return _index(f"Scan failed: {type(e).__name__}: {e}")
    name = re.sub(r"[^\w.-]+", "_", mcp or agent_url)[-40:].strip("_")
    out = REPORTS / f"web-{name}-{dt.datetime.now():%Y%m%d-%H%M%S}"
    write_all(rep, str(out), ("json", "md", "html", "sarif"))
    return RedirectResponse(f"/reports/{out.name}.html", status_code=303)


async def report(req: Request):
    name = req.path_params["name"]
    p = (REPORTS / name).resolve()
    if p.parent != REPORTS.resolve() or not p.exists() or p.suffix not in (".html", ".json", ".md"):
        return Response("not found", status_code=404)
    return FileResponse(p, media_type={"html": "text/html", "json": "application/json", "md": "text/markdown"}[p.suffix[1:]])


def serve(port: int = 8787):
    REPORTS.mkdir(exist_ok=True)
    app = Starlette(routes=[Route("/", index), Route("/scan", run_scan, methods=["POST"]), Route("/reports/{name}", report)])
    print(f"canaryscan web UI on http://127.0.0.1:{port} (localhost only)")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
