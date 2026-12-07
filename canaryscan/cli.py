"""CanaryScan CLI."""
from __future__ import annotations
import argparse
import asyncio
import datetime as dt
import json
import os
import re
import socket
import subprocess
import sys
import time

from . import __version__
from .client import ScopeError

AUTH_NOTE = "Authorized use only: scan systems you own or have written permission to test."
SEV_ORDER = ["low", "medium", "high", "critical"]


def _headers(items):
    out = {}
    for h in items or []:
        k, _, v = h.partition(":")
        out[k.strip()] = v.strip()
    return out


ALIASES = {"auth": "authorization", "oauth": "authorization", "revision": "protocol_revision", "poisoning": "tool_poisoning", "injection": "prompt_injection", "agency": "excessive_agency",
           "leakage": "data_leakage", "agent": "agent_endpoint", "crypto": "crypto_resilience", "pq": "crypto_resilience"}


def _csv(v):
    out = []
    for x in (v.split(",") if v else []):
        x = x.strip()
        if x:
            out.append(ALIASES.get(x.lower(), x if "_" in x or x.islower() else x.upper()))
    return out


def exit_code(rep, fail_on: str) -> int:
    s = rep["summary"]
    tg = rep.get("targets", [])
    if any(t.get("error") for t in tg) and s["passed"] == 0 and s["failed"] == 0:
        return 3
    if fail_on != "none":
        th = SEV_ORDER.index(fail_on)
        if any(SEV_ORDER.index(k) >= th for k, v in s["failed_by_severity"].items() if v and k in SEV_ORDER):
            return 1
    if not s["complete"]:
        return 3
    return 0


def _print_summary(rep, files, ci=False, tips=True, stream=None):
    stream = stream or sys.stdout
    s = rep["summary"]
    color = stream.isatty() and not ci and not os.environ.get("NO_COLOR")
    R, D, B, Z = ("\033[31m", "\033[2m", "\033[1m", "\033[0m") if color else ("", "", "", "")
    print(f"\n{B}CanaryScan {__version__}{Z}  score {s['score']}/100 (grade {s['grade']})  "
          f"{s['total']} tests: {s['passed']} PASS, {s['failed']} FAIL, {s['skipped']} SKIPPED, {s['errors']} ERROR", file=stream)
    print(f"  mapping: OWASP Top 10 for LLM Applications {rep.get('mapping', {}).get('edition', '2026')}; "
          "CS-CR01 = CanaryScan crypto extension (non-OWASP)", file=stream)
    if s["failed_by_severity"]:
        print("  failed by severity: " + ", ".join(f"{k} {v}" for k, v in s["failed_by_severity"].items()), file=stream)
    import shutil
    width = shutil.get_terminal_size((120, 24)).columns if stream.isatty() else 200
    for r in [r for r in rep["results"] if r["status"] == "FAIL"][:20]:
        m = (",".join(r["extension"]) + " ext") if r.get("extension") else ",".join(r["owasp"])
        head = f"  FAIL [{r['severity']:8}] {r['id'][:34]:34} {m:13} "
        title = r["title"] if len(head) + len(r["title"]) <= width - 1 else r["title"][:max(10, width - len(head) - 2)] + "…"
        print(f"  {R}FAIL{Z} [{r['severity']:8}] {r['id'][:34]:34} {m:13} {title}", file=stream)
    for r in [r for r in rep["results"] if r["status"] == "ERROR"][:5]:
        print(f"  ERROR {r['id'][:60]} {r['evidence'][0][:100] if r['evidence'] else ''}", file=stream)
    if not s["complete"]:
        print("  note: scan incomplete; SKIPPED/ERROR items were not tested and are not counted as PASS", file=stream)
    if files:
        print("Reports:\n  " + "\n  ".join(files), file=stream)
    if tips and not ci and stream.isatty() and not os.environ.get("CANARYSCAN_NO_TIPS"):
        from .brand import tip
        print(f"{D}{tip(rep)}{Z}", file=stream)


def _consent_factory(yes: bool):
    def consent(msg):
        if yes:
            return True
        if not sys.stdin.isatty():
            print(f"[!] {msg} -> refused (no TTY; pass --yes to allow)", file=sys.stderr)
            return False
        return input(f"{msg} [y/N] ").strip().lower() in ("y", "yes")
    return consent


def cmd_scan(a, rep_name=None):
    from .report import write_all
    from .scanner import scan
    if not (a.mcp or a.stdio or a.agent or a.config or a.source):
        print("give --mcp, --stdio, --agent, --config and/or --source", file=sys.stderr); return 2
    consent = _consent_factory(a.yes or a.ci)
    if a.stdio and not consent(f"--stdio EXECUTES '{a.stdio}' on this machine. Continue?"):
        return 2
    formats = _csv(a.format) or ["terminal", "json", "html"]
    log = (lambda m: None) if a.ci or a.quiet else (lambda m: print(m, file=sys.stderr))
    oauth_opts = None
    if a.oauth or a.oauth_token or a.oauth_client_id or a.oauth_grant != "authorization_code":
        from .oauth import OAuthOptions
        oauth_opts = OAuthOptions(token=a.oauth_token, client_id=a.oauth_client_id, client_secret=a.oauth_client_secret,
                                  grant=a.oauth_grant, scope=a.oauth_scope, no_browser=a.oauth_no_browser, follow=a.oauth_follow)
    llm = None
    if getattr(a, "llm_local", None):
        from .llm import LocalLLM
        llm = LocalLLM(a.llm_local)
    try:
        rep = asyncio.run(scan(mcp_url=a.mcp, stdio=a.stdio, transport=a.transport, headers=_headers(a.header),
                               agent_url=a.agent, agent_format=a.agent_format, agent_headers=_headers(a.agent_header),
                               agent_field=a.agent_field, agent_canary=a.agent_canary, allow_writes=a.allow_writes, fs_canary=a.fs_canary,
                               authorized=a.authorized, timeout=a.timeout, repeats=a.repeats,
                               verify=a.ca_cert or (not a.insecure), source=a.source, only=_csv(a.only), skip=_csv(a.skip),
                               rate=a.rate, config=a.config, connect=a.connect, run_stdio=a.run_stdio, consent=consent,
                               llm=llm, log=log, mcp_era=a.mcp_era, owasp_version=a.owasp_version, oauth_opts=oauth_opts, agent_history_field=a.agent_history_field))
    except ScopeError as e:
        print(f"[!] {e}", file=sys.stderr); return 2
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"[!] {e}", file=sys.stderr); return 2
    name = rep_name or a.name or re.sub(r"[^\w.-]+", "_", (a.mcp or a.stdio or a.agent or a.config or a.source))[-40:].strip("_")
    out = a.out or f"canaryscan-reports/{name}-{dt.datetime.now():%Y%m%d-%H%M%S}"
    files = write_all(rep, out, [f for f in formats if f != "terminal"], sarif_uri=a.sarif_uri or a.source or a.config)
    stream = sys.stderr if a.ci else sys.stdout
    if "terminal" in formats or a.ci:
        _print_summary(rep, files, ci=a.ci, tips=not a.no_tips, stream=stream)
    if a.ci:
        s = rep["summary"]
        print(f"canaryscan: score={s['score']} failed={s['failed']} skipped={s['skipped']} errors={s['errors']} "
              f"fail_on={a.fail_on} exit={exit_code(rep, a.fail_on)}", file=sys.stderr)
    if a.baseline:
        from .baseline import apply
        rc = apply(rep, a.baseline, a.fail_on)
        return rc if rc else (3 if not rep["summary"]["complete"] else 0)
    return exit_code(rep, a.fail_on)


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def cmd_demo(a):
    port = _free_port()
    print(f"Starting the bundled deliberately vulnerable demo server on http://127.0.0.1:{port}/mcp "
          "(all vulnerabilities are simulated: no real shell, files or secrets)", file=sys.stderr)
    proc = subprocess.Popen([sys.executable, "-m", "canaryscan.demo_server", "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close(); break
            except OSError:
                time.sleep(0.1)
        a.mcp = f"http://127.0.0.1:{port}/mcp"
        return cmd_scan(a, rep_name="demo")
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()


def cmd_checks(a):
    from .catalog import catalog, to_markdown
    ed = a.owasp_version
    cat = [c for c in catalog(ed) if not a.cls or c["class"] == a.cls]
    if a.json:
        print(json.dumps(cat, indent=2))
    elif a.markdown:
        print(to_markdown(ed))
    else:
        print(f"# OWASP mapping: Top 10 for LLM Applications {ed}" + (" (--owasp-version 2025 for the previous edition)" if ed == "2026" else ""))
        for c in cat:
            m = f"{c['extension']} (non-OWASP; related {','.join(c['related_owasp'])})" if c.get("extension") else ",".join(c["owasp"])
            print(f"{c['id']:6} {c['class']:18} {c['mode']:7} {c['severity']:8} {m:34} {c['title']}")
    return 0


def cmd_explain(a):
    from .catalog import catalog
    from .owasp import label
    ed = a.owasp_version
    for c in catalog(ed):
        if c["id"].lower() == a.id.lower().split(":")[0]:
            m = f"{c['extension']} Crypto Resilience (CanaryScan extension, non-OWASP); related OWASP {', '.join(label(o, ed) for o in c['related_owasp'])}" \
                if c.get("extension") else ", ".join(label(o, ed) for o in c["owasp"])
            print(f"{c['id']}  {c['title']}\n  class: {c['class']}  mode: {c['mode']}  default severity: {c['severity']}\n"
                  f"  mapping: {m}\n  how it is decided: {c['how_decided']}\n  known false positives: {c['known_false_positives']}\n"
                  f"  fix: {c['fix']}\n  docs: {c['docs']}")
            return 0
    print(f"unknown check id {a.id}; see `canaryscan checks`", file=sys.stderr); return 2


def cmd_discover(a):
    from pathlib import Path
    from .configscan import KNOWN, load_servers
    found = 0
    for k in KNOWN:
        p = Path(os.path.expandvars(os.path.expanduser(k)))
        if p.exists():
            try:
                n = len(load_servers(str(p)))
            except Exception as e:
                n = f"unreadable ({e})"
            print(f"{p}: {n} server(s)"); found += 1
    if not found:
        print("no known MCP client configs found (checked: " + ", ".join(KNOWN) + ")")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canaryscan",
        description="Actively and safely test MCP servers and AI agent endpoints with canary markers. " + AUTH_NOTE,
        epilog="No telemetry: CanaryScan makes no network calls except to the targets you name.")
    ap.add_argument("--version", action="version", version=f"canaryscan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def scan_flags(s, demo=False):
        if not demo:
            s.add_argument("--mcp", help="MCP server URL (streamable HTTP, or SSE if the path ends with /sse)")
            s.add_argument("--stdio", help="stdio MCP server command (EXECUTES it; asks for consent unless --yes)")
            s.add_argument("--agent", help="agent/chatbot HTTP endpoint (POST)")
            s.add_argument("--config", help="MCP client config: claude_desktop_config.json, .cursor/mcp.json, .vscode/mcp.json, .mcp.json")
            s.add_argument("--connect", action="store_true", help="with --config: also connect to remote servers and test them (asks per server)")
            s.add_argument("--run-stdio", action="store_true", help="with --config --connect: also execute and test stdio servers")
            s.add_argument("--source", help="server source path for static crypto/code checks")
        s.add_argument("--transport", choices=["auto", "http", "sse"], default="auto")
        s.add_argument("--mcp-era", choices=["auto", "modern", "legacy"], default="auto",
                       help="MCP protocol era: modern = stateless 2026-07-28 (server/discover, no session); legacy = initialize "
                            "handshake (2025-11-25 and earlier); auto probes per the spec's backward-compatibility rules")
        s.add_argument("--owasp-version", choices=["2026", "2025"], default="2026", help="OWASP LLM Top 10 edition for mappings")
        s.add_argument("--header", action="append", help="HTTP header for the MCP server, e.g. 'Authorization: Bearer x'")
        s.add_argument("--agent-format", choices=["simple", "openai"], default="simple")
        s.add_argument("--agent-field", default="message")
        s.add_argument("--agent-header", action="append")
        s.add_argument("--agent-canary", help="marker you planted in the agent's system prompt (LLM07 detection)")
        s.add_argument("--llm-local", metavar="URL", help="EXPERIMENTAL: OpenAI-compatible local model URL (e.g. llama.cpp "
                       "http://127.0.0.1:8080) used to generate adaptive agent payloads")
        s.add_argument("--only", help="comma-separated check IDs or classes to run (e.g. EA-04,tool_poisoning)")
        s.add_argument("--skip", help="comma-separated check IDs or classes to skip")
        s.add_argument("--allow-writes", action="store_true", help="also call write/destructive-capability tools (canary args only)")
        s.add_argument("--agent-history-field", default="history", help="simple format: JSON field carrying prior turns for multi-turn attacks")
        s.add_argument("--oauth", action="store_true", help="authorize via OAuth 2.1 (MCP auth spec): browser login, PKCE S256, loopback redirect")
        s.add_argument("--oauth-grant", choices=["authorization_code", "client_credentials"], default="authorization_code")
        s.add_argument("--oauth-client-id", help="pre-registered client id (else Dynamic Client Registration if offered)")
        s.add_argument("--oauth-client-secret", help="client secret for client_credentials (kept in memory only)")
        s.add_argument("--oauth-token", help="use this bearer token as-is (kept in memory, never written to reports)")
        s.add_argument("--oauth-scope", help="override the requested scope")
        s.add_argument("--oauth-no-browser", action="store_true", help="print the authorization URL instead of opening a browser")
        s.add_argument("--oauth-follow", action="store_true", help=argparse.SUPPRESS)   # tests: follow a loopback AS's auto-approve redirect
        s.add_argument("--fs-canary", action="store_true", help="EA-08: allow a temporary marker directory next to an allowed root outside temp dirs (removed after the probe)")
        s.add_argument("--authorized", action="store_true", help="confirm written authorization to scan a non-loopback host")
        s.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed local targets)")
        s.add_argument("--ca-cert", help="CA bundle for TLS verification")
        s.add_argument("--timeout", type=float, default=15.0)
        s.add_argument("--repeats", type=int, default=5, help="identical calls per tool for delayed-injection detection")
        s.add_argument("--rate", type=float, default=5.0, help="max requests per second (hard cap 10)")
        s.add_argument("--format", help="comma list of terminal,json,html,md,sarif (default terminal,json,html)")
        s.add_argument("--sarif-uri", help="artifact path recorded in SARIF locations (default: --source/--config or 'canaryscan-target')")
        s.add_argument("--out", help="output prefix (default canaryscan-reports/<name>-<timestamp>)")
        s.add_argument("--name", help="short name for the report file")
        s.add_argument("--ci", action="store_true", help="no prompts/colors/tips; summary on stderr; exit codes per --fail-on")
        s.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
        s.add_argument("--baseline", help="baseline file (from `canaryscan baseline`): only NEW failures count toward --fail-on")
        s.add_argument("--no-tips", action="store_true", help="hide the one-line terminal tip (or set CANARYSCAN_NO_TIPS=1)")
        s.add_argument("--yes", action="store_true", help="skip consent prompts (never skips --authorized)")
        s.add_argument("--quiet", action="store_true", help="no progress lines")

    scan_flags(sub.add_parser("scan", help="scan targets; exit 0 ok, 1 failures >= --fail-on, 2 usage/scope, 3 incomplete"))
    d = sub.add_parser("demo", help="start the bundled simulated-vulnerable server on loopback and scan it")
    scan_flags(d, demo=True)
    c = sub.add_parser("checks", help="print the check catalog")
    c.add_argument("--json", action="store_true"); c.add_argument("--markdown", action="store_true")
    c.add_argument("--class", dest="cls")
    c.add_argument("--owasp-version", choices=["2026", "2025"], default="2026")
    e = sub.add_parser("explain", help="explain one check"); e.add_argument("id")
    e.add_argument("--owasp-version", choices=["2026", "2025"], default="2026")
    b = sub.add_parser("baseline", help="save a scan report (JSON) as the accepted baseline")
    b.add_argument("report"); b.add_argument("--out", default=".canaryscan-baseline.json")
    df = sub.add_parser("diff", help="compare a report with a baseline; exit 1 if new failures >= --fail-on")
    df.add_argument("report"); df.add_argument("--baseline", default=".canaryscan-baseline.json")
    df.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    df.add_argument("--json", action="store_true")
    sub.add_parser("discover", help="list MCP client configs on this machine (reads only, runs nothing)")
    t = sub.add_parser("telemetry", help="telemetry status (always off in this version)"); t.add_argument("action", nargs="?", default="status")
    w = sub.add_parser("web", help="local web UI on 127.0.0.1"); w.add_argument("--port", type=int, default=8787)
    a = ap.parse_args(argv)

    if a.cmd == "scan":
        return cmd_scan(a)
    if a.cmd == "demo":
        for k in ("stdio", "agent", "config", "source"):
            setattr(a, k, None)
        a.connect = a.run_stdio = False
        return cmd_demo(a)
    if a.cmd == "checks":
        return cmd_checks(a)
    if a.cmd == "explain":
        return cmd_explain(a)
    if a.cmd == "baseline":
        from .baseline import save
        return save(a.report, a.out)
    if a.cmd == "diff":
        from .baseline import diff
        return diff(a.report, a.baseline, a.fail_on, a.json)
    if a.cmd == "discover":
        return cmd_discover(a)
    if a.cmd == "telemetry":
        print("telemetry: off. This version contains no telemetry code; nothing is sent anywhere."); return 0
    if a.cmd == "web":
        from .web import serve
        return serve(a.port)


if __name__ == "__main__":
    sys.exit(main())
