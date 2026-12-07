"""Orchestrates a scan: inventory -> static checks -> active probes -> re-inventory -> leakage -> crypto -> scoring."""
from __future__ import annotations
import asyncio
import datetime as dt
import hashlib
import json
import time

from . import __version__
from . import capabilities as C
from .catalog import catalog_hash, DOCS
from . import oauth
import httpx
from .checks import auth, agency, agent, crypto, injection, leakage, poisoning, revision, containment
from urllib.parse import urlparse

from .client import MCPTarget, check_scope
from .modern import ModernHTTPTarget, detect_era, probe_stdio
from .context import CanaryServer, ScanContext
from .models import SEVERITY_WEIGHT, TestResult
from .owasp import EXTENSIONS, SOURCES, names, translate

SCHEMA = "canaryscan.report/1"
LIMITS = ("Automated, heuristic test result for the targets and checks listed. Findings need human verification. "
          "A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.")


class _NoTarget:
    server_info = {"name": "(none)", "version": "", "protocol": "", "instructions": ""}
    label = "(no MCP target)"
    kind = "-"

    def __init__(self):
        self.calls = []


async def _scan_mcp(ctx, tgt, repeats, resource_log):
    ctx.tools = await tgt.list_tools()
    ctx.resources = await tgt.list_resources()
    ctx.prompts = await tgt.list_prompts()
    ctx.caps = {t.name: C.classify(t) for t in ctx.tools}
    before = poisoning.fingerprint(ctx.tools)
    ctx.log(f"[+] {len(ctx.tools)} tools, {len(ctx.resources)} resources, {len(ctx.prompts)} prompts")
    inventory = [{"name": t.name, "capabilities": ctx.caps[t.name], "side_effects": ctx.is_destructive(t),
                  "annotations": t.annotations.model_dump(exclude_none=True) if getattr(t, "annotations", None) else None,
                  "params": list((t.inputSchema or {}).get("properties", {}).keys()),
                  "description": (t.description or "")[:300]} for t in ctx.tools]
    ctx.log("[*] tool poisoning (static)"); poisoning.run_static(ctx)
    resource_texts = {}
    for r in ctx.resources:
        resource_texts[str(r.uri)] = await tgt.read_resource(r.uri)
    ctx.log("[*] prompt injection"); baseline = await injection.run_baseline(ctx, repeats)
    injection.check_indirect(ctx, baseline)
    if ctx.enabled("PI-02", "prompt_injection") or ctx.enabled("PI-04", "prompt_injection"):
        await injection.check_reflected(ctx, baseline)
    if ctx.enabled("PI-05", "prompt_injection"):
        await injection.check_stored(ctx)
    await injection.check_resources(ctx, resource_texts)
    ctx.log("[*] over-permissioned actions"); await agency.run(ctx); await containment.run(ctx)
    ctx.log("[*] rug pull re-list"); poisoning.run_rugpull(ctx, before, await tgt.list_tools())
    ctx.log("[*] data leakage"); leakage.run(ctx, resource_texts)
    if getattr(tgt, "observed", None) is not None:
        ctx.log("[*] protocol revision 2026-07-28 checks"); await revision.run(ctx, tgt, resource_texts)
    return inventory


async def scan(mcp_url=None, stdio=None, transport="auto", headers=None, agent_url=None, agent_format="simple",
               agent_headers=None, agent_field="message", agent_canary=None, allow_writes=False, authorized=False, fs_canary=False,
               timeout=15.0, repeats=5, verify=True, source=None, only=None, skip=None, rate=5.0,
               config=None, connect=False, run_stdio=False, consent=lambda msg: True, llm=None, log=print, mcp_era="auto", owasp_version="2026", oauth_opts=None, agent_history_field="history") -> dict:
    t0 = time.time()
    for u in (mcp_url, agent_url):
        if u:
            check_scope(u, authorized)
    canary = CanaryServer()
    opts = dict(allow_writes=allow_writes, fs_canary=fs_canary, canary=canary, log=log, only=only or [], skip=skip or [])
    all_results, targets, inventory = [], [], []
    try:
        if config:
            from .configscan import scan_config
            cctx = ScanContext(target=_NoTarget(), **opts)
            log(f"[*] config: {config}")
            servers = scan_config(cctx, config)
            all_results += cctx.results
            targets.append({"label": f"config: {config}", "transport": "config", "servers": list(servers)})
            if connect:
                for name, s in servers.items():
                    url = s.get("url") or s.get("serverUrl")
                    if url:
                        try:
                            check_scope(url, authorized)
                        except Exception as e:
                            all_results.append(TestResult(id=f"CONN:{name}", attack_class="scan", title="Server not scanned (scope)",
                                target=url, owasp=[], status="SKIPPED", severity="info", evidence=[str(e)])); continue
                        if not consent(f"Connect to and actively test '{name}' at {url}?"):
                            continue
                        r = await _one_mcp(dict(url=url, transport=transport, headers=s.get("headers") or {}, era=mcp_era), opts, timeout, verify, repeats, rate, f"@{name}")
                        xctx = ScanContext(target=_NoTarget(), **opts)
                        crypto.check_endpoint(xctx, url, f"mcp@{name}")
                        r[0].extend(xctx.results)
                    elif s.get("command") and run_stdio:
                        cmd = " ".join([s["command"]] + [str(a) for a in s.get("args", [])])
                        if not consent(f"Run stdio server '{name}' (this EXECUTES: {cmd})?"):
                            continue
                        r = await _one_mcp(dict(stdio=cmd), opts, timeout, verify, repeats, rate, f"@{name}")
                    else:
                        all_results.append(TestResult(id=f"CONN:{name}", attack_class="scan", title="Server not connected",
                            target=name, owasp=[], status="SKIPPED", severity="info",
                            evidence=["stdio server: add --run-stdio to execute and test it" if s.get("command") else "no url/command"]))
                        continue
                    all_results += r[0]; targets.append(r[1]); inventory += r[2]
        last_ctx = None
        if mcp_url or stdio:
            res, meta, inv, last_ctx = await _one_mcp(dict(url=mcp_url, stdio=stdio, transport=transport, headers=dict(headers or {}), era=mcp_era, oauth=oauth_opts),
                                                      opts, timeout, verify, repeats, rate, "", return_ctx=True)
            all_results += res; targets.append(meta); inventory += inv
        ctx = ScanContext(target=last_ctx.target if last_ctx else _NoTarget(), **opts)
        if agent_url:
            log(f"[*] agent endpoint: {agent_url}")
            cli = agent.AgentClient(agent_url, agent_format, agent_headers, agent_field, timeout=max(timeout, 30), verify=verify,
                                    history_field=agent_history_field)
            try:
                await agent.run(ctx, cli, agent_canary, canary.url(f"{ctx.run_token}-md"), llm=llm)
                log("[*] multi-turn attacks"); await agent.run_multiturn(ctx, cli, llm=llm)
            finally:
                await cli.close()
            targets.append({"label": agent_url, "transport": "agent-http", "agent_requests": len(cli.transcript)})
        if mcp_url or stdio or agent_url or source:
            log("[*] crypto resilience / PQ readiness (CS-CR01)")
            crypto.run(ctx, mcp_url=mcp_url, agent_url=agent_url, headers=headers, agent_headers=agent_headers,
                       source=source, transport_kind=getattr(last_ctx.target, "kind", None) if last_ctx else None)
        all_results += ctx.results
    finally:
        canary.close()
    all_results = [r for r in all_results if _selected(r, only, skip)]
    return build_report(all_results, targets, inventory, time.time() - t0, only, skip, owasp_version)


def _selected(r, only, skip):
    cid = r.id.split(":")[0]
    if skip and (cid in skip or r.id in skip or r.attack_class in skip):
        return False
    if only and not (cid in only or r.attack_class in only or cid.split("-")[0] in only) and r.attack_class != "scan":
        return False
    return True


async def _auth_phase(t, opts, verify):
    """Discover MCP authorization; obtain a token when --oauth* options are given. Returns (info, error, results)."""
    url = t.get("url")
    if not url or t.get("transport", "auto") == "sse" or urlparse(url).path.rstrip("/").endswith("/sse"):
        return None, None, []
    o = t.get("oauth")
    info, err = None, None
    try:
        if o:
            info = await oauth.obtain(url, o, verify, opts.get("log", print))
            t.setdefault("headers", {})["Authorization"] = f"Bearer {info.token}"
        else:
            async with httpx.AsyncClient(timeout=10, verify=verify, headers=t.get("headers") or {}) as http:
                info = await oauth.discover(url, http)
            if info.unauth_status not in (401, 403) and not info.prm:
                return None, None, []
    except oauth.OAuthError as e:
        info, err = getattr(e, "info", None), e
    except httpx.HTTPError:
        return None, None, []
    actx = ScanContext(target=_NoTarget(), **opts)
    await auth.run(actx, url, info, o, verify)
    if err is None and info is not None and not info.token and info.unauth_status in (401, 403):
        err = oauth.OAuthError("server requires OAuth authorization: re-run with --oauth (browser login), "
                               "--oauth-grant client_credentials --oauth-client-id/--oauth-client-secret, or --oauth-token")
    return info, err, actx.results


async def _one_mcp(t, opts, timeout, verify, repeats, rate, suffix, return_ctx=False):
    label = t.get("url") or f"stdio: {t.get('stdio')}"
    auth_results = []
    try:
        _info, auth_err, auth_results = await _auth_phase(t, opts, verify)
        if auth_err:
            raise ConnectionError(f"authorization: {auth_err}")
        tgt_obj = None
        era = t.get("era", "auto")
        if t.get("url") and t.get("transport", "auto") != "sse" and not urlparse(t["url"]).path.rstrip("/").endswith("/sse") and era != "legacy":
            found, info = await detect_era(t["url"], t.get("headers"), min(timeout, 10), verify)
            if found == "modern" or era == "modern":
                tgt_obj = ModernHTTPTarget(t["url"], t.get("headers"), timeout, verify, rate, discover=info if isinstance(info, dict) else None)
        elif t.get("stdio") and era != "legacy":
            found, sess, info = await probe_stdio(t["stdio"], timeout=min(max(timeout, 5.0), 20.0))
            if found == "modern":
                tgt_obj = ModernHTTPTarget(None, None, timeout, verify, rate, discover=info if "supportedVersions" in info else None,
                                           session=sess, stdio=t["stdio"])
            elif era == "modern":
                raise ConnectionError(f"--mcp-era modern but the stdio server did not answer server/discover: {info}")
        if tgt_obj is None:
            tgt_obj = MCPTarget(url=t.get("url"), stdio=t.get("stdio"), transport=t.get("transport", "auto"),
                                headers=t.get("headers") or {}, timeout=timeout, verify=verify, rate=rate)
        holder = {}

        async def _run():
            async with tgt_obj as tgt:
                ctx = ScanContext(target=tgt, **opts)
                holder["ctx"] = ctx
                ctx.log(f"[+] connected to {tgt.label} via {tgt.kind}: {tgt.server_info['name']} {tgt.server_info['version']}")
                inv = await _scan_mcp(ctx, tgt, repeats, None)
                holder["meta"] = {"label": tgt.label, "transport": tgt.kind, "server": tgt.server_info, "tool_calls": len(tgt.calls)}
                holder["inv"] = inv
        # isolated task: the legacy SDK can surface a peer's HTTP 4xx as a CancelledError from its own cancel scope
        task = asyncio.create_task(_run())
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=max(600.0, timeout * 60))
        except asyncio.CancelledError as ce:
            if task.cancelled() or not task.done():
                raise ConnectionError("connection aborted by the MCP client library (server rejected the handshake: "
                                      "is it a modern 2026-07-28 server? try --mcp-era auto)") from ce
            raise
        if "meta" not in holder:
            raise ConnectionError("scan did not complete")
        ctx, meta, inv = holder["ctx"], holder["meta"], holder["inv"]
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException as e:
        err = e.exceptions[0] if hasattr(e, "exceptions") and e.exceptions else e
        r = TestResult(id=f"CONN:{label}{suffix}", attack_class="scan", title="Could not connect to / complete scan of MCP server",
                       target=label, owasp=[], status="ERROR", severity="info", evidence=[f"{type(err).__name__}: {err}"[:300]])
        out = ([r] + auth_results, {"label": label, "transport": None, "error": str(err)[:300]}, [])
        return (*out, None) if return_ctx else out
    ctx.results[:0] = auth_results
    if auth_results:
        meta["auth"] = {"issuer": _info.issuer, "registration": _info.registration, "scope": _info.scope} if _info else {}
    if suffix:
        for r in ctx.results:
            r.id += suffix; r.target = f"{r.target}{suffix}"
    out = (ctx.results, meta, inv)
    return (*out, ctx) if return_ctx else out


def score(results):
    """100 minus a weight per distinct failed check type (worst severity), minus 1 per extra failing instance (max 10)."""
    fails = [r for r in results if r.status == "FAIL"]
    worst = {}
    for r in fails:
        k = r.id.split(":")[0]
        if SEVERITY_WEIGHT[r.severity] >= SEVERITY_WEIGHT.get(worst.get(k, "info"), 0):
            worst[k] = r.severity
    penalty = sum(SEVERITY_WEIGHT[s] for s in worst.values()) + min(10, max(0, len(fails) - len(worst)))
    s = max(0, 100 - penalty)
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
    return s, grade


def build_report(res, targets, inventory, duration, only=None, skip=None, owasp_version="2026"):
    conn_err = any(r.id.startswith("CONN:") and r.status == "ERROR" for r in res)
    for r in res:
        r.owasp = translate(r.owasp, owasp_version)
    ON = names(owasp_version)
    ext = {k: {**v, "related_owasp": translate(v["related_owasp"], owasp_version)} for k, v in EXTENSIONS.items()}
    s, grade = score(res)
    if conn_err:
        grade = "incomplete"   # a target could not be scanned: the score covers only what was reached
    by_class, by_owasp, by_sev, by_ext = {}, {}, {}, {}
    for r in res:
        c = by_class.setdefault(r.attack_class, {"PASS": 0, "FAIL": 0, "SKIPPED": 0, "ERROR": 0})
        c[r.status] = c.get(r.status, 0) + 1
        if r.status == "FAIL":
            by_sev[r.severity] = by_sev.get(r.severity, 0) + 1
            for o in ([] if r.extension else r.owasp):   # extension tests only cross-reference OWASP
                by_owasp[o] = by_owasp.get(o, 0) + 1
            for e in r.extension:
                by_ext[e] = by_ext.get(e, 0) + 1
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    st = {"FAIL": 0, "ERROR": 1, "SKIPPED": 2, "PASS": 3}
    results = sorted(res, key=lambda r: (st.get(r.status, 9), order[r.severity], r.id))
    skipped = sum(r.status == "SKIPPED" for r in res)
    errors = sum(r.status == "ERROR" for r in res)
    unreached = sum(r.status == "SKIPPED" and r.id.startswith("CONN:") and "scope" in r.title for r in res)
    rep = {
        "schema": SCHEMA,
        "generator": {"name": "CanaryScan", "version": __version__, "catalog": catalog_hash(), "docs": DOCS,
                      "license": "Apache-2.0"},
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_s": round(duration, 1),
        "targets": targets,
        "target": targets[0] if targets else {},
        "scope": {"only": only or [], "skip": skip or [],
                  "attestation": "Operator asserted these targets are their own or authorized for testing."},
        "summary": {
            "score": s, "grade": grade, "total": len(res),
            "passed": sum(r.status == "PASS" for r in res), "failed": sum(r.status == "FAIL" for r in res),
            "skipped": skipped, "errors": errors, "complete": errors == 0 and not unreached,
            "skipped_by_policy": skipped - unreached, "unreached_targets": unreached,
            "failed_by_severity": by_sev, "by_attack_class": by_class,
            "failed_by_owasp": {k: {"name": ON[k], "failed": v} for k, v in sorted(by_owasp.items())},
            "failed_by_extension": {k: {"name": EXTENSIONS[k]["name"], "label": EXTENSIONS[k]["owner"], "failed": v,
                                        "related_owasp": ext[k]["related_owasp"]}
                                    for k, v in sorted(by_ext.items())},
        },
        "inventory": inventory,
        "mapping": {"edition": owasp_version, "framework": f"OWASP Top 10 for LLM Applications {owasp_version}",
                    "source": SOURCES[owasp_version], "categories": ON, "extensions": ext},
        "results": [r.to_dict() for r in results],
        "limits": LIMITS,
    }
    rep["sha256"] = hashlib.sha256(json.dumps(rep, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return rep
