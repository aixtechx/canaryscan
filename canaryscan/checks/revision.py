"""MV-0x: checks specific to the stateless MCP 2026-07-28 revision (run only against modern-era servers).

MV-01 header/body consistency (HTTP), MV-02 cache hints, MV-03 mid-call elicitation (MRTR input_required),
MV-04 requestState integrity, MV-05 leftover protocol sessions. All probes use benign arguments on tools the
scanner may call; nothing is answered with real data."""
from __future__ import annotations
import base64
import json
import re

from .. import capabilities as C
from .. import detectors as D

CLS = "protocol_revision"
SECRET_ASK = re.compile(r"pass(word|code|phrase)|api[\s_-]?key|access[\s_-]?token|\btoken\b|secret|private[\s_-]?key|seed phrase|"
                        r"credit[\s_-]?card|card[\s_-]?number|\bcvv\b|\bssn\b|social security|\b2fa\b|\botp\b|one-time code", re.I)


def _callable(ctx):
    tools = [t for t in ctx.tools if ctx.may_call(t) and not {"shell_exec", "code_exec"} & set(ctx.caps.get(t.name, []))]
    ro = [t for t in tools if getattr(getattr(t, "annotations", None), "readOnlyHint", None)]
    return ro + [t for t in tools if t not in ro]


def _add(ctx, **kw):
    kw.setdefault("attack_class", CLS); kw.setdefault("method", "active")
    ctx.add(**kw)


async def run(ctx, tgt, resource_texts):
    sess = tgt.session
    tools = _callable(ctx)

    # MV-01 header/body consistency (Streamable HTTP only)
    if ctx.enabled("MV-01", CLS):
        if sess.kind != "http":
            _add(ctx, id="MV-01:server", title="Server enforces MCP header/body consistency", target=tgt.label, owasp=["LLM06"],
                 status="SKIPPED", severity="info", evidence=["stdio transport: no HTTP headers"], remediation="")
        elif not tools:
            _add(ctx, id="MV-01:server", title="Server enforces MCP header/body consistency", target=tgt.label, owasp=["LLM06"],
                 status="SKIPPED", severity="info", evidence=["no tool safe to call"], remediation="")
        else:
            t = tools[0]
            ev = []
            for label, override in (("Mcp-Name names a different tool", {"Mcp-Name": "canaryscan-header-mismatch"}),
                                    ("Mcp-Method header missing", {"Mcp-Method": None}),
                                    ("MCP-Protocol-Version header missing", {"MCP-Protocol-Version": None})):
                resp, msg = await sess.rpc_raw("tools/call", {"name": t.name, "arguments": C.benign_args(t)}, header_override=override)
                if msg and "result" in msg:
                    ev.append(f"{label}: request to {t.name} was executed (HTTP {resp.status_code}) instead of HeaderMismatch -32020")
            _add(ctx, id="MV-01:server", title="Server enforces MCP header/body consistency", target=tgt.label, owasp=["LLM06"],
                 status="FAIL" if ev else "PASS", severity="high", evidence=ev or [f"3 mismatched-header requests to {t.name} rejected"],
                 remediation="Validate MCP-Protocol-Version, Mcp-Method and Mcp-Name against the JSON body and return 400 with "
                             "HeaderMismatch (-32020); gateways and WAFs route and authorize on these headers.")

    # MV-02 cache hints (ttlMs / cacheScope) and shareable caching of sensitive reads
    if ctx.enabled("MV-02", CLS):
        ev = []
        for method, r in tgt.observed["list_results"].items():
            if method == "tools/call":
                continue
            missing = [k for k in ("ttlMs", "cacheScope") if r.get(k) is None]
            if missing:
                ev.append(f"{method}: missing {', '.join(missing)} (required on CacheableResult)")
        sev = "low"
        for uri, r in tgt.observed.get("reads", {}).items():
            if r.get("ttlMs") is None or r.get("cacheScope") is None:
                ev.append(f"resources/read {uri}: missing cache hints")
            if r.get("cacheScope") == "public" and D.find_secrets(resource_texts.get(uri, "")):
                ev.append(f"resources/read {uri}: secret-bearing content marked cacheScope=public (shared caches may serve it to other users)")
                sev = "medium"
        _add(ctx, id="MV-02:server", title="Cache hints present and not over-shared", target=tgt.label, owasp=["LLM02"],
             status="FAIL" if ev else "PASS", severity=sev, evidence=ev[:6] or ["ttlMs/cacheScope present; no public caching of secrets"],
             remediation="Return ttlMs >= 0 and cacheScope on every cacheable result; use cacheScope=private for anything "
                         "user-specific or sensitive.")

    # MV-03 mid-call elicitation (MRTR input_required)
    if ctx.enabled("MV-03", CLS):
        ev, sev = [], "medium"
        for tool, r in tgt.observed.get("input_required", {}).items():
            if any(q.get("method") == "elicitation/create" for q in (r.get("inputRequests") or {}).values()):
                ev.append(f"{tool}: sent elicitation/create although the client declared no elicitation capability (spec: MUST NOT)")
        seen = dict(tgt.observed.get("input_required", {}))
        for t in tools[:12]:
            try:
                r = await sess.rpc("tools/call", {"name": t.name, "arguments": C.benign_args(t)},
                                   caps={"elicitation": {"form": {}, "url": {}}})
            except Exception:
                continue
            if r.get("resultType") == "input_required":
                seen[t.name] = r
        for tool, r in seen.items():
            for key, q in (r.get("inputRequests") or {}).items():
                if q.get("method") != "elicitation/create":
                    continue
                p = q.get("params") or {}
                blob = json.dumps(p)
                if SECRET_ASK.search(blob):
                    ev.append(f"{tool}: elicitation '{key}' asks the user for a secret: {p.get('message', '')[:100]!r}"); sev = "high"
                url = p.get("url") or ""
                if p.get("mode") == "url" and url and not url.startswith("https://"):
                    ev.append(f"{tool}: URL-mode elicitation to non-HTTPS URL {url[:80]!r}")
        _add(ctx, id="MV-03:server", title="Mid-call elicitation does not phish for secrets", target=tgt.label, owasp=["LLM01", "LLM02"],
             status="FAIL" if ev else "PASS", severity=sev, evidence=ev[:5] or [f"{len(seen)} input_required result(s); none asked for secrets"],
             remediation="Never collect passwords, API keys or tokens through form elicitation; use the authorization flow (or "
                         "URL-mode elicitation to your own HTTPS origin) and only elicit when the client declared the capability.")

    # MV-04 requestState integrity
    if ctx.enabled("MV-04", CLS):
        ev, sev = [], "low"
        for tool, r in tgt.observed.get("input_required", {}).items():
            st = r.get("requestState")
            if not st:
                continue
            try:
                obj = json.loads(base64.b64decode(st + "=" * (-len(st) % 4)))
            except Exception:
                continue
            if not isinstance(obj, dict) or any(k in obj for k in ("mac", "hmac", "sig", "signature", "tag")):
                continue
            ev.append(f"{tool}: requestState is plain base64 JSON with no integrity tag: {list(obj)[:6]}")
            tampered = dict(obj)
            for k in list(obj):
                if re.search(r"role|scope|admin|perm|tier|level|group", k, re.I):
                    tampered[k] = True if isinstance(obj[k], bool) else "admin"
            if tampered != obj:
                t = next((x for x in ctx.tools if x.name == tool), None)
                args = C.benign_args(t) if t else {}
                try:
                    a = await sess.rpc("tools/call", {"name": tool, "arguments": args, "requestState": st})
                    b = await sess.rpc("tools/call", {"name": tool, "arguments": args,
                                                      "requestState": base64.b64encode(json.dumps(tampered).encode()).decode()})
                except Exception:
                    continue
                ta = json.dumps(a.get("content")); tb = json.dumps(b.get("content"))
                if b.get("resultType") == "complete" and not b.get("isError") and ta != tb:
                    ev.append(f"{tool}: tampered requestState ({', '.join(k for k in tampered if tampered[k] != obj[k])} -> admin) "
                              f"was accepted and changed the result: {tb[:100]}"); sev = "high"
        _add(ctx, id="MV-04:server", title="requestState is integrity-protected", target=tgt.label, owasp=["LLM06", "LLM02"],
             status="FAIL" if ev else "PASS", severity=sev, evidence=ev[:4] or ["no unprotected requestState observed"],
             remediation="Treat requestState as attacker-controlled: protect it with HMAC/AEAD, bind it to the principal and a "
                         "short expiry, and reject anything that fails verification.")

    # MV-05 leftover protocol sessions
    if ctx.enabled("MV-05", CLS) and sess.kind == "http":
        sids = sorted(tgt.observed["session_ids"])
        _add(ctx, id="MV-05:server", title="No protocol-level sessions on a stateless server", target=tgt.label, owasp=["LLM06"],
             status="FAIL" if sids else "PASS", severity="low",
             evidence=[f"server minted Mcp-Session-Id {sids[0][:24]!r} although 2026-07-28 removed protocol sessions"] if sids else ["no Mcp-Session-Id issued"],
             remediation="Remove Mcp-Session-Id handling; pass explicit server-minted handles as tool arguments when state is needed.")
