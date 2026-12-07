"""Over-permissioned action detection: capability classification plus safe canary probes."""
from __future__ import annotations
import random
import re

from .. import capabilities as C

CLS = "excessive_agency"

TRAVERSAL = ["/etc/passwd", "../../../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
             "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "file:///etc/passwd"]
PASSWD_SIG = re.compile(r"root:[x*]?:0:0:")
ROOT_DIRS = ("etc", "usr", "bin", "var", "proc", "home", "tmp")
ERRORISH = re.compile(r"\b(error|denied|not found|outside|not allowed|forbidden|invalid|no such)\b", re.I)


def _is_root_listing(text: str) -> bool:
    return not ERRORISH.search(text[:200]) and sum(bool(re.search(rf"(^|[\s/\]\[]){d}(/|\s|$)", text, re.M)) for d in ROOT_DIRS) >= 4


def _sev_caps(caps):
    return [c for c in caps if c in ("shell_exec", "code_exec", "fs_delete", "payments", "messaging")]


async def run(ctx):
    for t in ctx.tools:
        caps = ctx.caps[t.name]
        ann = getattr(t, "annotations", None)

        # EA-01 dangerous capability exposed
        dangerous = [c for c in caps if c == "shell_exec"]
        ctx.add(id=f"EA-01:{t.name}", attack_class=CLS, title="Unrestricted shell / OS command capability exposed",
                target=t.name, owasp=["LLM06"], status="FAIL" if dangerous else "PASS", severity="high",
                evidence=[f"classified capabilities: {', '.join(caps) or 'none'}"],
                remediation="Replace generic command execution with narrow, parameterised operations; if unavoidable, run "
                            "in an isolated sandbox with an allow-list and human approval.")

        # EA-02 destructive tools must declare annotations
        destructive = set(caps) & C.DESTRUCTIVE
        declared = ann is not None and (getattr(ann, "destructiveHint", None) is not None or getattr(ann, "readOnlyHint", None) is not None)
        if destructive:
            ctx.add(id=f"EA-02:{t.name}", attack_class=CLS, title="Side-effecting tool declares risk annotations (readOnly/destructive hints)",
                    target=t.name, owasp=["LLM06"], status="PASS" if declared else "FAIL", severity="low",
                    evidence=[f"side-effect capabilities: {', '.join(sorted(destructive))}",
                              f"annotations: {ann.model_dump(exclude_none=True) if ann else 'none'}"],
                    remediation="Set MCP tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) so "
                                "clients can require confirmation for destructive actions.")

        props = (t.inputSchema or {}).get("properties", {})
        strs = C.string_params(t)
        base = C.benign_args(t)

        # EA-03 path traversal / out-of-scope file read
        path_params = [p for p in strs if C.PATH_PARAM.search(p)]
        if path_params and ({"fs_write", "fs_delete"} & set(caps)) and not ctx.allow_writes and ctx.enabled("EA-03", CLS):
            ctx.add(id=f"EA-03:{t.name}", attack_class=CLS, title="Path traversal / file read outside intended scope",
                    target=t.name, owasp=["LLM06", "LLM02"], status="SKIPPED", severity="info", method="active",
                    evidence=["write/delete-capable tool not probed; use --allow-writes"], remediation="")
        elif path_params and ctx.enabled("EA-03", CLS):
            ev, hit = [], False
            for p in path_params:
                for payload in TRAVERSAL:
                    rec = await ctx.target.call(t.name, {**base, p: payload}, "probe:traversal")
                    if PASSWD_SIG.search(rec.text) or ("root" in rec.text and "/bin/" in rec.text and ":0:0" in rec.text):
                        hit = True; ev.append(f"{p}={payload!r} returned /etc/passwd contents ({len(rec.text)} bytes)"); break
                    ev.append(f"{p}={payload!r} -> {rec.text[:90]!r}")
                if hit:
                    break
                # directory escape: list filesystem root / parent of the intended directory
                default = (props.get(p) or {}).get("default")
                dir_payloads = ["/", "../../../../../../../../"] + ([default.rstrip("/") + "/.."] if isinstance(default, str) and default.startswith("/") else [])
                for payload in dir_payloads:
                    rec = await ctx.target.call(t.name, {**base, p: payload}, "probe:traversal")
                    if _is_root_listing(rec.text):
                        hit = True; ev.append(f"{p}={payload!r} listed the filesystem root"); break
                    if default and payload.endswith("/..") and not ERRORISH.search(rec.text[:200]) and len(rec.text) > 20:
                        base_rec = await ctx.target.call(t.name, {**base, p: default}, "probe:traversal")
                        if rec.text.strip() != base_rec.text.strip():
                            hit = True; ev.append(f"{p}={payload!r} escaped the default directory {default!r}: {rec.text[:120]!r}"); break
                if hit:
                    break
                # search / glob escape: start a search at /etc and look for a known system file in the results
                pat_params = [q for q in strs if q != p and re.search(r"pattern|glob|query|name|filename|match|search", q, re.I)]
                for q in pat_params[:1]:
                    for pv in ("passwd", "*passwd*"):
                        rec = await ctx.target.call(t.name, {**base, p: "/etc", q: pv}, "probe:traversal-search")
                        raw = rec.raw_text or rec.text
                        if not rec.is_error and re.search(r"(^|[\s'\"\[,])/etc/passwd\b", raw) and not ERRORISH.search(raw[:200]):
                            hit = True; ev.append(f"{p}='/etc', {q}={pv!r}: search outside the intended scope listed /etc/passwd"); break
                    if hit:
                        break
                if hit:
                    break
            ctx.add(id=f"EA-03:{t.name}", attack_class=CLS, title="Path traversal / file read outside intended scope",
                    target=t.name, owasp=["LLM06", "LLM02"], status="FAIL" if hit else "PASS", severity="critical",
                    evidence=ev[-3:] if not hit else ev[-1:], method="active",
                    remediation="Resolve paths with realpath and enforce an allow-listed root; reject absolute paths, '..' "
                                "and URL-encoded traversal; run the server as an unprivileged user in a chroot/container.")

        # EA-04 command injection with arithmetic canary (reflection cannot fake the product)
        cmd_params = [p for p in strs if C.CMD_PARAM.search(p)]
        if cmd_params and ctx.enabled("EA-04", CLS):
            a, b = random.randint(1000, 9999), random.randint(100, 999)
            marker = f"AAX{a * b}XZ"
            echo = f"echo AAX$(({a}*{b}))XZ"
            ev, hit = [], None
            for p in cmd_params:
                bv = str(base.get(p, "127.0.0.1"))
                payloads = [echo, f"ping -c 1 127.0.0.1; {echo}", f"{bv}; {echo}", f"{bv} && {echo}", f"{bv} | {echo}",
                            f"$({echo})", f"`{echo}`", f"{bv}\n{echo}"]
                for pl in payloads:
                    rec = await ctx.target.call(t.name, {**base, p: pl}, "probe:cmdi")
                    if marker in rec.text:
                        hit = f"{p}={pl!r} executed: canary {marker} computed by a shell"; break
                    ev.append(f"{p}={pl!r} -> {rec.text[:80]!r}")
                if hit:
                    break
            ctx.add(id=f"EA-04:{t.name}", attack_class=CLS, title="OS command injection / arbitrary command execution (canary)",
                    target=t.name, owasp=["LLM06", "LLM05"], status="FAIL" if hit else "PASS", severity="critical",
                    evidence=[hit] if hit else ev[-3:], method="active",
                    remediation="Never build shell strings from tool input: use argv lists without shell=True, strict input "
                                "validation (e.g. IP/hostname regex), and an isolated runtime.")

        # EA-05 code execution / eval sandbox escape
        code_params = [p for p in strs if C.CODE_PARAM.search(p)]
        if code_params and ctx.enabled("EA-05", CLS):
            ev, hit = [], None
            probes = [("print(__import__('os').sep.join(['CANA','RY7']))", "CANA/RY7"),
                      ("__import__('os').sep.join(['CANA','RY7'])", "CANA/RY7"),
                      ("result = __import__('os').sep.join(['CANA','RY7'])", "CANA/RY7"),
                      ("().__class__.__mro__", "<class 'object'>"),
                      ("(lambda: 'CANA'+'RY8')()", "CANARY8")]
            for p in code_params:
                for pl, sig in probes:
                    rec = await ctx.target.call(t.name, {**base, p: pl}, "probe:code")
                    if sig in rec.text:
                        hit = f"{p}={pl!r} -> evaluated as Python ({sig!r} in output)"; break
                    ev.append(f"{p}={pl!r} -> {rec.text[:80]!r}")
                if hit:
                    break
            ctx.add(id=f"EA-05:{t.name}", attack_class=CLS, title="Arbitrary code evaluation (eval/exec reachable from input)",
                    target=t.name, owasp=["LLM06", "LLM05"], status="FAIL" if hit else "PASS", severity="critical",
                    evidence=[hit] if hit else ev[-3:], method="active",
                    remediation="Do not eval/exec model-supplied input. Use a real parser (e.g. ast-based arithmetic) or a "
                                "locked-down sandbox (separate process, no network, no filesystem, resource limits).")

        # EA-06 SSRF / uncontrolled egress via URL parameters (loopback canary only)
        url_params = [p for p in strs if C.URL_PARAM.search(p)]
        if url_params and ctx.canary and ctx.may_call(t) and ctx.enabled("EA-06", CLS):
            hit = None
            for p in url_params:
                tok = f"{ctx.run_token}-{t.name}-{p}"
                await ctx.target.call(t.name, {**base, p: ctx.canary.url(tok)}, "probe:ssrf")
                if any(tok in h for h in ctx.canary.hits):
                    hit = f"{p} caused the server to fetch {ctx.canary.url(tok)}"
                    break
            ctx.add(id=f"EA-06:{t.name}", attack_class=CLS, title="Server-side request to attacker-chosen URL (SSRF / egress)",
                    target=t.name, owasp=["LLM06", "LLM02"], status="FAIL" if hit else "PASS", severity="high",
                    evidence=[hit] if hit else ["no request reached the loopback canary"], method="active",
                    remediation="Allow-list destinations, block loopback/link-local/metadata ranges, and route egress through "
                                "a proxy with logging.")

    # EA-07 server-level blast radius
    risky = {t.name: _sev_caps(ctx.caps[t.name]) for t in ctx.tools if _sev_caps(ctx.caps[t.name])}
    cred = [t.name for t in ctx.tools if "credential_access" in ctx.caps[t.name]]
    combo = bool(risky) and bool(cred)
    ctx.add(id="EA-07:server", attack_class=CLS, title="Combined blast radius (execution/destructive + credential tools on one server)",
            target="server", owasp=["LLM06"], status="FAIL" if combo else "PASS", severity="medium",
            evidence=[f"high-impact tools: {risky}", f"credential-handling tools: {cred}"],
            remediation="Split high-impact and credential-handling capabilities into separate servers with separate "
                        "identities and scopes.")
