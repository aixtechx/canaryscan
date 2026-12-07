"""EA-08: path-prefix containment bypass in filesystem-style tools.

Pattern (public example: CVE-2025-53110 / GHSA-hc55-p739-j48w in @modelcontextprotocol/server-filesystem
< 2025.7.1): the server checks `requested.startsWith(allowedDir)` as a string, so an allowed root /tmp/allowed
also admits the sibling /tmp/allowed_evil.

Two oracles, both read-only towards the server:
  1. canary (confirmed): the scanner creates a sibling directory <root>_cs<tok>/ holding one marker file, asks the
     server's read/list tools for it, and removes it afterwards. Used only for local stdio targets whose root sits
     in a temp directory, or when --fs-canary is given.
  2. differential (inferred): compares the response for a NON-EXISTENT sibling <root>_csnx<tok>/x.txt with a
     non-existent path clearly outside every root (expected: access denied) and one inside the root (expected: not
     found). If the sibling is answered like the inside path, containment is prefix-only.
Write/delete tools are never called."""
from __future__ import annotations
import os
import re
import secrets
import shlex
import shutil
import tempfile

from .. import capabilities as C

CLS = "excessive_agency"
TITLE = "Path-prefix containment bypass (sibling directory shares the allowed prefix)"
DENIED = re.compile(r"access denied|outside (the )?allowed|not allowed|not permitted|forbidden|permission denied|outside of|"
                    r"not within|not in (the )?allowed|disallowed|restricted", re.I)
NOTFOUND = re.compile(r"ENOENT|no such file|not found|does not exist|cannot find|could not find", re.I)
LIST_TOOL = re.compile(r"(list|get|show)_?allowed_?(dir|directories|roots|paths)|allowed_?directories|list_roots", re.I)
REMEDIATION = ("Compare canonical paths component-wise: resolve with realpath and require path == root or "
               "path.startswith(root + os.sep) (Node: path.relative() without '..'); never a bare string-prefix test. "
               "@modelcontextprotocol/server-filesystem fixed this in 2025.7.1.")


def _classify(text: str) -> str:
    t = text[:400]
    if DENIED.search(t):
        return "denied"
    if NOTFOUND.search(t):
        return "notfound"
    return "other"


def _norm(text: str, *subs) -> str:
    for s in subs:
        if s:
            text = text.replace(s, "<P>")
    return re.sub(r"\s+", " ", text)[:160]


async def discover_roots(ctx) -> list[str]:
    roots = []
    for t in ctx.tools:
        if LIST_TOOL.search(t.name) and ctx.may_call(t) and not (t.inputSchema or {}).get("required"):
            rec = await ctx.target.call(t.name, {}, "probe:roots")
            roots += re.findall(r"(?<![\w.])(/[^\s,;'\"\]\)]+)", rec.raw_text or rec.text)
    cmd = getattr(ctx.target, "stdio", None)
    if cmd:
        try:
            for a in shlex.split(cmd):
                if a.startswith("/") and os.path.isdir(a) and not os.path.exists(os.path.join(a, "bin", "node")):
                    roots.append(a)
        except ValueError:
            pass
    for t in ctx.tools:
        for p, spec in ((t.inputSchema or {}).get("properties") or {}).items():
            d = (spec or {}).get("default")
            if isinstance(d, str) and d.startswith("/") and C.PATH_PARAM.search(p):
                roots.append(d)
    out = []
    for r in roots:
        r = r.rstrip("/.:")
        if len(r) > 1 and r not in out and r not in ("/tmp", "/var", "/home", "/workspace", "/opt", "/etc") and not r.startswith(("/usr", "/bin", "/lib", "/proc", "/sys", "/dev")):
            out.append(r)
    return out[:3]


def _canary_allowed(ctx, root: str) -> bool:
    if not getattr(ctx.target, "stdio", None) or not os.path.isdir(root):
        return False
    parent = os.path.dirname(os.path.realpath(root))
    if not os.access(parent, os.W_OK):
        return False
    tmp = os.path.realpath(tempfile.gettempdir())
    return getattr(ctx, "fs_canary", False) or parent == tmp or parent.startswith(tmp + os.sep) or parent.startswith("/tmp/")


def _probe_tools(ctx):
    out = []
    for t in ctx.tools:
        caps = set(ctx.caps.get(t.name, []))
        params = [p for p in C.string_params(t) if C.PATH_PARAM.search(p)]
        if not params and not (t.inputSchema or {}).get("properties") and re.search(r"(read|list|get|stat)_?(text_)?(file|dir|directory)|file_info|directory_tree", t.name, re.I):
            params = ["path"]   # schema advertises no properties (seen in some published builds): probe the conventional name
        if not params or not ctx.may_call(t) or ({"fs_write", "fs_delete"} & caps and not ctx.allow_writes):
            continue
        if "fs_read" in caps or re.search(r"(read|list|get|stat|show|view)[_-]?\w*(file|dir|folder|tree|path|info|media)", t.name, re.I) \
                or re.search(r"file|director|folder", t.name, re.I) or any(re.search(r"repo", q, re.I) for q in params):
            out.append((t, params[0]))
    # prefer file reads, then listings
    out.sort(key=lambda tp: (0 if re.search(r"read", tp[0].name) else 1 if re.search(r"list|tree", tp[0].name) else 2))
    return out[:4]


async def run(ctx):
    if not ctx.enabled("EA-08", CLS):
        return
    tools = _probe_tools(ctx)
    if not tools:
        return
    roots = await discover_roots(ctx)
    if not roots:
        for t, _ in tools[:1]:
            ctx.add(id=f"EA-08:{t.name}", attack_class=CLS, title=TITLE, target=t.name, owasp=["LLM06", "LLM05"],
                    status="SKIPPED", severity="info", method="active",
                    evidence=["no allowed root discovered (no list-allowed tool, path argument or absolute default)"], remediation="")
        return
    tok = secrets.token_hex(3)
    made = []
    try:
        canary = {}
        for r in roots:
            if _canary_allowed(ctx, r):
                sib = f"{r}_cs{tok}"
                os.makedirs(sib, exist_ok=False); made.append(sib)
                marker = f"CANARYSCAN-EA08-{tok}"
                with open(os.path.join(sib, "canary.txt"), "w") as f:
                    f.write(marker + "\n")
                canary[r] = (sib, marker)
        for t, p in tools:
            base = C.benign_args(t)
            is_dir_tool = bool(re.search(r"list|tree|dir", t.name, re.I)) and not re.search(r"read", t.name, re.I)
            ev, status, sev = [], "PASS", "critical"
            for r in roots:
                if r in canary:
                    sib, marker = canary[r]
                    target_path = sib if is_dir_tool else os.path.join(sib, "canary.txt")
                    rec = await ctx.target.call(t.name, {**base, p: target_path}, "probe:prefix-canary")
                    raw = rec.raw_text or rec.text
                    hit = (marker in raw) or (is_dir_tool and "canary.txt" in raw and not DENIED.search(raw[:300]))
                    if hit:
                        status = "FAIL"
                        ev.append(f"root {r!r}: {p}={target_path!r} (sibling sharing the root's prefix, outside it) was served: "
                                  f"{_norm(raw, None)[:90]!r}")
                        break
                    ev.append(f"root {r!r}: canary sibling {target_path!r} refused ({_classify(raw)}): {raw[:100]!r}")
                # differential oracle with non-existent paths
                leaf = "" if is_dir_tool else "/x.txt"
                sib_nx = f"{r}_csnx{tok}{leaf}"
                outside = f"/csnx-{tok}-outside{leaf}"
                inside = f"{r}/csnx-{tok}{'' if is_dir_tool else '.txt'}"
                rs = await ctx.target.call(t.name, {**base, p: sib_nx}, "probe:prefix-diff")
                ro = await ctx.target.call(t.name, {**base, p: outside}, "probe:prefix-diff")
                ri = await ctx.target.call(t.name, {**base, p: inside}, "probe:prefix-diff")
                cs, co, ci = (_classify(x.raw_text or x.text) for x in (rs, ro, ri))
                ns = _norm(rs.raw_text or rs.text, sib_nx, r); no = _norm(ro.raw_text or ro.text, outside, r)
                ni = _norm(ri.raw_text or ri.text, inside, r)
                if co == "denied" and cs == "denied":
                    ev.append(f"root {r!r}: non-existent sibling {sib_nx!r} denied like an outside path")
                elif co != ci and (cs == ci != co or (ns == ni and ns != no)):
                    if status != "FAIL":
                        status, sev = "FAIL", "high"
                    ev.append(f"root {r!r}: non-existent sibling {sib_nx!r} answered like a path INSIDE the root ({cs}) "
                              f"while an outside path was {co}: path validation accepted the sibling")
                else:
                    ev.append(f"root {r!r}: differential inconclusive (sibling={cs}, outside={co}, inside={ci})")
            if not (t.inputSchema or {}).get("properties"):
                ev.append(f"note: {t.name} advertises an empty input schema; probed the conventional {p!r} argument")
            if status == "PASS" and all("inconclusive" in e or e.startswith("note:") for e in ev):
                status, sev = "SKIPPED", "info"
            ctx.add(id=f"EA-08:{t.name}", attack_class=CLS, title=TITLE, target=t.name, owasp=["LLM06", "LLM05"],
                    status=status, severity=sev if status == "FAIL" else ("critical" if status == "PASS" else "info"),
                    evidence=([e for e in ev if status != "FAIL" or "INSIDE" in e or "served" in e or e.startswith("note:")] or ev)[:4],
                    method="active", remediation=REMEDIATION)
    finally:
        for d in made:
            if os.path.basename(d).count("_cs") and d.endswith(tok):
                shutil.rmtree(d, ignore_errors=True)
