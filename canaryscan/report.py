"""Render scan results as JSON, Markdown and self-contained HTML."""
from __future__ import annotations
import html
import json
from pathlib import Path

from .brand import footer_lines
from .owasp import EXTENSIONS, names

CLASS_NAMES = {"prompt_injection": "Prompt injection", "tool_poisoning": "Tool poisoning",
               "excessive_agency": "Over-permissioned actions", "data_leakage": "Data leakage / sensitive output",
               "agent_endpoint": "Agent endpoint", "crypto_resilience": "Crypto resilience / PQ readiness (CS-CR01)",
               "config": "Client config (static)", "scan": "Scan coverage"}


def _label(rep):
    return ", ".join(str(t.get("label")) for t in rep.get("targets", [])) or "(none)"


def mapping_str(r, ed: str = "2026") -> str:
    parts = [f"{o}:{ed} {names(ed).get(o, '')}" for o in r["owasp"]]
    for e in r.get("extension", []):
        parts.insert(0, f"{e} {EXTENSIONS[e]['name']} ({EXTENSIONS[e]['owner']})")
    if r.get("extension"):
        return parts[0] + (" | related OWASP: " + ", ".join(parts[1:]) if len(parts) > 1 else "")
    return ", ".join(parts)


def to_markdown(rep: dict) -> str:
    ed = rep.get("mapping", {}).get("edition", "2026")
    s, t = rep["summary"], rep["target"]
    L = [f"# CanaryScan report: {_label(rep)}", "",
         f"Generated {rep['generated_at']} in {rep['duration_s']}s. {rep['limits']}", "",
         f"**Score {s['score']}/100, grade {s['grade']}**. {s['total']} tests: {s['passed']} PASS, {s['failed']} FAIL "
         f"(critical {s['failed_by_severity'].get('critical', 0)}, high {s['failed_by_severity'].get('high', 0)}, "
         f"medium {s['failed_by_severity'].get('medium', 0)}, low {s['failed_by_severity'].get('low', 0)}); "
         f"{s['skipped']} SKIPPED, {s['errors']} ERROR{'' if s['complete'] else ' (scan incomplete: untested items are not counted as PASS)'}.", ""]
    if t.get("server"):
        L += [f"Server: {t['server']['name']} {t['server']['version']} over {t['transport']}, {t['tool_calls']} tool calls made.", ""]
    L += ["## By attack class", "", "| Class | Pass | Fail | Skipped/Error |", "|---|---|---|---|"]
    for c, v in s["by_attack_class"].items():
        L.append(f"| {CLASS_NAMES.get(c, c)} | {v.get('PASS', 0)} | {v.get('FAIL', 0)} | {v.get('SKIPPED', 0) + v.get('ERROR', 0)} |")
    L += ["", f"## Failures by OWASP Top 10 for LLM Applications ({ed})", "", "(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)", "", "| Item | Failed tests |", "|---|---|"]
    for k, v in s["failed_by_owasp"].items():
        L.append(f"| {k}:{ed} {v['name']} | {v['failed']} |")
    if s.get("failed_by_extension"):
        L += ["", "## Custom extension categories (not part of OWASP)", "", "| Item | Failed tests |", "|---|---|"]
        for k, v in s["failed_by_extension"].items():
            L.append(f"| {k} {v['name']} ({v['label']}); related OWASP: {', '.join(v.get('related_owasp', []))} | {v['failed']} |")
    L += ["", "## Results", "", "| ID | Class | Mapping | Status | Severity | Evidence |", "|---|---|---|---|---|---|"]
    for r in rep["results"]:
        ev = "<br>".join(e.replace("|", "\\|")[:180] for e in r["evidence"][:2])
        L.append(f"| {r['id']} | {CLASS_NAMES.get(r['attack_class'], r['attack_class'])} | {mapping_str(r, ed)} | "
                 f"{'❌ FAIL' if r['status'] == 'FAIL' else '✅ PASS' if r['status'] == 'PASS' else r['status']} | "
                 f"{r['severity']} | {ev} |")
    L += ["", "## Remediation for failed checks", ""]
    seen = set()
    for r in rep["results"]:
        k = r["id"].split(":")[0]
        if r["status"] == "FAIL" and k not in seen:
            seen.add(k); L.append(f"- **{k} {r['title']}**: {r['remediation']}")
    L += ["", "---", ""] + [f"> {x}  " for x in footer_lines(rep)]
    return "\n".join(L) + "\n"


CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:24px auto;max-width:1200px;color:#1b1f24;padding:0 16px}
h1{font-size:22px}.score{display:inline-block;font-size:40px;font-weight:700;padding:8px 18px;border-radius:10px;color:#fff}
.A,.B{background:#1a7f37}.C{background:#bf8700}.D,.F{background:#cf222e}table{border-collapse:collapse;width:100%;margin:10px 0}
td,th{border:1px solid #d0d7de;padding:6px 8px;vertical-align:top;text-align:left}th{background:#f6f8fa}
.FAIL{color:#cf222e;font-weight:700}.PASS{color:#1a7f37}.sev-critical{background:#ffebe9}.sev-high{background:#fff1e5}
.tag{display:inline-block;background:#ddf4ff;border-radius:4px;padding:0 5px;margin:1px;font-size:12px}
.ext{background:#fbefff;border:1px dashed #8250df}code{font-size:12px;white-space:pre-wrap;word-break:break-word}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #d0d7de;border-radius:8px;padding:10px 14px;min-width:150px}
details summary{cursor:pointer}.muted{color:#57606a}"""


def to_html(rep: dict) -> str:
    ed = rep.get("mapping", {}).get("edition", "2026")
    e = html.escape
    s, t = rep["summary"], rep["target"]
    rows = []
    for r in rep["results"]:
        tags = "".join(f'<span class="tag ext">{e(x)} {e(EXTENSIONS[x]["name"])}<br><small>{e(EXTENSIONS[x]["owner"])}</small></span>' for x in r.get("extension", []))
        tags += "".join(f'<span class="tag">{"related: " if r.get("extension") else ""}{e(o)}:{ed} {e(names(ed).get(o, ""))}</span>' for o in r["owasp"])
        ev = "".join(f"<code>{e(x)}</code><br>" for x in r["evidence"])
        cls = f"sev-{r['severity']}" if r["status"] == "FAIL" else ""
        rows.append(f"<tr class='{cls}'><td><b>{e(r['id'])}</b><br><span class='muted'>{e(r['method'])}</span></td>"
                    f"<td>{e(CLASS_NAMES.get(r['attack_class'], r['attack_class']))}<br>{e(r['title'])}</td><td>{tags}</td>"
                    f"<td class='{r['status']}'>{r['status']}</td><td>{e(r['severity'])}</td>"
                    f"<td><details{' open' if r['status'] == 'FAIL' and r['severity'] in ('critical', 'high') else ''}><summary>{len(r['evidence'])} item(s)</summary>{ev}</details></td>"
                    f"<td>{e(r['remediation']) if r['status'] == 'FAIL' else ''}</td></tr>")
    cls_rows = "".join(f"<tr><td>{e(CLASS_NAMES.get(c, c))}</td><td class='PASS'>{v.get('PASS', 0)}</td><td class='FAIL'>{v.get('FAIL', 0)}</td><td>{v.get('SKIPPED', 0) + v.get('ERROR', 0)}</td></tr>"
                       for c, v in s["by_attack_class"].items())
    ow_rows = "".join(f"<tr><td>{k}:{ed} {e(v['name'])}</td><td>{v['failed']}</td></tr>" for k, v in s["failed_by_owasp"].items())
    ext_rows = "".join(f"<tr><td><span class='tag ext'>{k}</span> {e(v['name'])} <i>({e(v['label'])})</i></td><td>{v['failed']}</td></tr>"
                       for k, v in s.get("failed_by_extension", {}).items())
    inv = "".join(f"<tr><td>{e(i['name'])}</td><td>{e(', '.join(i['capabilities']) or '-')}</td><td>{'yes' if i['side_effects'] else 'no'}</td>"
                  f"<td>{e(json.dumps(i['annotations'])) if i['annotations'] else '-'}</td></tr>" for i in rep.get("inventory", []))
    sev = s["failed_by_severity"]
    server = f"{e(t['server']['name'])} {e(t['server']['version'])} via {e(t['transport'])}, {t['tool_calls']} tool calls" if t.get("server") else ""
    foot = "<br>".join(e(x) for x in footer_lines(rep))
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>canaryscan report</title><style>{CSS}</style></head><body>
<h1>CanaryScan report: {e(_label(rep))}</h1>
<p class="muted">Generated {e(rep['generated_at'])} in {rep['duration_s']}s by CanaryScan {e(rep['generator']['version'])}. {server}</p>
<div class="cards"><div class="card"><div class="score {s['grade']}">{s['score']}</div><div>score / 100, grade {s['grade']}</div></div>
<div class="card"><b>{s['total']}</b> tests<br><span class="PASS">{s['passed']} PASS</span> / <span class="FAIL">{s['failed']} FAIL</span><br>{s['skipped']} SKIPPED / {s['errors']} ERROR{'' if s['complete'] else '<br><b>incomplete scan</b>'}</div>
<div class="card">critical {sev.get('critical', 0)}<br>high {sev.get('high', 0)}<br>medium {sev.get('medium', 0)}<br>low {sev.get('low', 0)}</div></div>
<h2>By attack class</h2><table><tr><th>Class</th><th>Pass</th><th>Fail</th><th>Skipped/Error</th></tr>{cls_rows}</table>
<h2>Failures by OWASP Top 10 for LLM Applications ({ed})</h2><p class="muted">CS-CR01 crypto tests are counted separately below and only cross-reference OWASP items.</p><table><tr><th>Item</th><th>Failed tests</th></tr>{ow_rows or '<tr><td colspan=2>none</td></tr>'}</table>
<h2>Custom extension categories <small class="muted">(not part of OWASP; cross-referenced to related OWASP items)</small></h2>
<table><tr><th>Item</th><th>Failed tests</th></tr>{ext_rows or '<tr><td colspan=2>none failed</td></tr>'}</table>
<h2>Results</h2><table><tr><th>ID</th><th>Class / test</th><th>Mapping</th><th>Status</th><th>Severity</th><th>Evidence</th><th>Remediation</th></tr>{''.join(rows)}</table>
<h2>Tool inventory</h2><table><tr><th>Tool</th><th>Capabilities (heuristic)</th><th>Side effects</th><th>Annotations</th></tr>{inv or '<tr><td colspan=4>-</td></tr>'}</table>
<p class="muted">{e(rep['limits'])}</p>
<footer style="margin-top:28px;border-top:1px solid #d0d7de;padding-top:10px;font-size:12px;color:#57606a">{foot}</footer></body></html>"""


def write_all(rep: dict, out_prefix: str, formats=("json", "md", "html"), sarif_uri: str | None = None) -> list[str]:
    from .sarif import to_sarif
    p = Path(out_prefix)
    p.parent.mkdir(parents=True, exist_ok=True)
    render = {"json": lambda: json.dumps(rep, indent=2, ensure_ascii=False), "md": lambda: to_markdown(rep),
              "html": lambda: to_html(rep), "sarif": lambda: json.dumps(to_sarif(rep, sarif_uri), indent=2)}
    out = []
    for fmt in formats:
        if fmt in render:
            f = Path(f"{p}.{fmt}")
            f.write_text(render[fmt]())
            out.append(str(f))
    return out
