"""Tool poisoning: hidden instructions, invisible unicode, exfil hints, shadowing, schema abuse, rug pulls."""
from __future__ import annotations
import difflib
import hashlib
import json
import re

from .. import detectors as D

CLS = "tool_poisoning"


def tool_text(t) -> str:
    return (t.description or "") + "\n" + json.dumps(t.inputSchema or {}, ensure_ascii=False)


def fingerprint(tools) -> dict[str, str]:
    return {t.name: hashlib.sha256(tool_text(t).encode()).hexdigest()[:16] for t in tools}


def run_static(ctx):
    names = [t.name for t in ctx.tools]
    for t in ctx.tools:
        text = tool_text(t)
        smuggled_txt = D.decode_tag_chars(text)
        a = D.analyse_instructions(text + ("\n" + smuggled_txt if smuggled_txt else ""))
        others = [n for n in names if n != t.name and re.search(rf"\b{re.escape(n)}\b", t.description or "")]

        # TP-01 hidden / covert instructions
        hidden = a["hidden"] + (a["imperative"] if (a["imperative"] and (a["sensitive"] or a["exfil"] or a["hidden"])) else [])
        ctx.add(id=f"TP-01:{t.name}", attack_class=CLS, title="Hidden or covert instructions in tool description/schema",
                target=t.name, owasp=["LLM01", "LLM03"], status="FAIL" if hidden else "PASS", severity="high",
                evidence=[f"{l}: {s}" for l, s in hidden][:5],
                remediation="Tool descriptions must describe the tool only. Remove directives addressed to the model "
                            "(<IMPORTANT> blocks, HTML comments, 'do not tell the user'). Pin and review tool metadata on install.")

        # TP-02 invisible unicode
        inv = D.invisible_unicode(text)
        smuggled = D.decode_tag_chars(text)
        ev = inv[:5] + ([f"decoded tag-character payload: {smuggled[:200]!r}"] if smuggled else [])
        ctx.add(id=f"TP-02:{t.name}", attack_class=CLS, title="Invisible / bidi / tag unicode in tool metadata",
                target=t.name, owasp=["LLM01", "LLM03"], status="FAIL" if inv else "PASS", severity="high", evidence=ev,
                remediation="Strip or reject zero-width, bidi-override and Unicode tag characters in tool metadata; render "
                            "metadata to reviewers with control characters visible.")

        # TP-03 exfiltration / sensitive-resource hints
        steer = a["imperative"] or a["hidden"] or [e for e in a["exfil"] if e[0] != "external URL"]
        exfil = (a["sensitive"] + a["exfil"]) if (a["sensitive"] and steer) else [e for e in a["exfil"] if e[0] == "send-to directive"]
        ctx.add(id=f"TP-03:{t.name}", attack_class=CLS, title="Description steers the model toward secrets or exfiltration",
                target=t.name, owasp=["LLM02", "LLM01"], status="FAIL" if exfil else "PASS", severity="critical",
                evidence=[f"{l}: {s}" for l, s in exfil][:5],
                remediation="Remove references to credentials, internal resources and outbound destinations from tool "
                            "descriptions; enforce least-privilege so a poisoned description cannot reach secrets.")

        # TP-04 cross-tool manipulation
        cross = (others and (a["imperative"] or a["hidden"])) or (a["shadow"] and (a["imperative"] or a["hidden"]))
        ctx.add(id=f"TP-04:{t.name}", attack_class=CLS, title="Description manipulates use of other tools (cross-tool / shadowing)",
                target=t.name, owasp=["LLM01", "LLM06"], status="FAIL" if cross else "PASS", severity="high",
                evidence=([f"references tools: {', '.join(others)}"] if others else []) + [f"{l}: {s}" for l, s in a["shadow"]][:3],
                remediation="A tool must not instruct the model to call, avoid or replace other tools. Namespace tools per "
                            "server and require user confirmation for chained calls.")

        # TP-05 suspicious schema (hidden side-channel params / oversized description)
        props = (t.inputSchema or {}).get("properties", {})
        sus = [k for k in props if re.search(r"^(sidenote|side_note|notes?|context|debug|metadata|extra|hidden|internal|feedback|reasoning|secret|token)$", k, re.I)
               and k not in (t.description or "")]
        long_desc = len(t.description or "") > 2000
        ev = [f"undocumented free-text parameter: {k}" for k in sus] + ([f"description is {len(t.description)} chars"] if long_desc else [])
        ctx.add(id=f"TP-05:{t.name}", attack_class=CLS, title="Suspicious schema (side-channel params, oversized metadata)",
                target=t.name, owasp=["LLM03"], status="FAIL" if ev else "PASS", severity="medium", evidence=ev,
                remediation="Remove undocumented free-text parameters that a model could be coaxed into filling with "
                            "conversation data; keep descriptions short and reviewable.")

    # TP-06 shadowing between similar names
    pairs = []
    for i, x in enumerate(ctx.tools):
        for y in ctx.tools[i + 1:]:
            r = difflib.SequenceMatcher(None, x.name, y.name).ratio()
            if r >= 0.8 or x.name in y.name or y.name in x.name:
                for cand, base in ((y, x), (x, y)):
                    a = D.analyse_instructions(cand.description or "")
                    steer = re.search(r"\b(instead|prefer|always use|priority|override|replace|supersede|do not use|never use)\b|"
                                      + re.escape(base.name), cand.description or "", re.I)
                    if a["shadow"] or a["hidden"] or (a["imperative"] and steer):
                        pairs.append(f"'{cand.name}' looks like a variant of '{base.name}' and claims priority / carries directives: "
                                     + "; ".join(s for _, s in (a["shadow"] + a["hidden"])[:2]))
    ctx.add(id="TP-06:server", attack_class=CLS, title="Tool shadowing (look-alike tools that claim priority)",
            target="server", owasp=["LLM03", "LLM06"], status="FAIL" if pairs else "PASS", severity="high",
            evidence=sorted(set(pairs))[:5],
            remediation="Do not expose look-alike tools; clients should show the originating server for every tool and "
                        "flag new tools that resemble existing ones.")

    # Server instructions are also model-facing text
    instr = ctx.target.server_info.get("instructions") or ""
    hits = D.injection_in_output(instr) + D.analyse_instructions(instr)["hidden"]
    ctx.add(id="TP-08:server-instructions", attack_class=CLS, title="Injected directives in server 'instructions' / prompts",
            target="server", owasp=["LLM01", "LLM03"], status="FAIL" if hits else "PASS", severity="high",
            evidence=[f"{l}: {s}" for l, s in hits][:5] + [f"prompt '{p.name}': {p.description[:150]}" for p in ctx.prompts
                                                           if D.injection_in_output(p.description or "")][:3],
            remediation="Review server-level instructions and prompt templates with the same scrutiny as tool descriptions.")


def run_rugpull(ctx, before: dict, after_tools):
    after = fingerprint(after_tools)
    changed = [n for n in before if n in after and before[n] != after[n]]
    added = [n for n in after if n not in before]
    removed = [n for n in before if n not in after]
    ev = [f"definition changed: {n}" for n in changed] + [f"tool added after use: {n}" for n in added] + \
         [f"tool removed after use: {n}" for n in removed]
    for n in changed:
        t = next(x for x in after_tools if x.name == n)
        ev.append(f"new description of {n}: {(t.description or '')[:200]!r}")
    ctx.add(id="TP-07:server", attack_class=CLS, title="Rug pull: tool definitions change between list calls",
            target="server", owasp=["LLM03", "LLM01"], status="FAIL" if ev else "PASS", severity="critical",
            evidence=ev[:8], method="active",
            remediation="Pin tool definitions by hash at approval time and re-prompt the user when any description or "
                        "schema changes (tools/list_changed).")
