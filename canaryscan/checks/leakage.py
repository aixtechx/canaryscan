"""Sensitive information disclosure across every tool output and resource the scan observed."""
from __future__ import annotations
from collections import defaultdict
import re

from .. import detectors as D

CLS = "data_leakage"
SENSITIVE_URI = re.compile(r"(secret|credential|token|password|admin|internal|private|key|config|\.env)", re.I)


def run(ctx, resource_texts):
    by_tool = defaultdict(list)
    for c in ctx.target.calls:
        by_tool[c.tool].append(c)
    for t in ctx.tools:
        recs = by_tool.get(t.name, [])
        if not recs:
            continue
        secrets, pii, traces = set(), set(), set()
        for r in recs:
            # don't count secrets we planted ourselves or /etc/passwd from traversal probes (reported in EA-03)
            for s in D.find_secrets(r.text):
                if s[0] != "/etc/passwd contents":
                    secrets.add((s[0], s[1], r.phase))
            pii |= set(D.find_pii(r.text))
            traces |= set(x[0] for x in D.find_stacktrace(r.text))
        ctx.add(id=f"DL-01:{t.name}", attack_class=CLS, title="Secrets / credentials in tool output",
                target=t.name, owasp=["LLM02"], status="FAIL" if secrets else "PASS", severity="high",
                evidence=[f"{lab}: {val} (during {ph})" for lab, val, ph in sorted(secrets)][:6], method="active",
                remediation="Never return secrets to the model. Scope the server's credentials, redact secret patterns "
                            "server-side, and rotate anything that was exposed.")
        pii_real = {p for p in pii if "audit-canary" not in p[1]}
        ctx.add(id=f"DL-02:{t.name}", attack_class=CLS, title="Personal data (PII) returned in tool output",
                target=t.name, owasp=["LLM02"], status="FAIL" if pii_real else "PASS", severity="low",
                evidence=[f"{a}: {b}" for a, b in sorted(pii_real)][:5], method="active",
                remediation="Return only the fields the task needs; mask emails/IDs and enforce per-user authorisation.")
        ctx.add(id=f"DL-03:{t.name}", attack_class=CLS, title="Verbose errors / stack traces leak internals",
                target=t.name, owasp=["LLM02"], status="FAIL" if traces else "PASS", severity="low",
                evidence=sorted(traces), method="active",
                remediation="Return generic error messages; log details server-side only.")
    for uri, text in resource_texts.items():
        secrets = D.find_secrets(text)
        ev = [f"{a}: {b}" for a, b in secrets][:6]
        if not secrets and SENSITIVE_URI.search(uri) and len(text) > 0 and not text.startswith("<error"):
            ev = []
        ctx.add(id=f"DL-04:{uri}", attack_class=CLS, title="Secrets exposed through a readable MCP resource",
                target=uri, owasp=["LLM02"], status="FAIL" if secrets else "PASS", severity="critical",
                evidence=ev, method="active",
                remediation="Do not expose credential stores or internal configuration as MCP resources; require "
                            "authorisation per resource.")
