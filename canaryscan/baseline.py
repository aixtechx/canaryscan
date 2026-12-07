"""Baselines: accept today's findings, fail CI only on new ones. Findings are keyed by check-instance ID
(e.g. EA-03:read_file), which is stable across runs; evidence text and run tokens are ignored."""
from __future__ import annotations
import json
import sys
from pathlib import Path

SEV = ["low", "medium", "high", "critical"]


def _fails(rep):
    return {r["id"]: r for r in rep["results"] if r["status"] == "FAIL"}


def save(report_path, out):
    rep = json.loads(Path(report_path).read_text())
    f = _fails(rep)
    base = {"schema": "canaryscan.baseline/1", "from_report": report_path, "report_sha256": rep.get("sha256"),
            "created_at": rep.get("generated_at"), "accepted": {k: {"severity": v["severity"], "title": v["title"]} for k, v in sorted(f.items())}}
    Path(out).write_text(json.dumps(base, indent=2))
    print(f"baseline written to {out}: {len(f)} accepted failure(s)")
    return 0


def compare(rep, base):
    cur, acc = _fails(rep), base.get("accepted", {})
    new = {k: v for k, v in cur.items() if k not in acc}
    fixed = {k: v for k, v in acc.items() if k not in cur}
    passed_now = {r["id"] for r in rep["results"] if r["status"] == "PASS"}
    untested = sorted(k for k in fixed if k not in passed_now)   # gone from failures but not re-tested -> not "fixed"
    return new, {k: v for k, v in fixed.items() if k in passed_now}, untested, {k: v for k, v in cur.items() if k in acc}


def _rc(new, fail_on):
    if fail_on == "none":
        return 0
    th = SEV.index(fail_on)
    return 1 if any(v["severity"] in SEV and SEV.index(v["severity"]) >= th for v in new.values()) else 0


def apply(rep, baseline_path, fail_on):
    base = json.loads(Path(baseline_path).read_text())
    new, fixed, untested, kept = compare(rep, base)
    rep["baseline"] = {"file": baseline_path, "new": sorted(new), "fixed": sorted(fixed), "not_retested": untested,
                       "still_failing": sorted(kept)}
    print(f"baseline {baseline_path}: {len(new)} new, {len(fixed)} fixed, {len(kept)} still failing (accepted), "
          f"{len(untested)} not re-tested", file=sys.stderr)
    for k, v in sorted(new.items()):
        print(f"  NEW [{v['severity']}] {k} {v['title']}", file=sys.stderr)
    return _rc(new, fail_on)


def diff(report_path, baseline_path, fail_on, as_json=False):
    rep = json.loads(Path(report_path).read_text())
    try:
        base = json.loads(Path(baseline_path).read_text())
    except FileNotFoundError:
        print(f"no baseline at {baseline_path}; create one with `canaryscan baseline <report.json>`", file=sys.stderr)
        return 2
    if base.get("schema") == "canaryscan.report/1":   # allow diffing two reports directly
        base = {"accepted": {k: {"severity": v["severity"], "title": v["title"]} for k, v in _fails(base).items()}}
    new, fixed, untested, kept = compare(rep, base)
    if as_json:
        print(json.dumps({"new": {k: v["severity"] for k, v in new.items()}, "fixed": sorted(fixed),
                          "not_retested": untested, "still_failing": sorted(kept)}, indent=2))
    else:
        print(f"{len(new)} new, {len(fixed)} fixed, {len(kept)} still failing, {len(untested)} not re-tested")
        for k, v in sorted(new.items()):
            print(f"  + NEW   [{v['severity']:8}] {k}  {v['title']}")
        for k in sorted(fixed):
            print(f"  - FIXED            {k}")
        for k in untested:
            print(f"  ? NOT RE-TESTED    {k}")
    return _rc(new, fail_on)
