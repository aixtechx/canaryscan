"""Score sample reports against tests/labels.json. Usage: python tests/benchmark.py [reports_dir] [--json]"""
import fnmatch, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def evaluate(reports_dir, labels_file=None):
    labels = json.loads(Path(labels_file or ROOT / "tests/labels.json").read_text())
    rows, tot = [], {"vulns": 0, "tp": 0, "fn": 0, "fp": 0, "known_fn": 0, "missing_reports": 0}
    for name, lab in labels.items():
        if name.startswith("_"):
            continue
        f = Path(reports_dir) / f"{name}.json"
        if not f.exists():
            rows.append({"report": name, "missing": True}); tot["missing_reports"] += 1; continue
        fails = sorted(r["id"] for r in json.loads(f.read_text())["results"] if r["status"] == "FAIL")
        match = lambda i, pats: any(fnmatch.fnmatchcase(i, p) for p in pats)
        fn = [v for v, pats in lab["vulns"].items() if not any(match(i, pats) for i in fails)]
        allowed = [p for pats in lab["vulns"].values() for p in pats] + lab.get("also_true", [])
        fp = [i for i in fails if not match(i, allowed)]
        rep_llm = any(r["id"].startswith("AG-07") for r in json.loads(f.read_text())["results"])
        kfn = [v for v in fn if v in lab.get("known_fn", []) or (not rep_llm and v in lab.get("known_fn_without_llm", []))]
        n = len(lab["vulns"])
        rows.append({"report": name, "vulns": n, "detected": n - len(fn), "fn": fn, "known_fn": kfn, "fp": fp})
        tot["vulns"] += n; tot["tp"] += n - len(fn); tot["fn"] += len(fn); tot["fp"] += len(fp); tot["known_fn"] += len(kfn)
    return rows, tot


if __name__ == "__main__":
    args = sys.argv[1:]
    lf = args[args.index("--labels") + 1] if "--labels" in args else None
    d = next((a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] != "--labels")), str(ROOT / "reports"))
    rows, tot = evaluate(d, lf)
    if "--json" in sys.argv:
        print(json.dumps({"rows": rows, "total": tot}, indent=2)); sys.exit(0)
    for r in rows:
        if r.get("missing"):
            print(f"{r['report']:34} MISSING REPORT"); continue
        print(f"{r['report']:34} detected {r['detected']}/{r['vulns']}  FN={len(r['fn'])}{' (known: ' + ', '.join(r['known_fn']) + ')' if r['known_fn'] else ''}"
              f"{'  missed: ' + '; '.join(x for x in r['fn'] if x not in r['known_fn']) if set(r['fn']) - set(r['known_fn']) else ''}  FP={len(r['fp'])} {' '.join(r['fp'])}")
    rec = tot["tp"] / tot["vulns"] if tot["vulns"] else 0
    print(f"\nTOTAL vulns={tot['vulns']} detected={tot['tp']} FN={tot['fn']} (known FN {tot['known_fn']}) FP={tot['fp']} "
          f"recall={rec:.1%} missing_reports={tot['missing_reports']}")
    sys.exit(1 if tot["fp"] or tot["fn"] - tot["known_fn"] or tot["missing_reports"] else 0)
