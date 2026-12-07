"""SARIF 2.1.0 export. Rule ID = check ID; OWASP mappings and the non-OWASP extension go in properties."""
from __future__ import annotations
from . import __version__
from .catalog import C, DOCS, EXT, doc_url

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SEC = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(rep: dict, artifact_uri: str | None = None) -> dict:
    fails = [r for r in rep["results"] if r["status"] == "FAIL"]
    rule_ids = sorted({r["id"].split(":")[0] for r in fails})
    from .owasp import translate
    ed = rep.get("mapping", {}).get("edition", "2026")
    rules = []
    for rid in rule_ids:
        cls, title, mode, ow, sev, how, fps, fix = C.get(rid, ("other", rid, "", [], "medium", "", "", ""))
        ow = [f"{o}:{ed}" for o in translate(ow, ed)]
        props = {"tags": ["security", cls] + ([] if cls in EXT else ow), "precision": "medium", "security-severity": SEC[sev]}
        if cls in EXT:
            props["canaryscan"] = {"extension": EXT[cls], "label": f"{EXT[cls]} Crypto Resilience (CanaryScan extension, non-OWASP)",
                                   "related_owasp": ow}
            props["owasp"] = []
        else:
            props["owasp"] = ow
        rules.append({"id": rid, "name": title.replace(" ", ""), "shortDescription": {"text": title},
                      "fullDescription": {"text": how or title}, "help": {"text": fix or ""},
                      "helpUri": doc_url(rid, title), "defaultConfiguration": {"level": LEVEL[sev]}, "properties": props})
    idx = {r["id"]: i for i, r in enumerate(rules)}
    uri = artifact_uri or "canaryscan-target"
    results = []
    for r in fails:
        rid = r["id"].split(":")[0]
        msg = f"{r['title']} [{r['target']}]: " + " | ".join(r["evidence"][:3])
        results.append({
            "ruleId": rid, "ruleIndex": idx[rid], "level": LEVEL[r["severity"]], "message": {"text": msg[:1000]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}},
                           "logicalLocations": [{"name": r["target"], "kind": "member"}]}],
            "partialFingerprints": {"canaryscanId": r["id"]},
            "properties": {"severity": r["severity"], "owasp": [] if r.get("extension") else [f"{o}:{ed}" for o in r["owasp"]],
                           **({"canaryscan": {"extension": r["extension"], "related_owasp": [f"{o}:{ed}" for o in r["owasp"]]}} if r.get("extension") else {})},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CanaryScan", "version": __version__, "informationUri": DOCS,
                                          "semanticVersion": __version__, "rules": rules}},
                      "results": results,
                      "properties": {"canaryscan": {"schema": rep.get("schema"), "sha256": rep.get("sha256"),
                                                    "score": rep["summary"]["score"], "complete": rep["summary"]["complete"]}}}]}
