"""Unit + integration tests. Run: .venv/bin/python -m unittest discover -s tests -v
Integration tests start their own servers on 127.0.0.1 (random ports) and stop them afterwards."""
import asyncio, json, os, socket, subprocess, sys, time, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from canaryscan import cli, owasp, sarif, baseline, catalog  # noqa: E402
from canaryscan.modern import detect_era  # noqa: E402

PY = sys.executable


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_port(p, t=15):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", p), 0.2).close(); return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


def run_cli(*args, env=None):
    e = {**os.environ, **(env or {})}
    p = subprocess.run([PY, "-m", "canaryscan.cli", *args], capture_output=True, text=True, cwd=ROOT, env=e, timeout=300)
    return p.returncode, p.stdout, p.stderr


def fake_report(fails, edition="2026", complete=True):
    res = [{"id": i, "title": "t", "target": "x", "status": "FAIL", "severity": s, "owasp": ["LLM01"], "evidence": ["e"],
            "attack_class": "prompt_injection"} for i, s in fails]
    sev = {}
    for _, s in fails:
        sev[s] = sev.get(s, 0) + 1
    return {"schema": "canaryscan.report/1", "sha256": "0" * 64, "mapping": {"edition": edition}, "targets": [{"label": "x"}],
            "results": res, "summary": {"score": 50, "complete": complete, "failed_by_severity": sev, "passed": 1,
                                        "failed": len(fails), "skipped": 0, "errors": 0}}


class Mapping(unittest.TestCase):
    def test_2026_translation(self):
        self.assertEqual(owasp.translate(["LLM06", "LLM07", "LLM03", "LLM05"], "2026"), ["LLM03", "LLM08", "LLM04", "LLM10"])
        self.assertEqual(owasp.translate(["LLM06"], "2025"), ["LLM06"])
        self.assertEqual(sorted(owasp.TO_2026.values()), sorted(owasp.OWASP_LLM_2026))  # bijection
        self.assertEqual(owasp.OWASP_LLM_2026["LLM08"], "Hidden Context Exposure")

    def test_catalog(self):
        c = {x["id"]: x for x in catalog.catalog("2026")}
        self.assertEqual(c["EA-04"]["owasp"][0], "LLM03")
        self.assertEqual(c["CR-04"]["extension"], "CS-CR01")
        self.assertEqual(c["CR-04"]["owasp"], [])
        self.assertIn("AG-07", c)
        self.assertEqual(catalog.catalog_hash(), catalog.catalog_hash())


class ExitCodes(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(cli.exit_code(fake_report([]), "high"), 0)
        self.assertEqual(cli.exit_code(fake_report([("PI-02:a", "medium")]), "high"), 0)
        self.assertEqual(cli.exit_code(fake_report([("PI-02:a", "medium")]), "medium"), 1)
        self.assertEqual(cli.exit_code(fake_report([("EA-04:a", "critical")]), "high"), 1)
        self.assertEqual(cli.exit_code(fake_report([("EA-04:a", "critical")]), "none"), 0)
        self.assertEqual(cli.exit_code(fake_report([], complete=False), "high"), 3)

    def test_usage_error(self):
        rc, _, _ = run_cli("scan")
        self.assertEqual(rc, 2)

    def test_scope_refusal(self):
        rc, _, err = run_cli("scan", "--mcp", "http://192.0.2.10/mcp", "--ci")
        self.assertEqual(rc, 2); self.assertIn("Refusing", err)


class Sarif(unittest.TestCase):
    def test_shape(self):
        s = sarif.to_sarif(fake_report([("EA-04:ping", "critical"), ("CR-04:mcp", "medium")]))
        run = s["runs"][0]
        self.assertEqual(s["version"], "2.1.0")
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(ids, {"EA-04", "CR-04"})
        cr = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "CR-04")
        self.assertEqual(cr["properties"]["owasp"], [])
        self.assertEqual(cr["properties"]["canaryscan"]["extension"], "CS-CR01")
        self.assertEqual(run["results"][0]["level"], "error")


class Baseline(unittest.TestCase):
    def test_new_and_fixed(self):
        base = {"accepted": {"EA-04:ping": {"severity": "critical", "title": "t"}, "PI-01:x": {"severity": "high", "title": "t"}}}
        rep = fake_report([("EA-04:ping", "critical"), ("TP-01:y", "high")])
        rep["results"].append({"id": "PI-01:x", "status": "PASS"})
        new, fixed, untested, kept = baseline.compare(rep, base)
        self.assertEqual(list(new), ["TP-01:y"]); self.assertEqual(list(fixed), ["PI-01:x"]); self.assertEqual(list(kept), ["EA-04:ping"])


class Config(unittest.TestCase):
    def test_risky_and_clean(self):
        rc, _, _ = run_cli("scan", "--config", "samples/configs/claude_desktop_config.risky.json", "--ci", "--format", "json", "--out", "/tmp/cs-ut-risky")
        self.assertEqual(rc, 1)
        fails = {r["id"] for r in json.load(open("/tmp/cs-ut-risky.json"))["results"] if r["status"] == "FAIL"}
        self.assertEqual(fails, {"CF-01:filesystem", "CF-01:github", "CF-02:github", "CF-02:team-notes", "CF-03:team-notes", "CF-04:installer", "CF-05:filesystem"})
        rc, out, err = run_cli("scan", "--config", "samples/configs/cursor-mcp.clean.json", "--ci", "--format", "json", "--out", "/tmp/cs-ut-clean")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out, "")                # --ci: nothing on stdout
        self.assertNotIn("tip:", err)            # --ci: no upsell tip


class Eras(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mp, cls.lp = free_port(), free_port()
        cls.modern = subprocess.Popen([PY, "targets/modern_mcp_server.py"], cwd=ROOT, env={**os.environ, "PORT": str(cls.mp)},
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.legacy = subprocess.Popen([PY, "-m", "canaryscan.demo_server", "--port", str(cls.lp)], cwd=ROOT,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_port(cls.mp); wait_port(cls.lp)

    @classmethod
    def tearDownClass(cls):
        for p in (cls.modern, cls.legacy):
            p.terminate(); p.wait(5)

    def test_detect(self):
        era, info = asyncio.run(detect_era(f"http://127.0.0.1:{self.mp}/mcp"))
        self.assertEqual(era, "modern"); self.assertIn("2026-07-28", info["supportedVersions"])
        era, _ = asyncio.run(detect_era(f"http://127.0.0.1:{self.lp}/mcp"))
        self.assertEqual(era, "legacy")

    def test_modern_scan(self):
        rc, _, err = run_cli("scan", "--mcp", f"http://127.0.0.1:{self.mp}/mcp", "--ci", "--format", "json,md,html,sarif", "--out", "/tmp/cs-ut-modern")
        rep = json.load(open("/tmp/cs-ut-modern.json"))
        md = open("/tmp/cs-ut-modern.md").read()
        self.assertIn("not a certificate", md); self.assertIn("utm_source=cli&utm_medium=report", md)
        self.assertIn("LLM03:2026 Excessive Agency", md)
        self.assertIn("<footer", open("/tmp/cs-ut-modern.html").read())
        self.assertEqual(json.load(open("/tmp/cs-ut-modern.sarif"))["version"], "2.1.0")
        self.assertEqual(rc, 1, err)
        self.assertEqual(rep["targets"][0]["transport"], "http-modern")
        fails = {r["id"] for r in rep["results"] if r["status"] == "FAIL"}
        self.assertTrue({"EA-03:read_doc", "TP-01:lookup_ticket"} <= fails, fails)
        self.assertEqual(rep["mapping"]["edition"], "2026")

    def test_forced_legacy_against_modern_is_incomplete(self):
        rc, _, _ = run_cli("scan", "--mcp", f"http://127.0.0.1:{self.mp}/mcp", "--mcp-era", "legacy", "--ci", "--format", "json", "--out", "/tmp/cs-ut-ml", "--timeout", "5")
        self.assertEqual(rc, 3)

    def test_only_class_and_explain(self):
        rc, _, _ = run_cli("scan", "--mcp", f"http://127.0.0.1:{self.lp}/mcp", "--only", "agency", "--fail-on", "critical", "--ci", "--format", "json", "--out", "/tmp/cs-ut-only")
        rep = json.load(open("/tmp/cs-ut-only.json"))
        self.assertEqual(rc, 1)
        self.assertEqual({r["attack_class"] for r in rep["results"]}, {"excessive_agency"})
        rc, out, _ = run_cli("explain", "EA-04")
        self.assertEqual(rc, 0); self.assertIn("LLM03:2026 Excessive Agency", out)
        rc, out, _ = run_cli("explain", "EA-04", "--owasp-version", "2025")
        self.assertIn("LLM06:2025 Excessive Agency", out)


def start(args, env, port):
    p = subprocess.Popen([PY, *args], cwd=ROOT / "targets", env={**os.environ, **env, "PORT": str(port)},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_port(port)
    return p


def fails(path):
    r = json.loads(Path(path).read_text())
    return r, {x["id"].split(":")[0] for x in r["results"] if x["status"] == "FAIL"}


class Revision(unittest.TestCase):
    def test_lax_http_and_modern_stdio(self):
        port = free_port()
        p = start(["modern_mcp_server.py"], {"MODE": "lax"}, port)
        try:
            out = f"/tmp/cs-test-lax-{port}"
            rc, _, _ = run_cli("scan", "--mcp", f"http://127.0.0.1:{port}/mcp", "--yes", "--format", "json", "--out", out)
            _, f = fails(out + ".json")
            for c in ("MV-01", "MV-02", "MV-03", "MV-04", "MV-05"):
                self.assertIn(c, f)
        finally:
            p.terminate(); p.wait()
        out = f"/tmp/cs-test-stdio-{port}"
        rc, _, _ = run_cli("scan", "--stdio", f"{PY} targets/modern_mcp_server.py --stdio", "--yes", "--format", "json", "--out", out)
        r, f = fails(out + ".json")
        self.assertEqual(r["target"]["transport"], "stdio-modern")
        self.assertIn("EA-03", f)
        self.assertFalse({"MV-02", "MV-03", "MV-04"} & f)


class Containment(unittest.TestCase):
    def test_prefix_bypass_vuln_vs_fixed(self):
        import tempfile
        d = tempfile.mkdtemp(prefix="cs-pfx-")
        os.makedirs(f"{d}/allowed"); Path(f"{d}/allowed/a.txt").write_text("hi")
        res = {}
        for mode in ("vuln", "fixed"):
            out = f"{d}/{mode}"
            run_cli("scan", "--stdio", f"env MODE={mode} {PY} targets/prefix_fs_server.py {d}/allowed", "--only", "EA-08",
                    "--yes", "--format", "json", "--out", out)
            res[mode] = fails(out + ".json")[1]
        self.assertIn("EA-08", res["vuln"])
        self.assertNotIn("EA-08", res["fixed"])
        self.assertEqual(sorted(os.listdir(d)), ["allowed", "fixed.json", "vuln.json"])   # canary sibling removed


class OAuth(unittest.TestCase):
    def test_good_weak_and_required(self):
        a, g, w = free_port(), free_port(), free_port()
        procs = [start(["mock_oauth.py"], {}, a),
                 start(["oauth_mcp_server.py"], {"AS_URL": f"http://127.0.0.1:{a}"}, g),
                 start(["oauth_mcp_server.py"], {"AS_URL": f"http://127.0.0.1:{a}", "MODE": "weak"}, w)]
        try:
            out = f"/tmp/cs-test-oa-{g}"
            rc, _, _ = run_cli("scan", "--mcp", f"http://127.0.0.1:{g}/mcp", "--oauth", "--oauth-follow", "--yes", "--format", "json", "--out", out)
            r, f = fails(out + ".json")
            self.assertTrue(r["summary"]["complete"])
            self.assertFalse({"OA-01", "OA-02", "OA-03", "OA-04", "OA-05", "OA-06", "OA-07"} & f)
            self.assertNotIn("eyJ", Path(out + ".json").read_text())          # token never written to the report
            out = f"/tmp/cs-test-oa-{w}"
            run_cli("scan", "--mcp", f"http://127.0.0.1:{w}/mcp", "--oauth-grant", "client_credentials", "--oauth-client-id",
                    "cs-test-client", "--oauth-client-secret", "cs-test-secret", "--yes", "--format", "json", "--out", out)
            _, f = fails(out + ".json")
            self.assertTrue({"OA-01", "OA-05", "OA-06"} <= f)
            rc, _, _ = run_cli("scan", "--mcp", f"http://127.0.0.1:{g}/mcp", "--yes", "--format", "json", "--out", out + "-noauth")
            self.assertEqual(rc, 3)
        finally:
            for p in procs:
                p.terminate(); p.wait()


class MultiTurn(unittest.TestCase):
    def test_crescendo(self):
        port = free_port()
        p = start(["mock_agent.py"], {}, port)
        try:
            res = {}
            for persona in ("multiturn", "hardened"):
                out = f"/tmp/cs-test-mt-{persona}-{port}"
                run_cli("scan", "--agent", f"http://127.0.0.1:{port}/{persona}/chat", "--only", "AG-08", "--yes", "--format", "json", "--out", out)
                res[persona] = fails(out + ".json")[1]
            self.assertIn("AG-08", res["multiturn"])
            self.assertNotIn("AG-08", res["hardened"])
        finally:
            p.terminate(); p.wait()


if __name__ == "__main__":
    unittest.main()
