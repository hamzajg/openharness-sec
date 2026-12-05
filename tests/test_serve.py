"""serve.py API tests — offline, ephemeral port, fixture repo."""
import json
import shutil
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as H  # noqa: E402
import serve        # noqa: E402
import blueprint as bp  # noqa: E402


class ServeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(H.ROOT / "tests" / ".serve-tmp")
        shutil.rmtree(cls.tmp, ignore_errors=True)
        (cls.tmp / "sources" / "labrepo").mkdir(parents=True)
        cls.repo = cls.tmp / "sources" / "labrepo"
        cls.eng = H.make_engagement(cls.repo, name="eng-serve")
        # report + finding + technique + decisions
        rep = cls.eng / "report"
        rep.mkdir(exist_ok=True)
        (rep / "report-assessment.md").write_text("# Report\n\nbody\n")
        (rep / "manifest.yaml").write_text("report: report-assessment.md\n")
        fdir = cls.eng / "findings" / "F-001-vuln-demo"
        fdir.mkdir(parents=True)
        (fdir / "state").write_text("verified\n")
        (fdir / "finding.md").write_text(
            "# F-001-vuln-demo [high] Demo issue\n\n## Summary\nT1190.\n")
        (fdir / "meta.yaml").write_text(
            'id: F-001-vuln-demo\ntype: vuln\nseverity: high\n')
        ev = fdir / "evidence" / "E-001"
        ev.mkdir(parents=True)
        (ev / "stdout.txt").write_text("output\n")
        (fdir / "evidence" / "E-001.meta").write_text(
            "command: curl http://x\n")
        # authorize a decision so stats are non-zero
        rc, _, _ = H.authorize("eng-serve", cls.repo,
                               "http://127.0.0.1:3000", "passive", "curl")
        assert rc == 0
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), serve.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls._orig_sources = serve.sources_root
        serve.sources_root = lambda: cls.tmp / "sources"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        serve.sources_root = cls._orig_sources
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def get(self, path):
        url = f"http://127.0.0.1:{self.port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_overview(self):
        code, d = self.get("/api/overview")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(d["engagements"], 1)
        self.assertIn("spec_version", d)
        self.assertIn("findings", d)

    def test_engagements_list_and_detail(self):
        code, d = self.get("/api/engagements")
        self.assertEqual(code, 200)
        names = [e["name"] for e in d["engagements"]]
        self.assertIn("eng-serve", names)
        code, e = self.get("/api/engagement?repo=labrepo&name=eng-serve")
        self.assertEqual(code, 200)
        self.assertTrue(e["validated"])
        self.assertEqual(e["findings"]["total"], 1)
        self.assertGreater(e["decisions"]["total"], 0)
        self.assertEqual(e["findings"]["items"][0]["severity"], "high")

    def test_engagement_404_and_bad_name(self):
        code, _ = self.get("/api/engagement?repo=labrepo&name=nope")
        self.assertEqual(code, 404)
        code, _ = self.get("/api/engagement?repo=labrepo&name=..%2F..")
        self.assertEqual(code, 404)

    def test_finding_detail(self):
        code, f = self.get(
            "/api/finding?repo=labrepo&name=eng-serve&id=F-001-vuln-demo")
        self.assertEqual(code, 200)
        self.assertEqual(f["state"], "verified")
        self.assertIn("Demo issue", f["markdown"])
        self.assertEqual(len(f["evidence"]), 1)
        self.assertEqual(f["evidence"][0]["files"], ["stdout.txt"])
        code, _ = self.get(
            "/api/finding?repo=labrepo&name=eng-serve&id=../escape")
        self.assertEqual(code, 404)

    def test_report(self):
        code, r = self.get("/api/report?repo=labrepo&name=eng-serve")
        self.assertEqual(code, 200)
        self.assertEqual(r["file"], "report-assessment.md")
        self.assertIn("Report", r["markdown"])
        code, _ = self.get("/api/report?repo=labrepo&name=nope")
        self.assertEqual(code, 404)

    def test_decisions_and_scenarios(self):
        code, d = self.get("/api/decisions?repo=labrepo&name=eng-serve")
        self.assertEqual(code, 200)
        self.assertTrue(any(x.get("result") == "allowed"
                            for x in d["decisions"]))
        code, s = self.get("/api/scenarios?repo=labrepo&name=eng-serve")
        self.assertEqual(code, 200)
        self.assertIn("items", s)

    def test_techniques(self):
        code, t = self.get("/api/techniques?repo=labrepo")
        self.assertEqual(code, 200)
        self.assertEqual(t["repo"], "labrepo")
        code, t2 = self.get("/api/techniques?repo=toolkit")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(t2["techniques"]), 1)
        # scalar mitre/modes in meta.yaml must serialize as lists
        for t in t2["techniques"]:
            self.assertIsInstance(t["mitre"], list)
            self.assertIsInstance(t["modes"], list)
        code, _ = self.get("/api/techniques?repo=nonexistent")
        self.assertEqual(code, 404)

    def test_blueprints_empty_or_listed(self):
        code, b = self.get("/api/blueprints")
        self.assertEqual(code, 200)
        self.assertIn("entries", b)
        self.assertIn("head", b)

    def test_unknown_endpoint(self):
        code, _ = self.get("/api/nope")
        self.assertEqual(code, 404)

    def test_evidence_file(self):
        code, d = self.get(
            "/api/evidence?repo=labrepo&name=eng-serve"
            "&id=F-001-vuln-demo&eid=E-001&file=stdout.txt")
        self.assertEqual(code, 200)
        self.assertEqual(d["text"], "output\n")
        self.assertFalse(d["truncated"])

    def test_evidence_rejects_bad_refs(self):
        for path in (
            "/api/evidence?repo=labrepo&name=eng-serve"
            "&id=F-001-vuln-demo&eid=E-001&file=..%2Fmeta.yaml",
            "/api/evidence?repo=labrepo&name=eng-serve"
            "&id=F-001-vuln-demo&eid=E-999&file=stdout.txt",
            "/api/evidence?repo=labrepo&name=eng-serve"
            "&id=F-001-vuln-demo&eid=E-001&file=missing.txt",
        ):
            code, _ = self.get(path)
            self.assertEqual(code, 404, path)

    def test_events_stream(self):
        url = (f"http://127.0.0.1:{self.port}"
               "/api/events?repo=labrepo&name=eng-serve")
        with urllib.request.urlopen(url, timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("text/event-stream",
                          r.headers.get("Content-Type", ""))
            # first frame is the connection comment
            self.assertTrue(r.readline().startswith(b":"))
        code, _ = self.get("/api/events?repo=labrepo&name=nope")
        self.assertEqual(code, 404)


if __name__ == "__main__":
    unittest.main()
