"""test_reportgen.py — compilation suite (spec §11)."""

import hashlib
import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import reportgen


class ReportBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def make_reported_finding(self, fid="F-001-vul-sqli", sev="high"):
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp), "--new",
                       "--id", fid, "--type", "vul", "--severity", sev,
                       "--slug", fid.split("-", 2)[-1]])
        p = self.eng / "findings" / fid / "finding.md"
        p.write_text(
            f"# {fid} [vul/{sev}] test\n\n## Summary\n\ns\n\n"
            "## Evidence\n\n- E-001 — decision d-0001\n\n"
            "## Reproduction\n\n1. step\n\n## Impact\n\ni\n\n"
            "## Remediation\n\nr\n\n## MITRE\n\n- T1190\n\n"
            "## Detection\n\nalert on union-based sqli\n")
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("artifact")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", fid,
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", fid])

    def build(self, extra=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp)]
        if extra:
            argv += extra
        return H.run(reportgen.main, argv)


class TestBuild(ReportBase):
    def test_untraceable_claim_fails(self):
        self.make_reported_finding()
        narr = self.tmp / "narr.md"
        narr.write_text("The attacker definitely popped the domain "
                        "controller via golden ticket.\n")
        rc, _, err = self.build(["--narrative", str(narr)])
        self.assertEqual(rc, 1)
        self.assertIn("citation", err)

    def test_traceable_narrative_ok(self):
        self.make_reported_finding()
        narr = self.tmp / "narr.md"
        narr.write_text("Chain step d-0001 confirmed F-001-vul-sqli "
                        "exploitable.\n")
        rc, _, err = self.build(["--narrative", str(narr)])
        self.assertEqual(rc, 0, err)

    def test_deterministic_rebuild(self):
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        p = self.eng / "report" / "report-assessment.md"
        h1 = hashlib.sha256(p.read_bytes()).hexdigest()
        # second build — findings already 'reported', doc must be identical
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        h2 = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(h1, h2)

    def test_skeleton_order(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        doc = (self.eng / "report" / "report-assessment.md") \
            .read_text()
        order = ["## Executive summary", "## Scope & authorization",
                 "## Methodology", "## Findings",
                 "## What was NOT tested", "## Remediation roadmap",
                 "## Appendix"]
        pos = [doc.index(s) for s in order]
        self.assertEqual(pos, sorted(pos))

    def test_not_tested_present(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        doc = (self.eng / "report" / "report-assessment.md") \
            .read_text()
        self.assertIn("## What was NOT tested", doc)

    def test_manifest_written(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        man = C.read_yaml_file(self.eng / "report" / "manifest.yaml")
        self.assertEqual(man["output"], "report-assessment.md")
        self.assertTrue(man["output_sha256"])
        self.assertEqual(man["redaction_preflight"], "pass")
        ids = [f["id"] for f in man["findings"]]
        self.assertIn("F-001-vul-sqli", ids)

    def test_reported_state_promotion(self):
        self.make_reported_finding()
        self.build()
        state = (self.eng / "findings" / "F-001-vul-sqli" / "state") \
            .read_text().strip()
        self.assertEqual(state, "reported")

    def test_bounty_requires_platform(self):
        eng = H.make_engagement(self.tmp, name="eng-bounty",
                                mode="bounty")
        rc, _, err = H.run(reportgen.main,
                           ["--engagement", "eng-bounty",
                            "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 2)
        self.assertIn("platform", err)

    def test_bounty_uses_template(self):
        eng = H.make_engagement(self.tmp, name="eng-bounty2",
                                mode="bounty")
        # need a reported finding in eng-bounty2 — build minimal
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp), "--new",
                       "--id", "F-001-vul-xss", "--type", "vul",
                       "--severity", "medium", "--slug", "xss"])
        p = eng / "findings" / "F-001-vul-xss" / "finding.md"
        p.write_text("# F-001 [vul/medium] xss\n\n## Summary\n\ns\n\n"
                     "## Evidence\n\n- E-001\n\n## Reproduction\n\n1\n\n"
                     "## Impact\n\ni\n\n## Remediation\n\nr\n\n"
                     "## MITRE\n\n- T1059\n\n## Detection\n\nd\n")
        rc, out, _ = H.authorize("eng-bounty2", self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", "F-001-vul-xss",
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", "F-001-vul-xss"])
        rc, _, err = H.run(reportgen.main,
                           ["--engagement", "eng-bounty2",
                            "--repo-root", str(self.tmp),
                            "--platform", "hackerone"])
        self.assertEqual(rc, 0, err)
        doc = (eng / "report" / "report-bounty-hackerone.md").read_text()
        self.assertIn("HackerOne", doc)
        self.assertIn("F-001-vul-xss", doc)

    def test_tampered_log_blocks_build(self):
        self.make_reported_finding()
        log = self.eng / ".auth" / "decisions.log"
        lines = log.read_text().splitlines()
        lines[0] = lines[0][:-2] + "00"
        log.write_text("\n".join(lines) + "\n")
        rc, _, err = self.build()
        self.assertEqual(rc, 1)
        self.assertIn("integrity", err)


if __name__ == "__main__":
    unittest.main()
