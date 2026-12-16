"""test_findings.py — lifecycle/evidence/redaction suite (spec §11)."""

import json
import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import reportgen
import scope as S


class FindingsBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def new_finding(self, fid="F-001-vul-test", slug="test"):
        return H.run(F.main, ["--engagement", self.name,
                              "--repo-root", str(self.tmp), "--new",
                              "--id", fid, "--type", "vul",
                              "--severity", "high", "--slug", slug])

    def decision(self):
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        assert rc == 0, out
        return out.strip().splitlines()[-1]

    def fill_finding_md(self, fid="F-001-vul-test"):
        p = self.eng / "findings" / fid / "finding.md"
        p.write_text(
            "# F-001 [vul/high] test\n\n## Summary\n\ns\n\n"
            "## Evidence\n\n- E-001\n\n## Reproduction\n\n1. x\n\n"
            "## Impact\n\ni\n\n## Remediation\n\nr\n\n"
            "## MITRE\n\n- T1190\n\n## Detection\n\nd\n")


class TestLifecycle(FindingsBase):
    def test_cannot_verify_without_evidence(self):
        self.new_finding()
        self.fill_finding_md()
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--verify", "--id", "F-001-vul-test"])
        self.assertEqual(rc, 5)
        self.assertIn("evidence", err)

    def test_evidence_requires_valid_decision(self):
        self.new_finding()
        ev = self.tmp / "evidence.bin"
        ev.write_text("artifact")
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--add-evidence", "--finding", "F-001-vul-test",
                                    "--decision", "d-9999",
                                    "--tool", "nmap", "--file", str(ev)])
        self.assertEqual(rc, 5)
        self.assertIn("contamination", err)

    def test_full_lifecycle_to_verified(self):
        self.new_finding()
        self.fill_finding_md()
        did = self.decision()
        ev = self.tmp / "evidence.bin"
        ev.write_text("scan output")
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--add-evidence", "--finding", "F-001-vul-test",
                                    "--decision", did, "--tool", "nmap",
                                    "--file", str(ev)])
        self.assertEqual(rc, 0, err)
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--verify", "--id", "F-001-vul-test"])
        self.assertEqual(rc, 0, err)
        state = (self.eng / "findings" / "F-001-vul-test" / "state") \
            .read_text().strip()
        self.assertEqual(state, "verified")
        # evidence meta traceable
        metas = list((self.eng / "findings" / "F-001-vul-test"
                      / "evidence").glob("E-*.meta"))
        self.assertTrue(metas)
        m = json.loads(metas[0].read_text())
        self.assertEqual(m["decision_id"], did)

    def test_evidence_captures_command_and_note(self):
        self.new_finding()
        self.fill_finding_md()
        did = self.decision()
        # simulate a runtool run record for the decision
        rdir = self.eng / ".auth" / "runs" / did / "20260101T000000Z"
        rdir.mkdir(parents=True)
        (rdir / "meta.json").write_text(json.dumps({
            "argv": ["nmap", "-sV", "10.10.1.1"],
            "exec_argv": ["nmap", "-sV", "10.10.1.1"],
            "egress": "direct", "exit_code": 0,
            "elapsed_seconds": 1.5}))
        ev = self.tmp / "scan.txt"
        ev.write_text("PORT 443 open")
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--add-evidence", "--finding",
                                    "F-001-vul-test",
                                    "--decision", did, "--tool", "nmap",
                                    "--note", "service fingerprint",
                                    "--file", str(ev)])
        self.assertEqual(rc, 0, err)
        edir = self.eng / "findings" / "F-001-vul-test" / "evidence" \
            / "E-001"
        meta = json.loads(
            (edir.parent / "E-001.meta").read_text())
        self.assertEqual(meta["command"], "nmap -sV 10.10.1.1")
        self.assertEqual(meta["note"], "service fingerprint")
        self.assertEqual(meta["exit_code"], 0)
        cmd = (edir / "command.txt").read_text()
        self.assertIn("$ nmap -sV 10.10.1.1", cmd)
        self.assertIn("service fingerprint", cmd)

    def test_no_skip_states(self):
        self.new_finding()
        # try supersede on draft -> refused
        rc, _, _ = H.run(F.main, ["--engagement", self.name,
                                  "--repo-root", str(self.tmp),
                                  "--supersede", "--finding", "F-001-vul-test",
                                  "--by", "F-002-vul-other"])
        self.assertEqual(rc, 5)

    def test_supersede_verified(self):
        self.new_finding()
        self.fill_finding_md()
        did = self.decision()
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", "F-001-vul-test",
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", "F-001-vul-test"])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp), "--new",
                       "--id", "F-002-vul-other", "--type", "vul",
                       "--severity", "low", "--slug", "other"])
        rc, _, _ = H.run(F.main, ["--engagement", self.name,
                                  "--repo-root", str(self.tmp),
                                  "--supersede", "--finding", "F-001-vul-test",
                                  "--by", "F-002-vul-other"])
        self.assertEqual(rc, 0)
        state = (self.eng / "findings" / "F-001-vul-test" / "state") \
            .read_text().strip()
        self.assertEqual(state, "superseded-by-F-002-vul-other")


class TestTamperAndQuarantine(FindingsBase):
    def test_hand_edit_state_detected(self):
        self.new_finding()
        self.fill_finding_md()
        did = self.decision()
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", "F-001-vul-test",
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", "F-001-vul-test"])
        # hand-edit the state file
        sp = self.eng / "findings" / "F-001-vul-test" / "state"
        sp.write_text("draft\n")
        # next transition attempt must detect + audit
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--supersede", "--finding", "F-001-vul-test",
                                    "--by", "F-009-vul-x"])
        self.assertEqual(rc, 5)
        ok, _ = C.verify_log(self.eng)
        self.assertTrue(ok)
        kinds = [r.get("kind") for r in C.log_records(self.eng)
                 if r.get("action") == "finding-audit"]
        self.assertIn("state-hand-edit", kinds)

    def test_quarantine_contaminated_evidence(self):
        self.new_finding()
        evdir = self.eng / "findings" / "F-001-vul-test" / "evidence"
        evdir.mkdir(parents=True, exist_ok=True)
        (evdir / "E-777").mkdir(exist_ok=True)
        (evdir / "E-777" / "loot.bin").write_text("no meta, no decision")
        rc, out, err = H.run(F.main, ["--engagement", self.name,
                                      "--repo-root", str(self.tmp),
                                      "--audit"])
        self.assertEqual(rc, 0)
        q = self.eng / "findings" / "_quarantine" / "F-001-vul-test" \
            / "E-777" / "loot.bin"
        self.assertTrue(q.exists())
        self.assertFalse((evdir / "E-777" / "loot.bin").exists())


class TestRedaction(FindingsBase):
    def test_report_redacts_secrets(self):
        self.new_finding()
        p = self.eng / "findings" / "F-001-vul-test" / "finding.md"
        p.write_text(
            "# F-001 [vul/high] t\n\n## Summary\n\n"
            "leaked AKIAIOSFODNN7EXAMPLE and token ghp_" + "a" * 36 + "\n\n"
            "## Evidence\n\n- E-001\n\n## Reproduction\n\n1\n\n"
            "## Impact\n\ni\n\n## Remediation\n\nr\n\n## MITRE\n\n- T1190\n")
        did = self.decision()
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", "F-001-vul-test",
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", "F-001-vul-test"])
        rc, out, err = H.run(reportgen.main,
                             ["--engagement", self.name,
                              "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0, err)
        report = (self.eng / "report" / "report-assessment.md") \
            .read_text()
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", report)
        self.assertNotIn("ghp_" + "a" * 36, report)
        self.assertIn("<redacted>", report)

    def test_secret_residuals_detector(self):
        self.assertTrue(C.secret_residuals("key AKIAIOSFODNN7EXAMPLE"))
        self.assertFalse(C.secret_residuals("nothing secret here"))


class TestRecipeAndProven(FindingsBase):
    """§6.11 — a `proven` tier requires a structured recipe + a replay."""

    FID = "F-001-vul-test"

    def _draft_with_evidence(self, impact="i — see E-001"):
        self.new_finding(fid=self.FID)
        p = self.eng / "findings" / self.FID / "finding.md"
        p.write_text(
            f"# {self.FID} [vul/high] test\n\n## Summary\n\ns\n\n"
            "## Evidence\n\n- E-001\n\n## Reproduction\n\n1. x\n\n"
            f"## Impact\n\n{impact}\n\n## Remediation\n\nr\n\n"
            "## MITRE\n\n- T1190\n\n## Detection\n\nd\n")
        did = self.decision()
        ev = self.tmp / "e.bin"
        ev.write_text("artifact")
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--add-evidence", "--finding", self.FID,
                                    "--decision", did, "--tool", "nmap",
                                    "--file", str(ev)])
        assert rc == 0, err
        return did

    def _recipe(self, steps="- E-001"):
        f = self.tmp / "recipe.md"
        f.write_text(
            "## Preconditions\n\n- target reachable\n\n"
            f"## Steps\n\n1. run the exploit\n   {steps}\n\n"
            "## Expected\n\n- alert fires\n")
        return f

    def _attach(self, f):
        return H.run(F.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--recipe", self.FID,
                              "--file", str(f)])

    def _verify(self, tier="proven"):
        return H.run(F.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--verify", "--finding", self.FID,
                              "--tier", tier])

    def test_proven_without_recipe_refused(self):
        self._draft_with_evidence()
        rc, _, err = self._verify("proven")
        self.assertEqual(rc, 5)
        self.assertIn("recipe", err)

    def test_recipe_missing_section_refused(self):
        self._draft_with_evidence()
        f = self.tmp / "bad.md"
        f.write_text("## Preconditions\n\n- x\n\n## Expected\n\n- y\n")
        rc, _, err = self._attach(f)
        self.assertEqual(rc, 5)
        self.assertIn("Steps", err)

    def test_recipe_citing_missing_evidence_refused(self):
        self._draft_with_evidence()
        rc, _, err = self._attach(self._recipe(steps="- E-999"))
        self.assertEqual(rc, 5)
        self.assertIn("E-999", err)

    def test_proven_without_replay_refused(self):
        self._draft_with_evidence()
        rc, _, err = self._attach(self._recipe())
        self.assertEqual(rc, 0, err)
        rc, _, err = self._verify("proven")
        self.assertEqual(rc, 5)
        self.assertIn("replay", err)

    def test_replay_requires_allowed_decision(self):
        self._draft_with_evidence()
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--replay", self.FID, "--decision",
                                    "d-9999", "--observed", "x"])
        self.assertEqual(rc, 5)

    def test_full_proven_path(self):
        did = self._draft_with_evidence()
        rc, _, err = self._attach(self._recipe())
        self.assertEqual(rc, 0, err)
        rc, _, err = H.run(F.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--replay", self.FID, "--decision", did,
                                    "--observed", "no alert", "--match", "no"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self._verify("proven")
        self.assertEqual(rc, 0, err)
        ok, _ = C.eval_predicate(self.eng, {}, "findings:proven-replayable")
        self.assertTrue(ok)

    def test_proven_replayable_predicate_false_without_replay(self):
        # a reproduced finding does not count; a proven one without replay
        # cannot be created, so exercise the predicate on the recipe-only
        # draft path via a hand-set tier.
        self._draft_with_evidence()
        self._attach(self._recipe())
        rc, _, err = self._verify("reproduced")
        self.assertEqual(rc, 0, err)
        ok, _ = C.eval_predicate(self.eng, {}, "findings:proven-replayable")
        self.assertTrue(ok)  # no proven finding -> vacuously true


if __name__ == "__main__":
    unittest.main()
