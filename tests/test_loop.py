"""test_loop.py — engagement loop suite (spec §2, §11). Offline."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import scope as S
import loop as LOOP
import findings as F


def write_loop(eng, text):
    """Overwrite the engagement's LOOP.md (a principal-only artifact)."""
    (eng / "LOOP.md").write_text(text, encoding="utf-8")


BASE_LOOP = """# LOOP.md
## LOOP
mode: assessment
phases: [plan, recon, enum, report]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  enum: [scan, enum]
  report: []
entry_criteria:
exit_gates: []
objectives: []
"""


class LoopBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def phase(self, to):
        return H.phase(self.name, self.tmp, to)

    def state(self):
        return json.loads((self.eng / ".auth" / "state.json").read_text())


class TestLoopParse(LoopBase):
    def test_parse_seeded_loop(self):
        loop = C.load_loop(self.eng)
        self.assertIsNotNone(loop)
        self.assertEqual(loop["phases"][0], "plan")
        self.assertIn("recon", loop["phase_classes"])
        self.assertEqual(loop["current_phase"], "plan")

    def test_unknown_key_rejected(self):
        write_loop(self.eng, BASE_LOOP.replace(
            "current_phase: plan",
            "current_phase: plan\nbogus_key: 1"))
        with self.assertRaises(C.YamlSubsetError):
            C.load_loop(self.eng)

    def test_absent_loop_is_none(self):
        (self.eng / "LOOP.md").unlink()
        self.assertIsNone(C.load_loop(self.eng))


class TestPhaseTransition(LoopBase):
    def test_forward_one_allowed(self):
        rc, out, err = self.phase("recon")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.state()["current_phase"], "recon")
        self.assertEqual(out.strip(), "recon")

    def test_skip_refused_exit7(self):
        rc, _, err = self.phase("enum")
        self.assertEqual(rc, 7)
        self.assertFalse((self.eng / ".auth" / "state.json").exists())

    def test_report_reachable_from_any(self):
        rc, _, err = self.phase("report")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.state()["current_phase"], "report")

    def test_retest_only_from_report(self):
        write_loop(self.eng, BASE_LOOP.replace(
            "phases: [plan, recon, enum, report]",
            "phases: [plan, recon, enum, report, retest]").replace(
            "  report: []",
            "  report: []\n  retest: [passive, scan]"))
        rc, _, _ = self.phase("retest")
        self.assertEqual(rc, 7)  # not from plan

    def test_unknown_phase_refused(self):
        rc, _, err = self.phase("nowhere")
        self.assertEqual(rc, 7)
        self.assertIn("unknown phase", err)

    def test_unknown_transition_same_phase(self):
        rc, _, _ = self.phase("plan")
        self.assertEqual(rc, 7)

    def test_phase_refused_on_tampered_state(self):
        self.assertEqual(self.phase("recon")[0], 0)
        p = self.eng / ".auth" / "state.json"
        st = json.loads(p.read_text())
        st["current_phase"] = "enum"  # self no longer matches
        p.write_text(json.dumps(st))
        rc, _, err = self.phase("enum")
        self.assertEqual(rc, 7)
        self.assertIn("tamper", err.lower())


class TestEntryCriteria(LoopBase):
    def test_met_entry_criterion_allows(self):
        # assessment seeds class:passive scenarios -> predicate holds
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 0, err)

    def test_unmet_entry_criterion_refused(self):
        write_loop(self.eng, BASE_LOOP.replace(
            "entry_criteria:",
            "entry_criteria:\n  recon: [min-findings:1]"))
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 7)
        self.assertIn("entry criterion", err)
        self.assertFalse((self.eng / ".auth" / "state.json").exists())


class TestExitGate(LoopBase):
    GATED = BASE_LOOP.replace(
        "exit_gates: []",
        "exit_gates:\n  - id: G-X\n    requires_human: principal\n"
        "    applies_to: phase:plan\n    per_target: false")

    def test_missing_exit_gate_refused(self):
        write_loop(self.eng, self.GATED)
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 7)
        self.assertIn("exit gate", err)

    def test_approved_exit_gate_allows(self):
        write_loop(self.eng, self.GATED)
        d = self.eng / ".auth" / "gates" / "G-X"
        d.mkdir(parents=True, exist_ok=True)
        (d / "any.approved").write_text(
            f'approver: "{H.PRINCIPAL}"\n')
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 0, err)


class TestStateChain(LoopBase):
    def test_state_hash_chain_links_prev(self):
        self.assertEqual(self.phase("recon")[0], 0)
        s1 = self.state()
        self.assertIsNone(s1["prev"])
        self.assertEqual(self.phase("enum")[0], 0)
        s2 = self.state()
        self.assertEqual(s2["prev"], s1["self"])

    def test_state_self_hash_valid(self):
        self.assertEqual(self.phase("recon")[0], 0)
        st = self.state()
        self.assertEqual(st["self"], C.record_self_hash(st))

    def test_phase_decision_logged(self):
        self.assertEqual(self.phase("recon")[0], 0)
        acts = [r for r in C.log_records(self.eng)
                if r.get("action") == "phase"
                and r.get("result") != "refused"]
        self.assertEqual(acts[-1]["to"], "recon")


class TestCoverageLedger(LoopBase):
    def _items(self):
        loop = C.load_loop(self.eng)
        return {i["id"]: i for i in C.coverage_summary(self.eng, loop)["items"]}

    def test_untested_by_default(self):
        items = self._items()
        self.assertEqual(items["S-06"]["state"], "untested")

    def test_allowed_decision_marks_class_tested(self):
        rc, _, err = H.authorize(self.name, self.tmp, "10.10.3.21", "enum")
        self.assertEqual(rc, 0, err)
        items = self._items()
        # S-01 is class:enum -> tested-pass
        self.assertEqual(items["S-01"]["state"], "tested-pass")

    def test_checked_with_finding_is_tested_fail(self):
        H.run(F.main, ["--engagement", self.name, "--repo-root",
                       str(self.tmp), "--new", "--id", "F-001-vul-x",
                       "--type", "vul", "--severity", "high", "--slug", "x"])
        import scenarios as SC
        H.run(SC.main, ["--engagement", self.name, "--repo-root",
                        str(self.tmp), "--check", "S-06",
                        "--finding", "F-001-vul-x"])
        items = self._items()
        self.assertEqual(items["S-06"]["state"], "tested-fail")

    def test_checked_na_is_tested_na(self):
        import scenarios as SC
        H.run(SC.main, ["--engagement", self.name, "--repo-root",
                        str(self.tmp), "--check", "S-07", "--note", "n/a"])
        items = self._items()
        self.assertEqual(items["S-07"]["state"], "tested-na")


class TestObjective(LoopBase):
    def setUp(self):
        super().setUp()
        self._tmp.cleanup()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp, mode="redteam")
        self.name = "eng-test"

    def objective(self, oid, status, finding=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--objective", oid, "--status", status]
        if finding:
            argv += ["--finding", finding]
        return H.run(LOOP.main, argv)

    def test_in_progress_transition(self):
        rc, _, err = self.objective("O-1", "in-progress")
        self.assertEqual(rc, 0, err)
        st = json.loads((self.eng / ".auth" / "state.json").read_text())
        self.assertEqual(st["objectives"]["O-1"], "in-progress")

    def test_achieved_without_finding_refused(self):
        rc, _, err = self.objective("O-1", "achieved")
        self.assertEqual(rc, 5)
        self.assertIn("finding", err)

    def test_achieved_with_verified_finding_allowed(self):
        fid = "F-001-vul-x"
        H.run(F.main, ["--engagement", self.name, "--repo-root",
                       str(self.tmp), "--new", "--id", fid, "--type", "vul",
                       "--severity", "high", "--slug", "x"])
        (self.eng / "findings" / fid / "finding.md").write_text(
            "# F-001 [vul/high] x\n\n## Summary\n\ns\n\n## Evidence\n\n- E-001\n\n"
            "## Reproduction\n\n1\n\n## Impact\n\ni\n\n## Remediation\n\nr\n\n"
            "## MITRE\n\n- T1190\n")
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.3.21", "scan",
                                 tool="nmap")
        self.assertEqual(rc, 0, out)
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", self.name, "--repo-root",
                       str(self.tmp), "--add-evidence", "--finding", fid,
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        rc, _, err = H.run(F.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--verify", "--id", fid])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.objective("O-1", "achieved", finding=fid)
        self.assertEqual(rc, 0, err)

    def test_undeclared_objective_refused(self):
        rc, _, err = self.objective("O-9", "in-progress")
        self.assertEqual(rc, 2)


class TestAttackPath(LoopBase):
    def _new(self, fid):
        H.run(F.main, ["--engagement", self.name, "--repo-root",
                       str(self.tmp), "--new", "--id", fid, "--type", "vul",
                       "--severity", "low", "--slug", "x"])

    def _chain(self, fid, text):
        (self.eng / "findings" / fid / "chain.md").write_text(text)

    def _graph(self):
        return H.run(LOOP.main, ["--engagement", self.name, "--repo-root",
                                 str(self.tmp), "--graph"])

    def test_acyclic_chain_ok(self):
        self._new("F-001-vul-a")
        self._new("F-002-vul-b")
        self._chain("F-002-vul-b", "upstream: F-001-vul-a\n")
        rc, out, err = self._graph()
        self.assertEqual(rc, 0, err)
        self.assertTrue(json.loads(out)["acyclic"])

    def test_cyclic_chain_refused(self):
        self._new("F-001-vul-a")
        self._new("F-002-vul-b")
        self._chain("F-001-vul-a", "upstream: F-002-vul-b\n")
        self._chain("F-002-vul-b", "upstream: F-001-vul-a\n")
        rc, out, err = self._graph()
        self.assertEqual(rc, 5)
        self.assertFalse(json.loads(out)["acyclic"])


class TestStatusView(LoopBase):
    def test_status_shows_phase(self):
        rc, out, err = H.run(LOOP.main, ["--engagement", self.name,
                                         "--repo-root", str(self.tmp),
                                         "--status"])
        self.assertEqual(rc, 0, err)
        self.assertIn("phase: plan", out)

    def test_coverage_view(self):
        rc, out, err = H.run(LOOP.main, ["--engagement", self.name,
                                         "--repo-root", str(self.tmp),
                                         "--coverage"])
        self.assertEqual(rc, 0, err)
        self.assertIn("items:", out)


if __name__ == "__main__":
    unittest.main()
