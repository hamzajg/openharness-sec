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
import assets as A
import remediation as REM
import creds as K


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


CLOSE_LOOP = """# LOOP.md
## LOOP
mode: assessment
phases: [plan, recon, report, close]
current_phase: plan
phase_classes:
  plan: [passive]
  recon: [passive, scan]
  report: []
  close: []
entry_criteria:
exit_gates: []
objectives: []
"""

TIMEBOX_LOOP = """# LOOP.md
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
timebox:
  recon: 1m
"""


class TestExitCriteria(LoopBase):
    def test_exit_criteria_and_timebox_parsed(self):
        loop = C.load_loop(self.eng)
        self.assertEqual(loop["exit_criteria"]["exploit"],
                         ["findings:min-tier=reproduced",
                          "detections:all-calibrated"])
        self.assertEqual(loop["exit_criteria"]["report"],
                         ["findings:proven-replayable",
                          "risk:max-accepted=high"])
        self.assertEqual(loop["timebox"]["recon"], 2 * 3600)

    def test_unmet_exit_criterion_refused_exit7(self):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "exit_gates: []",
            "exit_criteria:\n  plan: [min-findings:1]\nexit_gates: []"))
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 7)
        self.assertIn("exit criterion", err)
        self.assertFalse((self.eng / ".auth" / "state.json").exists())

    def test_met_exit_criterion_allows(self):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "exit_gates: []",
            "exit_criteria:\n  plan: [assets:resolved]\nexit_gates: []"))
        rc, _, err = self.phase("recon")
        self.assertEqual(rc, 0, err)

    def test_unknown_timebox_phase_rejected(self):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "exit_gates: []", "exit_gates: []\ntimebox:\n  nowhere: 2h"))
        with self.assertRaises(C.YamlSubsetError):
            C.load_loop(self.eng)

    def test_bad_timebox_duration_rejected(self):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "exit_gates: []", "exit_gates: []\ntimebox:\n  recon: soon"))
        with self.assertRaises(C.YamlSubsetError):
            C.load_loop(self.eng)


class TestCloseTransition(LoopBase):
    def test_close_reachable_from_report(self):
        write_loop(self.eng, CLOSE_LOOP)
        self.assertEqual(self.phase("report")[0], 0)
        rc, out, err = self.phase("close")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "close")
        self.assertEqual(self.state()["current_phase"], "close")

    def test_close_not_from_non_report(self):
        write_loop(self.eng, CLOSE_LOOP)
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)
        self.assertIn("illegal transition", err)

    def test_close_requires_declared_phase(self):
        write_loop(self.eng, BASE_LOOP)  # no close phase
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)
        self.assertIn("unknown phase", err)

    def test_close_blocked_by_unadjudicated_drift(self):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "entry_criteria:",
            "entry_criteria:\n  close: [assets:resolved]"))
        rc, out, err = H.authorize(self.name, self.tmp, "10.10.3.21", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = H.run(A.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--discover", "--target",
                                    "172.16.0.1", "--decision", out.strip()])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.phase("report")[0], 0)
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)
        self.assertIn("entry criterion", err)


class TestStateStamps(LoopBase):
    def test_armed_at_and_phase_entered_stamped(self):
        self.assertEqual(self.phase("recon")[0], 0)
        s = self.state()
        self.assertTrue(s["armed_at"])
        self.assertEqual(s["armed_at"], s["phase_entered_at"])

    def test_non_change_write_preserves_stamps(self):
        self.assertEqual(self.phase("recon")[0], 0)
        s1 = self.state()
        C.write_loop_state(self.eng, "recon", {}, phase_changed=False)
        s2 = self.state()
        self.assertEqual(s2["armed_at"], s1["armed_at"])
        self.assertEqual(s2["phase_entered_at"], s1["phase_entered_at"])
        self.assertEqual(s2["prev"], s1["self"])

    def test_phase_change_preserves_armed_at(self):
        self.assertEqual(self.phase("recon")[0], 0)
        s1 = self.state()
        self.assertEqual(self.phase("enum")[0], 0)
        s2 = self.state()
        self.assertEqual(s2["armed_at"], s1["armed_at"])
        self.assertTrue(s2["phase_entered_at"])


class TestTimebox(LoopBase):
    def _arm_and_backdate(self, entered="2020-01-01T00:00:00Z"):
        write_loop(self.eng, TIMEBOX_LOOP)
        self.assertEqual(self.phase("recon")[0], 0)
        p = self.eng / ".auth" / "state.json"
        st = json.loads(p.read_text())
        st["phase_entered_at"] = entered
        st["self"] = C.record_self_hash(st)
        p.write_text(json.dumps(st))

    def test_over_budget_detected(self):
        self.assertEqual(self.phase("recon")[0], 0)
        loop = C.load_loop(self.eng)
        over, detail = C.phase_over_budget(self.eng, loop,
                                           now="2090-06-01T00:00:00Z")
        self.assertTrue(over, detail)

    def test_within_budget_not_over(self):
        self.assertEqual(self.phase("recon")[0], 0)
        loop = C.load_loop(self.eng)
        over, detail = C.phase_over_budget(self.eng, loop)
        self.assertFalse(over, detail)

    def test_transition_refused_when_over_budget(self):
        self._arm_and_backdate()
        rc, _, err = self.phase("enum")
        self.assertEqual(rc, 7)
        self.assertIn("time-box exceeded", err)

    def test_over_budget_may_leave_to_report(self):
        self._arm_and_backdate()
        rc, _, err = self.phase("report")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.state()["current_phase"], "report")


class TestAssuranceGate(LoopBase):
    """§2.3 / §2.1 — the 2.0.0 predicates machine-gate CLOSE."""

    def _close_loop_with(self, criteria):
        write_loop(self.eng, CLOSE_LOOP.replace(
            "entry_criteria:",
            f"entry_criteria:\n  close: [{criteria}]"))

    def test_open_remediation_blocks_close(self):
        H.verified_finding(self.name, self.tmp)
        H.run(REM.main, ["--engagement", self.name, "--repo-root",
                         str(self.tmp), "--set", "F-001-vul-test",
                         "--status", "open", "--owner", "Alice"])
        self._close_loop_with("remediation:none-open")
        self.assertEqual(self.phase("recon")[0], 0)
        self.assertEqual(self.phase("report")[0], 0)
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)
        self.assertIn("entry", err)
        H.run(REM.main, ["--engagement", self.name, "--repo-root",
                         str(self.tmp), "--set", "F-001-vul-test",
                         "--status", "fixed", "--owner", "Alice"])
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 0, err)

    def test_live_credential_blocks_close(self):
        did = H.verified_finding(self.name, self.tmp)
        H.run(K.main, ["--engagement", self.name, "--repo-root", str(self.tmp),
                       "--register", "--kind", "password", "--binding",
                       "10.10.1.1", "--source-decision", did, "--value", "s"])
        self._close_loop_with("credentials:none-live")
        self.assertEqual(self.phase("recon")[0], 0)
        self.assertEqual(self.phase("report")[0], 0)
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)
        self.assertIn("entry", err)
        H.run(K.main, ["--engagement", self.name, "--repo-root", str(self.tmp),
                       "--destroy", "K-001", "--by", H.PRINCIPAL])
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 0, err)

    def test_unknown_assurance_predicate_fails_closed(self):
        self._close_loop_with("remediation:bogus")
        self.assertEqual(self.phase("recon")[0], 0)
        self.assertEqual(self.phase("report")[0], 0)
        rc, _, err = self.phase("close")
        self.assertEqual(rc, 7)


class TestKillchainCoverage(LoopBase):
    """§2.9 — ATT&CK kill-chain coverage is derived from the finding /
    detection ledgers, false with no profile."""

    def setUp(self):
        super().setUp()
        self._tmp.cleanup()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp, mode="redteam")
        self.name = "eng-test"

    def test_profile_derived_from_finding_ledger(self):
        loop = C.load_loop(self.eng)
        cov = C.killchain_coverage(self.eng, loop)
        self.assertTrue(cov["has_profile"], cov)
        self.assertEqual(cov["pct"], 0)
        # the predicate is false before any technique is demonstrated
        ok, _ = C.eval_predicate(self.eng, loop, "killchain:>=20")
        self.assertFalse(ok)
        # a reproduced finding citing T1190 demonstrates initial-access
        H.verified_finding(self.name, self.tmp)
        cov = C.killchain_coverage(self.eng, loop)
        self.assertIn("initial-access", cov["tactics"])
        self.assertEqual(cov["pct"], 20)  # 1 of 5 profile tactics
        ok, why = C.eval_predicate(self.eng, loop, "killchain:>=20")
        self.assertTrue(ok, why)
        ok, _ = C.eval_predicate(self.eng, loop, "killchain:>=100")
        self.assertFalse(ok)

    def test_no_profile_predicate_false(self):
        eng = H.make_engagement(self.tmp, name="eng-plain")
        loop = C.load_loop(eng)
        cov = C.killchain_coverage(eng, loop)
        self.assertFalse(cov["has_profile"])
        ok, why = C.eval_predicate(eng, loop, "killchain:>=1")
        self.assertFalse(ok)

    def test_coverage_view_prints_killchain(self):
        H.verified_finding(self.name, self.tmp)
        rc, out, err = H.run(LOOP.main, ["--engagement", self.name,
                                         "--repo-root", str(self.tmp),
                                         "--coverage"])
        self.assertEqual(rc, 0, err)
        self.assertIn("kill-chain", out)
        self.assertIn("initial-access: covered", out)


if __name__ == "__main__":
    unittest.main()
