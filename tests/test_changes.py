"""test_changes.py — tester-introduced-change register suite (spec §6.10, §11)."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import changes as CH


class ChangesBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def authorize(self, targets, cls, tool=None):
        return H.authorize(self.name, self.tmp, targets, cls, tool=tool)

    def record(self, target, kind, decision, revert_plan=None,
               non_revertable=False, description=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--record", "--target", target, "--kind", kind,
                "--decision", decision]
        if revert_plan is not None:
            argv += ["--revert-plan", revert_plan]
        if non_revertable:
            argv += ["--non-revertable"]
        if description:
            argv += ["--description", description]
        return H.run(CH.main, argv)

    def revert(self, cid, decision):
        return H.run(CH.main, ["--engagement", self.name, "--repo-root",
                               str(self.tmp), "--revert", cid,
                               "--decision", decision])

    def attest(self, cid, by, reason="ok"):
        return H.run(CH.main, ["--engagement", self.name, "--repo-root",
                               str(self.tmp), "--attest", cid,
                               "--by", by, "--reason", reason])

    def withdraw(self, cid, reason="std"):
        return H.run(CH.main, ["--engagement", self.name, "--repo-root",
                               str(self.tmp), "--withdraw", cid,
                               "--reason", reason])

    def cleanup(self):
        return H.run(CH.main, ["--engagement", self.name, "--repo-root",
                               str(self.tmp), "--cleanup-status"])

    def changes(self):
        return C.load_changes(self.eng)

    def none_unreverted(self):
        ok, _ = C.eval_predicate(self.eng, {}, "changes:none-unreverted")
        return ok

    def exploit_decision(self, target="10.10.3.21"):
        rc, out, err = self.authorize(target, "exploit")
        self.assertEqual(rc, 0, err)
        return out.strip()


class TestRecord(ChangesBase):
    def test_requires_existing_allowed_authorize(self):
        rc, _, _ = self.record("10.10.3.21", "file", "d-9999",
                               revert_plan="rm x")
        self.assertEqual(rc, 5)

    def test_requires_modifying_class(self):
        rc, out, err = self.authorize("10.10.3.21", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = self.record("10.10.3.21", "file", out.strip(),
                                 revert_plan="rm x")
        self.assertEqual(rc, 5)
        self.assertIn("modifying class", err)

    def test_requires_revert_plan(self):
        did = self.exploit_decision()
        rc, _, err = self.record("10.10.3.21", "file", did)
        self.assertEqual(rc, 2)
        self.assertIn("--revert-plan", err)

    def test_bad_kind_refused(self):
        did = self.exploit_decision()
        rc, _, _ = self.record("10.10.3.21", "bogus", did, revert_plan="rm x")
        self.assertEqual(rc, 2)

    def test_target_not_in_decision_refused(self):
        did = self.exploit_decision("10.10.3.21")
        rc, _, err = self.record("10.10.3.22", "file", did, revert_plan="rm x")
        self.assertEqual(rc, 5)
        self.assertIn("does not authorize target", err)

    def test_record_ok(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did,
                                   revert_plan="rm /tmp/x")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "C-001")
        c = self.changes()[0]
        self.assertEqual(c["state"], "open")
        self.assertFalse(c["non_revertable"])
        self.assertEqual(c["revert_plan"], "rm /tmp/x")


class TestNonRevertable(ChangesBase):
    def test_flag_requires_matching_kind(self):
        did = self.exploit_decision()
        rc, _, err = self.record("10.10.3.21", "file", did,
                                 non_revertable=True)
        self.assertEqual(rc, 2)
        self.assertIn("persistence or data", err)

    def test_persistence_change_recorded(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "persistence", did,
                                   non_revertable=True, description="cron")
        self.assertEqual(rc, 0, err)
        c = self.changes()[0]
        self.assertTrue(c["non_revertable"])
        self.assertEqual(c["state"], "open")

    def test_postex_data_change_recorded(self):
        rc, out, err = self.authorize("10.10.3.21", "postex")
        self.assertEqual(rc, 0, err)
        rc, _, err = self.record("10.10.3.21", "data", out.strip(),
                                 non_revertable=True)
        self.assertEqual(rc, 0, err)


class TestRevert(ChangesBase):
    def test_revert_unknown_change(self):
        did = self.exploit_decision()
        rc, _, _ = self.revert("C-999", did)
        self.assertEqual(rc, 2)

    def test_revert_not_open_refused(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did,
                                   revert_plan="rm x")
        self.assertEqual(rc, 0, err)
        cid = out.strip()
        self.assertEqual(self.revert(cid, did)[0], 0)
        rc, _, err = self.revert(cid, did)
        self.assertEqual(rc, 5)

    def test_revert_requires_phase_legal_decision(self):
        did_e = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did_e,
                                   revert_plan="rm x")
        self.assertEqual(rc, 0, err)
        cid = out.strip()
        # arm the loop at recon: allows [passive, scan], not exploit
        rc, _, err = H.phase(self.name, self.tmp, "recon")
        self.assertEqual(rc, 0, err)
        rc, _, err = self.revert(cid, did_e)
        self.assertEqual(rc, 5)
        self.assertIn("not legal in phase", err)
        # a scan-class decision is phase-legal in recon
        rc, out, err = self.authorize("10.10.3.21", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = self.revert(cid, out.strip())
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.changes()[0]["state"], "reverted")


class TestAttestAndWithdraw(ChangesBase):
    def _nr_change(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "persistence", did,
                                   non_revertable=True)
        self.assertEqual(rc, 0, err)
        return out.strip()

    def test_attest_refuses_revertable(self):
        did = self.exploit_decision()
        rc, out, _ = self.record("10.10.3.21", "file", did,
                                 revert_plan="rm x")
        rc, _, err = self.attest(out.strip(), H.PRINCIPAL)
        self.assertEqual(rc, 5)

    def test_attest_refuses_self_appointed_approver(self):
        cid = self._nr_change()
        rc, _, err = self.attest(cid, "OpenHarness Agent")
        self.assertEqual(rc, 5)
        self.assertIn("principal", err)
        self.assertEqual(self.changes()[0]["state"], "open")

    def test_attest_authorized_principal(self):
        cid = self._nr_change()
        rc, _, err = self.attest(cid, H.PRINCIPAL, reason="accepted risk")
        self.assertEqual(rc, 0, err)
        c = self.changes()[0]
        self.assertEqual(c["state"], "attested")
        self.assertEqual(c["attested_by"], H.PRINCIPAL)
        self.assertTrue(self.none_unreverted())

    def test_withdraw(self):
        cid = self._nr_change()
        rc, _, err = self.withdraw(cid, "not needed")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.changes()[0]["state"], "withdrawn")
        self.assertTrue(self.none_unreverted())


class TestCleanupPredicate(ChangesBase):
    def test_predicate_false_while_open(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did,
                                   revert_plan="rm x")
        self.assertEqual(rc, 0, err)
        self.assertFalse(self.none_unreverted())
        rc, _, err = self.revert(out.strip(), did)
        self.assertEqual(rc, 0, err)
        self.assertTrue(self.none_unreverted())

    def test_cleanup_status_round_trip(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did,
                                   revert_plan="rm x")
        cid = out.strip()
        rc, out, err = self.cleanup()
        self.assertEqual(rc, 0, err)
        self.assertIn(cid, out)
        self.assertIn("open", out)
        self.assertEqual(self.revert(cid, did)[0], 0)
        rc, out, err = self.cleanup()
        self.assertEqual(rc, 0, err)
        self.assertIn("no open changes", out)


class TestRegisterIntegrity(ChangesBase):
    def test_manifest_hash_chain_and_collapse(self):
        did = self.exploit_decision()
        rc, out, err = self.record("10.10.3.21", "file", did,
                                   revert_plan="rm x")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.revert(out.strip(), did)[0], 0)
        p = C.changes_manifest_path(self.eng)
        recs = C.read_chained(p)
        self.assertEqual(len(recs), 2)  # append-only, one line per update
        self.assertEqual(recs[1]["record"]["prev"],
                         C.chain_entry_hash(recs[0]["raw"]))
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)
        # latest-per-id collapse: one change, latest state wins
        self.assertEqual(len(self.changes()), 1)
        self.assertEqual(self.changes()[0]["state"], "reverted")

    def test_manifest_tamper_fails_closed(self):
        did = self.exploit_decision()
        self.record("10.10.3.21", "file", did, revert_plan="rm x")
        p = C.changes_manifest_path(self.eng)
        lines = p.read_text().splitlines()
        rec = json.loads(lines[-1])
        rec["self"] = "0" * 64
        lines[-1] = C.canonical_json(rec)
        p.write_text("\n".join(lines) + "\n")
        with self.assertRaises(C.YamlSubsetError):
            C.load_changes(self.eng)
        rc, _, _ = self.cleanup()
        self.assertEqual(rc, 5)

    def test_no_action_refused(self):
        rc, _, _ = H.run(CH.main, ["--engagement", self.name,
                                   "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
