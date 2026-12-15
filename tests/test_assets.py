"""test_assets.py — discovered-asset register suite (spec §6.9, §11). Offline."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import assets as A


class AssetsBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def authorize(self, targets, cls="scan", tool="nmap"):
        return H.authorize(self.name, self.tmp, targets, cls, tool=tool)

    def discover(self, target, decision, how=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--discover", "--target", target, "--decision", decision]
        if how:
            argv += ["--how", how]
        return H.run(A.main, argv)

    def classify(self):
        return H.run(A.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--classify"])

    def reject(self, aid, note):
        return H.run(A.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--reject", aid, "--note", note])

    def status(self):
        return H.run(A.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--status"])

    def assets(self):
        return C.load_assets(self.eng)

    def resolved(self):
        ok, _ = C.eval_predicate(self.eng, {}, "assets:resolved")
        return ok


class TestDiscoveryBacking(AssetsBase):
    def test_discover_requires_target(self):
        rc, _, err = self.discover("", "d-0001")
        self.assertEqual(rc, 2)
        self.assertIn("--target", err)

    def test_discover_requires_decision(self):
        rc, _, err = self.discover("10.10.3.21", "")
        self.assertEqual(rc, 2)
        self.assertIn("--decision", err)

    def test_unknown_decision_refused(self):
        rc, _, _ = self.discover("10.10.3.21", "d-9999")
        self.assertEqual(rc, 2)

    def test_refused_authorize_is_not_a_backing(self):
        # an out-of-scope authorize logs a *refused* decision, which must
        # not support a discovery (§4.6).
        rc, _, _ = self.authorize("172.16.0.1")
        self.assertEqual(rc, 2)
        refused = [r for r in C.log_records(self.eng)
                   if r.get("action") == "authorize"
                   and r.get("result") == "refused"][-1]
        rc, _, err = self.discover("172.16.0.1", refused["id"])
        self.assertEqual(rc, 5)
        self.assertIn("authorize", err)
        self.assertFalse(C.assets_manifest_path(self.eng).exists())

    def test_allowed_decision_registers(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        did = out.strip()
        rc, out, err = self.discover("10.10.3.21", did, how="dirb")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "A-001")
        self.assertEqual(C.next_asset_id(self.eng), "A-002")


class TestClassification(AssetsBase):
    def _backing(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        return out.strip()

    def test_in_scope_ip(self):
        did = self._backing()
        self.assertEqual(self.discover("10.10.3.21", did)[0], 0)
        self.assertEqual(self.assets()[0]["classification"], "in-scope")

    def test_out_of_scope_ip(self):
        did = self._backing()
        self.assertEqual(self.discover("172.16.0.1", did)[0], 0)
        self.assertEqual(self.assets()[0]["classification"], "out-of-scope")

    def test_in_scope_hostnames(self):
        did = self._backing()
        self.discover("app.test", did)
        self.discover("a.example.com", did)
        cls = {a["target"]: a["classification"] for a in self.assets()}
        self.assertEqual(cls["app.test"], "in-scope")
        self.assertEqual(cls["a.example.com"], "in-scope")

    def test_hostname_outside_scope_is_out_of_scope(self):
        did = self._backing()
        self.discover("evil.test", did)
        self.assertEqual(self.assets()[0]["classification"], "out-of-scope")

    def test_unknown_when_scope_missing(self):
        did = self._backing()
        (self.eng / "scope.json").unlink()
        rc, _, err = self.discover("10.10.3.21", did)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.assets()[0]["classification"], "unknown")

    def test_cannot_hand_mark_in_scope(self):
        # classification is always derived; re-running --classify must not
        # let an operator flip an out-of-scope asset to in-scope.
        did = self._backing()
        self.discover("172.16.0.1", did)
        rc, _, err = self.classify()
        self.assertEqual(rc, 0, err)
        a = self.assets()[0]
        self.assertEqual(a["classification"], "out-of-scope")
        self.assertEqual(a["adjudication"], "pending")
        self.assertFalse(self.resolved())


class TestRegisterIntegrity(AssetsBase):
    def _two(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        did = out.strip()
        self.discover("10.10.3.21", did)
        self.discover("172.16.0.1", did)

    def test_manifest_hash_chain_append_only(self):
        self._two()
        p = C.assets_manifest_path(self.eng)
        recs = C.read_chained(p)
        self.assertEqual(len(recs), 2)  # one line per observation
        self.assertIsNone(recs[0]["record"]["prev"])
        self.assertEqual(recs[1]["record"]["prev"],
                         C.chain_entry_hash(recs[0]["raw"]))
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)

    def test_manifest_tamper_fails_closed(self):
        self._two()
        p = C.assets_manifest_path(self.eng)
        lines = p.read_text().splitlines()
        rec = json.loads(lines[-1])
        rec["self"] = "0" * 64
        lines[-1] = C.canonical_json(rec)
        p.write_text("\n".join(lines) + "\n")
        with self.assertRaises(C.YamlSubsetError):
            C.load_assets(self.eng)
        rc, _, err = self.status()
        self.assertEqual(rc, 5)
        self.assertIn("unreadable", err)


class TestAdjudication(AssetsBase):
    def _drift(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        self.discover("172.16.0.1", out.strip())
        return "A-001"

    def test_reject_requires_note(self):
        aid = self._drift()
        rc, _, err = self.reject(aid, "")
        self.assertEqual(rc, 2)
        self.assertIn("--note", err)

    def test_reject_unknown_asset(self):
        rc, _, _ = self.reject("A-999", "no such")
        self.assertEqual(rc, 2)

    def test_reject_adjudicates_and_resolves(self):
        aid = self._drift()
        self.assertFalse(self.resolved())
        rc, _, err = self.reject(aid, "TEST-NET-3 placeholder")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.assets()[0]["adjudication"], "rejected")
        self.assertEqual(C.drift_open(self.eng), [])
        self.assertTrue(self.resolved())

    def test_reject_is_append_only_chain(self):
        aid = self._drift()
        self.reject(aid, "n/a")
        p = C.assets_manifest_path(self.eng)
        self.assertEqual(len(C.read_chained(p)), 2)
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)


class TestStatusView(AssetsBase):
    def test_status_lists_classes(self):
        rc, out, err = self.status()
        self.assertEqual(rc, 0, err)
        for cls in A.CLASSES:
            self.assertIn(cls, out)

    def test_status_marks_open_drift(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        self.discover("172.16.0.1", out.strip())
        rc, out, err = self.status()
        self.assertEqual(rc, 0, err)
        self.assertIn("A-001", out)
        self.assertIn("OPEN", out)

    def test_no_action_refused(self):
        rc, _, _ = H.run(A.main, ["--engagement", self.name,
                                  "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
