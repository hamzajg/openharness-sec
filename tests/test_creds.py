"""test_creds.py — credential custody register + scope-bound reuse (§6.14)."""

import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import creds as K


class CredsBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def source_did(self):
        return H.verified_finding(self.name, self.tmp)

    def register(self, kind="password", binding="10.10.1.1", value="s3cret",
                 source_decision=None, custody=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--register", "--kind", kind, "--binding", binding,
                "--source-decision", source_decision or "", "--value", value]
        if custody:
            argv += ["--custody", custody]
        return H.run(K.main, argv)

    def destroy(self, kid, by):
        return H.run(K.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--destroy", kid, "--by", by])


class TestRegister(CredsBase):
    def test_requires_source_decision(self):
        rc, _, err = self.register(source_decision="d-9999")
        self.assertEqual(rc, 5)

    def test_bad_kind_refused(self):
        did = self.source_did()
        rc, _, _ = self.register(kind="bogus", source_decision=did)
        self.assertEqual(rc, 2)

    def test_binding_required(self):
        did = self.source_did()
        rc, _, _ = self.register(binding="", source_decision=did)
        self.assertEqual(rc, 2)

    def test_out_of_scope_binding_refused_exit6(self):
        did = self.source_did()
        rc, _, err = self.register(binding="172.16.0.1", source_decision=did)
        self.assertEqual(rc, 6)
        self.assertIn("not in scope", err)

    def test_register_ok_hashes_value(self):
        did = self.source_did()
        rc, out, err = self.register(source_decision=did, custody="Alice")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "K-001")
        c = C.load_creds(self.eng)[0]
        self.assertEqual(c["kind"], "password")
        self.assertEqual(c["binding"], ["10.10.1.1"])
        self.assertEqual(c["state"], "live")
        self.assertEqual(c["custody"], "Alice")
        self.assertNotIn("value", c)          # the secret is never stored
        self.assertTrue(c["value_sha256"])


class TestUse(CredsBase):
    def _register(self):
        did = self.source_did()
        self.register(source_decision=did)
        return did

    def test_use_unknown_cred(self):
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--use", "K-999",
                                    "--target", "10.10.1.1",
                                    "--decision", "d-0001"])
        self.assertEqual(rc, 2)

    def test_use_outside_binding_exit6(self):
        did = self._register()
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--use", "K-001",
                                    "--target", "10.10.9.9",
                                    "--decision", did])
        self.assertEqual(rc, 6)

    def test_use_ok_records(self):
        did = self._register()
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--use", "K-001",
                                    "--target", "10.10.1.1",
                                    "--decision", did])
        self.assertEqual(rc, 0, err)
        c = C.load_creds(self.eng)[0]
        self.assertEqual(len(c.get("uses") or []), 1)


class TestLifecycle(CredsBase):
    def _register(self):
        did = self.source_did()
        self.register(source_decision=did)
        return did

    def test_revoke(self):
        self._register()
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--revoke", "K-001",
                                    "--reason", "rotated"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(C.load_creds(self.eng)[0]["state"], "revoked")

    def test_destroy_refuses_self_attestation(self):
        self._register()
        rc, _, err = self.destroy("K-001", "OpenHarness Agent")
        self.assertEqual(rc, 5)
        self.assertIn("principal", err)
        self.assertEqual(C.load_creds(self.eng)[0]["state"], "live")

    def test_destroy_authorized_principal(self):
        self._register()
        rc, _, err = self.destroy("K-001", H.PRINCIPAL)
        self.assertEqual(rc, 0, err)
        c = C.load_creds(self.eng)[0]
        self.assertEqual(c["state"], "destroyed")
        self.assertEqual(c["destroyed_by"], H.PRINCIPAL)

    def test_predicate_none_live(self):
        self._register()
        ok, detail = C.eval_predicate(self.eng, {}, "credentials:none-live")
        self.assertFalse(ok)
        self.assertIn("K-001", detail)
        self.destroy("K-001", H.PRINCIPAL)
        ok, _ = C.eval_predicate(self.eng, {}, "credentials:none-live")
        self.assertTrue(ok)


class TestRegisterIntegrity(CredsBase):
    def _register(self):
        did = self.source_did()
        self.register(source_decision=did)

    def test_manifest_hash_chain(self):
        self._register()
        p = C.creds_manifest_path(self.eng)
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)

    def test_tamper_fails_closed(self):
        self._register()
        p = C.creds_manifest_path(self.eng)
        lines = p.read_text().splitlines()
        import json
        rec = json.loads(lines[-1])
        rec["self"] = "0" * 64
        lines[-1] = C.canonical_json(rec)
        p.write_text("\n".join(lines) + "\n")
        with self.assertRaises(C.YamlSubsetError):
            C.load_creds(self.eng)


if __name__ == "__main__":
    unittest.main()
