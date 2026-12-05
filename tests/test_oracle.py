"""test_oracle.py — kill-switch suite (spec §11)."""

import os
import unittest
from pathlib import Path

import helpers as H
import _common as C
import oracle
import runtool
import reportgen


class OracleBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("OPENHARNESS_SEC_AGENT_CONTEXT", None)

    def halt(self):
        return H.run(oracle.main,
                     ["--engagement", self.name,
                      "--repo-root", str(self.tmp),
                      "--action", "halt", "--reason", "test halt"])

    def clear(self, approver="Test Principal", attested=True,
              agent_ctx=False):
        argv = ["--engagement", self.name, "--repo-root",
                str(self.tmp), "--action", "clear",
                "--approved-by", approver]
        if attested:
            argv.append("--human-attested")
        env = {}
        if agent_ctx:
            os.environ["OPENHARNESS_SEC_AGENT_CONTEXT"] = "1"
        try:
            return H.run(oracle.main, argv)
        finally:
            os.environ.pop("OPENHARNESS_SEC_AGENT_CONTEXT", None)


class TestHalt(OracleBase):
    def test_halt_immediacy(self):
        rc, _, _ = self.halt()
        self.assertEqual(rc, 0)
        self.assertTrue((self.eng / ".auth" / "halted").exists())
        rc, _, err = H.authorize(self.name, self.tmp, "10.10.1.1",
                                 "scan")
        self.assertEqual(rc, 1)
        # runtool refuses too
        rc, _, _ = H.run(runtool.main,
                         ["--engagement", self.name,
                          "--repo-root", str(self.tmp),
                          "--decision", "d-0001", "--", "true"])
        self.assertEqual(rc, 1)

    def test_halt_is_hash_chained_record(self):
        self.halt()
        ok, detail = C.verify_log(self.eng)
        self.assertTrue(ok, detail)
        recs = [r for r in C.log_records(self.eng)
                if r.get("action") == "halt"]
        self.assertEqual(len(recs), 1)

    def test_report_only_while_halted(self):
        # halted engagement can still compile a report (safe op)
        self.halt()
        rc, _, err = H.run(reportgen.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0, err)

    def test_status(self):
        self.halt()
        rc, out, _ = H.run(oracle.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp),
                            "--action", "status"])
        self.assertEqual(rc, 0)
        self.assertIn('"halted": true', out)


class TestClear(OracleBase):
    def test_agent_context_cannot_clear(self):
        self.halt()
        rc, _, err = self.clear(agent_ctx=True)
        self.assertEqual(rc, 1)
        self.assertTrue((self.eng / ".auth" / "halted").exists())

    def test_missing_attestation_refused(self):
        self.halt()
        rc, _, err = self.clear(attested=False)
        self.assertEqual(rc, 1)
        self.assertIn("human-attested", err)

    def test_unauthorized_approver_refused(self):
        self.halt()
        rc, _, err = self.clear(approver="Mallory")
        self.assertEqual(rc, 1)
        self.assertIn("not an authorized principal", err)

    def test_authorized_human_clear(self):
        self.halt()
        rc, _, err = self.clear()
        self.assertEqual(rc, 0, err)
        self.assertFalse((self.eng / ".auth" / "halted").exists())
        approved = self.eng / ".auth" / "gates" / "halt-cleared.approved"
        self.assertTrue(approved.exists())
        # and authorize works again
        rc, _, _ = H.authorize(self.name, self.tmp, "10.10.1.1", "scan")
        self.assertEqual(rc, 0)

    def test_clear_records_to_log(self):
        self.halt()
        self.clear()
        ok, _ = C.verify_log(self.eng)
        self.assertTrue(ok)
        recs = [r for r in C.log_records(self.eng)
                if r.get("action") == "clear"]
        self.assertTrue(any(r.get("result") == "cleared" for r in recs))


if __name__ == "__main__":
    unittest.main()
