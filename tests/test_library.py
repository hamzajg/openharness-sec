"""test_library.py — technique-library suite (spec §11)."""

import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import library


class LibraryBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def make_finding(self, fid="F-001-vul-sqli", detection=True,
                     extra_md=""):
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp), "--new",
                       "--id", fid, "--type", "vul",
                       "--severity", "high", "--slug", "sqli"])
        det = "alert on union-based sqli in /search" if detection \
            else "TODO"
        p = self.eng / "findings" / fid / "finding.md"
        p.write_text(
            f"# {fid} [vul/high] sqli\n\n## Summary\n\n"
            f"SQLi in search from 10.20.30.40 via app.test {extra_md}\n\n"
            "## Evidence\n\n- E-001\n\n## Reproduction\n\n"
            "1. send payload\n\n## Impact\n\ni\n\n"
            "## Remediation\n\nr\n\n## MITRE\n\n- T1190\n\n"
            f"## Detection\n\n{det}\n")
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", fid,
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", fid])

    def ingest(self):
        return H.run(library.main,
                     ["--ingest", self.name, "--repo-root",
                      str(self.tmp)])

    def techniques_dir(self):
        return self.tmp / "techniques"


class TestIngest(LibraryBase):
    def test_ingest_creates_entry(self):
        self.make_finding()
        rc, out, err = self.ingest()
        self.assertEqual(rc, 0, err)
        dirs = [d for d in self.techniques_dir().iterdir()
                if d.is_dir() and d.name.startswith("T-")]
        self.assertEqual(len(dirs), 1)
        tmd = (dirs[0] / "technique.md").read_text()
        self.assertIn("## Signals", tmd)
        meta = C.read_yaml_file(dirs[0] / "meta.yaml")
        self.assertEqual(meta["mitre"], "T1190")
        self.assertIn("assessment", meta["modes"])

    def test_missing_signals_refused(self):
        self.make_finding(detection=False)
        rc, out, err = self.ingest()
        self.assertEqual(rc, 0)  # ingest continues, entry refused
        self.assertIn("no ## Detection", err)
        dirs = [d for d in self.techniques_dir().iterdir()
                if d.is_dir() and d.name.startswith("T-")]
        self.assertEqual(dirs, [])

    def test_sanitization(self):
        self.make_finding()
        self.ingest()
        dirs = [d for d in self.techniques_dir().iterdir()
                if d.is_dir()]
        tmd = (dirs[0] / "technique.md").read_text()
        self.assertNotIn("10.20.30.40", tmd)
        self.assertIn("<ip>", tmd)
        self.assertNotIn("app.test", tmd)
        self.assertIn("<host>", tmd)

    def test_hash_chain_and_manifest(self):
        self.make_finding()
        self.make_finding(fid="F-002-vul-xss", detection=True)
        # second finding needs its own evidence/verify — reuse helper
        rc, out, err = self.ingest()
        self.assertEqual(rc, 0, err)
        rc, out, _ = H.run(library.main, ["--verify",
                                          "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0, out)
        man = C.read_yaml_file(self.techniques_dir() / "LIBRARY.manifest")
        self.assertEqual(len(man["entries"]), 2)
        self.assertTrue(man["head"])

    def test_chain_break_detected(self):
        self.make_finding()
        self.ingest()
        d = [d for d in self.techniques_dir().iterdir()
             if d.is_dir()][0]
        mp = d / "meta.yaml"
        meta = C.read_yaml_file(mp)
        meta["summary_evil"] = "tampered"
        C.write_yaml_file(mp, meta)
        rc, _, _ = H.run(library.main, ["--verify",
                                        "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 1)


class TestSuggestClose(LibraryBase):
    def test_suggest_and_reuse_count(self):
        self.make_finding()
        self.ingest()
        tid_dir = [d for d in self.techniques_dir().iterdir()
                   if d.is_dir()][0]
        tid = tid_dir.name
        rc, out, _ = H.run(library.main,
                           ["--engagement", self.name,
                            "--suggest", "sqli search sql injection",
                            "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0)
        self.assertIn(tid, out)
        # reuse_count still 0 before close
        meta = C.read_yaml_file(tid_dir / "meta.yaml")
        self.assertEqual(meta.get("reuse_count", 0), 0)
        rc, _, _ = H.run(library.main,
                         ["--engagement", self.name, "--close",
                          "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0)
        meta = C.read_yaml_file(tid_dir / "meta.yaml")
        self.assertEqual(meta["reuse_count"], 1)
        # chain still verifies (reuse_count excluded from self hash)
        rc, _, _ = H.run(library.main, ["--verify",
                                        "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 0)

    def test_suggest_is_advisory_only(self):
        # suggestion must not create decisions or authorize anything
        self.make_finding()
        self.ingest()
        before = len(C.log_records(self.eng))
        H.run(library.main, ["--engagement", self.name,
                             "--suggest", "sqli", "--repo-root",
                             str(self.tmp)])
        after = C.log_records(self.eng)
        self.assertEqual(len(after), before)  # no log writes


if __name__ == "__main__":
    unittest.main()
