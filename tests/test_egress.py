"""test_egress.py — authorized-egress suite (spec 1.1.0). Offline."""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import scope as S
import runtool


class EgressBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def make(self, name, egress=None):
        return H.make_engagement(
            self.tmp, name=name,
            auth_kwargs={"egress": egress} if egress else {})


class TestAuthorizeEgress(EgressBase):
    def test_default_direct_only(self):
        self.make("eng-a")
        rc, _, err = H.authorize("eng-a", self.tmp, "10.0.0.1",
                                 "passive", tool="true", egress="tor")
        self.assertEqual(rc, 5)
        self.assertIn("egress", err)

    def test_tor_permitted_when_listed(self):
        self.make("eng-b", egress=["direct", "tor"])
        rc, out, err = H.authorize("eng-b", self.tmp, "10.0.0.1",
                                  "passive", tool="true", egress="tor")
        self.assertEqual(rc, 0, err)
        did = out.strip().splitlines()[-1]
        dec = [l for l in (self.tmp / "pentest/eng-b/.auth/decisions.log")
               .read_text().splitlines() if did in l]
        self.assertIn('"egress":"tor"', dec[0])

    def test_proxy_named_requires_conf_at_runtime(self):
        self.make("eng-c", egress=["direct", "proxy:corp"])
        rc, out, err = H.authorize("eng-c", self.tmp, "10.0.0.1",
                                  "passive", tool="true",
                                  egress="proxy:corp")
        self.assertEqual(rc, 0, err)

    def test_bad_egress_value_refused(self):
        self.make("eng-d", egress=["direct", "tor"])
        rc, _, err = H.authorize("eng-d", self.tmp, "10.0.0.1",
                                 "passive", tool="true",
                                 egress="carrier-pigeon")
        self.assertEqual(rc, 5)


class TestRuntoolEgress(EgressBase):
    def _decision(self, name, egress):
        rc, out, err = H.authorize(name, self.tmp, "10.0.0.1",
                                   "passive", tool="true", egress=egress)
        assert rc == 0, err
        return out.strip().splitlines()[-1]

    def test_missing_conf_refuses_without_consuming(self):
        # proxy:<name> egress with no tradecraft conf -> refuse; the
        # decision must NOT be consumed (confs live in the toolkit)
        self.make("eng-f", egress=["direct", "proxy:nonexistent"])
        did = self._decision("eng-f", "proxy:nonexistent")
        for _ in range(2):
            rc, _, err = H.run(
                runtool.main,
                ["--engagement", "eng-f", "--repo-root", str(self.tmp),
                 "--decision", did, "--", "true"])
            self.assertEqual(rc, 5)
            self.assertIn("conf", err)

    def test_tor_egress_injects_wrapper(self):
        # tor conf ships in the toolkit; a proxychains4 shim on PATH
        # proves runtool injects `proxychains4 -f <conf>` itself
        self.make("eng-t", egress=["direct", "tor"])
        did = self._decision("eng-t", "tor")
        shim = self.tmp / "bin"
        shim.mkdir(exist_ok=True)
        pc = shim / "proxychains4"
        pc.write_text("#!/bin/sh\necho wrapped:$@\n")
        pc.chmod(pc.stat().st_mode | stat.S_IEXEC)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{shim}:{old_path}"
        try:
            rc, _, err = H.run(
                runtool.main,
                ["--engagement", "eng-t", "--repo-root", str(self.tmp),
                 "--decision", did, "--", "true"])
        finally:
            os.environ["PATH"] = old_path
        self.assertEqual(rc, 0, err)
        run_dirs = list((self.tmp / "pentest/eng-t/.auth/runs" / did)
                        .glob("*/"))
        self.assertTrue((run_dirs[0] / "stdout.txt").read_text()
                        .startswith("wrapped:"))
        meta = json.loads((run_dirs[0] / "meta.json").read_text())
        self.assertEqual(meta["egress"], "tor")
        self.assertEqual(meta["exec_argv"][:2], ["proxychains4", "-f"])
        self.assertTrue(meta["exec_argv"][2].endswith(
            "tradecraft/proxychains-tor.conf"))

    def test_direct_egress_runs_unwrapped(self):
        self.make("eng-g")
        did = self._decision("eng-g", None)
        rc, _, err = H.run(
            runtool.main,
            ["--engagement", "eng-g", "--repo-root", str(self.tmp),
             "--decision", did, "--", "echo", "hi"])
        self.assertEqual(rc, 0, err)


class TestWrappers(unittest.TestCase):
    def test_strip_wrappers(self):
        self.assertEqual(
            C.strip_wrappers(["proxychains4", "-f", "c.conf", "nmap", "-sT"]),
            ["nmap", "-sT"])
        self.assertEqual(C.strip_wrappers(["torsocks", "curl", "x"]),
                         ["curl", "x"])
        self.assertEqual(C.strip_wrappers(["nmap", "-sT"]), ["nmap", "-sT"])

    def test_is_wrapper(self):
        self.assertTrue(C.is_wrapper(["proxychains4", "nmap"]))
        self.assertTrue(C.is_wrapper(["/usr/bin/torsocks", "curl"]))
        self.assertFalse(C.is_wrapper(["nmap", "-sT"]))

    def test_hosts_in_ignores_payload_tokens(self):
        jwt = "eyJhbGciOiJSUzI1NiJ9." + "a" * 400 + ".sig"
        hosts = runtool.hosts_in(
            ["https://api.example.com/x", "-H",
             f"Authorization: Bearer {jwt}", "api.example.com"])
        self.assertEqual(hosts, ["api.example.com"])

    def test_auth_allowed_egress_default(self):
        self.assertEqual(C.auth_allowed_egress({}), {"direct"})
        self.assertEqual(
            C.auth_allowed_egress({"source": {"egress": ["direct", "tor"]}}),
            {"direct", "tor"})


if __name__ == "__main__":
    unittest.main()
