"""test_scope.py — choke-point suite (spec §11). Offline; loopback only."""

import unittest
from pathlib import Path

import helpers as H
import _common as C
import scope as S
import oracle
import runtool
import assets as A
import creds as K


class ScopeBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def authorize(self, targets, cls="scan", tool="nmap", now=None):
        return H.authorize(self.name, self.tmp, targets, cls,
                           tool=tool, now=now)


class TestScopeMatch(ScopeBase):
    def test_out_of_scope_refusal(self):
        rc, out, err = self.authorize("172.16.0.1")
        self.assertEqual(rc, 2)
        self.assertIn("not within", err)

    def test_in_scope_allowed(self):
        rc, out, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0, err)
        self.assertRegex(out.strip(), r"d-\d{4}")

    def test_deny_shadows_allow(self):
        eng = H.make_engagement(
            self.tmp, name="eng-deny",
            auth_kwargs={"allow": ["10.0.0.0/8"], "deny": ["10.1.2.3"]})
        rc, _, _ = H.authorize("eng-deny", self.tmp, "10.1.2.3", "scan")
        self.assertEqual(rc, 2)
        rc, _, _ = H.authorize("eng-deny", self.tmp, "10.1.2.4", "scan")
        self.assertEqual(rc, 0)

    def test_deny_less_specific_does_not_shadow(self):
        eng = H.make_engagement(
            self.tmp, name="eng-deny2",
            auth_kwargs={"allow": ["10.1.2.0/24"], "deny": ["10.0.0.0/8"]})
        rc, _, err = H.authorize("eng-deny2", self.tmp, "10.1.2.4", "scan")
        self.assertEqual(rc, 0, err)

    def test_wildcard_depth(self):
        with H.patch_resolver(["10.10.1.1"]):
            rc, _, err = self.authorize("a.example.com", "scan")
            self.assertEqual(rc, 0, err)
            rc, _, err = self.authorize("a.b.example.com", "scan")
            self.assertEqual(rc, 2)  # *. matches one label only

    def test_hostname_resolving_outside_scope_exit6(self):
        # app.test is allowed by name, but allow-set has IP rules too;
        # resolution to 192.168.1.1 lands outside -> exit 6
        with H.patch_resolver(["192.168.1.1"]):
            rc, _, err = self.authorize("app.test", "scan")
            self.assertEqual(rc, 6, err)

    def test_hostname_resolution_inside_scope_ok(self):
        with H.patch_resolver(["10.10.9.9"]):
            rc, _, err = self.authorize("app.test", "scan")
            self.assertEqual(rc, 0, err)

    def test_url_target(self):
        rc, _, err = self.authorize("https://app.test/login", "scan")
        # app.test resolves via real DNS -> likely fails -> exit 6
        self.assertIn(rc, (0, 6))

    def test_url_with_ip_literal_host(self):
        # allow entry "http://127.0.0.1:3000" must authorize the URL
        eng = H.make_engagement(
            self.tmp, name="eng-urlip",
            auth_kwargs={"allow": ["http://127.0.0.1:3000"]})
        rc, _, err = H.authorize("eng-urlip", self.tmp,
                                 "http://127.0.0.1:3000/admin", "scan")
        self.assertEqual(rc, 0, err)
        # ...but not a different port on the same host IP? host-level
        # match still applies; a different IP must refuse
        rc, _, err = H.authorize("eng-urlip", self.tmp,
                                 "http://127.0.0.2:3000/", "scan")
        self.assertEqual(rc, 2)

    def test_mixed_v4_v6_scope_rules(self):
        eng = H.make_engagement(
            self.tmp, name="eng-v6",
            auth_kwargs={"allow": ["127.0.0.0/8", "::1/128"]})
        rc, _, err = H.authorize("eng-v6", self.tmp, "127.0.0.1", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = H.authorize("eng-v6", self.tmp, "::1", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = H.authorize("eng-v6", self.tmp, "10.1.2.3", "scan")
        self.assertEqual(rc, 2)


class TestWindowAndHalt(ScopeBase):
    def test_expired_window_mid_run(self):
        rc, _, _ = self.authorize("10.10.3.21", "scan",
                                  now="2100-01-01T00:00:00Z")
        self.assertEqual(rc, 4)

    def test_window_not_yet_open(self):
        eng = H.make_engagement(
            self.tmp, name="eng-future",
            auth_kwargs={"window": ("2030-01-01T00:00:00Z",
                                     "2031-01-01T00:00:00Z")})
        rc, _, _ = H.authorize("eng-future", self.tmp, "10.10.3.21",
                               "scan", now="2026-01-01T00:00:00Z")
        self.assertEqual(rc, 4)

    def test_halted_refusal(self):
        rc, _, _ = H.run(oracle.main,
                         ["--engagement", self.name, "--repo-root",
                          str(self.tmp), "--action", "halt",
                          "--reason", "test"])
        self.assertEqual(rc, 0)
        rc, _, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 1)
        self.assertIn("halted", err)

    def test_no_validated_json(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "pentest" / "ghost"
            eng.mkdir(parents=True)
            rc, _, _ = H.authorize("ghost", Path(d), "10.0.0.1", "scan")
            self.assertEqual(rc, 1)

    def test_decisions_log_tamper_detection(self):
        # produce one legit decision first
        rc, out, _ = self.authorize("10.10.3.21")
        self.assertEqual(rc, 0)
        log = self.eng / ".auth" / "decisions.log"
        text = log.read_text()
        # tamper: flip a hex char in the middle
        lines = text.splitlines()
        rec = lines[-1]
        i = rec.find('"self"')
        tampered = rec[:i] + '"self" : "00' + rec[i + 8:]
        lines[-1] = tampered
        log.write_text("\n".join(lines) + "\n")
        rc, _, err = self.authorize("10.10.3.22")
        self.assertEqual(rc, 1)
        self.assertIn("integrity", err)

    def test_signature_edit_invalidates(self):
        # edit AUTH.md body after validation
        p = self.eng / "AUTH.md"
        text = p.read_text()
        text = text.replace("signature:", "# post-signature edit\nsignature:", 1)
        p.write_text(text)
        rc, _, err = self.authorize("10.10.3.21")
        self.assertEqual(rc, 3)


class TestOneShotConsumption(ScopeBase):
    def test_decision_consumed_once(self):
        rc, out, _ = self.authorize("127.0.0.1", "passive", tool="true")
        self.assertEqual(rc, 0, out)
        did = out.strip().splitlines()[-1]
        rc1, _, _ = H.run(runtool.main,
                          ["--engagement", self.name,
                           "--repo-root", str(self.tmp),
                           "--decision", did, "--", "true"])
        self.assertEqual(rc1, 0)
        rc2, _, err = H.run(runtool.main,
                            ["--engagement", self.name,
                             "--repo-root", str(self.tmp),
                             "--decision", did, "--", "true"])
        self.assertEqual(rc2, 2)
        self.assertIn("consumed", err)

    def test_runtool_class_mismatch(self):
        rc, out, _ = self.authorize("127.0.0.1", "passive", tool="true")
        did = out.strip().splitlines()[-1]
        rc, _, err = H.run(runtool.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp),
                            "--decision", did, "--", "nmap"])
        self.assertEqual(rc, 5)
        self.assertIn("mismatch", err)

    def test_runtool_unknown_decision(self):
        rc, _, err = H.run(runtool.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp),
                            "--decision", "d-9999", "--", "true"])
        self.assertEqual(rc, 2)

    def test_runtool_captures_output(self):
        rc, out, _ = self.authorize("127.0.0.1", "passive", tool="echo")
        did = out.strip().splitlines()[-1]
        rc, _, _ = H.run(runtool.main,
                         ["--engagement", self.name,
                          "--repo-root", str(self.tmp),
                          "--decision", did, "--", "echo", "hello"])
        self.assertEqual(rc, 0)
        run_dir = self.eng / ".auth" / "runs" / did
        metas = list(run_dir.glob("*/meta.json"))
        self.assertTrue(metas)
        import json
        meta = json.loads(metas[0].read_text())
        self.assertEqual(meta["exit_code"], 0)
        self.assertTrue(meta["stdout_sha256"])


class TestDeniedActionMatching(unittest.TestCase):
    """denied_actions must never be silently ignored (short tokens)."""

    def test_short_token_denial_not_ignored(self):
        roe = {"denied_actions": ["rm"]}
        self.assertEqual(S.denied_action_match(roe, "exploit", "rm", []), "rm")

    def test_all_short_tokens_denial_matches(self):
        roe = {"denied_actions": ["rm rf"]}
        self.assertEqual(
            S.denied_action_match(roe, "exploit", None, ["rm", "rf"]), "rm rf")

    def test_long_denial_still_matches(self):
        roe = {"denied_actions": ["password spraying"]}
        self.assertEqual(
            S.denied_action_match(roe, "exploit", "password spraying", []),
            "password spraying")

    def test_absent_short_token_not_flagged(self):
        roe = {"denied_actions": ["dd"]}
        self.assertIsNone(S.denied_action_match(roe, "scan", "nmap", []))


class TestPhaseAwareAuthorize(ScopeBase):
    """Once the loop is armed, action classes are gated by the phase
    (spec §2.2/§4.8)."""

    def test_unarmed_keeps_legacy_semantics(self):
        # no state.json -> phase gating inactive
        rc, _, err = self.authorize("10.10.3.21", "exploit")
        self.assertEqual(rc, 0, err)

    def test_armed_refuses_class_illegal_in_phase(self):
        rc, _, err = H.phase(self.name, self.tmp, "recon")
        self.assertEqual(rc, 0, err)
        # recon allows [passive, scan]; exploit is illegal there
        rc, _, err = self.authorize("10.10.3.21", "exploit")
        self.assertEqual(rc, 5)
        self.assertIn("not legal in phase", err)

    def test_armed_allows_legal_class(self):
        rc, _, err = H.phase(self.name, self.tmp, "recon")
        self.assertEqual(rc, 0, err)
        rc, _, err = self.authorize("10.10.3.21", "scan", tool="nmap")
        self.assertEqual(rc, 0, err)


class TestGateApprover(ScopeBase):
    """Gate approvals must be tied to an authorized principal."""

    GATE_ROE = ("gates:\n"
                "  - id: G-1\n"
                "    requires_human: principal\n"
                "    applies_to: destructive\n"
                "    per_target: true\n")

    def _make(self):
        return H.make_engagement(
            self.tmp, name="eng-gate",
            auth_kwargs={"allow": ["10.0.0.0/8"]},
            gates_roe=self.GATE_ROE)

    def _write_approval(self, eng, target, approver):
        want = C.gate_request_hash("G-1", target, "destructive", None)
        d = eng / ".auth" / "gates" / "G-1"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{target}.approved").write_text(
            f'request_hash: "{want}"\napprover: "{approver}"\n')

    def test_unauthorized_approver_refused(self):
        eng = self._make()
        self._write_approval(eng, "10.10.3.21", "Mallory")
        rc, _, err = H.authorize("eng-gate", self.tmp, "10.10.3.21",
                                 "destructive")
        self.assertEqual(rc, 5)
        self.assertIn("not authorized", err)

    def test_authorized_principal_approver_allowed(self):
        eng = self._make()
        self._write_approval(eng, "10.10.3.21", H.PRINCIPAL)
        rc, _, err = H.authorize("eng-gate", self.tmp, "10.10.3.21",
                                 "destructive")
        self.assertEqual(rc, 0, err)


class TestScopeDrift(ScopeBase):
    """Once the asset register exists, a registered out-of-scope/unknown
    and unadjudicated target is refused at authorize (§4.8)."""

    def _register_drift(self, target="172.16.0.1"):
        rc, out, err = self.authorize("10.10.3.21", "scan")
        self.assertEqual(rc, 0, err)
        rc, _, err = H.run(A.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--discover", "--target",
                                    target, "--decision", out.strip()])
        self.assertEqual(rc, 0, err)
        return target

    def test_plain_out_of_scope_without_register(self):
        rc, _, _ = self.authorize("172.16.0.1", "scan")
        self.assertEqual(rc, 2)  # no register -> ordinary scope refusal

    def test_registered_drift_refused_exit6(self):
        t = self._register_drift()
        rc, _, err = self.authorize(t, "scan")
        self.assertEqual(rc, 6, err)
        self.assertIn("scope drift", err)

    def test_adjudicated_drift_no_longer_flagged(self):
        t = self._register_drift()
        rc, _, err = H.run(A.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--reject", "A-001",
                                    "--note", "TEST-NET-3 placeholder"])
        self.assertEqual(rc, 0, err)
        rc, _, _ = self.authorize(t, "scan")
        self.assertEqual(rc, 2)  # back to plain out-of-scope refusal


class TestTimeboxRefusal(ScopeBase):
    """An over-budget phase refuses target-touching authorize (§2.8)."""

    FAR = "2090-06-01T00:00:00Z"

    def _arm_recon(self):
        rc, _, err = H.phase(self.name, self.tmp, "recon")
        self.assertEqual(rc, 0, err)

    def test_over_budget_refuses_target_touching(self):
        self._arm_recon()
        rc, _, err = self.authorize("10.10.3.21", "scan", now=self.FAR)
        self.assertEqual(rc, 7, err)
        self.assertIn("time-box", err)

    def test_over_budget_allows_passive(self):
        self._arm_recon()
        rc, _, err = self.authorize("10.10.3.21", "passive", now=self.FAR)
        self.assertEqual(rc, 0, err)

    def test_within_budget_allows(self):
        self._arm_recon()
        rc, _, err = self.authorize("10.10.3.21", "scan")
        self.assertEqual(rc, 0, err)


class TestCredentialReuseGuard(ScopeBase):
    """§6.14 / §4.8 — `authorize --cred` refuses reuse outside binding."""

    def _register(self, binding="10.10.1.1"):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--register", "--kind",
                                    "password", "--binding", binding,
                                    "--source-decision", did, "--value", "s"])
        self.assertEqual(rc, 0, err)
        return did

    def _auth(self, target, cred):
        return H.run(S.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--action", "authorize",
                              "--targets", target, "--action-class", "scan",
                              "--cred", cred])

    def test_unknown_credential_refused(self):
        rc, _, err = self._auth("10.10.1.1", "K-999")
        self.assertEqual(rc, 6)
        self.assertIn("not registered", err)

    def test_outside_binding_refused_exit6(self):
        self._register()
        rc, _, err = self._auth("10.10.9.9", "K-001")
        self.assertEqual(rc, 6)
        self.assertIn("outside its binding", err)

    def test_inside_binding_allowed(self):
        self._register()
        rc, out, err = self._auth("10.10.1.1", "K-001")
        self.assertEqual(rc, 0, err)
        self.assertRegex(out.strip(), r"d-\d{4}")

    def test_non_live_credential_refused(self):
        self._register()
        H.run(K.main, ["--engagement", self.name, "--repo-root", str(self.tmp),
                       "--revoke", "K-001", "--reason", "x"])
        rc, _, err = self._auth("10.10.1.1", "K-001")
        self.assertEqual(rc, 6)
        self.assertIn("not live", err)


if __name__ == "__main__":
    unittest.main()
