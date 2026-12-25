"""Automated self-tests for the OSAP v1.0 conformance verifier CLI."""
import json
import unittest
from pathlib import Path

from osap_verify import (
    compute_manifest_fingerprint,
    validate_action_proposal_dict,
    verify_manifest,
)

HERE = Path(__file__).resolve().parent


class TestOsapConformance(unittest.TestCase):
    def test_sample_manifest_passes_level_3(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        report = verify_manifest(manifest, target_level=3)
        self.assertEqual(report["overall_status"], "PASS", report)
        self.assertEqual(report["failed_count"], 0)

    def test_drift_mismatch_fails_osap_008(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["agent_version"] = "2.0.0"
        report = verify_manifest(manifest, target_level=1)
        self.assertEqual(report["overall_status"], "FAIL")
        self.assertIn("OSAP-008", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_direct_write_posture_fails_level_2(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["write_posture"] = "legacy_direct_write"
        manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
        report = verify_manifest(manifest, target_level=2)
        self.assertEqual(report["overall_status"], "FAIL")
        self.assertIn("OSAP-009", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_ssrf_and_http_endpoints_fail_osap_005(self):
        for bad_url in ("http://agent.contoso.com/a2a", "https://169.254.169.254/latest", "https://127.0.0.1/agent"):
            manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
            manifest["endpoint"] = bad_url
            manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
            report = verify_manifest(manifest, target_level=1)
            self.assertIn("OSAP-005", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_action_proposal_rejects_raw_shell(self):
        ok, _ = validate_action_proposal_dict({
            "capability": "apps.restart_revision",
            "target_resource": "orders-api",
            "rollback_plan": "Shift traffic back to prior healthy revision.",
        })
        self.assertTrue(ok)
        bad, msg = validate_action_proposal_dict({
            "capability": "az containerapp delete --name orders-api",
            "target_resource": "orders-api",
            "rollback_plan": "none",
        })
        self.assertFalse(bad)
        self.assertIn("RAW_SHELL_FORBIDDEN", msg)

    def test_trust_receipt_sha256_passes_and_detects_tampering(self):
        import hashlib
        from osap_verify import verify_trust_receipt

        core = {
            "receipt_version": "osap.receipt.v1",
            "tenant_id": "t1",
            "case_reference": "INC0042",
            "zero_standing_saas_write_keys": True,
            "identity_and_approval": {"approver": "jane.smith@contoso.com", "write_auth_mode": "delegated_obo"},
            "external_agent_governance": {"consultations_count": 1, "total_egress_redactions": 2, "prompt_injections_quarantined": 0},
            "fencing": {"highest_fence_version": 3, "competing_writes_blocked": 1},
            "execution": {"runner_jobs": [], "rollback_tokens": ["rb_tok_001"]},
            "independent_verification": {"passed": True, "status": "passed", "verified_at": "2026-12-03T00:00:00Z"},
        }
        sha = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        ok = verify_trust_receipt({**core, "receipt_sha256": sha})
        self.assertEqual(ok["overall_status"], "PASS", ok)

        tampered = verify_trust_receipt({**core, "zero_standing_saas_write_keys": False, "receipt_sha256": sha})
        self.assertEqual(tampered["overall_status"], "FAIL")
        self.assertIn("OSAP-014c", {c["id"] for c in tampered["checks"] if c["status"] == "FAIL"})

    def test_honest_write_path_trust_receipt_and_contradiction_detection(self):
        import hashlib
        from osap_verify import verify_trust_receipt

        core = {
            "receipt_version": "osap.receipt.v1",
            "tenant_id": "t1",
            "case_reference": "INC0043",
            "signed": False,
            "integrity": "sha256_digest_only",
            "write_path": {
                "all_writes_via_runner": True,
                "runner_jobs_with_fence": 1,
                "executed_proposals": 1,
                "executed_proposals_without_runner_job": [],
                "agents_with_direct_cloud_credentials": [],
            },
            "identity_and_approval": {"approver": "jane.smith@contoso.com", "write_auth_mode": "delegated_obo", "approval_grant_id": "prop_1"},
            "external_agent_governance": {"consultations_count": 1, "total_egress_redactions": 2, "prompt_injections_quarantined": 0, "action_proposals": [], "continuity_capsules": []},
            "fencing": {"highest_fence_version": 4, "competing_writes_blocked": 1},
            "execution": {"runner_jobs": [{"job_id": "job_001", "fence_version": 4}]},
            "independent_verification": {"passed": True, "status": "verified", "verified_at": 1733200000.0, "records": []},
        }
        sha = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        ok = verify_trust_receipt({**core, "receipt_sha256": sha})
        self.assertEqual(ok["overall_status"], "PASS", ok)

        dishonest_core = {
            **core,
            "write_path": {**core["write_path"], "agents_with_direct_cloud_credentials": ["legacy-bot"]},
        }
        d_sha = hashlib.sha256(json.dumps(dishonest_core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        bad = verify_trust_receipt({**dishonest_core, "receipt_sha256": d_sha})
        self.assertEqual(bad["overall_status"], "FAIL")
        self.assertIn("OSAP-014d", {c["id"] for c in bad["checks"] if c["status"] == "FAIL"})

    def test_webhook_rest_provider_and_per_agent_token_auth_pass_level_2(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["provider"] = "webhook_rest"
        manifest["auth_mode"] = "per_agent_token"
        manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
        report = verify_manifest(manifest, target_level=2)
        self.assertEqual(report["overall_status"], "PASS", report)

    def test_a_permit_answer_must_not_contradict_itself(self):
        from osap_verify import may_change_now, verify_permit_status

        opened = {"permit_id": "prm_1", "state": "open", "may_change_now": True, "change": "restart orders-api", "target_resource": "orders-api", "arguments": {}, "next": "Make this one change, then call osap_report_done.", "until": "2026-12-25T10:10:00Z"}
        waiting = {**opened, "state": "waiting_for_approval", "may_change_now": False}
        waiting.pop("until")
        for good in (opened, waiting, {**waiting, "state": "finished", "outcome": "as_approved"}):
            self.assertEqual(verify_permit_status(good)["overall_status"], "PASS", good)
        no_end = {k: v for k, v in opened.items() if k != "until"}
        for bad in ({**waiting, "may_change_now": True}, {**opened, "may_change_now": False}, no_end, {**opened, "until": "2026-12-25T10:10:00"}, {**opened, "outcome": "as_approved"},
                    {**waiting, "state": "approved"}, {**opened, "access_token": "x"}, {**waiting, "outcome": "fine"}, {}):
            self.assertEqual(verify_permit_status(bad)["overall_status"], "FAIL", bad)

        end = 1798193400.0                                 # 2026-12-25T10:10:00Z
        self.assertTrue(may_change_now(opened, end - 1))
        self.assertFalse(may_change_now(opened, end))      # the time is over
        self.assertFalse(may_change_now(waiting, end - 1))
        self.assertFalse(may_change_now(no_end, end - 1))

    def test_control_plane_must_refuse_strangers_on_the_permit_addresses(self):
        import io
        import urllib.error
        from unittest import mock

        import osap_verify

        def run(code):
            def answer(req, timeout=0):
                where = getattr(req, "full_url", str(req))
                if where.endswith("/.well-known/support-agent.json"):
                    body = io.BytesIO((HERE / "sample-manifest.json").read_bytes())
                    body.status = 200
                    return body
                if "/permits/" in where and code == 200:
                    body = io.BytesIO(b"{}")
                    body.status = 200
                    return body
                raise urllib.error.HTTPError(where, code if "/permits/" in where else 401, "", {}, None)

            with mock.patch.object(osap_verify.urllib.request, "urlopen", answer):
                report = osap_verify.verify_control_plane("https://control-plane.example.com")
            return {c["id"]: c["status"] for c in report["checks"] if c["id"] in ("OSAP-CP-001", "OSAP-CP-004", "OSAP-CP-005")}

        for code, wanted in ((401, "PASS"), (403, "PASS"), (404, "PASS"), (200, "FAIL"), (500, "FAIL")):
            self.assertEqual(run(code), {"OSAP-CP-001": "PASS", "OSAP-CP-004": wanted, "OSAP-CP-005": wanted}, code)


if __name__ == "__main__":
    unittest.main()
