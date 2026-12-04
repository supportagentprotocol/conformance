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
            "identity_and_approval": {"approver": "jane.smith@contoso.com", "write_auth_mode": "hybrid_obo"},
            "external_agent_governance": {"consultations_count": 1, "total_egress_redactions": 2, "prompt_injections_quarantined": 0},
            "fencing": {"highest_fence_version": 3, "competing_writes_blocked": 1},
            "execution": {"runner_jobs": [], "rollback_tokens": ["rbtok_abc"]},
            "independent_verification": {"passed": True, "status": "passed", "verified_at": "2026-12-03T00:00:00Z"},
        }
        sha = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        ok = verify_trust_receipt({**core, "receipt_sha256": sha})
        self.assertEqual(ok["overall_status"], "PASS", ok)

        tampered = verify_trust_receipt({**core, "zero_standing_saas_write_keys": False, "receipt_sha256": sha})
        self.assertEqual(tampered["overall_status"], "FAIL")
        self.assertIn("OSAP-014c", {c["id"] for c in tampered["checks"] if c["status"] == "FAIL"})


if __name__ == "__main__":
    unittest.main()
