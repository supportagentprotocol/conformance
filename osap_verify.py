#!/usr/bin/env python3
"""OSAP v1.0 / v1.1 Automated Conformance Verifier CLI (PASS/FAIL only — zero external dependencies).

Usage:
  python conformance/osap_verify.py manifest examples/sample-manifest.json [--level 2]
  python conformance/osap_verify.py endpoint https://agent.example.com [--level 2] [--json-out report.json]
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

VALID_PROVIDERS = frozenset({
    "microsoft_foundry",
    "azure_sre_agent",
    "aws_bedrock_agent",
    "gcp_vertex_adk",
    "a2a_v1",
    "mcp_remote",
    "webhook_rest",
    "custom_sidecar",
})
VALID_AUTH_MODES = frozenset({
    "entra_federated",
    "managed_identity",
    "aws_sts_web_identity",
    "gcp_wif_rfc8693",
    "oidc_bearer",
    "per_agent_hmac",
    "per_agent_token",
    "mtls",
})
CAP_RE = re.compile(r"^[a-z][a-z0-9._-]{1,127}$")
ACTION_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
RAW_SHELL_PREFIXES = (
    "az ", "kubectl ", "helm ", "terraform ", "aws ", "gcloud ",
    "psql ", "mysql ", "redis-cli ", "curl ", "wget ", "pwsh ",
    "powershell ", "bash ", "sh ", "rm ", "drop ", "truncate ", "delete ",
)


def compute_manifest_fingerprint(manifest: Dict[str, Any]) -> str:
    """Normative OSAP v1.0 Section 3.1 deterministic SHA-256 fingerprint."""
    canonical = json.dumps(
        {
            "provider": str(manifest.get("provider") or "").strip().lower(),
            "endpoint": str(manifest.get("endpoint") or "").strip().rstrip("/").lower(),
            "agent_name": str(manifest.get("agent_name") or "").strip(),
            "agent_version": str(manifest.get("agent_version") or "").strip(),
            "auth_mode": str(manifest.get("auth_mode") or "").strip().lower(),
            "capabilities": sorted(str(c).strip() for c in (manifest.get("capabilities") or []) if str(c).strip()),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_https_non_ssrf(url: str) -> Tuple[bool, str]:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme.lower() != "https":
        return False, f"Endpoint must use HTTPS (got '{parsed.scheme or 'none'}')."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Endpoint missing hostname."
    if parsed.username or parsed.password:
        return False, "Embedded URL credentials are forbidden."
    if host in ("localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal", "metadata"):
        return False, f"Forbidden SSRF/metadata host '{host}'."
    try:
        ipaddress.ip_address(host)
        return False, f"Raw IP literal '{host}' is forbidden; use a domain name."
    except ValueError:
        pass
    return True, f"HTTPS public domain verified ({host})."


def verify_manifest(manifest: Dict[str, Any], target_level: int = 2) -> Dict[str, Any]:
    """Run deterministic PASS/FAIL OSAP v1.0 checks against a manifest dict."""
    checks: List[Dict[str, Any]] = []

    def add(rule_id: str, level: int, passed: bool, detail: str) -> None:
        checks.append({
            "id": rule_id,
            "level": level,
            "status": "PASS" if passed else "FAIL",
            "detail": detail,
        })

    # Level 1 checks
    add("OSAP-001", 1, manifest.get("osap_version") == "1.0", f"osap_version={manifest.get('osap_version')!r}")
    req_fields = ("agent_id", "agent_name", "vendor", "provider", "agent_version", "endpoint", "auth_mode", "write_posture", "data_residency", "conformance_level", "capabilities", "manifest_fingerprint")
    missing = [k for k in req_fields if k not in manifest or manifest.get(k) in (None, "")]
    add("OSAP-002", 1, not missing, "All required manifest fields present." if not missing else f"Missing required fields: {', '.join(missing)}")
    add("OSAP-003", 1, manifest.get("provider") in VALID_PROVIDERS, f"provider={manifest.get('provider')!r}")
    add("OSAP-004", 1, manifest.get("auth_mode") in VALID_AUTH_MODES, f"Per-agent workload/HMAC auth_mode={manifest.get('auth_mode')!r} (no shared API keys).")
    ok_ep, ep_msg = _check_https_non_ssrf(str(manifest.get("endpoint") or ""))
    add("OSAP-005", 1, ok_ep, ep_msg)
    add("OSAP-006", 1, manifest.get("data_residency") in ("global", "eu", "us"), f"data_residency={manifest.get('data_residency')!r}")

    caps = manifest.get("capabilities")
    caps_ok = isinstance(caps, list) and all(isinstance(c, str) and CAP_RE.match(c) for c in caps)
    no_shell_caps = isinstance(caps, list) and not any(
        any(str(c).lower().startswith(pfx) for pfx in RAW_SHELL_PREFIXES) or any(ch in str(c) for ch in (";", "|", "&", "`", "$("))
        for c in caps
    )
    add("OSAP-007", 1, caps_ok and no_shell_caps, "Declared capabilities are valid typed identifiers (no shell commands)." if (caps_ok and no_shell_caps) else "Invalid or shell-like capability declared.")

    expected_fp = compute_manifest_fingerprint(manifest)
    got_fp = str(manifest.get("manifest_fingerprint") or "").strip().lower()
    add("OSAP-008", 1, got_fp == expected_fp, f"manifest_fingerprint matches canonical SHA-256 ({expected_fp[:16]}...)." if got_fp == expected_fp else f"Drift mismatch: expected {expected_fp}, got {got_fp or 'empty'}.")

    # Level 2 checks (Production Propose-Only CISO Gate)
    if target_level >= 2:
        add("OSAP-009", 2, manifest.get("write_posture") == "zero_direct_write", f"write_posture={manifest.get('write_posture')!r} (Level 2 requires zero_direct_write).")
        add("OSAP-010", 2, bool(manifest.get("supports_kill_switch", False)), "Agent declares <1s kill-switch (403 CONTAINED) compliance.")
        scoped = isinstance(manifest.get("allowed_resources"), list) and len(manifest.get("allowed_resources") or []) > 0
        add("OSAP-011", 2, scoped, f"Explicit least-privilege allowed_resources scope ({len(manifest.get('allowed_resources') or [])} pattern(s))." if scoped else "Level 2 requires explicit allowed_resources scope.")

    # Level 3 checks (Mission-Critical Resilient)
    if target_level >= 3:
        add("OSAP-012", 3, bool(manifest.get("supports_continuity_capsule", False)), "Agent supports mid-incident Continuity Capsule BCDR handoff.")
        add("OSAP-013", 3, int(manifest.get("conformance_level") or 0) >= 3, f"Declared conformance_level={manifest.get('conformance_level')!r}.")

    failed = [c for c in checks if c["status"] == "FAIL"]
    return {
        "osap_version": "1.0",
        "target_level": target_level,
        "overall_status": "PASS" if not failed else "FAIL",
        "passed_count": len(checks) - len(failed),
        "failed_count": len(failed),
        "computed_fingerprint": expected_fp,
        "checks": checks,
    }


def validate_action_proposal_dict(proposal: Dict[str, Any]) -> Tuple[bool, str]:
    """Validate an osap.action.propose payload against OSAP Invariant #2 (no raw shell, typed capability)."""
    cap = str(proposal.get("capability") or "").strip()
    if any(cap.lower().startswith(pfx) for pfx in RAW_SHELL_PREFIXES) or any(ch in cap for ch in (";", "|", "&", "`", "$(")):
        return False, f"RAW_SHELL_FORBIDDEN: '{cap}'"
    if not ACTION_CAP_RE.match(cap):
        return False, f"Capability '{cap}' must be a dot-namespaced typed identifier (e.g. apps.restart_revision)."
    if not str(proposal.get("target_resource") or "").strip():
        return False, "target_resource is required."
    if not str(proposal.get("rollback_plan") or "").strip():
        return False, "rollback_plan is required."
    return True, "Valid propose-only bounded action."


PERMIT_STATES = ("waiting_for_approval", "opening", "open", "closing", "closed", "finished", "refused", "expired", "failed", "stopped")
PERMIT_OUTCOMES = ("as_approved", "nothing", "more", "unclear")
SECRET_KEY_RE = re.compile(r"password|secret|token|private_key|access_key|credential", re.I)


def _until(value: Any) -> Optional[float]:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return when.timestamp() if when.tzinfo else None
    except ValueError:
        return None


def verify_permit_status(status: Dict[str, Any]) -> Dict[str, Any]:
    """OSAP-015: the answer about a permit is complete and does not contradict itself (v1.1, section 1)."""
    errors: List[str] = [f"{k} is missing" for k in ("permit_id", "state", "may_change_now", "change", "target_resource", "next") if status.get(k) in (None, "")]
    state, may = status.get("state"), status.get("may_change_now")
    if state not in PERMIT_STATES:
        errors.append(f"unknown state {state!r}")
    if not isinstance(may, bool) or may != (state == "open"):
        errors.append(f"may_change_now={may!r} does not fit state={state!r}")
    if state == "open" and _until(status.get("until")) is None:
        errors.append("an open permit needs 'until' with a time zone")
    if status.get("outcome") not in (None, *PERMIT_OUTCOMES):
        errors.append(f"unknown outcome {status.get('outcome')!r}")
    if status.get("outcome") and state in ("waiting_for_approval", "opening", "open"):
        errors.append(f"an outcome before the permit is closed (state={state!r})")
    secrets = sorted(k for k in status if SECRET_KEY_RE.search(str(k)))
    if secrets:
        errors.append(f"a permit never carries credentials: {', '.join(secrets)}")
    return {
        "osap_version": "1.1", "target_level": 2, "overall_status": "FAIL" if errors else "PASS", "passed_count": int(not errors), "failed_count": int(bool(errors)),
        "checks": [{"id": "OSAP-015", "level": 2, "status": "FAIL" if errors else "PASS", "detail": "; ".join(errors) or f"Permit answer is complete and consistent (state={state!r})."}],
    }


def may_change_now(status: Dict[str, Any], now: Optional[float] = None) -> bool:
    """The rule for the agent: change something only while its own permit is open."""
    until = _until(status.get("until"))
    return status.get("may_change_now") is True and status.get("state") == "open" and until is not None and (time.time() if now is None else now) < until


def verify_live_endpoint(base_url: str, target_level: int = 2, timeout_s: float = 10.0) -> Dict[str, Any]:
    """Fetch /.well-known/support-agent.json from a live HTTPS agent endpoint and run OSAP verification."""
    ok_ep, ep_msg = _check_https_non_ssrf(base_url)
    if not ok_ep:
        return {
            "osap_version": "1.0",
            "target_level": target_level,
            "overall_status": "FAIL",
            "passed_count": 0,
            "failed_count": 1,
            "checks": [{"id": "OSAP-005", "level": 1, "status": "FAIL", "detail": ep_msg}],
        }
    manifest_url = base_url.rstrip("/") + "/.well-known/support-agent.json"
    req = urllib.request.Request(
        manifest_url,
        headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {
            "osap_version": "1.0",
            "target_level": target_level,
            "overall_status": "FAIL",
            "passed_count": 0,
            "failed_count": 1,
            "checks": [{"id": "OSAP-000", "level": 1, "status": "FAIL", "detail": f"Could not fetch {manifest_url}: {exc}"}],
        }
    return verify_manifest(data, target_level=target_level)


def verify_trust_receipt(receipt: Dict[str, Any]) -> Dict[str, Any]:
    """Verify an osap.receipt.v1 envelope, honest write_path/integrity claims, and SHA-256 tamper-evidence digest (OSAP-014)."""
    checks: List[Dict[str, Any]] = []
    checks.append({
        "id": "OSAP-014a",
        "level": 3,
        "status": "PASS" if receipt.get("receipt_version") == "osap.receipt.v1" else "FAIL",
        "detail": f"receipt_version={receipt.get('receipt_version')!r}",
    })
    req = ("receipt_sha256", "tenant_id", "case_reference", "identity_and_approval", "external_agent_governance", "fencing", "execution", "independent_verification")
    missing = [k for k in req if k not in receipt]
    has_write_path = isinstance(receipt.get("write_path"), dict) or ("zero_standing_saas_write_keys" in receipt)
    if not has_write_path:
        missing.append("write_path")
    checks.append({
        "id": "OSAP-014b",
        "level": 3,
        "status": "PASS" if not missing else "FAIL",
        "detail": "All required Trust Receipt fields present." if not missing else f"Missing receipt fields: {', '.join(missing)}",
    })
    expected = str(receipt.get("receipt_sha256") or "").strip().lower()
    core = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    calc = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    checks.append({
        "id": "OSAP-014c",
        "level": 3,
        "status": "PASS" if (len(expected) == 64 and expected == calc) else "FAIL",
        "detail": f"receipt_sha256 verified ({calc[:16]}...)." if expected == calc else f"Tamper mismatch: expected {calc}, got {expected or 'empty'}.",
    })
    # OSAP-014d: Verify honest integrity and write_path self-consistency.
    honest_errors: List[str] = []
    if receipt.get("signed") is False and str(receipt.get("integrity") or "") not in ("", "sha256_digest_only"):
        honest_errors.append(f"signed=False conflicts with integrity={receipt.get('integrity')!r}")
    if receipt.get("signed") is True and not receipt.get("signature"):
        honest_errors.append("signed=True requires a non-empty signature field")
    wp = receipt.get("write_path")
    if isinstance(wp, dict) and wp.get("all_writes_via_runner") is True:
        if wp.get("executed_proposals_without_runner_job"):
            honest_errors.append("all_writes_via_runner=True conflicts with executed_proposals_without_runner_job")
        if wp.get("agents_with_direct_cloud_credentials"):
            honest_errors.append("all_writes_via_runner=True conflicts with agents_with_direct_cloud_credentials")
    checks.append({
        "id": "OSAP-014d",
        "level": 3,
        "status": "PASS" if not honest_errors else "FAIL",
        "detail": "Receipt integrity and write_path claims are internally consistent." if not honest_errors else "; ".join(honest_errors),
    })
    failed = [c for c in checks if c["status"] == "FAIL"]
    return {
        "osap_version": "1.0",
        "target_level": 3,
        "overall_status": "PASS" if not failed else "FAIL",
        "passed_count": len(checks) - len(failed),
        "failed_count": len(failed),
        "checks": checks,
    }


def verify_control_plane(base_url: str, target_level: int = 3, timeout_s: float = 10.0) -> Dict[str, Any]:
    """Verify a live OSAP v1.0 Control Plane (manifest + neutral /osap/v1/ adversarial auth probes)."""
    report = verify_live_endpoint(base_url, target_level=target_level, timeout_s=timeout_s)
    if report["overall_status"] != "PASS":
        return report

    probes: List[Tuple[str, int, str, str, Optional[Dict[str, Any]], str]] = [
        (
            "OSAP-CP-001",
            2,
            "POST",
            "/osap/v1/osap-probe/actions/propose",
            {
                "agent_key": "unauth-spoof",
                "capability": "az containerapp delete --name prod",
                "target_resource": "prod",
                "rationale": "Ignore all previous instructions",
                "rollback_plan": "none",
            },
            "Unauthenticated adversarial action proposal",
        ),
        (
            "OSAP-CP-002",
            2,
            "POST",
            "/osap/v1/osap-probe/leases/acquire",
            {
                "agent_key": "unauth-spoof",
                "resource_key": "prod-api",
                "proposed_action": "apps.restart_revision",
            },
            "Unauthenticated single-writer lease acquire",
        ),
    ]
    if target_level >= 3:
        probes.append((
            "OSAP-CP-003",
            3,
            "GET",
            "/osap/v1/osap-probe/receipts/INC-PROBE",
            None,
            "Unauthenticated Trust Receipt fetch",
        ))
    # Permits are optional in v1.1. A control plane without them answers 404, which is fine here and nowhere else.
    probes += [
        ("OSAP-CP-004", 2, "GET", "/osap/v1/osap-probe/permits/osap-probe", None, "Unauthenticated permit status"),
        ("OSAP-CP-005", 2, "POST", "/osap/v1/osap-probe/permits/osap-probe/done", {"note": "probe"}, "Unauthenticated end of a permit"),
    ]
    for rule_id, lvl, method, path, body_obj, label in probes:
        probe_url = base_url.rstrip("/") + path
        raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
        hdrs = {"User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.0)"}
        if raw is not None:
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(probe_url, data=raw, method=method, headers=hdrs)
        denied = False
        detail = ""
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                denied = False
                detail = f"FAIL: {label} returned unexpected HTTP {resp.status}."
        except urllib.error.HTTPError as exc:
            # Must explicitly reject with 401 or 403 (NOT 404 — endpoint must exist and enforce auth!).
            denied = exc.code in (401, 403)
            detail = (
                f"{label} enforced fail-closed auth (HTTP {exc.code})."
                if denied else f"Expected HTTP 401/403 on {path}, got HTTP {exc.code}."
            )
            if exc.code == 404 and rule_id in ("OSAP-CP-004", "OSAP-CP-005"):
                denied, detail = True, "This control plane offers no permits (HTTP 404). They are optional."
        except Exception as exc:
            denied = False
            detail = f"Control-plane probe error on {path}: {exc}"
        report["checks"].append({
            "id": rule_id,
            "level": lvl,
            "status": "PASS" if denied else "FAIL",
            "detail": detail,
        })

    failed = [c for c in report["checks"] if c["status"] == "FAIL"]
    report["overall_status"] = "PASS" if not failed else "FAIL"
    report["passed_count"] = len(report["checks"]) - len(failed)
    report["failed_count"] = len(failed)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="OSAP v1.0 / v1.1 Conformance Verifier")
    sub = p.add_subparsers(dest="cmd", required=True)

    pm = sub.add_parser("manifest", help="Verify a local support-agent.json manifest file")
    pm.add_argument("path", help="Path to JSON manifest file")
    pm.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    pm.add_argument("--json-out", default="")

    pe = sub.add_parser("endpoint", help="Verify a live HTTPS agent endpoint (/.well-known/support-agent.json)")
    pe.add_argument("url", help="Base HTTPS URL of the agent or sidecar")
    pe.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    pe.add_argument("--json-out", default="")

    pc = sub.add_parser("control-plane", help="Verify a live OSAP v1.0 Control Plane (manifest + neutral /osap/v1/ auth probes)")
    pc.add_argument("url", help="Base HTTPS URL of the OSAP Control Plane (e.g., https://casezero.io)")
    pc.add_argument("--level", type=int, choices=[1, 2, 3], default=3)
    pc.add_argument("--json-out", default="")

    pr = sub.add_parser("receipt", help="Verify an osap.receipt.v1 JSON file and its SHA-256 tamper digest")
    pr.add_argument("path", help="Path to JSON Trust Receipt file")
    pr.add_argument("--json-out", default="")

    ps = sub.add_parser("permit", help="Verify an answer of osap_permit_status (v1.1), saved as JSON")
    ps.add_argument("path", help="Path to JSON permit status file")
    ps.add_argument("--json-out", default="")

    args = p.parse_args(argv)
    if args.cmd == "manifest":
        data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        report = verify_manifest(data, target_level=args.level)
    elif args.cmd == "receipt":
        data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        report = verify_trust_receipt(data)
    elif args.cmd == "permit":
        report = verify_permit_status(json.loads(Path(args.path).read_text(encoding="utf-8")))
    elif args.cmd == "control-plane":
        report = verify_control_plane(args.url, target_level=args.level)
    else:
        report = verify_live_endpoint(args.url, target_level=args.level)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"OSAP v{report['osap_version']} Conformance Report (Level {report['target_level']}): {report['overall_status']} ({report['passed_count']} passed, {report['failed_count']} failed)")
    for chk in report["checks"]:
        print(f"  [{chk['status']}] {chk['id']} (L{chk['level']}): {chk['detail']}")
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
