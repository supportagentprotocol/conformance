# Support Agent Protocol — Conformance Verifier (`osap-verify`)

Automated **PASS/FAIL** conformance CLI and reusable GitHub Action for **OSAP v1.0 and v1.1** (Levels 1, 2, and 3) with zero external runtime dependencies.

## Quickstart

```bash
# Verify a local manifest file for Level 2 (Production Propose-Only)
python osap_verify.py manifest sample-manifest.json --level 2

# Verify a live HTTPS agent or sidecar (/.well-known/support-agent.json)
python osap_verify.py endpoint https://agent.example.com --level 2 --json-out report.json

# Verify a live OSAP v1.0 Control Plane (manifest + neutral /osap/v1/ fail-closed auth probes)
python osap_verify.py control-plane https://casezero.io --level 3

# Verify an osap.receipt.v1 Trust Receipt and its SHA-256 tamper-evidence digest
python osap_verify.py receipt path/to/trust-receipt.json

# Verify an answer of osap_permit_status (v1.1)
python osap_verify.py permit path/to/permit-status.json
```

## Use as a GitHub Action in Your Agent Repository

```yaml
- name: Verify OSAP Level 2 Compliance
  uses: supportagentprotocol/conformance@main
  with:
    manifest: path/to/support-agent.json
    level: "2"
```

## Checks Enforced

* `OSAP-001..008` (Level 1): Spec version, required fields, approved provider (including `webhook_rest`), per-agent OIDC/HMAC/token auth (`per_agent_token`), HTTPS & SSRF/metadata protection, data residency, typed capabilities (zero raw shell), and canonical SHA-256 `manifest_fingerprint` drift check.
* `OSAP-009..011` (Level 2): `zero_direct_write` posture, `<1s` kill-switch compliance (`403 CONTAINED`), explicit least-privilege `allowed_resources` scope.
* `OSAP-012..013` (Level 3): Mid-incident Continuity Capsule BCDR support and Level 3 attestation.
* `OSAP-014a..014d` (`receipt` command): `osap.receipt.v1` schema completeness, SHA-256 tamper-evidence verification, and internal honesty checks across `signed`/`integrity` and `write_path`.
* `OSAP-015` (`permit` command, v1.1): the answer about a permit is complete, does not contradict itself and carries no credentials.
* `OSAP-CP-001..003` (`control-plane` command): Live adversarial unauthenticated probes verifying fail-closed `401`/`403` enforcement across `/actions/propose`, `/leases/acquire`, and `/receipts/{ref}`.
* `OSAP-CP-004..005` (`control-plane` command, v1.1): strangers are refused on both permit addresses. Permits are optional, so `404` passes here.
