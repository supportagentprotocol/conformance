# Support Agent Protocol — Conformance Verifier (`osap-verify`)

Automated **PASS/FAIL** conformance CLI and reusable GitHub Action for **OSAP v1.0** (Levels 1, 2, and 3) with zero external runtime dependencies.

## Quickstart

```bash
# Verify a local manifest file for Level 2 (Production Propose-Only)
python osap_verify.py manifest sample-manifest.json --level 2

# Verify a live HTTPS agent or sidecar (/.well-known/support-agent.json)
python osap_verify.py endpoint https://agent.example.com --level 2 --json-out report.json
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

* `OSAP-001..008` (Level 1): Spec version, required fields, approved provider, per-agent OIDC/HMAC auth, HTTPS & SSRF/metadata protection, data residency, typed capabilities (zero raw shell), and canonical SHA-256 `manifest_fingerprint` drift check.
* `OSAP-009..011` (Level 2): `zero_direct_write` posture, `<1s` kill-switch compliance (`403 CONTAINED`), explicit least-privilege `allowed_resources` scope.
* `OSAP-012..013` (Level 3): Mid-incident Continuity Capsule BCDR support and Level 3 attestation.
