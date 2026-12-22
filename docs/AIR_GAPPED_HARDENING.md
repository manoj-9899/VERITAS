# VERITAS — Air-Gapped Hardening, Validator mTLS & Split-Trust Deployment Guide

VERITAS defaults to an offline loopback topology (`127.0.0.1`) for local development and evaluation. For hardened air-gapped or multi-host deployments, enable mutual TLS (mTLS) across the validator cluster and isolate Registry Authority keys from the backend database.

---

## 1. Validator Cluster Mutual TLS (mTLS)

When running validators across separate hosts or isolated local privileges, enable strict TLS >= 1.2 with mutual certificate verification so only the authorized backend coordinator can invoke validator RPC endpoints (`/proposals/vote`, `/blocks/commit`, `/chain/*`), and the backend refuses unauthenticated or downgraded `http://` peers.

### Initialize Cluster with Offline mTLS PKI

```bash
.venv/bin/python -m ledger.bootstrap \
  --validators-dir /opt/veritas/validators \
  --registry-authority-dir /opt/veritas/offline_authority \
  --enable-mtls
```

This generates an offline private ECDSA P-256 CA (`ca_cert.pem` / `ca_key.pem` `0600`), individual validator certs (`validators/<id>/validator_cert.pem` / `0600`), coordinator client certs (`coordinator_cert.pem` / `0600`), and `https://` endpoints in `genesis_config.json`.

### Start Validator Nodes with mTLS Enforced

```bash
.venv/bin/python -m ledger.node_server \
  --validator-id validator-1 \
  --validators-dir /opt/veritas/validators \
  --mtls-enabled
```

(Or set `VERITAS_VALIDATOR_MTLS_ENABLED=true`, `VERITAS_VALIDATOR_MTLS_CA_CERT`, `VERITAS_VALIDATOR_MTLS_CERT`, and `VERITAS_VALIDATOR_MTLS_KEY`.)

### Backend Coordinator Environment Variables

```bash
export VERITAS_MODE=offline
export VERITAS_DEPLOYMENT_PROFILE=airgapped_hardened
export VERITAS_VALIDATOR_MTLS_ENABLED=true
export VERITAS_VALIDATOR_MTLS_CA_CERT=/opt/veritas/validators/tls/ca_cert.pem
export VERITAS_VALIDATOR_MTLS_CLIENT_CERT=/opt/veritas/validators/tls/coordinator_cert.pem
export VERITAS_VALIDATOR_MTLS_CLIENT_KEY=/opt/veritas/validators/tls/coordinator_key.pem
```

If peer certificate verification fails, mTLS artifacts are missing, or a plain `http://` endpoint is returned under enforced mTLS, VERITAS fails explicitly with `LEDGER_VERIFICATION_FAILED` rather than silently downgrading transport security.

---

## 2. Registry Authority Key Isolation & Signing Hooks

By default (`local_demo`), Registry Authority keys live under `storage/registry_authority/` (`0700`/`0600`). In hardened split-trust deployments:

1. **External Read-Only / Offline Mount:**
   Point `VERITAS_REGISTRY_AUTHORITY_DIR` outside `storage/` (e.g., an encrypted removable volume mounted only during ledger anchoring):
   ```bash
   export VERITAS_REGISTRY_AUTHORITY_DIR=/mnt/veritas_authority
   ```
2. **External Signing Hook (`VERITAS_REGISTRY_AUTHORITY_SIGNING_HOOK`):**
   Keep the ML-DSA-65 Registry Authority private key off the backend API host completely by configuring either:
   - An offline executable signer script/binary path receiving unsigned `TrustedRegistrySnapshot` JSON on `stdin` and emitting signed `SignedRegistrySnapshot` JSON on `stdout`, or
   - A Python `module.path:callable` hook.

   Every hook output is strictly verified against `GenesisConfig.registry_authority` via `verify_signed_registry_snapshot` before block proposal.

---

## 3. Clock, Trust Posture & Report Integrity Boundaries

Every forensic attribution report (`ForensicAttributionReport`) records an explicit `trust_posture` block alongside `timestamp_source` and `limitations`:

- **`deployment_profile`**: `"local_demo"` vs `"airgapped_hardened"`.
- **`registry_key_isolation`**: `"co_located_local_storage"`, `"isolated_offline_path"`, or `"external_signing_hook"`.
- **`validator_transport`**: `"loopback_http"` vs `"mtls_enforced"`.
- **`clock_trust_note`**: Clarifies that timestamps reflect local backend/validator UTC system clocks (`investigator_backend_utc_clock_untrusted`) with no external TSA (`external_tsa_present: false`). Configurable via `VERITAS_CLOCK_TRUST_NOTE`.
- **`report_signing`**: Attribution reports are SHA-256 hashed locally by the backend investigation service (`report_hash`), not validator-signed or TSA-notarized.

---

## 4. Verification & Related Docs

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/pytest tests/test_mtls_and_airgap_hardening.py -v
```

See [README.md](../README.md) and [docs/walkthrough_commands.md](walkthrough_commands.md) for general setup and end-to-end walkthroughs.
