# Threat Model — Key Identity Guard (Track 4)

**Version:** 1.0 | **Date:** 2026-11-26

---

## Assets

| Asset | Security property |
|-------|------------------|
| Stored resource bodies (`state["contents"]`) | Integrity (HMAC audit log); confidentiality at rest **NOT provided** (no vetted AEAD in stdlib — documented limitation) |
| Audit log | Integrity (SHA-256 hash chain + HMAC-SHA-256 per entry) |
| `key_material` | Secrecy — never stored in plaintext; immediately derived and discarded |
| `audit_key` (derived from key_material) | Secrecy — stored as hex in state file; losing it means audit HMAC forgery becomes possible |
| `replication_key` | Secrecy — randomly generated at setup and stored in state; a full state-file compromise permits local journal forgery |
| Access control state (owners, disabled list) | Integrity — atomic writes + fsync + os.replace prevent corruption |
| Backup files | Integrity — SHA-256 + HMAC verified before any restore |
| Messaging session keys | Secrecy — ephemeral, discarded after use |

---

## Adversaries

| Adversary | Assumed access |
|-----------|---------------|
| Unauthorised caller | Can send arbitrary JSON requests to the adapter |
| Compromised account | Has valid actor name but should be revoked |
| Compromised/lost device | Account/device actor can be revoked; secure in-band re-enrolment is not supported because the adapter has no authenticated admin or owner-proof operation |
| State file reader | Can read the state directory (e.g. backup exfiltration) |
| Log tamperer | Can modify the state.json file on disk |
| Compromised node | One of N replica nodes is modified |

---

## Trust boundaries

1. **Identity check** — the trust boundary is enforced in `policy.evaluate_read()`. Every request is evaluated fresh from persisted state. No request is trusted without passing the identity+ownership check.
2. **State directory** — the OS filesystem boundary (`chmod 0700/0600`) prevents other users from reading state files directly.
3. **Adapter boundary** — `track4_service.py` is the only entry point. Everything arrives as JSON on stdin; nothing else is trusted.
4. **Backup boundary** — backup files are verified with SHA-256 + HMAC before state is loaded. An unverified backup is refused. The backup payload is authenticated, not encrypted.
5. **Replication boundary** — journal records are checked from epoch 1 using a stable HMAC key. The replica verifies sequence and checkpoint consistency; a malformed or invalid journal makes the replica fail closed. The key is in the protected state file, so a complete state-file compromise defeats this local journal protection.

---

## Assumptions

- Clocks: `time.gmtime()` for log timestamps; `time.monotonic_ns()` for propagation timing. We do not assume wall-clock accuracy.
- Key storage: `key_material` is supplied by the caller at setup and never persisted. The derived `audit_key` and randomly generated `replication_key` are stored in the state file. A full state-file compromise exposes both keys and permits audit-log and local replication-journal forgery.
- Admin behaviour: the `revoke` op is called by a trusted operator. We do not authenticate the operator calling `revoke` (the adapter interface does not include operator authentication).
- The judging container is the only process writing to the state directory; `fcntl.flock` serialises concurrent requests within a single container.

---

## Defenses

| Threat | Defense | Evidence |
|--------|---------|---------|
| Unauthorised read | Default-deny policy; identity check + owner check | `tests/test_phase1.py::TestRead` |
| Access after revocation | `disabled` list checked first on every primary request; replica nodes validate a complete authenticated journal and fail closed on invalid state | `tests/test_phase1.py::TestRevoke`; `tests/test_replication_hardening.py` |
| Log tampering | SHA-256 hash chain; HMAC-SHA-256 per entry; `verify_log()` reports first broken index | `tests/test_phase3.py::TestAuditLogChain` |
| Log injection via actor name | JSON escaping of all user-supplied strings; injection tests confirm ≤1 entry per read | `tests/test_phase3.py::TestLogInjection` |
| Corrupt state from crash | Atomic write (write-tmp→fsync→os.replace); lock prevents concurrent writes | `tests/test_phase3.py::TestCrashRecovery` |
| key_material leakage | Immediately derived to `audit_key`; raw value never stored, logged or printed | `tests/test_phase1.py::TestSetup::test_key_material_not_in_state_file` |
| Backup tampering | SHA-256 + HMAC verified before any restore; byte-flip detected | `tests/test_phase4.py::TestBackupIntegrity` |
| Oversized/malformed input | Strict size + type + null-byte validation before any state access | `tests/test_phase1.py::TestInputValidation` |
| Body disclosure on deny | "unknown asset" and "wrong owner" return identical `{"decision":"deny"}` | `tests/test_phase1.py::test_unknown_asset_denied_same_as_wrong_owner` |
| ML-KEM ciphertext forgery | Only the holder of matching private key can decapsulate to match HMAC proof | `tests/test_protected_read.py::test_wrong_private_key_produces_wrong_proof` |
| Message replay | Per-message nonce tracked in `seen_nonces`; duplicate rejected | `tests/test_phase6.py::TestReplayDetection` |
| Wrong-recipient delivery | Recipient public key included in HMAC auth tag; mismatch rejected | `tests/test_phase6.py::TestRecipientBinding` |
| Malformed/burst abuse | Lightweight detect-and-respond layer records anomalies (denial bursts, unknown ops, bad keys) in hash-chained audit log; inspected via `tools/show_alerts.py` (detection only, not prevention) | `tests/test_phase3.py::TestAuditLogChain::test_security_events_logged_and_hash_chained` |

---

## Exclusions and remaining risks

1. **No body encryption at rest or in transit** — Python stdlib has no vetted symmetric AEAD (`cryptography` package is not available in the judging runtime). Resource bodies and message contents are stored and transmitted in plaintext, protected only by OS file permissions (0o600) and integrity HMACs. Confidentiality of message contents is not supported. An attacker with read access to the state directory or network transport can read all bodies. **Mitigation in production:** OS-level disk encryption or a TLS transport layer.

2. **Tail truncation undetected** — Silent removal (truncation) of the last N audit log entries cannot be detected without an external anchor (e.g. an external notary or witness ledger). The hash chain detects middle-entry deletions, insertions, and edits.

3. **Log rewriting by holder of audit key** — The active derived `audit_key` (and historical keys in `key_rotations`) are stored inside `state.json`. If an attacker gains read and write access to the state file, they can extract the `audit_key`, recompute the SHA-256 chain and HMAC tags, and rewrite the audit log. Protection of the audit log against local tampering relies strictly on OS filesystem permissions (`0o700` directory, `0o600` file) and external verification/witness anchors.

4. **Actor & Operator Authentication** — Actor identifiers (`actor`) are caller-supplied metadata from the adapter boundary; the adapter does not authenticate users (e.g. via signatures or PKI). Similarly, `revoke` does not authenticate the calling operator.

5. **Key Rotation Scope** — Key rotation currently rotates the audit HMAC key epoch, records rotation transitions, and increments a key version counter with strict cutoff enforcement. It does NOT rotate an encryption key protecting resource bodies at rest, as resource bodies are stored in plaintext.

6. **Backup Trust Boundary & Anti-Rollback** — Backups require an external verification key passed via `--key` or `BACKUP_VERIFICATION_KEY`. The verification key is never stored in the backup. Anti-rollback logic prevents an older backup from undoing newer identity revocations or lowering key cutoffs when restoring over an active state.

7. **Multi-Node & Transport Limits** — Multi-node revocation is a filesystem-based synchronization simulation (`tools/measure_revocation.py`, `track4/nodes.py`), not a distributed consensus service. Records are authenticated and sequentially validated, but the replication key is stored in `state.json`; full state-directory compromise defeats this protection. There is no network transport layer, packet-loss recovery, or session resumption.

6. **CPython memory erasure** — `shared_secret` and `session_key` are overwritten with zero bytes, but Python does not guarantee immediate memory clearing.

7. **Multi-node simulation** — The 3-node replication model uses filesystem subdirectories in the same container. A real deployment requires a network bus; propagation delay would be higher.

8. **F1=1.0 on small dataset** — Detection accuracy is demonstrated on 22 labelled events. This cannot establish production accuracy or false-positive rates at scale.
