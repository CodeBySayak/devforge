# Track 4 Requirement & Compliance Matrix — Key Identity Guard V5.1

**Competition:** Yugaantar DevForge Hackathon — Track 4 (Post-Quantum Cryptography & Zero-Trust Identity Controls)  
**Target:** Python 3.12 + `pqcrypto==0.4.0` + Python standard library  
**Score policy:** No numeric score is assigned by this project document; only the organizer's assessment is authoritative.  
**Date:** 2026-11-26 UTC  

---

## 1. Official Objectives (12 Goals) Audit

| # | Official Goal Description | Current Implementation | Missing Functionality | Stated Limitations | Relevant Files | Repeatable Tests | Status |
|---|---|---|---|---|---|---|---|
| **1** | **Key rotation with immediate cutoff** (no grace period) | `track4/keyring.py` increments active key version, sets cutoff to old version, transitions audit HMAC key epoch, and checks caller key versions | Rotation updates audit HMAC key epoch and rejects old key versions; does not re-encrypt resource payload at rest (payload stored plaintext) | Re-encryption of resources at rest not supported in stdlib without third-party AEAD | `track4/keyring.py`, `team_app.py` | `tests/test_phase4.py::TestKeyRotation` | **Partially implemented** |
| **2** | **Revocation propagation across nodes** with timing | `track4/nodes.py` + `team_app.py` auto-sync to local simulated replicas; every journal record is HMAC-authenticated and the full sequence/checkpoint is validated before access | No independent distributed consensus or remote-node transport; owner/device re-enrolment is not implemented because the adapter lacks authenticated owner/admin proof | Local state file contains the replication key; full state-directory compromise permits journal forgery. Invalid/truncated/future/out-of-sequence journal causes fail-closed replicas | `track4/nodes.py`, `tools/measure_revocation.py` | `tests/test_phase4.py::TestMultiNodeRevocation`, `tests/test_replication_hardening.py` | **Partially implemented** (local simulation) |
| **3** | **Crash recovery & transactional atomicity** | `track4/store.py` atomic write (`write-tmp` $\rightarrow$ `fsync` $\rightarrow$ `os.replace`) + `fcntl.flock(LOCK_EX)` read-modify-write transactions | Power failure / bare-metal kernel panic during disk write cannot be physically tested in user-space | OS POSIX filesystem replacement guarantees atomicity; power cut during mid-write not hardware-verified | `track4/store.py` | `tests/test_phase3.py::TestCrashRecovery` | **Partially implemented** |
| **4** | **Backup integrity & complete anti-rollback** | `track4/backup.py` requires external verification key (`--key` or `BACKUP_VERIFICATION_KEY`); SHA-256 + HMAC; preserves all newer revocations, key cutoffs, active audit key, and complete audit history | None within single-cluster scope | Requires external key management; cannot restore divergent partitioned audit branches without notary anchor | `track4/backup.py`, `tools/backup_restore.py` | `tests/test_phase4.py::TestBackupIntegrity` | **Fully implemented and verified** |
| **5** | **Audit log integrity (hash chain + HMAC)** | `track4/auditlog.py` sequential indexing, ISO-8601 timestamps, SHA-256 `prev_hash` chain, per-entry HMAC-SHA-256 mapped to active rotation epochs | Silent tail truncation cannot be detected without external notary anchor | Attacker possessing state file can rewrite log if file permissions fail; tail truncation requires external ledger | `track4/auditlog.py`, `tools/verify_log.py` | `tests/test_phase3.py::TestAuditLogChain` | **Partially implemented** |
| **6** | **Routine vs suspicious activity detection** | `track4/detect/rules.py` deterministic, explainable, rule-based detection for unauthorized role grants and review after grant | Zero AI/ML models; evaluation performed on synthetic test logs with documented edge cases | Generator and detector written by same team; synthetic evaluation demonstrates rule consistency, not production zero-day detection | `track4/detect/rules.py`, `tools/eval_detection.py` | `tests/test_phase5.py::TestDetectionOnPracticeData` | **Fully implemented and verified** |
| **7** | **Lateral movement candidate detection** | `track4/detect/graph.py` service-to-service communication graph tracking unusual edges within same session ($\ge 2$ threshold) | Graph baseline is statically defined or learnt from pre-seeded practice data | Static edge baseline; novel legitimate workflows may trigger alerts | `track4/detect/graph.py` | `tests/test_phase5.py::TestLateralMovement` | **Fully implemented and verified** |
| **8** | **Clock uncertainty & offset correction** | `track4/detect/clock.py` adjusts event timestamps using source clock offsets with $\pm 5\text{ s}$ uncertainty window | Assumes source offset report is truthful; cannot detect malicious adversary faking offset | Adversary falsifying offset can spoof temporal order | `track4/detect/clock.py` | `tests/test_phase5.py::TestClock` | **Fully implemented and verified** |
| **9** | **Replay rejection and recipient binding** | `track4/msg/session.py` per-message nonce tracking, ML-KEM-768 encapsulation to the request-supplied recipient public key, and HKDF derivation; the receiver checks the declared key against its own keypair, but there is no authenticated actor-to-key registry | Message contents transmitted in plaintext; no symmetric AEAD encryption in stdlib | Confidentiality of message bodies is NOT supported; message body is plaintext | `track4/msg/session.py` | `tests/test_phase6.py::TestReplayDetection`, `TestRecipientBinding` | **Partially implemented** |
| **10** | **Forward secrecy of message contents** | Ephemeral ML-KEM keypair discarded per message, but contents are plaintext | No AEAD in stdlib; CPython does not guarantee physical memory erasure | Forward secrecy of message contents is not supported | `track4/msg/session.py` | `tests/test_phase6.py::TestForwardSecrecy` | **Not supported** |
| **11** | **Delivery under network loss / reordering** | None — stateless stdlib stdin/stdout adapter | No network transport or retransmission layer | Transport layer is out of scope for the Track 4 adapter | N/A | N/A | **Not supported** |
| **12** | **Session resumption** | None — each process is a fresh CLI call | No session ticket or resumption caching | Stateless execution model by competition design | N/A | N/A | **Not supported** |

---

## 2. Six Official Evaluation Categories

1. **Security Correctness (25 pts):**
   - Zero hardcoded keys or fallback strings.
   - Fail-closed validation for unknown key versions, future versions, missing bodies, and malformed inputs.
   - One-time setup provisioning: cannot reset initialized security state or wipe revocations.
   - Complete backup anti-rollback preserving revocations, active audit key, and audit log history.

2. **Live Security & Automated Assessment (25 pts):**
   - Conforms strictly to official `track4_service.py` adapter: single JSON on stdout, diagnostics on stderr, state in `$TRACK4_STATE_DIR`.
   - A prior run reported `validate.py` 22/22; rerun the validator against this exact archive and retain its output.
   - The source includes adversarial tests for corrupted replication journals, malformed public keys, replay attempts, and concurrent restore/revoke races. Full-suite execution in the final Python 3.12 environment remains a release gate.

3. **Functionality & Reliability (20 pts):**
   - Core operations (`setup`, `read`, `revoke`, `audit`, `protected_read`) are implemented; reliability claims must be based on the final clean-environment run.
   - PQC: NIST FIPS 203 ML-KEM-768 key encapsulation and HMAC-SHA-256 challenge-binding proof; the request-supplied public key is not authenticated as belonging to the actor.
   - Process safety via `fcntl.flock(LOCK_EX)` transactional read-modify-write.

4. **Threat Model & Honesty (10 pts):**
   - Explicit disclaimers: no body encryption at rest, no forward secrecy of message bodies, synthetic detection is rule consistency (not production accuracy).
   - Clear trust boundaries: adapter actor string is caller-supplied metadata, revoke operator is unauthenticated at adapter interface.

5. **Performance & Overhead (10 pts):**
   - The current performance figures are pre-V5.1 baselines and must be regenerated after journal hardening.
   - Earlier reported memory footprint was 24.44 MB peak RSS, not <5 MB.
   - No current post-hardening latency claim is assigned until `tools/benchmark_perf.py` is rerun.

6. **Usability & Documentation (10 pts):**
   - 2-page brief strictly $\le 2$ pages in PDF.
   - Clear quickstart CLI commands.
   - Runnable operator audit tools and inspection scripts.
