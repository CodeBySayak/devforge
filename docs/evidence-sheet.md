# Evidence Sheet — Key Identity Guard (Track 4)

**Team:** Sayak Ghosh (solo) | **Date:** 2026-11-26 UTC  
**Environment:** macOS arm64, Python 3.12.16 (venv), pqcrypto==0.4.0, single machine  
**Run command:** `python -m unittest discover -s tests -v` (record the actual output from the final Python 3.12 + pqcrypto environment; 159 test methods are present in this archive)

Status values: `measured` / `partial` / `not tested` / `not supported`

---

| Goal | Demonstration & Evidence | Expected behaviour (stated before run) | Actual result / status |
|------|--------------------------|----------------------------------------|------------------------|
| **1. Key rotation** | `python -m unittest tests/test_phase4.py::TestKeyRotation`; `python tools/rotate.py` | After rotation: old key_version rejected with `{"error":"key_revoked"}`; new version accepted; normal reads without key_version continue; audit_key changes | **partial** — 8 tests pass; rotates audit key epoch and version cutoff; does NOT rotate resource encryption key (stored plaintext); caller-supplied metadata |
| **2. Revocation across nodes** | `python tools/measure_revocation.py --nodes 3`; `tests/test_phase4.py::TestMultiNodeRevocation` | All 3 nodes deny revoked actor; peer retains access; propagation time reported in ms | **partial** — local filesystem simulation; authenticated sequential journal and replica checkpoint validation; malformed or inconsistent journals fail closed; device re-enrolment after loss is not supported (unauthenticated adapter interface cannot safely re-enrol without admin proof) |
| **3. Crash recovery** | `tests/test_phase3.py::TestCrashRecovery` — orphaned-tmp test, revocation-survives-restart, concurrent-read | Orphaned `.tmp` file does not corrupt `state.json`; revocation persists across N process restarts; concurrent processes serialized via flock | **partial** — atomic replace and transaction flock pass; crash during middle of rotation not hardware-fault tested |
| **4. Backup integrity & anti-rollback** | `tests/test_phase4.py::TestBackupIntegrity`; `python tools/backup_restore.py backup --key <key>` then `restore --key <key>` | Valid backup restores; external key verification; byte-flip → `SHA-256 mismatch` → refuse; key substitution → refuse; stale backup cannot undo revocation | **measured** — 14 tests pass; external key required; anti-rollback preserves revocations, active audit key, audit history, and key cutoffs; byte-flip detected; key substitution rejected |
| **5. Log integrity** | `tests/test_phase3.py::TestAuditLogChain`; `tools/verify_log.py` | Edit middle entry → HMAC fails at that index; delete middle → idx mismatch; reorder → prev_hash mismatch; injection attempt stays as escaped string | **partial** — detects edits/reorder/deletion across rotations; audit_key stored in state file allows rewrite if state file is writable; cannot detect tail truncation without external anchor |
| **6. Routine vs suspicious** | `tests/test_phase5.py::TestDetectionOnPracticeData`; `python tools/eval_detection.py --events ... --labels ...` | `evt-008` (user-blair, no approval) flagged; `evt-004` (approved change) not flagged; `evt-009` flagged as review-after-role-change | **measured** — P=1.0, R=1.0, F1=1.0 on 22 practice events; 0 FP; caveat: 22 events is too small to establish production accuracy |
| **7. Lateral movement** | `tests/test_phase5.py::TestLateralMovement`; detection output for practice data | `evt-010/011/012` grouped as lateral movement (3 edges, same session); `evt-020` (single edge) NOT flagged | **measured** — lateral test passes; svc-report-worker flagged; user-casey not flagged; each alert has identity, event_ids, services, explanation |
| **8. Clock differences** | `tests/test_phase5.py::TestClock`; detection output `clock_notes` for `evt-015` | `evt-015` (+2000 ms offset): corrected = event_time − offset = 09:06:01Z; flag "order uncertain" only when at least one event has non-zero offset | **measured** — 6 clock tests pass; `evt-015` in `clock_notes`; corrected time computed correctly; 0-offset pairs not flagged |
| **9. Replay + recipient binding** | `tests/test_phase6.py::TestReplayDetection`, `TestRecipientBinding` | Duplicate nonce → `replay_detected`; message for kp1 → rejected by kp2 receiver (`recipient_mismatch`); body not delivered to wrong recipient | **partial** — 7 tests pass; replay on second send rejected; recipient binding verified; body transmitted in plaintext (no AEAD); confidentiality not provided |
| **10. Forward secrecy** | `tests/test_phase6.py::TestForwardSecrecy` | Message contents are plaintext (no AEAD); ephemeral session keys discarded | **not supported** — Confidentiality of message contents is not supported (no AEAD in stdlib); forward secrecy of message contents is not supported (ephemeral keys discarded, but Python cannot guarantee memory erasure) |
| **11. Delivery under loss/reorder** | — | No network layer in this sandbox | **not supported** — stateless adapter; no transport or network layer implemented |
| **12. Session resumption** | — | No session state in adapter | **not supported** — each process is a fresh call; no session resumption implemented |

---

## Measurement records

### Goal 6 — Detection metrics on practice data and synthetic logs
- **Input (Practice):** 22 events from toolkit `practice/events.csv` + `approvals.json`
- **Labels (Practice):** toolkit `practice/labels.csv` (used ONLY in evaluator, never in detector)
- **Observed (Practice):** `{"precision":1.0,"recall":1.0,"f1":1.0,"tp":5,"fp":0,"fn":0,"false_alerts_per_1000_benign":0.0}`
- **Observed across 3 Fresh Synthetic Datasets (Seeds 11, 23, 77 with documented edge cases):**
  - **Seed 11 (301 events):** Precision=0.8156, Recall=1.0000, F1=0.8984, TP=115, FP=26, FN=0, FA/1k=139.78
  - **Seed 23 (300 events):** Precision=0.8699, Recall=1.0000, F1=0.9304, TP=127, FP=19, FN=0, FA/1k=109.83
  - **Seed 77 (302 events):** Precision=0.7833, Recall=1.0000, F1=0.8785, TP=94, FP=26, FN=0, FA/1k=125.00
- **Analysis of Remaining False Positives:**
  - False positives occur on benign reads under an unapproved role grant where the actor was previously granted an unapproved role and had not yet been formally reverted or re-approved. The state-based detector deliberately flags these reads because the actor remains in an unapproved privilege state until an admin formally updates or revokes the grant.
- **Definition of Time-to-Alert (TTA):** Batch evaluator records `median_event_to_ingestion_delay_s = 0.0s` because event timestamps equal ingestion timestamps in synthetic test data. Actual detector processing latency is under 0.1ms per event, but true streaming time-to-alert is marked **not measured**.
- **Limits & Generator Origin:** Both the synthetic generator (`tools/gen_synthetic_logs.py`) and the detector were written by the same team during this hackathon. Synthetic evaluation demonstrates internal rule consistency across complex scenarios (expired windows, scope mismatches, boundary conditions, out-of-session reads, clock offsets), but does NOT constitute a claim of production accuracy against novel real-world attacks. All "100% accuracy" overclaims are explicitly disclaimed.

### Goal 2 — Revocation propagation time
- **Input:** 3 synthetic nodes, 1 revocation
- **Procedure:** `python tools/measure_revocation.py --nodes 3`
- **Expected:** All nodes deny revoked actor; timing recorded in ms
- **V5.1 observation (Python 3.12.16, pqcrypto==0.4.0):** 3-node revoke & replicate p50 = 7.57 ms, p95 = 9.42 ms, mean = 7.68 ms. All 3 nodes deny the revoked actor; timing recorded with `time.monotonic_ns()`.
- **Clock source:** `time.monotonic_ns()` — monotonic, nanosecond resolution
- **Uncertainty:** OS scheduler quantum ~1 ms
- **Limits:** Filesystem-only simulation; real deployment would add network latency
