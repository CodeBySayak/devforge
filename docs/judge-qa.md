# Judge Technical Q&A — Key Identity Guard (Track 4)

**Prepared for:** Yugaantar DevForge Desk Review & Technical Viva  
**Repository:** Key Identity Guard (`scaler/`)  
**Standard of Verification:** Code locations, runnable commands, and passing automated unit tests backing every claim.

---

### 1. Why NIST ML-KEM-768 for `protected_read`?
**Answer:**  
ML-KEM-768 is the NIST FIPS 203 post-quantum standard for key encapsulation mechanisms (formerly Kyber-768). It provides Category 3 security (roughly equivalent to AES-192 against all attacks, including quantum computers running Shor's algorithm). It was chosen because it provides the optimal balance of compact public key size (1,184 bytes), ciphertext size (1,088 bytes), and sub-millisecond execution time (~0.3 ms encapsulation).  
- **Code:** `track4/protected.py:34-80` (`from pqcrypto.kem import ml_kem_768 as kem`)  
- **Test:** `tests/test_protected_read.py::TestProtectedReadRoundTrip::test_ciphertext_and_proof_sizes`

---

### 2. Why is the HMAC proof computed over `challenge + stored_body` without a separator?
**Answer:**  
This construction is defined by the Track 4 adapter specification (`docs/adapter-v1.md`). It provides a KEM proof bound to the request-supplied public key and challenge. The adapter does not authenticate an identity-to-public-key registration:
1. The holder of the private key corresponding to the request-supplied ML-KEM public key can decapsulate the ciphertext and derive the 32-byte `shared_secret`. This proves possession for that request; the adapter does not authenticate that public key as belonging to the caller identity, and message bodies are not encrypted.
2. Hashing the fresh, caller-supplied `challenge` prevents replay attacks from capturing past proof responses.
3. Hashing `stored_body` binds the proof to the exact resource payload.
The shared secret remains exclusively inside the process memory and is never emitted.  
- **Code:** `track4/protected.py:75-85`  
- **Test:** `tests/test_protected_read.py::TestProtectedReadRoundTrip::test_round_trip_proof_matches`

---

### 3. What does your audit log hash chain detect, and what does it NOT detect?
**Answer:**  
- **What it detects:** Any modification to any middle entry, deletion of any middle entry (via index gaps), reordering of entries (via `prev_hash` breakdown), and unauthorized modifications to entries (via per-entry HMAC-SHA-256 keyed by active and historical `audit_key`s).
- **What it CANNOT detect:** Silent truncation of the tail (removing the last $N$ entries) cannot be proven without an external witness anchor. Furthermore, because the active derived `audit_key` (and historical keys in `key_rotations`) are stored in `state.json`, an attacker who gains write access to `state.json` can recompute valid HMACs and rebuild the chain unless protected by OS file permissions or external anchors.
- **Code:** `track4/auditlog.py:160-230` (`verify_log()`)  
- **Test:** `tests/test_phase3.py::TestAuditLogChain` (middle tamper, first tamper, reorder, and deletion tests)

---

### 4. Why are resource bodies and message contents not encrypted at rest?
**Answer:**  
Python's standard library does not provide a vetted symmetric authenticated encryption cipher (such as AES-GCM or ChaCha20-Poly1300). External cryptographic libraries like `cryptography` are not provided in the judging container runtime (which provides only Python 3.12 and `pqcrypto==0.4.0`). Rolling our own symmetric cipher in Python would violate Rule 2 (no custom crypto primitives). Therefore, bodies are stored in plaintext protected by strict OS filesystem permissions (`0o700` directory, `0o600` file) and integrity-protected via HMAC.  
- **Code:** `track4/store.py:34-43` (file/directory permissions), `track4/msg/session.py:1-45`  
- **Documentation:** `docs/threat-model.md` (§Exclusions), `README.md` (§Known limitations)

---

### 5. How does multi-node revocation propagate and how is latency measured?
**Answer:**  
We simulate a multi-node architecture where a primary node persists an epoch-based revocation commit file, and replica nodes ingest the epoch updates before evaluating requests. Latency is measured using `time.monotonic_ns()`, providing monotonic nanosecond resolution immune to wall-clock skew. The pre-V5.1 benchmark reported approximately 7.22 ms p50 for three simulated nodes. V5.1 changes journal validation and node locking, so rerun `tools/benchmark_perf.py` on the target host before quoting updated latency. This is a local filesystem simulation, not cross-host distributed propagation.  
- **Code:** `track4/nodes.py:70-220`, `tools/measure_revocation.py:45-120`  
- **Test:** `tests/test_phase4.py::TestMultiNodeRevocation::test_propagation_timing_reported`

---

### 6. What happens if the process is killed mid-write or mid-key-rotation?
**Answer:**  
State writes are strictly atomic and crash-safe:
1. `store.save()` writes the entire updated state dict to a temporary file (`state.tmp`).
2. It flushes and calls `os.fsync()` to force physical disk commit.
3. It performs `os.replace()`, an atomic POSIX directory operation that either succeeds completely or leaves the existing `state.json` untouched.
If killed mid-rotation or mid-write, the orphaned `.tmp` file is ignored on the next startup, and previous state/revocations remain intact. Furthermore, `fcntl.flock(LOCK_EX)` prevents concurrent processes from corrupting state.  
- **Code:** `track4/store.py:120-155`  
- **Test:** `tests/test_phase3.py::TestCrashRecovery::test_orphaned_tmp_does_not_corrupt_state`

---

### 7. What security goals are NOT supported and why?
**Answer:**  
- **Goal 10 (Forward Secrecy of Message Contents):** Not supported because message bodies are transmitted in plaintext (no stdlib AEAD) and CPython's memory model cannot guarantee immediate physical zeroing of deallocated memory.
- **Goal 11 (Delivery Under Loss/Reordering):** Not supported because the judging adapter contract is an ephemeral, per-process stdin/stdout request/response loop without a networking transport layer.
- **Goal 12 (Session Resumption):** Not supported because the adapter is intentionally stateless across invocations—every request is evaluated freshly against persisted zero-trust state.  
- **Documentation:** `docs/evidence-sheet.md`, `README.md`

---

### 8. What is the false alert rate of your detection engine and how was it evaluated?
**Answer:**  
On the 22 practice events, precision is 1.0, recall is 1.0, and false alert rate is 0.0. When evaluated against challenging synthetic datasets containing complex edge cases (expired approval windows, scope mismatches, boundary conditions, out-of-session reads, and clock offsets across seeds 11, 23, 77), precision is ~0.80–0.87, recall is 1.00, and false alert rate is ~94–125 per 1,000 benign events. The remaining false alerts are explainable: they occur on benign reads under an unapproved role grant where the actor was previously granted an unapproved role and had not yet been formally reverted or re-approved.  
- **Code:** `track4/detect/rules.py`, `tools/eval_detection.py`  
- **Test:** `tests/test_phase5.py::TestDetectionOnPracticeData`

---

### 9. Does your detection logic ever read `labels.csv`?
**Answer:**  
No. `labels.csv` is never imported, read, or referenced by `track4/detect/rules.py`, `graph.py`, or `clock.py`. The detection engine operates completely blind to ground-truth labels. `labels.csv` is loaded strictly by the offline benchmarking evaluator (`tools/eval_detection.py`) to compute precision and recall metrics. This is enforced by automated test `test_detector_never_reads_labels_csv`.  
- **Code:** `tests/test_phase5.py:192-198`  
- **Test:** `python -m unittest tests/test_phase5.py`

---

### 10. How does your key rotation policy work? Is there a grace period?
**Answer:**  
There is **no grace period**. Key rotation in `track4/keyring.py` increments `current_version` and sets `cutoff_version` to the old version immediately upon commit. Requests presenting an explicit `key_version <= cutoff_version` are rejected with `{"error": "key_revoked"}`. In-flight requests that do not specify a version default to the active key and continue to succeed.  
- **Code:** `track4/keyring.py:65-95`, `team_app.py:30-45`  
- **Test:** `tests/test_phase4.py::TestKeyRotation::test_old_version_rejected_after_cutoff`

---

### 11. How do you prevent log injection attacks via user-controlled inputs?
**Answer:**  
We avoid string interpolation or unescaped text appending in log generation. All entries are created as native Python dictionaries containing the raw strings, and serialised using canonical `json.dumps(..., separators=(',', ':'), sort_keys=True)`. Malicious inputs such as `admin\n{"decision":"allow"}` are safely escaped as JSON literal strings `\n` and `\"`, making it mathematically impossible to inject separate log records or alter parsed dictionary keys.  
- **Code:** `track4/auditlog.py:100-125`  
- **Test:** `tests/test_phase3.py::TestLogInjection::test_newline_in_actor_does_not_inject_log_entry`

---

### 12. How are clock offsets handled when ordering distributed events?
**Answer:**  
Distributed events record `event_time_utc` and `source_clock_offset_ms`. We compute:  
$$\text{corrected\_time} = \text{event\_time} - \text{source\_clock\_offset\_ms}$$  
Events are sorted by corrected time while preserving original receipt index for ties. If two events differ by less than our stated uncertainty window ($\pm 5,000\text{ ms}$), the system explicitly flags `order_uncertain` rather than claiming definitive causality. Original raw timestamps are never modified or discarded.  
- **Code:** `track4/detect/clock.py:35-85`  
- **Test:** `tests/test_phase5.py::TestClock`

---

### 13. How do you prevent asset existence enumeration on denied reads?
**Answer:**  
To prevent an attacker from probing which assets exist in the system, `policy.evaluate_read()` returns the exact same response (`{"decision": "deny"}`) with no `body` field regardless of whether the asset ID does not exist or belongs to another actor. Timing differences are minimized by running identical state checks and audit log appends on both denial paths.  
- **Code:** `track4/policy.py:30-50`, `team_app.py:85-110`  
- **Test:** `tests/test_phase1.py::TestRead::test_unknown_asset_denied_same_as_wrong_owner`

---

### 14. How is backup integrity and anti-rollback protected?
**Answer:**  
Backups generated by `tools/backup_restore.py` are structured JSON records containing the raw payload, a SHA-256 digest of the payload, and an HMAC-SHA-256 over the digest keyed by an **external verification key** (configured via `--key` CLI flag or `BACKUP_VERIFICATION_KEY` environment variable).
- **Security Boundary:** The backup verification key is **strictly external** and is NEVER embedded inside the backup file or state payload. An attacker who modifies the backup state cannot forge the HMAC signature without possessing the external key. Even if an attacker substitutes a different key and re-signs, the restore operation verifies against the system's external key and immediately refuses loading.
- **Fail-Closed Verification:** Modifying even a single bit in the backup file causes the SHA-256 digest check or HMAC check to fail, completely refusing restore before touching state. Missing verification key refuses execution.
- **Anti-Rollback Protection:** Restoring an older backup preserves newer revocations and key cutoffs: if an actor was revoked or key version rotated after the backup was created, `restore_backup` detects the higher sequence and preserves the revocation status and highest key cutoff, preventing stale backups from resurrecting revoked identities or keys.
- **Code:** `track4/backup.py:40-190`, `tools/backup_restore.py`  
- **Test:** `tests/test_phase4.py::TestBackupIntegrity` (valid backup, byte-flip tamper, missing fields, attacker key substitution refusal, anti-rollback identity and key-cutoff preservation)

---

### 15. What is the detect-and-respond security event layer?
**Answer:**  
It is an in-process, non-blocking telemetry layer that detects anomalous interactions (such as bursts of $\ge 3$ denied reads within 60s from one actor, malformed requests, unknown op codes, or invalid public keys) and records them into the hash-chained audit log with `type: "security_alert"`.
- **Bounding & Flooding Protection:** The active alert summary in state is capped at 100 entries. If flooded, it evicts low-priority alerts first while strictly preserving critical alerts (`denied_read_burst`, `bad_protected_read_key`), and increments `security_alerts_dropped` so flooding cannot erase alerts silently.
- **Integrity & Sanitization:** Alert entries are SHA-256 hash-chained and HMAC-protected. Actor fields are length-capped and JSON-escaped; request bodies and secrets are never logged.
- **Latency:** In-process latency overhead is $<0.5\text{ ms}$ per request.
- **Code:** `track4/auditlog.py:86-160`, `tools/show_alerts.py`  
- **Test:** `tests/test_phase3.py::TestAuditLogChain::test_flooding_malformed_requests_preserves_burst_alerts_and_tracks_drops`

---

### 16. What is the memory footprint and process startup overhead?
**Answer:**  
Because the service uses only Python's standard library and the lightweight compiled `pqcrypto` C-extension, process startup latency is between $36\text{ ms}$ and $38\text{ ms}$ on macOS/Linux. State loading consumes $<5\text{ MB}$ of resident memory, far below typical container limits.  
- **Verification:** Run `python tools/measure_revocation.py` or inspect process latency benchmark in `README.md`.

---

### 17. How is raw `key_material` protected during setup?
**Answer:**  
When `setup` is called, `key_material` is immediately converted into a 32-byte HMAC key via `hmac.new(key=raw_bytes, msg=b"hmac-audit-key", hashlib.sha256)`. The derived key is stored as hex, and the raw `key_material` is purged from memory and deleted from the state dictionary. Automated regression tests verify that `key_material` never appears on stdout, stderr, state files, audit logs, or error responses.  
- **Code:** `track4/store.py:51-60`, `track4/keyring.py:95-105`  
- **Test:** `tests/test_phase1.py::TestSetup::test_key_material_not_in_state_file`

---

### 18. Why is RFC 5869 HKDF used in your messaging module?
**Answer:**  
In Tier C messaging demonstration (`track4/msg/session.py`), the shared secret produced by ML-KEM decapsulation is expanded into an authenticated session key using HKDF (Extract-and-Expand) per RFC 5869. We implement this cleanly using Python's standard `hmac` module with SHA-256 as the underlying pseudorandom function (PRF). This avoids custom key derivation algorithms while complying strictly with standards.  
- **Code:** `track4/msg/session.py:65-75` (`_hkdf_32()`)  
- **Test:** `tests/test_phase6.py::TestHKDF` (verified against RFC 5869 test properties)

---

### 19. How does lateral movement detection work?
**Answer:**  
`track4/detect/graph.py` models service-to-service access as a directed graph. It maintains a baseline of normal service communication edges. If an actor accesses $\ge 2$ unexpected service edges within the same session, it triggers a `lateral_movement_candidate` alert. Isolated single-edge denials (e.g. routine typos or one-off permissions errors) are filtered out to prevent alert fatigue.  
- **Code:** `track4/detect/graph.py:60-120`  
- **Test:** `tests/test_phase5.py::TestLateralMovement`

---

### 20. What platform limitations exist?
**Answer:**  
The implementation targets POSIX systems (Linux container judging environment and macOS) because it relies on `fcntl.flock` for concurrency control and POSIX `os.replace` for atomic filesystem durability. On Windows, users must run under WSL (Windows Subsystem for Linux), as native Windows lacks `fcntl`.  
- **Code:** `track4/store.py:25` (`import fcntl`)  
- **Documentation:** `README.md` (§Clean-machine setup note)

---

### 21. Your detector scored 100% on data you generated yourself, why should we believe it?
**Answer:**  
You shouldn't believe that 100% represents real-world performance—and we explicitly disclaim it. Both the synthetic generator and the detector were written by our team during this hackathon. A 1.0 F1 score on a clean synthetic dataset only proves internal rule consistency against known models of behavior. When subjected to challenging edge cases (expired windows, scope mismatches, boundary conditions, out-of-session reads, and clock jitter), the detector achieves ~0.80–0.87 precision and ~94–125 false alerts per 1,000 benign events. It operates entirely without machine learning, embeddings, or `labels.csv`, using clear, deterministic state-tracking and graph rules. In real production, attackers use novel techniques, and false positive rates would be higher.  
- **Documentation:** `README.md` (§Known limitations), `docs/evidence-sheet.md` (§Goal 6)

---

### 22. Does Key Identity Guard support device re-enrolment after device loss?
**Answer:**  
No. While the official challenge scenario describes an owner re-enrolling after device loss while other users retain access, our implementation does NOT support secure device re-enrolment. Because the adapter interface lacks authenticated administrative credentials or owner-identity proofs, implementing in-band re-enrolment would allow an attacker to un-revoke compromised accounts or reset credentials. To prevent state-reset attacks, repeated `setup` requests fail closed (`{"error": "state_already_initialized"}`). We explicitly and honestly document device re-enrolment as unsupported.  
- **Code:** `team_app.py:60-61` (`state_already_initialized` fail-closed check)  
- **Documentation:** `docs/threat-model.md` (§Adversaries), `README.md` (§Known limitations), `docs/two-page-brief.md` (§Adversaries)
