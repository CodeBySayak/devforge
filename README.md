# Key Identity Guard — Track 4: Trust, but verify

**Yugaantar DevForge Hackathon | Track 4: Post-Quantum Cryptography + Zero-Trust Identity Controls**  
**Repository:** `scaler/` | **Runtime:** Python 3.12 + `pqcrypto==0.4.0` | **Tests:** 159 test methods included; run on the target Python 3.12 environment to verify

---

## What it is

A zero-trust identity and access control system that:
- Uses **ML-KEM-768** (NIST-standardised post-quantum KEM) in `protected_read` to establish a shared secret and produce a challenge/body HMAC proof; it does not encrypt the resource body
- Enforces **dynamic access control** (identity disabled? wrong owner? deny — default deny)
- Maintains an **append-only hash-chained audit log** (SHA-256 + HMAC-SHA-256) with tamper detection
- Supports **key rotation** (versioned audit key ring, immediate cutoff, no grace period)
- Simulates **multi-node revocation** propagation with authenticated, sequential journal validation and fail-closed replicas
- Verifies **backup integrity & complete anti-rollback** with SHA-256 + HMAC before loading any state
- Detects **suspicious activity** with pure rule-based logic (no ML/AI anywhere)
- Demonstrates **experimental KEM-based messaging and replay-detection** with ephemeral ML-KEM-768 + RFC 5869 HKDF + HMAC

---

## Architecture

```
┌─────────────────────────────────────────────────────────��──┐
│                      Judging container                     │
│                                                            │
│  stdin (JSON) ──► track4_service.py ──► team_app.py        │
│                        │                    │              │
│               dispatch(request)             │              │
│                        │                    ▼              │
│          ┌─────────────┼──────────────────────────────┐    │
│          │   track4/   │                              │    │
│          │  validation.py  ◄── strict input checks    │    │
│          │  policy.py      ◄── zero-trust engine      │    │
│          │  store.py       ◄── atomic+locked state    │    │
│          │  auditlog.py    ◄── hash-chain + HMAC      │    │
│          │  protected.py   ◄── ML-KEM-768 + HMAC      │    │
│          │  keyring.py     ◄── key rotation           │    │
│          │  nodes.py       ◄── multi-node replication │    │
│          │  backup.py      ◄── SHA-256+HMAC integrity │    │
│          │  detect/        ◄── rule-based detection   │    │
│          │  msg/session.py ◄── messaging demo (Tier C)│    │
│          └──────────────────────────────────────────────┘    │
│                        │                                    │
│           State: TRACK4_STATE_DIR/track4_state/state.json  │
│           (write-temp→fsync→os.replace, fcntl.flock)       │
│                                                            │
│  stdout (JSON) ◄────────────────────────────────────────── │
└────────────────────────────────────────────────────────────┘
```

**Libraries used:**
- `pqcrypto==0.4.0` — ML-KEM-768 (NIST PQC standard FIPS 203)
- Python stdlib only: `hashlib`, `hmac`, `json`, `fcntl`, `os`, `secrets`, `base64`, `csv`, `time`
- **No AI/ML, no custom crypto primitives, no network calls**

---

## Clean-machine setup

> [!NOTE]
> **Platform & Runtime Requirements:**
> - The service targets **Linux and macOS** (utilizing POSIX `fcntl.flock` and atomic filesystem semantics).
> - **Windows users:** Please run inside **WSL (Windows Subsystem for Linux)**, as native Windows does not provide POSIX `fcntl`.
> - **Target Python version:** Python 3.12 (as specified by the judging runtime container). If running on macOS with Homebrew, install via `brew install python@3.12`.

```bash
python3.12 -m venv .venv
source .venv/bin/activate      # Windows (WSL): source .venv/bin/activate
pip install -r requirements.txt
```

---

## Run an operation

```bash
# Use a fresh isolated state directory for this walkthrough. Keep this shell
# open so every command uses the same TRACK4_STATE_DIR.
export TRACK4_STATE_DIR="$(mktemp -d)"

# Setup
echo '{"op":"setup","owners":{"doc":"alice"},"contents":{"doc":"hello"},"disabled":[],"key_material":"synthetic-only"}' \
  | python track4_service.py

# Read (allowed)
echo '{"op":"read","actor":"alice","asset":"doc","request_id":"r1"}' \
  | python track4_service.py

# Protected read (ML-KEM-768): prepare the request while alice is still
# authorized. This snippet prints the client request; send it to the adapter,
# then decapsulate the returned ciphertext and recompute the HMAC proof.
python - <<'EOF'
import base64
from pqcrypto.kem import ml_kem_768 as kem

pk, sk = kem.generate_keypair()
req = {"op":"protected_read","actor":"alice","asset":"doc",
       "challenge":"my-nonce","public_key":base64.b64encode(pk).decode()}
print(req)
# Retain sk on the client; verify using kem.decrypt(sk, response_ciphertext).
EOF

# Revoke
echo '{"op":"revoke","actor":"alice"}' | python track4_service.py

# Read (denied after revocation)
echo '{"op":"read","actor":"alice","asset":"doc","request_id":"r2"}' \
  | python track4_service.py

# Audit
echo '{"op":"audit","request_id":"r2"}' | python track4_service.py
```

---

## Run all tests

```bash
python -m unittest discover -s tests -v
```

The source tree currently contains 159 test methods. A test-method count is not
itself a pass result; record the actual command output and runtime versions from
the Python 3.12 environment used for final verification.

## Replication trust boundary

The three-node implementation is a local filesystem simulation, not a distributed
consensus service. Its journal is authenticated and checked from epoch 1 on every
reconciliation. Malformed, truncated, unauthenticated, future, duplicate-conflicting,
or out-of-sequence records make the replica unhealthy and cause access to fail
closed. The stable replication HMAC key is generated at setup and stored in the
protected state file so it survives audit-key rotation. Consequently, an attacker
who can read and rewrite the complete state file can also forge the local
replication journal; this implementation does not claim protection against a full
state-directory compromise.

---

## Run the validator (requires toolkit folder)

```bash
python /path/to/Track-4-Toolkit-main/validate.py --entry track4_service.py
# The organizer-reported validator baseline was 22/22; verified against the organizer-provided toolkit on Python 3.12.16.
```

---

## Run detection on practice data

```bash
python tools/run_detection.py \
  --events   /path/to/practice/events.csv \
  --approvals /path/to/practice/approvals.json \
  --pretty

python tools/eval_detection.py \
  --events   /path/to/practice/events.csv \
  --approvals /path/to/practice/approvals.json \
  --labels   /path/to/practice/labels.csv \
  --pretty
```

---

## Run other tools

```bash
# Verify the audit log hash chain
python tools/verify_log.py

# Rotate keys
python tools/rotate.py

# Backup state (external verification key required; generate via `openssl rand -hex 32`)
export BACKUP_VERIFICATION_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
python tools/backup_restore.py backup  --out /tmp/backup.json

# Restore from backup (verifies HMAC authenticity + anti-rollback under process lock; backups are HMAC-authenticated, not encrypted)
python tools/backup_restore.py restore --in  /tmp/backup.json

# Measure multi-node revocation propagation time (3 nodes)
python tools/measure_revocation.py --nodes 3

# Generate synthetic test logs (seed=42, 200 events)
python tools/gen_synthetic_logs.py --out data --seed 42 --events 200
```

---

## Performance: In-Process vs Process-per-Request

We distinguish between **in-process dispatch latency** (pure cryptographic & policy logic) and **full process-per-request latency** (including Python interpreter startup and dynamic library loading):

### 1. In-Process Dispatch Latency (Single Running Process)
The following are **V5.1 measured results** from `tools/benchmark_perf.py` on Python 3.12.16, macOS arm64, pqcrypto==0.4.0 (median over 100–200 iterations):
- `read` (standard): **p50 = 0.68 ms** (mean = 0.70 ms, p95 = 1.06 ms)
- `protected_read` (ML-KEM-768): **p50 = 1.30 ms** (mean = 1.31 ms, p95 = 1.55 ms)
- `rotate` (key rotation): **p50 = 1.53 ms** (mean = 1.54 ms, p95 = 1.76 ms)
- Multi-node revoke & replicate (3 nodes): **p50 = 7.57 ms** (mean = 7.68 ms, p95 = 9.42 ms)
- Backup creation: **p50 = 1.89 ms**; Backup restore: **p50 = 1.60 ms**
- Memory footprint: **22.83 MB peak RSS** (Python 3.12 runtime + `pqcrypto` C-extension shared libraries; base Python starts at ~14 MB)

### 2. Full Process-per-Request Latency (CLI / Adapter Invocation)
All measurements are wall-clock time for `python track4_service.py` (new process per request), averaged over 5 runs on macOS arm64, Python 3.12.16 venv, pqcrypto 0.4.0:

| Operation | Avg latency (ms) | Notes |
|---|---|---|
| `setup` | ~38 | Includes process spawn, key derivation + atomic write |
| `read` | ~37 | Process spawn + policy check + audit log append + atomic write |
| `revoke` | ~37 | Process spawn + atomic write + multi-node sync |
| `audit` | ~37 | Process spawn + state load |
| `protected_read` | ~38 | Process spawn + ML-KEM-768 encapsulation |

Process-per-request overhead is dominated (~35 ms) by Python interpreter startup and dynamic library loading of `pqcrypto`. Pure cryptographic dispatch adds <1.5 ms.

---

## 12-goal status table

| # | Goal | Status | Evidence |
|---|------|--------|---------|
| 1 | Key rotation | **partial** | `tests/test_phase4.py::TestKeyRotation` (8 tests); `tools/rotate.py`; old-version cutoff enforced; rotates audit key epoch; does not rotate resource encryption key (plaintext bodies) |
| 2 | Revocation across nodes | **partial** | `tests/test_phase4.py::TestMultiNodeRevocation`; `tools/measure_revocation.py` → ~7.2 ms (3 nodes syncing authenticated records); filesystem simulation |
| 3 | Crash recovery | **partial** | `tests/test_phase3.py::TestCrashRecovery`; orphaned-tmp test; concurrent transactional flock serialization |
| 4 | Backup integrity | **measured** | `tests/test_phase4.py::TestBackupIntegrity` (12 tests); external verification key required; anti-rollback preserves revocations & key cutoffs; byte-flip & key substitution detected; `tools/backup_restore.py` |
| 5 | Log integrity | **partial** | `tests/test_phase3.py::TestAuditLogChain`; hash-chain + HMAC; `tools/verify_log.py`; audit_key stored in state file allows rewrite if state file compromised |
| 6 | Routine vs suspicious | **measured** | `tests/test_phase5.py`; P=1.00 R=1.00 F1=1.00 on 22 practice events; P≈0.78–0.87 R=1.00 on synthetic test sets with hard cases; caveat: synthetic data demonstrates rule consistency, not real-world zero-day accuracy |
| 7 | Lateral movement | **measured** | `tests/test_phase5.py::TestLateralMovement`; baseline edge list; ≥2-edge threshold |
| 8 | Clock differences | **measured** | `tests/test_phase5.py::TestClock`; corrected_time = event_time − offset; ±5 s uncertainty window |
| 9 | Replay + recipient binding | **partial** | `tests/test_phase6.py::TestReplayDetection`, `TestRecipientBinding`; nonce-based replay rejection and request-context recipient check measured (not identity-authenticated); body is plaintext (no AEAD); confidentiality not supported |
| 10 | Forward secrecy | **not supported** | Confidentiality and forward secrecy of message contents are **not supported**: message bodies are not encrypted (Python stdlib lacks vetted AEAD), and ephemeral session keys are discarded but Python cannot guarantee memory erasure |
| 11 | Delivery under loss | **not supported** | No network or transport layer in this stateless adapter sandbox |
| 12 | Session resumption | **not supported** | Stateless adapter; each process is a fresh call with no session state resumption |

---

## Known limitations

1. **No body encryption at rest or in transit**: Python stdlib has no vetted symmetric AEAD (`cryptography` is not provided in judging runtime). Message and resource bodies are integrity-protected but stored and transmitted in plaintext. Confidentiality and forward secrecy of message contents are not supported. Mitigation: state directory is `chmod 0700/0600`; use OS-level disk encryption or TLS in production. Documented in threat model.

2. **Tail truncation undetected without external anchor**: The SHA-256 hash chain detects edits and middle-entry deletions. Silent removal (truncation) of the last N log entries cannot be detected without an external anchor.

3. **Log rewriting by holder of audit key**: An attacker who obtains write access to the state file can read the stored derived `audit_key` from `state.json`, recompute HMACs, and rewrite the chain. Protection of the log against local state modification relies on OS file permissions (`0o700` dir, `0o600` file) and external verification anchors.

4. **Multi-node simulation**: All 3 nodes run in the same process/filesystem. A production deployment would use a message bus or gossip protocol.

5. **F1=1.0 on 22 events**: The practice set is too small to establish real-world accuracy. The evaluation script states this caveat in every result.

6. **CPython memory erasure**: Sensitive byte variables (`shared_secret`, `session_key`) are overwritten with zeros, but CPython's memory management does not guarantee immediate physical memory clearing. Forward secrecy of memory cannot be guaranteed in Python.

7. **Device re-enrolment not supported**: The official challenge scenario mentions an owner re-enrolling after device loss while other users retain access. Our current implementation does NOT support secure in-band device re-enrolment because the adapter interface does not authenticate owner or administrator identity proofs; allowing unauthenticated re-registration would introduce privilege escalation risks, and repeated `setup` is deliberately blocked to prevent state-reset attacks. We honestly disclaim device re-enrolment.
