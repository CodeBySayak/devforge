# Key Identity Guard — Current Engineering Summary (V5.1)

This file is an internal summary. The submission brief is `docs/two-page-brief.md`; the official rubric evidence is `docs/judge-scorecard.md`; detailed objective status is `docs/track4-requirement-matrix.md`.

## Implemented core

- JSON adapter for setup, read, revoke, audit and protected_read.
- ML-KEM-768 protected-read encapsulation with a challenge/body HMAC proof.
- Versioned audit-key rotation and explicit key-version cutoff.
- Atomic state writes and process-level locking using POSIX `fcntl.flock`.
- SHA-256/HMAC audit log and HMAC-authenticated JSON backup integrity checks.
- Three-node local filesystem revocation simulation. Each journal entry is authenticated; the full journal sequence and replica checkpoint are validated; invalid records fail closed.
- Deterministic rule-based event, graph and clock analysis. No AI/ML component is included.

## Boundaries and limitations

- The three nodes are simulated in one filesystem namespace; this is not distributed consensus or remote-node replication.
- The replication HMAC key and audit HMAC key are stored in `state.json`. Full state-directory compromise permits local journal and audit-log forgery.
- The adapter does not authenticate actor identities or administrative revoke/rotate callers. Device re-enrolment is therefore not supported as an authenticated in-band operation.
- `protected_read` uses a request-supplied ML-KEM public key. It does not establish an authenticated mapping between that key and the caller's actor identity.
- Resource bodies and messaging bodies are not encrypted. Backup JSON is HMAC-authenticated but not encrypted.
- Forward secrecy for message contents, delivery under transport loss/reordering, and session resumption are not supported.

## Verification status

The archive contains 159 test methods after the V5.1 replication regressions were added. Focused replication tests, the phase-4 test module and selected phase-1/3/5 tests were executed in the review environment with an import-only `pqcrypto` stub; KEM operations were not exercised. The full suite and official toolkit validator must be rerun under Python 3.12 with the real `pqcrypto==0.4.0` dependency before submission.

Previously reported performance figures are pre-V5.1 baselines. Rerun `tools/benchmark_perf.py` after this hardening change before quoting latency or memory numbers.
