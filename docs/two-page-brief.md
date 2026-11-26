# Two-Page Project Brief — Key Identity Guard

---

## Page 1: USP, Architecture, and Fallback Video

**Project:** Key Identity Guard  
**Team:** Sayak Ghosh (solo)  
**Repository:** https://github.com/CodeBySayak/devforge  
**Demo entry point:** `python track4_service.py` (stdin/stdout adapter)

---

### Unique Selling Proposition

Key Identity Guard is a zero-trust post-quantum identity system that enforces dynamic access control on every request using NIST-standardised ML-KEM-768, with a hash-chained audit log whose integrity an operator can verify under the documented state-key trust boundary. It combines an ML-KEM-768 protected-read proof, SHA-256 + HMAC-SHA-256 log integrity, versioned key rotation with an immediate no-grace-period cutoff, authenticated local multi-node revocation simulation, and a pure rule-based detection engine — all using Python's standard library and `pqcrypto==0.4.0` with zero AI/ML.

---

### Architecture

```
Caller ──► track4_service.py (adapter, unchanged from toolkit)
                  │
                  ▼
           team_app.dispatch()
                  │
     ┌────────────┼─────────────────────────────────────┐
     │   track4/                                        │
     │   validation.py  — type/length/null-byte checks  │
     │   policy.py      — zero-trust: disabled→deny,    │
     │                    wrong-owner→deny, default deny │
     │   store.py       — atomic write (tmp→fsync→      │
     │                    os.replace) + fcntl.flock      │
     │   auditlog.py    — SHA-256 chain + HMAC per entry │
     │   protected.py   — ML-KEM-768 + HMAC-SHA-256     │
     │   keyring.py     — versioned key ring, rotate op  │
     │   nodes.py       — 3-node epoch replication       │
     │   backup.py      — SHA-256+HMAC integrity checks  │
     │   detect/        — rules.py, clock.py, graph.py   │
     │   msg/session.py — ephemeral KEM + HKDF + HMAC    │
     └───────────────────────────────────────────────────┘
              │
     State: $TRACK4_STATE_DIR/track4_state/state.json
     Permissions: dir 0o700, file 0o600
```

**Library versions:**
- `pqcrypto==0.4.0` — ML-KEM-768 (NIST FIPS 203)
- HMAC-SHA-256 (stdlib `hmac` + `hashlib.sha256`)
- SHA-256 for hash chain (stdlib `hashlib.sha256`)
- RFC 5869 HKDF constructed from stdlib `hmac` (messaging demo)

**Working components:**
- All 5 adapter ops: `setup`, `read`, `revoke`, `audit`, `protected_read` ✓
- Key rotation with immediate cutoff (Goal 1) ✓
- Multi-node revocation + timing with sequential HMAC journal validation (Goal 2) — partial/local simulation
- Crash recovery (Goal 3) ✓
- Backup integrity (Goal 4) ✓
- Log integrity with hash chain + HMAC (Goal 5) ✓
- Detection engine: role-change, lateral movement, clock offset (Goals 6–8) ✓ (P=1.00 R=1.00 on practice; P≈0.80–0.87 R=1.00 on synthetic edge cases; generator & detector by same team — rule consistency shown, not production zero-day claim)
- Replay rejection and request-context recipient check measured (Goal 9; not identity-authenticated) ✓
- 159 test methods are included; final Python 3.12 test execution and toolkit validation evidence must be captured before submission

**Not supported:** Confidentiality and forward secrecy of message contents (Goal 10) — message contents are not encrypted, ephemeral keys discarded but Python cannot guarantee memory erasure; Delivery under loss/reordering (Goal 11); Session resumption (Goal 12) — stateless adapter, no network layer.

---

### Accessible Five-Minute Fallback Video Link

**Video link:** *(record and paste URL before submission)*  
**Duration:** 5 minutes  
**Access checked:** *(confirm before submitting)*

**Observed outcome:** The demo shows: (1) lost-device scenario — setup → read → revoke → denied read → audit explains denial; (2) `protected_read` round-trip with ML-KEM-768; (3) `verify_log` detecting a tampered entry; (4) `rotate.py` — old version rejected; (5) `backup_restore.py` detecting a byte-flipped backup; (6) detection report on practice data (P=1.0 R=1.0 F1=1.0, caveat stated).

---

<div style="page-break-before: always;"></div>

## Page 2: One-Page Threat Model

### Assets

Protected resource bodies (integrity only — no encryption at rest; stated limitation), audit log (hash-chain + HMAC integrity), `key_material` (never persisted — derived immediately), `audit_key` and `replication_key` (HMAC keys stored in the state file; a full state-file compromise exposes them), access control state (owners, disabled list), backup files, ephemeral session keys (messaging demo).

### Adversaries

**Unauthorised caller** — sends arbitrary JSON to the adapter. **Compromised account** — valid actor name that should be revoked. **Compromised/lost device** — the actor can be revoked; in-band re-enrolment is not supported because the adapter does not authenticate owner or administrator proof. **State file reader** — can read state directory contents, including the audit and replication keys. **Log tamperer** — modifies `state.json` on disk. **Compromised node** — one of 3 replica nodes is modified.

### Trust Boundaries

1. **Identity check** (`policy.evaluate_read`) — every request is re-evaluated from persisted state; no session cache.  
2. **State directory** — OS filesystem (`chmod 0700/0600`) prevents other users from reading state files.  
3. **Adapter** — only `track4_service.py` processes input; nothing else is trusted.  
4. **Backup** — SHA-256 + HMAC verified before any restore; unverified backup is refused. Backup JSON is authenticated, not encrypted.
5. **Replication** — each local journal record is HMAC-authenticated and the full epoch sequence is validated; replicas fail closed if the journal is invalid.

### Assumptions

Clocks are not assumed to be accurate (`corrected_time = event_time − clock_offset`; ±5 s uncertainty window documented). `key_material` is provided by a trusted caller at setup; we cannot authenticate the setup caller (adapter interface does not include admin authentication). `fcntl.flock` serialises concurrent requests within a single container. Admin revoke is called by a trusted operator; operator identity is not authenticated by the adapter.

### Defenses

| Threat | Defense |
|--------|---------|
| Unauthorised read | Default-deny; identity + owner check on every request |
| Post-revocation access | `disabled` list checked first; persists atomically across processes |
| Log tamper | SHA-256 hash chain + per-entry HMAC; `verify_log()` reports first broken index |
| Log injection | JSON escapes all user strings; injection tests confirm single entry per read |
| State corruption from crash | Atomic write (write-tmp → fsync → `os.replace`) + `fcntl.flock` |
| `key_material` leakage | Derived immediately; never stored, logged or returned |
| Backup tampering | SHA-256 + HMAC verified before restore; byte-flip detected |
| Body disclosure on deny | Unknown asset = wrong owner = same `{"decision":"deny"}` response |
| ML-KEM ciphertext forgery | Only matching private key can produce a verifiable HMAC proof |
| Message replay | Per-message nonce tracked; duplicate rejected |
| Wrong-recipient delivery | Message declares a recipient `pk`; receiver rejects a mismatch with its own keypair before application delivery. This does not authenticate an actor-to-key mapping. |

### Exclusions and Remaining Risks

**No body encryption at rest or in transit** — Python stdlib has no vetted AEAD; bodies and message contents are plaintext protected only by OS file permissions and HMAC integrity. Confidentiality and forward secrecy of message contents are not supported. Mitigation: OS-level disk encryption or TLS in production. **Tail truncation** — silent removal of the last N log entries is undetectable without an external anchor. **State-key compromise** — a reader of `state.json` can obtain `audit_key` and `replication_key` and forge the corresponding local HMACs. Filesystem permissions reduce exposure but do not protect against compromise of the service account or complete state directory. **Admin auth** — `revoke` does not authenticate the caller in this adapter interface. **Synthetic-data-only accuracy** — F1=1.0 on 22 events cannot establish production detection accuracy.
