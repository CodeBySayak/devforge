# Architecture Notes — Key Identity Guard

## System Overview

```
Request lifecycle (one process per request):

stdin JSON
   │
   ▼
track4_service.py          ← copied unchanged from toolkit adapter
   │  json.load(stdin)
   │  dispatch(request)
   ▼
team_app.dispatch()        ← thin router; catches all exceptions
   │
   ├─► validation.py       ← type/size/null-byte checks (fail: return error dict)
   │
   ├─► store.get_state()   ← load state.json under LOCK_SH
   │        │
   │        ▼
   │   fcntl.flock(LOCK_EX)
   │        │
   ├─► policy.evaluate_read()   ← zero-trust: disabled? deny. wrong owner? deny.
   │        │
   ├─► auditlog.record_decision()  ← append hash-chained entry
   │        │
   ├─► store.save(state)    ← write.tmp → fsync → os.replace → unlock
   │
   └─► stdout: json.dumps(response) + "\n"
```

## State Format

```json
{
  "version": 1,
  "seq": 42,
  "owners": {"asset-id": "actor-id"},
  "contents": {"asset-id": "body string"},
  "disabled": ["revoked-actor"],
  "events": {"request_id": {"decision":"deny","rule":"identity_disabled",...}},
  "audit_key": "<64-char hex HMAC key derived from key_material>",
  "log": [
    {
      "idx": 0, "ts": "2026-...", "request_id": "r1",
      "actor": "alice", "asset": "doc", "decision": "allow", "rule": "owner_allowed",
      "prev_hash": "0000...0000",
      "hmac": "<64-char hex>"
    }
  ],
  "log_prev_hash": "<SHA-256 of last entry>",
  "log_len": 1,
  "key_version": 2,
  "key_cutoff": 1
}
```

## Security Properties

| Property | Mechanism |
|----------|-----------|
| Default deny | `policy.evaluate_read()` returns deny on any error |
| Atomic state | write tmp → fsync → `os.replace()` (POSIX atomic) |
| Concurrency safe | `fcntl.flock(LOCK_EX)` on `.lock` file |
| key_material secrecy | Derived to `audit_key` immediately; raw value never persisted |
| Log integrity | SHA-256 hash chain + HMAC-SHA-256 per entry |
| KEM proof for protected_read | ML-KEM-768 `encrypt(request_public_key)` → `(ct, ss)`; proof = HMAC(ss, challenge+body); the key is request-supplied and is not authenticated to the actor identity |
| Replay detection | Per-message 256-bit nonce tracked in `seen_nonces` |
| Forward secrecy | Ephemeral ML-KEM keypair per message; discarded after session key derived |
