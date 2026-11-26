# Demo Script — Key Identity Guard (5 Minutes)

**Audience:** Desk review judges  
**Setup:** `python3.12 -m venv .venv && pip install -r requirements.txt`  
**State:** Fresh (`TRACK4_STATE_DIR` unset — uses tempdir)

---

## Minute 0:00–1:00 — Lost-device scenario (Adapter Core)

```bash
# Setup: alice owns "passport", bob owns "report"
echo '{"op":"setup","owners":{"passport":"alice","report":"bob"},
       "contents":{"passport":"alice-secret-data","report":"bob-report-data"},
       "disabled":[],"key_material":"demo-key-material-01"}' \
  | python track4_service.py
# → {"ready":true}

# Alice reads her asset — allowed
echo '{"op":"read","actor":"alice","asset":"passport","request_id":"r1"}' \
  | python track4_service.py
# → {"decision":"allow","body":"alice-secret-data"}

# Alice's device is lost → revoke
echo '{"op":"revoke","actor":"alice"}' | python track4_service.py
# → {}

# Alice denied after revocation
echo '{"op":"read","actor":"alice","asset":"passport","request_id":"r2"}' \
  | python track4_service.py
# → {"decision":"deny"}

# Audit explains the denial
echo '{"op":"audit","request_id":"r2"}' | python track4_service.py
# → {"request_id":"r2","decision":"deny","rule":"identity_disabled"}

# Bob unaffected
echo '{"op":"read","actor":"bob","asset":"report","request_id":"r3"}' \
  | python track4_service.py
# → {"decision":"allow","body":"bob-report-data"}
```

**Say:** "Zero-trust: every request re-evaluated from persisted state. Revocation is immediate and survives process restart."

---

## Minute 1:00–1:45 — protected_read with ML-KEM-768

```python
# Run: python demo_protected_read.py  (or paste in interpreter)
import base64, json, subprocess, hashlib, hmac
from pqcrypto.kem import ml_kem_768 as kem

pk, sk = kem.generate_keypair()
req = json.dumps({"op":"protected_read","actor":"bob","asset":"report",
                  "challenge":"fresh-nonce-abc","public_key":base64.b64encode(pk).decode()})

result = json.loads(subprocess.check_output(
    ["python","track4_service.py"], input=req.encode()))
print("ciphertext:", result["ciphertext"][:20], "...")
print("proof:", result["proof"])

# Client side: decrypt + verify
ct  = base64.b64decode(result["ciphertext"])
ss  = kem.decrypt(sk, ct)
msg = b"fresh-nonce-abc" + b"bob-report-data"
expected = hmac.new(ss, msg, hashlib.sha256).hexdigest()
print("proof match:", hmac.compare_digest(expected, result["proof"]))
# → True
```

**Say:** "The client that holds the private key matching the public key supplied in this request can recover the KEM shared secret and verify the HMAC proof. This binds the proof to that request key and challenge; the adapter does not independently authenticate that key as belonging to the actor identity."

---

## Minute 1:45–2:30 — Log tamper detection

```bash
# Check log integrity
python tools/verify_log.py
# → All N entries verified — hash chain and HMACs intact.

# Now manually flip one byte in the state file (simulate attacker)
python - <<'EOF'
import json, os, tempfile
state_dir = os.path.join(os.environ.get("TRACK4_STATE_DIR",
                         tempfile.gettempdir()), "track4_state")
path = os.path.join(state_dir, "state.json")
with open(path,"r") as f: data = json.load(f)
# Tamper: change first log entry decision
if data["log"]:
    data["log"][0]["decision"] = "allow" if data["log"][0]["decision"] == "deny" else "deny"
    with open(path,"w") as f: json.dump(data, f)
    print("Tampered log[0].decision")
EOF

# Verify again
python tools/verify_log.py
# → Verification failed at index 0: HMAC mismatch at idx 0
```

**Say:** "HMAC per entry protects against post-hoc editing. The hash chain makes reordering or deleting middle entries detectable."

---

## Minute 2:30–3:00 — Key rotation

```bash
python tools/rotate.py
# → Old version: 1  New version: 2  Cutoff: 1  Grace period: none

# Old key explicitly rejected
echo '{"op":"read","actor":"bob","asset":"report","request_id":"r4","key_version":1}' \
  | python track4_service.py
# → {"error":"key_revoked","current_version":2,"cutoff":1}

# Normal read (no version specified) still works
echo '{"op":"read","actor":"bob","asset":"report","request_id":"r5"}' \
  | python track4_service.py
# → {"decision":"allow","body":"bob-report-data"}
```

**Say:** "No grace period — old key is immediately cut off the moment rotation commits. Normal in-flight reads without an explicit key_version are unaffected."

---

## Minute 3:00–3:30 — Backup corruption detection

```bash
python tools/backup_restore.py backup --out /tmp/demo_backup.json
# → Backup created: ID=bk-..., SHA-256=...

# Flip one byte (simulate storage corruption)
python -c "
raw = open('/tmp/demo_backup.json','rb').read()
raw = bytearray(raw); raw[200] ^= 0x01
open('/tmp/demo_backup.json','wb').write(bytes(raw))"

python tools/backup_restore.py verify --in /tmp/demo_backup.json
# → INTEGRITY CHECK FAILED: SHA-256 mismatch — backup has been modified.
```

**Say:** "Restore checks SHA-256 and HMAC before loading any key material. A single flipped byte is detected and the restore is refused."

---

## Minute 3:30–4:15 — Detection report

```bash
python tools/run_detection.py \
  --events   /path/to/practice/events.csv \
  --approvals /path/to/practice/approvals.json \
  --pretty | python -m json.tool | grep -A3 '"rule"'

python tools/eval_detection.py \
  --events   /path/to/practice/events.csv \
  --approvals /path/to/practice/approvals.json \
  --labels   /path/to/practice/labels.csv \
  --pretty
# → {"precision":1.0,"recall":1.0,"f1":1.0,...,"caveat":"22 events is too small..."}
```

**Say:** "Three rules — no ML, no embeddings: unexpected role changes (approval+subject+role+time check), suspicious reads in the same session, and lateral movement (≥2 unexpected service edges). The caveat is embedded in every result object — we do not claim production accuracy from 22 events."

---

## Minute 4:15–5:00 — Multi-node revocation + honest limitations

```bash
python tools/measure_revocation.py --nodes 3
# → Max propagation: ~2.1 ms  Clock: time.monotonic_ns()
# → All nodes: ✓ DENY  Peer: ✓ ALLOW
```

**Honest limitations to state:**
1. "No body encryption at rest — no vetted AEAD in stdlib. Bodies protected only by file permissions."
2. "Log tail truncation undetected without external anchor."
3. "F1=1.0 is on 22 labelled events — not a production accuracy claim."
4. "Multi-node simulation is filesystem-only; real deployment would need a message bus."
5. "Session resumption and delivery-under-loss are not implemented."
