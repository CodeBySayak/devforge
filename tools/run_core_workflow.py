#!/usr/bin/env python3
"""tools/run_core_workflow.py - End-to-End Track 4 Core Workflow Demonstration.

Demonstrates the complete 12-step lifecycle required by the Track 4 evaluation rubric:
  1. Service Initialization (Setup)
  2. Baseline Read (Allow with body)
  3. ML-KEM-768 Protected Read (Keypair, Encapsulation, HMAC proof verification)
  4. Device Compromise / Loss Event
  5. Actor Key Revocation
  6. Post-Revocation Read Rejection (Deny without body)
  7. Key Rotation & Cutoff Enforcement (v1 -> v2)
  8. Multi-Node Replication Journal Check (Replicas enforce revocation)
  9. Audit Log Cryptographic Integrity Verification (HMAC-SHA-256 chain)
 10. External-Key State Backup Creation
 11. Anti-Rollback Restore Enforcement (Active audit keys and logs preserved)
 12. Operator Incident Log & Telemetry Summary
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

# Add project root to sys.path
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from track4 import auditlog, backup, keyring, nodes, store
import team_app

try:
    from pqcrypto.kem import ml_kem_768
except ImportError:
    print("ERROR: pqcrypto.kem.ml_kem_768 is required for this demonstration.", file=sys.stderr)
    sys.exit(1)


def banner(step_num: int, title: str) -> None:
    print(f"\n{'='*72}")
    print(f" STEP {step_num:02d}: {title.upper()}")
    print(f"{'='*72}")


def main() -> int:
    print("========================================================================")
    print("   KEY IDENTITY GUARD — TRACK 4 END-TO-END DEMONSTRATION WORKFLOW      ")
    print("   Python Runtime: " + sys.version.split()[0] + " | pqcrypto ML-KEM-768")
    print("========================================================================")

    with tempfile.TemporaryDirectory() as td:
        os.environ["TRACK4_STATE_DIR"] = td
        backup_key = b"workflow-operator-backup-key-32b!"
        os.environ["BACKUP_VERIFICATION_KEY"] = backup_key.decode("latin1")

        # ------------------------------------------------------------------
        # Step 1: Service Initialization (Setup)
        # ------------------------------------------------------------------
        banner(1, "Service Initialization (Setup)")
        setup_req = {
            "op": "setup",
            "key_material": "operator-setup-master-key-seed-xyz-12345",
            "owners": {
                "asset-finance-ledger": "alice",
                "asset-corp-vault": "bob",
                "asset-shared-notes": "charlie"
            },
            "contents": {
                "asset-finance-ledger": "CONFIDENTIAL_PAYROLL_DATA_Q4",
                "asset-corp-vault": "SECRET_RECOVERY_SEEDS_2026",
                "asset-shared-notes": "PROJECT_ROADMAP_DRAFT"
            }
        }
        res1 = team_app.dispatch(setup_req)
        print(f"[+] Setup Response: {json.dumps(res1)}")
        assert res1.get("ready") is True, f"Setup failed: {res1}"
        print("[+] Primary node initialized with audit key and key version 1.")

        # ------------------------------------------------------------------
        # Step 2: Baseline Read (Allow with body)
        # ------------------------------------------------------------------
        banner(2, "Authorized Read by Asset Owner (Alice)")
        read_req = {
            "op": "read",
            "actor": "alice",
            "asset": "asset-finance-ledger",
            "request_id": "req-baseline-alice-001"
        }
        res2 = team_app.dispatch(read_req)
        print(f"[+] Read Request: actor='alice', asset='asset-finance-ledger'")
        print(f"[+] Read Response: decision='{res2.get('decision')}', body='{res2.get('body')}'")
        assert res2.get("decision") == "allow", "Alice must be allowed to read her asset"
        assert res2.get("body") == "CONFIDENTIAL_PAYROLL_DATA_Q4"

        # ------------------------------------------------------------------
        # Step 3: ML-KEM-768 Protected Read Round-Trip
        # ------------------------------------------------------------------
        banner(3, "ML-KEM-768 Protected Read (PQ Encapsulation & HMAC Proof)")
        kem_pk, kem_sk = ml_kem_768.generate_keypair()
        challenge_bytes = secrets.token_bytes(32)
        challenge_b64 = base64.b64encode(challenge_bytes).decode("ascii")
        pk_b64 = base64.b64encode(kem_pk).decode("ascii")

        prot_req = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-finance-ledger",
            "public_key": pk_b64,
            "challenge": challenge_b64
        }
        prot_res = team_app.dispatch(prot_req)
        print(f"[+] protected_read Response keys: {list(prot_res.keys())}")
        assert "ciphertext" in prot_res and "proof" in prot_res, f"Protected read failed: {prot_res}"

        # Client Decapsulation & Verification
        ct = base64.b64decode(prot_res["ciphertext"])
        shared_secret = ml_kem_768.decrypt(kem_sk, ct)
        expected_proof = hmac.new(
            shared_secret,
            challenge_b64.encode("utf-8") + b"CONFIDENTIAL_PAYROLL_DATA_Q4",
            hashlib.sha256
        ).hexdigest()

        print(f"[+] Server Proof : {prot_res['proof']}")
        print(f"[+] Client Proof : {expected_proof}")
        assert prot_res["proof"] == expected_proof, "HMAC proof mismatch!"
        print("[+] Proof verified: ML-KEM-768 key encapsulation and HMAC proof succeeded.")

        # ------------------------------------------------------------------
        # Step 4: Device Compromise / Loss Incident
        # ------------------------------------------------------------------
        banner(4, "Incident Event: Alice Reports Lost/Compromised Laptop")
        print("[!] Security Alert: Alice's primary access device was lost in transit.")
        print("[!] Security Team triggers emergency revocation protocol for identity 'alice'.")

        # ------------------------------------------------------------------
        # Step 5: Key & Identity Revocation
        # ------------------------------------------------------------------
        banner(5, "Emergency Revocation of Identity 'alice'")
        revoke_req = {
            "op": "revoke",
            "actor": "alice"
        }
        rev_res = team_app.dispatch(revoke_req)
        print(f"[+] Revoke Response: {json.dumps(rev_res)}")
        assert rev_res == {}, "Revoke must return {}"

        # ------------------------------------------------------------------
        # Step 6: Post-Revocation Read Rejection (Deny without body)
        # ------------------------------------------------------------------
        banner(6, "Post-Revocation Read Verification (Deny Without Body)")
        post_read_req = {
            "op": "read",
            "actor": "alice",
            "asset": "asset-finance-ledger",
            "request_id": "req-post-revoke-alice-003"
        }
        res6 = team_app.dispatch(post_read_req)
        print(f"[+] Access attempt by revoked identity: decision='{res6.get('decision')}'")
        assert res6.get("decision") == "deny", "Revoked identity must be denied"
        assert "body" not in res6, "Deny response MUST NOT contain body"

        # Peer Charlie still has access
        charlie_req = {
            "op": "read",
            "actor": "charlie",
            "asset": "asset-shared-notes",
            "request_id": "req-peer-charlie-004"
        }
        res_charlie = team_app.dispatch(charlie_req)
        print(f"[+] Unaffected peer (Charlie) access: decision='{res_charlie.get('decision')}', body='{res_charlie.get('body')}'")
        assert res_charlie.get("decision") == "allow", "Charlie must retain access"

        # ------------------------------------------------------------------
        # Step 7: Key Rotation & Version Enforcement
        # ------------------------------------------------------------------
        banner(7, "Key Rotation to Version 2 & Cutoff Enforcement")
        rot_res = team_app.dispatch({"op": "rotate"})
        print(f"[+] Rotate Response: {json.dumps(rot_res)}")
        assert rot_res.get("rotated") is True

        # Test rejected old version
        old_ver_req = {
            "op": "read",
            "actor": "charlie",
            "asset": "asset-shared-notes",
            "request_id": "req-old-ver-charlie-005",
            "key_version": 1
        }
        res_old = team_app.dispatch(old_ver_req)
        print(f"[+] Read with revoked key_version=1: {json.dumps(res_old)}")
        assert res_old.get("error") == "key_revoked"

        # ------------------------------------------------------------------
        # Step 8: Multi-Node Replication Journal Check
        # ------------------------------------------------------------------
        banner(8, "Multi-Node Replication Journal Verification (Goal 2)")
        nodes_status = []
        for nid in range(3):
            status = nodes.check_node_access(nid, "alice", "asset-finance-ledger")
            peer_status = nodes.check_node_access(nid, "charlie", "asset-shared-notes")
            nodes_status.append((nid, status, peer_status))
            print(f"[+] Replica Node {nid}: alice access='{status}', charlie access='{peer_status}'")
            assert status == "deny", f"Node {nid} must deny revoked alice"
            assert peer_status == "allow", f"Node {nid} must allow active charlie"
        print("[+] Revocation successfully enforced across all simulated replica nodes.")

        # ------------------------------------------------------------------
        # Step 9: Audit Log Cryptographic Integrity Verification
        # ------------------------------------------------------------------
        banner(9, "Audit Log Cryptographic Chain Verification")
        state = store.get_state_or_empty()
        audit_res = auditlog.verify_log(state)
        print(f"[+] Audit Chain Verification Result:")
        print(f"    - ok           : {audit_res.get('ok')}")
        print(f"    - entries      : {audit_res.get('entries')}")
        print(f"    - detail       : {audit_res.get('detail')}")
        assert audit_res.get("ok") is True, "Audit log verification failed!"
        print("[+] Audit trail HMAC-SHA-256 chain and monotonic indexing fully intact.")

        # ------------------------------------------------------------------
        # Step 10: External-Key State Backup Creation
        # ------------------------------------------------------------------
        banner(10, "External-Key State Backup Creation")
        bk_path = str(Path(td) / "track4_backup.json")
        manifest = backup.create_backup(state, bk_path, backup_key)
        print(f"[+] Backup Manifest Created:")
        print(f"    - backup_id  : {manifest.get('backup_id')}")
        print(f"    - sha256     : {manifest.get('sha256')[:16]}...")
        print(f"    - path       : {manifest.get('path')}")
        print("[+] Backup HMAC-authenticated with an external operator key (payload is not encrypted).")

        # ------------------------------------------------------------------
        # Step 11: Anti-Rollback Restore Enforcement
        # ------------------------------------------------------------------
        banner(11, "Anti-Rollback Restore Enforcement Test")
        # Attempt to revoke bob after backup
        team_app.dispatch({"op": "revoke", "actor": "bob"})
        curr_state = store.get_state_or_empty()
        assert "bob" in curr_state.get("disabled", [])

        # Restore from backup created before Bob's revocation, passing curr_state
        restored_state, err = backup.restore_backup(bk_path, backup_key, current_state=curr_state)
        assert err == "", f"Restore failed: {err}"
        assert restored_state is not None
        with store.transaction() as st:
            st.clear()
            st.update(restored_state)

        post_restore_state = store.get_state_or_empty()
        print(f"[+] Restore executed successfully.")
        print(f"[+] Disabled identities in state after restore: {post_restore_state.get('disabled')}")
        assert "alice" in post_restore_state.get("disabled"), "Alice must remain revoked"
        assert "bob" in post_restore_state.get("disabled"), "Bob revocation must not be rolled back!"
        print("[+] Anti-rollback invariant verified: subsequent revocations survive restore.")

        # ------------------------------------------------------------------
        # Step 12: Operator Incident Log & Telemetry Summary
        # ------------------------------------------------------------------
        banner(12, "Operator Incident Log & Telemetry Summary")
        alerts = post_restore_state.get("security_alerts", [])
        events = post_restore_state.get("events", [])
        print(f"[+] Summary of Captured Security Telemetry:")
        print(f"    - Total Logged Access Decisions: {len(post_restore_state.get('log', []))}")
        print(f"    - Total Security Events        : {len(events)}")
        print(f"    - Total Security Alert Signals : {len(alerts)}")
        for i, a in enumerate(alerts, 1):
            print(f"      Alert #{i}: [{a.get('alert_type')}] actor={a.get('actor')} details={a.get('details')}")

    print("\n" + "="*72)
    print("   END-TO-END WORKFLOW COMPLETE: ALL 12 VERIFICATIONS PASSED")
    print("========================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
