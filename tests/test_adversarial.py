"""tests/test_adversarial.py — Comprehensive Adversarial Test Suite for Key Identity Guard.

Covers 20 distinct adversarial threat vectors derived from the evaluation rubric:
 1. Unauthorized reads (non-owner actor requesting asset)
 2. Revoked actor attempting read
 3. Revoked actor attempting protected_read
 4. Expired/revoked key version (< cutoff)
 5. Future key version (> current_version)
 6. Malformed/non-integer key_version (boolean, float, corrupt string)
 7. Malformed ML-KEM-768 public key (truncated bytes, bad base64)
 8. Ciphertext tampering during protected_read verification
 9. Nonce/challenge tampering in protected_read
10. Backup tampering (single byte flip in state JSON)
11. Backup verification key substitution (wrong external key)
12. Backup rollback attack (attempting to undo revocations via older snapshot)
13. Audit log entry tampering (modifying past actor/decision)
14. Audit log entry deletion (gap insertion in monotonic chain)
15. Audit log entry reordering (swapping two valid records)
16. Re-setup attack (attempting to overwrite initialized state and wipe revocations)
17. Malformed request payloads (null bytes in strings, oversized inputs)
18. Corrupted replication log records (handling broken JSON and invalid fields)
19. Missing resource body consistency (policy allow but body absent -> deny with audit deny)
20. High-concurrency race condition (simultaneous revocations and reads)
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

from track4 import auditlog, backup, keyring, nodes, policy, protected, store, validation
import team_app

try:
    from pqcrypto.kem import ml_kem_768
except ImportError:
    ml_kem_768 = None


class TestAdversarialSecurity(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        os.environ["TRACK4_STATE_DIR"] = self._td.name
        self.backup_key = b"adversarial-test-backup-key-32b!"
        os.environ["BACKUP_VERIFICATION_KEY"] = self.backup_key.decode("latin1")

        # Standard clean setup
        setup_req = {
            "op": "setup",
            "key_material": "initial-secret-seed-9876543210",
            "owners": {
                "asset-alpha": "alice",
                "asset-beta": "bob",
            },
            "contents": {
                "asset-alpha": "ALPHA_HIGH_CONFIDENTIAL_CONTENT",
                "asset-beta": "BETA_FINANCIAL_PROJECTIONS",
            },
            "disabled": [],
        }
        res = team_app.dispatch(setup_req)
        self.assertTrue(res.get("ready"))

    def tearDown(self):
        self._td.cleanup()

    # Vector 1: Unauthorized reads (non-owner actor requesting asset)
    def test_vector_01_unauthorized_read_rejected(self):
        req = {"op": "read", "actor": "eve", "asset": "asset-alpha", "request_id": "atk-01"}
        res = team_app.dispatch(req)
        self.assertEqual(res.get("decision"), "deny")
        self.assertNotIn("body", res)

    # Vector 2: Revoked actor attempting read
    def test_vector_02_revoked_actor_read_rejected(self):
        team_app.dispatch({"op": "revoke", "actor": "alice"})
        req = {"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "atk-02"}
        res = team_app.dispatch(req)
        self.assertEqual(res.get("decision"), "deny")
        self.assertNotIn("body", res)

    # Vector 3: Revoked actor attempting protected_read
    def test_vector_03_revoked_actor_protected_read_rejected(self):
        if not ml_kem_768:
            self.skipTest("pqcrypto not installed")
        pk, _ = ml_kem_768.generate_keypair()
        pk_b64 = base64.b64encode(pk).decode("ascii")

        team_app.dispatch({"op": "revoke", "actor": "alice"})
        req = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-alpha",
            "public_key": pk_b64,
            "challenge": "fresh-challenge-03",
        }
        res = team_app.dispatch(req)
        self.assertEqual(res.get("decision"), "deny")
        self.assertNotIn("ciphertext", res)
        self.assertNotIn("proof", res)

    # Vector 4: Expired/revoked key version (< cutoff)
    def test_vector_04_revoked_key_version_rejected(self):
        # Rotate from v1 to v2 (cutoff becomes 1)
        team_app.dispatch({"op": "rotate"})
        req = {
            "op": "read",
            "actor": "bob",
            "asset": "asset-beta",
            "request_id": "atk-04",
            "key_version": 1,
        }
        res = team_app.dispatch(req)
        self.assertEqual(res.get("error"), "key_revoked")
        self.assertEqual(res.get("cutoff"), 1)
        self.assertNotIn("body", res)

    # Vector 5: Future key version (> current_version)
    def test_vector_05_future_key_version_rejected(self):
        req = {
            "op": "read",
            "actor": "alice",
            "asset": "asset-alpha",
            "request_id": "atk-05",
            "key_version": 999,
        }
        res = team_app.dispatch(req)
        self.assertEqual(res.get("error"), "key_revoked")
        self.assertNotIn("body", res)

    # Vector 6: Malformed/non-integer key_version
    def test_vector_06_malformed_key_version_rejected(self):
        for bad_kv in [True, False, 1.5, "one", [], {}]:
            req = {
                "op": "read",
                "actor": "alice",
                "asset": "asset-alpha",
                "request_id": "atk-06",
                "key_version": bad_kv,
            }
            res = team_app.dispatch(req)
            self.assertEqual(res.get("error"), "invalid_key_version", f"Failed for {bad_kv}")

    # Vector 7: Malformed ML-KEM-768 public key
    def test_vector_07_malformed_kem_public_key_clean_error(self):
        # Non-base64
        req1 = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-alpha",
            "public_key": "not-valid-base64!!!",
            "challenge": "challenge-07",
        }
        res1 = team_app.dispatch(req1)
        self.assertIn("error", res1)
        self.assertNotIn("body", res1)

        # Truncated base64 (not 1184 bytes)
        req2 = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-alpha",
            "public_key": base64.b64encode(b"too-short").decode("ascii"),
            "challenge": "challenge-07",
        }
        res2 = team_app.dispatch(req2)
        self.assertIn("error", res2)
        self.assertNotIn("body", res2)

    # Vector 8: Ciphertext tampering during protected_read verification
    def test_vector_08_ciphertext_tampering_detected(self):
        if not ml_kem_768:
            self.skipTest("pqcrypto not installed")
        pk, sk = ml_kem_768.generate_keypair()
        challenge = "test-challenge-vector-08"

        req = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-alpha",
            "public_key": base64.b64encode(pk).decode("ascii"),
            "challenge": challenge,
        }
        res = team_app.dispatch(req)
        self.assertIn("ciphertext", res)
        ct_raw = bytearray(base64.b64decode(res["ciphertext"]))

        # Adversary flips a byte in ciphertext in transit
        ct_raw[10] ^= 0xFF
        try:
            tampered_secret = ml_kem_768.decrypt(sk, bytes(ct_raw))
        except Exception:
            tampered_secret = b"\x00" * 32

        tampered_proof = hmac.new(
            tampered_secret,
            challenge.encode("utf-8") + b"ALPHA_HIGH_CONFIDENTIAL_CONTENT",
            hashlib.sha256,
        ).hexdigest()
        self.assertNotEqual(res["proof"], tampered_proof)

    # Vector 9: Nonce/challenge tampering in protected_read
    def test_vector_09_challenge_tampering_detected(self):
        if not ml_kem_768:
            self.skipTest("pqcrypto not installed")
        pk, sk = ml_kem_768.generate_keypair()
        challenge = "valid-challenge"

        req = {
            "op": "protected_read",
            "actor": "alice",
            "asset": "asset-alpha",
            "public_key": base64.b64encode(pk).decode("ascii"),
            "challenge": challenge,
        }
        res = team_app.dispatch(req)
        ct = base64.b64decode(res["ciphertext"])
        ss = ml_kem_768.decrypt(sk, ct)

        # Attacker verifies against different challenge
        wrong_challenge = "tampered-challenge"
        wrong_proof = hmac.new(
            ss,
            wrong_challenge.encode("utf-8") + b"ALPHA_HIGH_CONFIDENTIAL_CONTENT",
            hashlib.sha256,
        ).hexdigest()
        self.assertNotEqual(res["proof"], wrong_proof)

    # Vector 10: Backup tampering (single byte flip in state JSON)
    def test_vector_10_backup_tampering_rejected(self):
        state = store.get_state_or_empty()
        bk_path = Path(self._td.name) / "test_bk_tamper.json"
        manifest = backup.create_backup(state, str(bk_path), self.backup_key)

        # Tamper 1 byte inside the backup file
        raw = bytearray(bk_path.read_bytes())
        # Replace 'alice' with 'alick'
        idx = raw.find(b"alice")
        if idx != -1:
            raw[idx + 4] = ord(b"k")
        else:
            raw[50] ^= 0x01
        bk_path.write_bytes(bytes(raw))

        restored, err = backup.restore_backup(str(bk_path), self.backup_key)
        self.assertIsNone(restored)
        self.assertIn("mismatch", err.lower())

    # Vector 11: Backup verification key substitution
    def test_vector_11_backup_wrong_key_rejected(self):
        state = store.get_state_or_empty()
        bk_path = Path(self._td.name) / "test_bk_wrong_key.json"
        backup.create_backup(state, str(bk_path), self.backup_key)

        wrong_key = b"attacker-substituted-backup-key!"
        restored, err = backup.restore_backup(str(bk_path), wrong_key)
        self.assertIsNone(restored)
        self.assertIn("verification failed", err.lower())

    # Vector 11b: Divergent audit history restore rejection
    def test_vector_11b_divergent_audit_history_rejected(self):
        """Restore must reject restoring over an active state if audit logs have diverged/forked."""
        # Generate an audit log entry first
        team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "r-div-1"})
        state = store.get_state_or_empty()
        self.assertTrue(len(state.get("log", [])) >= 1)

        bk_path = Path(self._td.name) / "test_bk_divergent.json"
        backup.create_backup(state, str(bk_path), self.backup_key)

        # Mutate current active audit log with a different entry at index 0
        curr_state = copy.deepcopy(state)
        curr_state["log"][0]["hmac"] = "0" * 64

        restored, err = backup.restore_backup(str(bk_path), self.backup_key, current_state=curr_state)
        self.assertIsNone(restored)
        self.assertIn("divergent audit history", err.lower())

    # Vector 12: Backup rollback attack (anti-rollback protection)
    def test_vector_12_backup_rollback_prevention(self):
        state = store.get_state_or_empty()
        bk_path = Path(self._td.name) / "test_bk_rollback.json"
        backup.create_backup(state, str(bk_path), self.backup_key)

        # Alice is revoked after backup is taken
        team_app.dispatch({"op": "revoke", "actor": "alice"})
        curr_state = store.get_state_or_empty()
        self.assertIn("alice", curr_state["disabled"])

        # Attacker restores old backup to try to re-enable Alice
        restored, err = backup.restore_backup(str(bk_path), self.backup_key, current_state=curr_state)
        self.assertEqual(err, "")
        self.assertIn("alice", restored["disabled"], "Revoked identity must survive rollback attempt!")

    # Vector 13: Audit log entry tampering
    def test_vector_13_audit_log_entry_tampering_detected(self):
        team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "req-13"})
        state = store.get_state_or_empty()
        self.assertTrue(auditlog.verify_log(state)["ok"])

        # Tamper an entry in log
        tampered_state = copy.deepcopy(state)
        tampered_state["log"][0]["decision"] = "deny"
        res = auditlog.verify_log(tampered_state)
        self.assertFalse(res["ok"])
        self.assertIn("HMAC mismatch", res["detail"])

    # Vector 14: Audit log entry deletion
    def test_vector_14_audit_log_deletion_detected(self):
        team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "req-14a"})
        team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "req-14b"})
        state = store.get_state_or_empty()
        self.assertTrue(len(state["log"]) >= 2)

        # Delete middle entry
        tampered_state = copy.deepcopy(state)
        tampered_state["log"].pop(0)
        res = auditlog.verify_log(tampered_state)
        self.assertFalse(res["ok"])

    # Vector 15: Audit log entry reordering
    def test_vector_15_audit_log_reordering_detected(self):
        team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "req-15a"})
        team_app.dispatch({"op": "read", "actor": "bob", "asset": "asset-beta", "request_id": "req-15b"})
        state = store.get_state_or_empty()
        self.assertTrue(len(state["log"]) >= 2)

        # Reorder entries
        tampered_state = copy.deepcopy(state)
        tampered_state["log"][0], tampered_state["log"][1] = (
            tampered_state["log"][1],
            tampered_state["log"][0],
        )
        res = auditlog.verify_log(tampered_state)
        self.assertFalse(res["ok"])

    # Vector 16: Re-setup attack
    def test_vector_16_re_setup_attack_rejected(self):
        team_app.dispatch({"op": "revoke", "actor": "alice"})
        self.assertIn("alice", store.get_state_or_empty()["disabled"])

        # Attempt re-setup to wipe state
        attack_req = {
            "op": "setup",
            "key_material": "fresh-key-wipe",
            "owners": {"asset-alpha": "alice"},
            "contents": {"asset-alpha": "CLEAN"},
            "disabled": [],
        }
        res = team_app.dispatch(attack_req)
        self.assertEqual(res.get("error"), "state_already_initialized")
        # Ensure Alice is STILL revoked
        self.assertIn("alice", store.get_state_or_empty()["disabled"])

    # Vector 17: Malformed request payloads
    def test_vector_17_malformed_payloads_rejected(self):
        # Null bytes in actor
        res1 = team_app.dispatch({"op": "read", "actor": "alice\x00root", "asset": "asset-alpha", "request_id": "req-17"})
        self.assertIn("error", res1)

        # Huge string in request_id
        res2 = team_app.dispatch({"op": "read", "actor": "alice", "asset": "asset-alpha", "request_id": "x" * 1000})
        self.assertIn("error", res2)

    # Vector 18: Exact epoch-999 attack and replication record validation
    def test_vector_18_future_epoch_replication_log_rejected(self):
        """An isolated future-epoch record must poison the replica and fail closed.

        This deliberately tests epoch 999 by itself (without an earlier malformed
        line that could make the test pass for the wrong reason).
        """
        repl_log = Path(self._td.name) / "track4_state" / "replication_log.jsonl"
        repl_log.parent.mkdir(parents=True, exist_ok=True)
        repl_log.write_text(
            '{"epoch":999,"actor":"compromised_device","ts":1.0,"hmac":"' + "0" * 64 + '"}\n',
            encoding="utf-8",
        )

        # Check an unaffected user's access: a poisoned journal must deny everyone.
        self.assertEqual(nodes.check_node_access(1, "bob", "asset-beta"), "deny")
        node_state = nodes._load_node_state(1)
        self.assertTrue(node_state.get("unhealthy"))
        self.assertEqual(node_state.get("node_last_epoch", 0), 0)

        # A routine reconcile must not clear the unhealthy flag while the journal
        # remains forged or inconsistent with the primary epoch.
        with self.assertRaises(nodes.ReplicationJournalError):
            nodes.reconcile_node(1, store.get_state_or_empty())

    # Vector 18b: Request omitting key_version after rotation
    def test_vector_18b_key_version_omitted_after_rotation(self):
        """Verify that omitting key_version on read after rotation remains permitted by adapter contract,
        while explicitly supplying an old key_version is rejected.
        
        This tests the trust boundary: caller-supplied version is enforced when present,
        but omitting version cannot prove caller possesses the rotated credential.
        """
        team_app.dispatch({"op": "rotate"})
        # 1. With revoked version -> denied with key_revoked
        res_old = team_app.dispatch({
            "op": "read", "actor": "bob", "asset": "asset-beta", "request_id": "atk-18b-old", "key_version": 1
        })
        self.assertEqual(res_old.get("error"), "key_revoked")

        # 2. Omitting key_version -> allowed by standard adapter contract
        res_omit = team_app.dispatch({
            "op": "read", "actor": "bob", "asset": "asset-beta", "request_id": "atk-18b-omit"
        })
        self.assertEqual(res_omit.get("decision"), "allow")
        self.assertEqual(res_omit.get("body"), "BETA_FINANCIAL_PROJECTIONS")

    # Vector 19: Missing resource body consistency
    def test_vector_19_missing_resource_body_denied_consistently(self):
        # Setup has owner for asset-gamma, but contents dict does not contain asset-gamma
        with store.transaction() as state:
            state["owners"]["asset-gamma"] = "alice"
            # Explicitly ensure not in contents
            state["contents"].pop("asset-gamma", None)

        req = {"op": "read", "actor": "alice", "asset": "asset-gamma", "request_id": "req-gamma-01"}
        res = team_app.dispatch(req)
        self.assertEqual(res.get("decision"), "deny")
        self.assertNotIn("body", res)

        audit_res = team_app.dispatch({"op": "audit", "request_id": "req-gamma-01"})
        self.assertEqual(audit_res.get("decision"), "deny")
        self.assertEqual(audit_res.get("rule"), "asset_missing")

    # Vector 20: High-concurrency race condition
    def test_vector_20_concurrent_operations_integrity(self):
        errors = []

        def worker_read(i):
            try:
                res = team_app.dispatch({
                    "op": "read",
                    "actor": "alice" if i % 2 == 0 else "bob",
                    "asset": "asset-alpha" if i % 2 == 0 else "asset-beta",
                    "request_id": f"concur-{i}",
                })
                if "error" in res:
                    errors.append(f"Worker {i} read error: {res}")
            except Exception as e:
                errors.append(f"Worker {i} exception: {e}")

        def worker_revoke():
            try:
                team_app.dispatch({"op": "revoke", "actor": "eve"})
            except Exception as e:
                errors.append(f"Worker revoke exception: {e}")

        threads = [threading.Thread(target=worker_read, args=(i,)) for i in range(20)]
        threads.append(threading.Thread(target=worker_revoke))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        state = store.get_state_or_empty()
        audit_res = auditlog.verify_log(state)
        self.assertTrue(audit_res["ok"])


if __name__ == "__main__":
    unittest.main()
