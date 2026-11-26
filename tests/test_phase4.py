"""Phase 4 tests: key rotation, multi-node revocation, backup integrity.

Run with:  python -m unittest tests/test_phase4.py
All test data is synthetic, generated at test time (no hard-coded secrets).
"""

import hashlib
import hmac
import json
import os
import secrets
import shutil
import tempfile
import unittest

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import backup, keyring, nodes, store
from team_app import dispatch


def call(req: dict, state_dir: str) -> dict:
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = state_dir
    try:
        return dispatch(req)
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


def _load(td: str) -> dict:
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = td
    try:
        return store.load()
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


def _save(td: str, state: dict) -> None:
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = td
    try:
        store.save(state)
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


# ── Key rotation tests ────────────────────────────────────────────────────────

def _proc_worker_revoke(td: str, actor: str):
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = td
    try:
        dispatch({"op": "revoke", "actor": actor})
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


def _proc_worker_restore(td: str, bk_path: str, vkey_hex: str):
    from tools.backup_restore import main as br_main
    br_main(["restore", "--in", bk_path, "--key", vkey_hex, "--state-dir", td])


class TestKeyRotation(unittest.TestCase):

    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._actor = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._body  = secrets.token_hex(16)
        call({"op": "setup",
              "owners": {self._asset: self._actor},
              "contents": {self._asset: self._body},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)

    def test_initial_key_version_is_1(self):
        state = _load(self._td)
        self.assertEqual(keyring.current_version(state), 1)
        self.assertEqual(keyring.cutoff_version(state), 0)

    def test_rotate_bumps_version_and_sets_cutoff(self):
        resp = call({"op": "rotate"}, self._td)
        self.assertTrue(resp.get("rotated"))
        self.assertEqual(resp["old_version"], 1)
        self.assertEqual(resp["new_version"], 2)
        self.assertEqual(resp["cutoff"], 1)
        self.assertEqual(resp["grace_period"], "none")

        state = _load(self._td)
        self.assertEqual(keyring.current_version(state), 2)
        self.assertEqual(keyring.cutoff_version(state), 1)

    def test_old_version_rejected_after_cutoff(self):
        """Requests specifying key_version=1 must be rejected after rotation."""
        call({"op": "rotate"}, self._td)
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset,
                     "request_id": "r-oldkey",
                     "key_version": 1}, self._td)
        self.assertEqual(resp.get("error"), "key_revoked",
                         f"Expected key_revoked, got: {resp}")

    def test_current_version_accepted_after_rotation(self):
        """Requests using the new version must succeed after rotation."""
        resp_rotate = call({"op": "rotate"}, self._td)
        new_ver = resp_rotate["new_version"]
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset,
                     "request_id": "r-newkey",
                     "key_version": new_ver}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._body)

    def test_read_without_key_version_always_works(self):
        """Normal reads without an explicit key_version always use current — never rejected."""
        call({"op": "rotate"}, self._td)
        call({"op": "rotate"}, self._td)   # rotate twice
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset,
                     "request_id": "r-noversion"}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._body)

    def test_multiple_rotations_increase_version(self):
        for expected_ver in range(2, 5):
            resp = call({"op": "rotate"}, self._td)
            self.assertEqual(resp["new_version"], expected_ver)

    def test_in_flight_access_survives_rotation(self):
        """An authorized read without explicit key_version still works during/after rotation.

        This demonstrates that normal in-flight transfers continue during rotation:
        the access policy (owner list) is unchanged; only explicit old-version
        requests are cut off.
        """
        # Read before rotation.
        r1 = call({"op": "read", "actor": self._actor, "asset": self._asset,
                   "request_id": "r-inflight-pre"}, self._td)
        self.assertEqual(r1["decision"], "allow")
        # Rotate.
        call({"op": "rotate"}, self._td)
        # Read after rotation (no key_version specified → always uses current).
        r2 = call({"op": "read", "actor": self._actor, "asset": self._asset,
                   "request_id": "r-inflight-post"}, self._td)
        self.assertEqual(r2["decision"], "allow",
                         "In-flight access must continue after rotation")
        self.assertEqual(r2["body"], self._body)

    def test_future_version_rejected(self):
        """Requests specifying a future key_version (e.g. 999 when current is 1) must be rejected."""
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset,
                     "request_id": "r-futurekey",
                     "key_version": 999}, self._td)
        self.assertEqual(resp.get("error"), "key_revoked")

    def test_invalid_key_version_types_rejected(self):
        """Non-integer, boolean, or float key_version must return invalid_key_version."""
        for invalid_kv in (True, False, 1.5, "not-a-number"):
            resp = call({"op": "read", "actor": self._actor,
                         "asset": self._asset,
                         "request_id": "r-bad-type",
                         "key_version": invalid_kv}, self._td)
            self.assertEqual(resp.get("error"), "invalid_key_version")

    def test_rotate_before_setup_raises_error(self):
        """Calling rotate() on uninitialized state must fail closed and refuse to create keys."""
        with self.assertRaises(ValueError):
            keyring.rotate({})

    def test_audit_key_changes_after_rotation(self):
        """The audit_key (derived HMAC key) must differ after rotation."""
        state_before = _load(self._td)
        key_before = state_before["audit_key"]
        call({"op": "rotate"}, self._td)
        state_after = _load(self._td)
        key_after = state_after["audit_key"]
        self.assertNotEqual(key_before, key_after,
                            "audit_key must change after rotation")


# ── Multi-node revocation tests ───────────────────────────────────────────────

class TestMultiNodeRevocation(unittest.TestCase):

    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._actor = secrets.token_hex(8)
        self._peer  = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._other = secrets.token_hex(8)
        call({"op": "setup",
              "owners": {self._asset: self._actor, self._other: self._peer},
              "contents": {self._asset: "data", self._other: "peer-data"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        # Seed replica nodes.
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            ps = store.load()
            for nid in range(3):
                ns = dict(ps)
                ns["node_id"] = nid
                ns["node_last_epoch"] = 0
                nodes._save_node_state(nid, ns)
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)

    def test_all_nodes_allow_before_revocation(self):
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            for nid in range(3):
                self.assertEqual(
                    nodes.check_node_access(nid, self._actor, self._asset),
                    "allow", f"node_{nid} should allow before revoke"
                )
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def test_all_nodes_deny_after_revocation(self):
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            call({"op": "revoke", "actor": self._actor}, self._td)
            ps = store.load()
            nodes.propagate_revocation(self._actor, ps, n_nodes=3)
            store.save(ps)
            for nid in range(3):
                self.assertEqual(
                    nodes.check_node_access(nid, self._actor, self._asset),
                    "deny", f"node_{nid} should deny after revoke"
                )
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def test_peer_access_retained_on_all_nodes_after_revocation(self):
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            call({"op": "revoke", "actor": self._actor}, self._td)
            ps = store.load()
            nodes.propagate_revocation(self._actor, ps, n_nodes=3)
            store.save(ps)
            for nid in range(3):
                self.assertEqual(
                    nodes.check_node_access(nid, self._peer, self._other),
                    "allow", f"peer on node_{nid} must retain access"
                )
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def test_propagation_timing_reported(self):
        """propagate_revocation must return timing in ms with clock source named."""
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            ps = store.load()
            result = nodes.propagate_revocation(self._actor, ps, n_nodes=3)
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old
        self.assertIn("timing_ms", result)
        self.assertIn("clock_source", result)
        self.assertIn("max_propagation_ms", result)
        self.assertIn("monotonic_ns", result["clock_source"])
        # All timing values must be non-negative.
        for v in result["timing_ms"].values():
            self.assertGreaterEqual(v, 0.0)


# ── Backup integrity tests ────────────────────────────────────────────────────

class TestBackupIntegrity(unittest.TestCase):

    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._bk  = tempfile.mkdtemp()
        self._actor = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._body  = secrets.token_hex(16)
        self._ver_key = secrets.token_bytes(32)
        call({"op": "setup",
              "owners": {self._asset: self._actor},
              "contents": {self._asset: self._body},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)
        shutil.rmtree(self._bk, ignore_errors=True)

    def _backup_path(self):
        return os.path.join(self._bk, "state.bak.json")

    def test_backup_creates_file_with_sha256_and_hmac(self):
        state = _load(self._td)
        info = backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
        self.assertIn("sha256", info)
        self.assertEqual(len(info["sha256"]), 64)
        self.assertTrue(os.path.exists(self._backup_path()))

    def test_backup_file_has_600_permissions(self):
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
        mode = os.stat(self._backup_path()).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_restore_valid_backup_succeeds(self):
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
        restored, err = backup.restore_backup(self._backup_path(), verification_key=self._ver_key)
        self.assertEqual(err, "", f"Expected no error, got: {err}")
        self.assertIsNotNone(restored)
        self.assertEqual(restored["contents"].get(self._asset), self._body)

    def test_missing_verification_key_refuses_backup_and_restore(self):
        state = _load(self._td)
        old_env = os.environ.pop("BACKUP_VERIFICATION_KEY", None)
        try:
            with self.assertRaises(ValueError):
                backup.create_backup(state, self._backup_path(), verification_key=None)
            
            # Now create with explicit key
            backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
            # Restore without key must be refused
            restored, err = backup.restore_backup(self._backup_path(), verification_key=None)
            self.assertIsNone(restored)
            self.assertIn("missing", err.lower())
        finally:
            if old_env:
                os.environ["BACKUP_VERIFICATION_KEY"] = old_env

    def test_incorrect_external_verification_key_refuses_restore(self):
        """Restore with an incorrect verification key must fail HMAC check."""
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
        wrong_key = secrets.token_bytes(32)
        restored, err = backup.restore_backup(self._backup_path(), verification_key=wrong_key)
        self.assertIsNone(restored)
        self.assertIn("hmac verification failed", err.lower())

    def test_attacker_recomputing_digest_with_substituted_key_refused(self):
        """An attacker who modifies the state and re-signs with their own key must be rejected."""
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)

        with open(self._backup_path(), "r") as f:
            data = json.load(f)

        attacker_key = secrets.token_bytes(32)
        data["state"]["contents"][self._asset] = "maliciously-injected-content"
        attacker_canon = json.dumps(data["state"], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        attacker_sha = hashlib.sha256(attacker_canon.encode("utf-8")).hexdigest()
        data["sha256"] = attacker_sha
        data["hmac"] = hmac.new(attacker_key, attacker_sha.encode("utf-8"), hashlib.sha256).hexdigest()

        with open(self._backup_path(), "w") as f:
            json.dump(data, f)

        restored, err = backup.restore_backup(self._backup_path(), verification_key=self._ver_key)
        self.assertIsNone(restored)
        self.assertIn("hmac verification failed", err.lower())

    def test_flip_one_byte_detected(self):
        """Flipping one byte in the backup file must cause restore to fail."""
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)

        with open(self._backup_path(), "rb") as fh:
            raw = bytearray(fh.read())
        body_bytes = self._body.encode()
        idx = raw.find(body_bytes)
        self.assertGreater(idx, 0, "body not found in backup")
        raw[idx] ^= 0x01
        with open(self._backup_path(), "wb") as f:
            f.write(raw)

        restored, err = backup.restore_backup(self._backup_path(), verification_key=self._ver_key)
        self.assertIsNone(restored, "Tampered backup should not be loadable")
        self.assertNotEqual(err, "", "Should report an error on tampered backup")
        self.assertIn("mismatch", err.lower())

    def test_tampered_hmac_tag_detected(self):
        """Tampering with only the HMAC authentication tag must cause restore to fail."""
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)

        with open(self._backup_path(), "r") as f:
            data = json.load(f)
        data["hmac"] = ("0" if data["hmac"][0] != "0" else "1") + data["hmac"][1:]
        with open(self._backup_path(), "w") as f:
            json.dump(data, f)

        restored, err = backup.restore_backup(self._backup_path(), verification_key=self._ver_key)
        self.assertIsNone(restored)
        self.assertIn("hmac verification failed", err.lower())

    def test_truncated_backup_fails(self):
        """A truncated backup file must not be restorable."""
        state = _load(self._td)
        backup.create_backup(state, self._backup_path(), verification_key=self._ver_key)
        with open(self._backup_path(), "rb") as fh:
            raw = fh.read()
        with open(self._backup_path(), "wb") as f:
            f.write(raw[:len(raw) // 2])
        restored, err = backup.restore_backup(self._backup_path(), verification_key=self._ver_key)
        self.assertIsNone(restored)
        self.assertNotEqual(err, "")

    def test_missing_backup_file_returns_error(self):
        restored, err = backup.restore_backup("/nonexistent/path/backup.json", verification_key=self._ver_key)
        self.assertIsNone(restored)
        self.assertNotEqual(err, "")

    def test_anti_rollback_preserves_revocation_after_old_backup_restore(self):
        """CRITICAL: Restoring an older backup must NEVER resurrect a revoked identity."""
        # 1. Create a backup while actor is allowed
        state_pre = _load(self._td)
        backup.create_backup(state_pre, self._backup_path(), verification_key=self._ver_key)

        # 2. Revoke the actor
        call({"op": "revoke", "actor": self._actor}, self._td)
        r_denied = call({"op": "read", "actor": self._actor,
                         "asset": self._asset, "request_id": "r-post-revoke"}, self._td)
        self.assertEqual(r_denied["decision"], "deny")

        # 3. Restore older backup using anti-rollback (passing current state)
        current_state = _load(self._td)
        restored_state, err = backup.restore_backup(
            self._backup_path(), verification_key=self._ver_key, current_state=current_state
        )
        self.assertEqual(err, "")
        _save(self._td, restored_state)

        # 4. Anti-rollback check: actor MUST STILL BE DENIED!
        r_post_restore = call({"op": "read", "actor": self._actor,
                              "asset": self._asset, "request_id": "r-post-restore"}, self._td)
        self.assertEqual(r_post_restore["decision"], "deny",
                         "SECURITY FAILURE: Restoring an older backup re-enabled a revoked identity!")
        self.assertNotIn("body", r_post_restore)

    def test_anti_rollback_preserves_key_cutoff_after_old_backup_restore(self):
        """CRITICAL: Restoring an older backup must NEVER re-enable a revoked key version."""
        # 1. Initial key version is 1; create backup
        state_v1 = _load(self._td)
        backup.create_backup(state_v1, self._backup_path(), verification_key=self._ver_key)

        # 2. Rotate keys: new version 2, cutoff 1
        call({"op": "rotate"}, self._td)
        r_old_ver = call({"op": "read", "actor": self._actor,
                          "asset": self._asset, "request_id": "r-v1-post-rotate",
                          "key_version": 1}, self._td)
        self.assertEqual(r_old_ver.get("error"), "key_revoked")

        # 3. Restore the old v1 backup
        current_state = _load(self._td)
        restored_state, err = backup.restore_backup(
            self._backup_path(), verification_key=self._ver_key, current_state=current_state
        )
        self.assertEqual(err, "")
        _save(self._td, restored_state)

        # 4. Anti-rollback check: key_version 1 MUST STILL BE REJECTED!
        r_v1_post_restore = call({"op": "read", "actor": self._actor,
                                  "asset": self._asset, "request_id": "r-v1-post-restore",
                                  "key_version": 1}, self._td)
        self.assertEqual(r_v1_post_restore.get("error"), "key_revoked",
                         "SECURITY FAILURE: Restoring an older backup lowered key cutoff!")

    def test_anti_rollback_preserves_audit_chain_active_key_and_events(self):
        """CRITICAL: Restoring an older backup must NEVER lose newer audit history or active audit_key."""
        from track4 import auditlog

        # 1. Create backup at state v1
        state_v1 = _load(self._td)
        backup.create_backup(state_v1, self._backup_path(), verification_key=self._ver_key)
        initial_log_len = len(state_v1.get("log", []))

        # 2. Perform rotation and new operational activities in current state
        call({"op": "rotate"}, self._td)
        call({"op": "read", "actor": self._actor, "asset": self._asset, "request_id": "r-after-rot", "key_version": 2}, self._td)
        call({"op": "revoke", "actor": self._actor}, self._td)

        state_newer = _load(self._td)
        newer_audit_key = state_newer["audit_key"]
        newer_log_len = len(state_newer["log"])
        self.assertGreater(newer_log_len, initial_log_len)

        # Verify current log is valid
        ver_before = auditlog.verify_log(state_newer)
        self.assertTrue(ver_before["ok"])

        # 3. Restore the pre-rotation older backup with anti-rollback
        restored_state, err = backup.restore_backup(
            self._backup_path(), verification_key=self._ver_key, current_state=state_newer
        )
        self.assertEqual(err, "")
        _save(self._td, restored_state)

        # 4. Verify that:
        # a) Active audit key was NOT reverted to v1
        self.assertEqual(restored_state["audit_key"], newer_audit_key)
        # b) Newer log entries were NOT dropped or truncated
        self.assertEqual(len(restored_state["log"]), newer_log_len)
        # c) Post-rotation read event is preserved and queryable
        audit_lookup = call({"op": "audit", "request_id": "r-after-rot"}, self._td)
        self.assertEqual(audit_lookup.get("decision"), "allow")
        # d) The entire audit log continues to cryptographically verify across all rotations!
        ver_after = auditlog.verify_log(restored_state)
        self.assertTrue(ver_after["ok"], f"Audit log verification failed after restore: {ver_after}")

    def test_multiprocess_atomic_restore_preserves_concurrent_revocation(self):
        """Concurrent process doing revocation while restore is running must be preserved atomically."""
        import multiprocessing

        # 1. Setup backup
        state_pre = _load(self._td)
        backup.create_backup(state_pre, self._backup_path(), verification_key=self._ver_key)

        actor_to_revoke = "target-actor-" + secrets.token_hex(4)
        with store.transaction() as s:
            s.setdefault("owners", {})["some-asset"] = [actor_to_revoke]

        ctx = multiprocessing.get_context("spawn")
        p_rev = ctx.Process(target=_proc_worker_revoke, args=(self._td, actor_to_revoke))
        p_res = ctx.Process(target=_proc_worker_restore, args=(self._td, self._backup_path(), self._ver_key.hex()))

        p_rev.start()
        p_res.start()
        p_rev.join(timeout=5)
        p_res.join(timeout=5)

        # Check final state: target-actor MUST be disabled
        final_state = _load(self._td)
        self.assertIn(actor_to_revoke, final_state.get("disabled", []))


if __name__ == "__main__":
    unittest.main()
