"""Focused regression tests for authenticated replication journal handling."""

import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path

from track4 import backup, nodes, store
import team_app


class TestReplicationJournalHardening(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self._old_state_dir = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td.name
        self.actor = "alice"
        self.peer = "bob"
        self.asset = "asset-alice"
        self.peer_asset = "asset-bob"
        result = team_app.dispatch({
            "op": "setup",
            "key_material": secrets.token_hex(32),
            "owners": {self.asset: self.actor, self.peer_asset: self.peer},
            "contents": {self.asset: "a", self.peer_asset: "b"},
            "disabled": [],
        })
        if result.get("ready") is not True:
            raise AssertionError(result)
        state = store.get_state_or_empty()
        for node_id in range(3):
            node_state = dict(state)
            node_state["node_id"] = node_id
            node_state["node_last_epoch"] = 0
            node_state.pop("node_last_hmac", None)
            node_state["unhealthy"] = False
            nodes._save_node_state(node_id, node_state)

    def tearDown(self):
        if self._old_state_dir is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = self._old_state_dir
        self._td.cleanup()

    def test_isolated_future_epoch_999_is_rejected(self):
        path = Path(self._td.name) / "track4_state" / "replication_log.jsonl"
        path.write_text(json.dumps({
            "epoch": 999,
            "actor": "attacker",
            "ts": 1.0,
            "hmac": "0" * 64,
        }) + "\n", encoding="utf-8")
        self.assertEqual(nodes.check_node_access(0, self.peer, self.peer_asset), "deny")
        state = nodes._load_node_state(0)
        self.assertTrue(state["unhealthy"])
        self.assertEqual(state["node_last_epoch"], 0)

    def test_forged_local_high_water_mark_is_rejected(self):
        team_app.dispatch({"op": "revoke", "actor": self.actor})
        node_state = nodes._load_node_state(1)
        node_state["node_last_epoch"] = 999
        node_state["node_last_hmac"] = "f" * 64
        node_state["unhealthy"] = False
        node_state.pop("unhealthy_reason", None)
        nodes._save_node_state(1, node_state)
        self.assertEqual(nodes.check_node_access(1, self.peer, self.peer_asset), "deny")
        poisoned = nodes._load_node_state(1)
        self.assertTrue(poisoned["unhealthy"])
        self.assertEqual(poisoned["node_last_epoch"], 999)
        # Explicit reconciliation may rebuild the checkpoint from the trusted
        # primary and fully authenticated journal, but not from local state.
        nodes.reconcile_node(1, store.get_state_or_empty())
        repaired = nodes._load_node_state(1)
        self.assertFalse(repaired["unhealthy"])
        self.assertEqual(repaired["node_last_epoch"], 1)
        self.assertEqual(nodes.check_node_access(1, self.peer, self.peer_asset), "allow")

    def test_journal_tampering_and_truncation_fail_closed(self):
        team_app.dispatch({"op": "revoke", "actor": self.actor})
        path = Path(self._td.name) / "track4_state" / "replication_log.jsonl"
        valid = path.read_text(encoding="utf-8")
        path.write_text(valid.rstrip("\n"), encoding="utf-8")
        self.assertEqual(nodes.check_node_access(2, self.peer, self.peer_asset), "deny")
        self.assertTrue(nodes._load_node_state(2)["unhealthy"])

    def test_replication_authentication_survives_audit_key_rotation(self):
        team_app.dispatch({"op": "revoke", "actor": self.actor})
        team_app.dispatch({"op": "rotate"})
        team_app.dispatch({"op": "revoke", "actor": self.peer})
        # A fresh node must validate every historical record even though audit_key
        # has changed since the first replication event.
        fresh = dict(store.get_state_or_empty())
        fresh["node_id"] = 7
        fresh["node_last_epoch"] = 0
        fresh.pop("node_last_hmac", None)
        fresh["unhealthy"] = False
        nodes._save_node_state(7, fresh)
        self.assertEqual(nodes.check_node_access(7, self.actor, self.asset), "deny")
        self.assertEqual(nodes.check_node_access(7, self.peer, self.peer_asset), "deny")
        self.assertFalse(nodes._load_node_state(7).get("unhealthy"))

    def test_reconcile_refuses_primary_journal_epoch_mismatch(self):
        state = store.get_state_or_empty()
        state["replication_epoch"] = 999
        with self.assertRaises(nodes.ReplicationJournalError):
            nodes.reconcile_node(0, state)

    def test_backup_restore_preserves_replication_key_and_epoch(self):
        backup_path = Path(self._td.name) / "replication-backup.json"
        backup_key = secrets.token_bytes(32)
        before = store.get_state_or_empty()
        backup.create_backup(before, str(backup_path), backup_key)
        team_app.dispatch({"op": "revoke", "actor": self.actor})
        current = store.get_state_or_empty()
        restored, error = backup.restore_backup(str(backup_path), backup_key, current_state=current)
        self.assertEqual(error, "")
        self.assertEqual(restored["replication_key"], current["replication_key"])
        self.assertEqual(restored["replication_epoch"], current["replication_epoch"])
        self.assertIn(self.actor, restored["disabled"])

    def test_concurrent_replica_reads_and_revocation_finish_fail_closed(self):
        import threading
        errors = []
        start = threading.Event()

        def reader():
            start.wait()
            try:
                for _ in range(50):
                    nodes.check_node_access(0, self.actor, self.asset)
            except Exception as exc:  # pragma: no cover - asserted empty below
                errors.append(exc)

        threads = [threading.Thread(target=reader) for _ in range(6)]
        for thread in threads:
            thread.start()
        start.set()
        team_app.dispatch({"op": "revoke", "actor": self.actor})
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        for node_id in range(3):
            self.assertEqual(nodes.check_node_access(node_id, self.actor, self.asset), "deny")
            self.assertEqual(nodes.check_node_access(node_id, self.peer, self.peer_asset), "allow")


if __name__ == "__main__":
    unittest.main()
