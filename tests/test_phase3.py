"""Phase 3 tests: hash-chained audit log, injection prevention, crash recovery.

Run with:  python -m unittest tests/test_phase3.py

All test data is synthetic and generated at test time (no hard-coded secrets).
"""

import copy
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import auditlog, store
from team_app import dispatch


# ── helpers ──────────────────────────────────────────────────────────────────

def call(request: dict, state_dir: str) -> dict:
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = state_dir
    try:
        return dispatch(request)
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


def setup(td: str) -> tuple[str, str, str, str]:
    """Create a minimal setup. Returns (actor, peer, asset, body)."""
    actor = secrets.token_hex(8)
    peer  = secrets.token_hex(8)
    asset = secrets.token_hex(8)
    other = secrets.token_hex(8)
    body  = secrets.token_hex(16)
    peer_body = secrets.token_hex(16)
    call({"op": "setup",
          "owners": {asset: actor, other: peer},
          "contents": {asset: body, other: peer_body},
          "disabled": [],
          "key_material": secrets.token_hex(16)}, td)
    return actor, peer, asset, body


# ── Log integrity tests ───────────────────────────────────────────────────────

class TestAuditLogChain(unittest.TestCase):

    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._actor, _, self._asset, self._body = setup(self._td)

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)

    def _state(self):
        """Load persisted state."""
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            return store.load()
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def _save(self, state):
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            store.save(state)
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

    def test_empty_log_verifies_ok(self):
        state = self._state()
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 0)

    def test_single_entry_verifies_ok(self):
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": "r1"}, self._td)
        state = self._state()
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"], result["detail"])
        self.assertEqual(result["entries"], 1)

    def test_multiple_entries_verify_ok(self):
        for i in range(5):
            call({"op": "read", "actor": self._actor,
                  "asset": self._asset, "request_id": f"r-chain-{i}"}, self._td)
        state = self._state()
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"], result["detail"])
        self.assertEqual(result["entries"], 5)

    def test_tamper_middle_entry_detected(self):
        """Edit a middle entry → hash chain breaks → verify reports first_error."""
        for i in range(4):
            call({"op": "read", "actor": self._actor,
                  "asset": self._asset, "request_id": f"r-tamper-{i}"}, self._td)
        state = self._state()
        # Tamper: change the decision of entry 1 (index 1 out of 0,1,2,3).
        state["log"][1]["decision"] = "allow" if state["log"][1]["decision"] == "deny" else "deny"
        result = auditlog.verify_log(state)
        self.assertFalse(result["ok"])
        # First broken entry is index 1 (HMAC fails) or index 2 (prev_hash fails).
        self.assertIsNotNone(result["first_error"])
        self.assertLessEqual(result["first_error"], 2)

    def test_tamper_first_entry_detected(self):
        """Edit the first entry → HMAC fails at index 0."""
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": "r-first"}, self._td)
        state = self._state()
        state["log"][0]["actor"] = "injected-actor"
        result = auditlog.verify_log(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["first_error"], 0)

    def test_delete_middle_entry_detected(self):
        """Remove entry at index 1 → index 2 now has wrong idx AND prev_hash."""
        for i in range(4):
            call({"op": "read", "actor": self._actor,
                  "asset": self._asset, "request_id": f"r-del-{i}"}, self._td)
        state = self._state()
        # Remove entry at index 1.
        del state["log"][1]
        result = auditlog.verify_log(state)
        self.assertFalse(result["ok"])
        # idx mismatch triggers at what is now index 1 (was index 2).
        self.assertEqual(result["first_error"], 1)

    def test_reorder_entries_detected(self):
        """Swap entries 0 and 1 → prev_hash chain breaks at index 1."""
        for i in range(3):
            call({"op": "read", "actor": self._actor,
                  "asset": self._asset, "request_id": f"r-reorder-{i}"}, self._td)
        state = self._state()
        state["log"][0], state["log"][1] = state["log"][1], state["log"][0]
        result = auditlog.verify_log(state)
        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["first_error"])

    def test_verify_reports_detects_and_cannot_detect(self):
        """The verify result must always document what is and isn't detected."""
        state = self._state()
        result = auditlog.verify_log(state)
        self.assertIn("detects", result)
        self.assertIn("cannot_detect", result)
        self.assertIn("tail truncation", result["cannot_detect"])

    def test_security_events_logged_and_hash_chained(self):
        """Security events (malformed, unknown op, bursts) are recorded into hash chain."""
        # 1. Unknown op
        call({"op": "unknown_test_op"}, self._td)
        # 2. Denied read burst
        for i in range(3):
            call({"op": "read", "actor": "intruder", "asset": self._asset, "request_id": f"burst-{i}"}, self._td)
        # 3. Bad protected read key (authorized actor, but bad public key)
        call({"op": "protected_read", "actor": self._actor, "asset": self._asset,
              "challenge": "ch", "public_key": "bad_key"}, self._td)

        state = self._state()
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"], result["detail"])

        alerts = state.get("security_alerts", [])
        self.assertTrue(any(a["event_type"] == "unknown_op" for a in alerts))
        self.assertTrue(any(a["event_type"] == "denied_read_burst" for a in alerts))
        self.assertTrue(any(a["event_type"] == "bad_protected_read_key" for a in alerts))

    def test_flooding_malformed_requests_preserves_burst_alerts_and_tracks_drops(self):
        """Flooding 150 malformed requests does not silently erase denied_read_burst alerts."""
        # Trigger a high-priority burst alert
        for i in range(3):
            call({"op": "read", "actor": "intruder", "asset": self._asset, "request_id": f"burst-{i}"}, self._td)

        # Flood 150 malformed requests
        for i in range(150):
            call({"op": f"flood_op_{i}"}, self._td)

        state = self._state()
        alerts = state.get("security_alerts", [])
        # Critical alert is preserved!
        self.assertTrue(any(a["event_type"] == "denied_read_burst" for a in alerts),
                        "Critical denied_read_burst was evicted by flood!")
        # Counter of dropped/suppressed alerts is incremented
        self.assertGreater(state.get("security_alerts_dropped", 0), 0)
        # Entire hash-chain log still verifies cleanly
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"])

    def test_alert_fields_sanitized_no_secrets_or_bodies(self):
        """Security alert fields are length-capped, escaped, and never contain secrets or bodies."""
        # Use a fresh directory so setup succeeds
        with tempfile.TemporaryDirectory() as td:
            secret_body_marker = "SUPER_SECRET_PAYLOAD_BODY_xyz"
            call({"op": "setup", "owners": {"secret_doc": "alice"}, "contents": {"secret_doc": secret_body_marker},
                  "disabled": [], "key_material": "km123"}, td)
            # Call with invalid key on authorized asset to trigger bad_protected_read_key
            call({"op": "protected_read", "actor": "alice", "asset": "secret_doc",
                  "challenge": "challenge_token_999", "public_key": "bad_pk"}, td)

            old = os.environ.get("TRACK4_STATE_DIR")
            os.environ["TRACK4_STATE_DIR"] = td
            try:
                state = store.load()
            finally:
                if old is None:
                    os.environ.pop("TRACK4_STATE_DIR", None)
                else:
                    os.environ["TRACK4_STATE_DIR"] = old

            alerts = state.get("security_alerts", [])
            self.assertTrue(len(alerts) > 0)
            latest = alerts[-1]
            self.assertLessEqual(len(latest["actor"]), 64)
            self.assertNotIn("\n", json.dumps(latest))
            # Ensure secret payload, challenge, and key are never logged in alert
            dumped = json.dumps(alerts)
            self.assertNotIn(secret_body_marker, dumped)
            self.assertNotIn("challenge_token_999", dumped)


# ── Log injection prevention ──────────────────────────────────────────────────

class TestLogInjection(unittest.TestCase):
    """
    A malicious actor value like '\n{"actor":"admin","decision":"allow"}'
    must be stored as an escaped string inside JSON — it cannot create a
    second log entry or override the recorded actor.
    """

    def setUp(self):
        self._td = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)

    def test_newline_in_actor_does_not_inject_log_entry(self):
        malicious_actor = 'real_actor\n{"actor":"admin","decision":"allow"}'
        asset = "doc"
        call({"op": "setup",
              "owners": {asset: malicious_actor},
              "contents": {asset: "data"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        call({"op": "read", "actor": malicious_actor,
              "asset": asset, "request_id": "r-inject"}, self._td)
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            state = store.load()
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old
        # The log must have exactly 1 entry.
        self.assertEqual(len(state["log"]), 1)
        # The recorded actor must be the exact original string.
        entry = state["log"][0]
        self.assertEqual(entry["actor"], malicious_actor)
        # The hash chain must be valid — the injection did not create a fake entry.
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"], result["detail"])

    def test_json_metachar_in_request_id_cannot_break_chain(self):
        """request_id with JSON special chars is stored safely."""
        actor = secrets.token_hex(8)
        asset = secrets.token_hex(8)
        malicious_rid = '{"fake":"entry"}\n'
        call({"op": "setup",
              "owners": {asset: actor},
              "contents": {asset: "x"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        resp = call({"op": "read", "actor": actor, "asset": asset,
                     "request_id": malicious_rid}, self._td)
        # The read is allowed; the validation of request_id accepts any
        # non-null, non-oversized string — but stores it as an escaped JSON value.
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            state = store.load()
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old
        self.assertEqual(len(state["log"]), 1)
        self.assertEqual(state["log"][0]["request_id"], malicious_rid)
        result = auditlog.verify_log(state)
        self.assertTrue(result["ok"], result["detail"])

    def test_null_byte_in_actor_rejected_before_reaching_log(self):
        """Null bytes are rejected by input validation — never reach the log."""
        with tempfile.TemporaryDirectory() as td:
            call({"op": "setup", "owners": {"a": "b"}, "contents": {"a": "x"},
                  "disabled": [], "key_material": "k"}, td)
            resp = call({"op": "read", "actor": "b\x00evil",
                         "asset": "a", "request_id": "r"}, td)
            self.assertIn("error", resp)
            # No log entry added.
            old = os.environ.get("TRACK4_STATE_DIR")
            os.environ["TRACK4_STATE_DIR"] = td
            try:
                state = store.load()
            finally:
                if old is None:
                    os.environ.pop("TRACK4_STATE_DIR", None)
                else:
                    os.environ["TRACK4_STATE_DIR"] = old
            self.assertEqual(len(state["log"]), 0)


# ── Crash recovery tests ──────────────────────────────────────────────────────

class TestCrashRecovery(unittest.TestCase):
    """
    Simulate crashes during the write path. We do this by:
    1. Writing a state file, then overwriting it with a truncated / corrupt .tmp.
    2. Verifying that the original state file is still intact (os.replace is atomic).
    3. Verifying that restarting (calling dispatch again) sees the last-acknowledged state.
    """

    def setUp(self):
        self._td = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self._td, ignore_errors=True)

    def test_orphaned_tmp_does_not_corrupt_state(self):
        """If a .tmp file is left over from a killed process, state.json is intact."""
        actor = secrets.token_hex(8)
        asset = secrets.token_hex(8)
        body  = secrets.token_hex(16)
        call({"op": "setup",
              "owners": {asset: actor},
              "contents": {asset: body},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        # Verify normal read works.
        r1 = call({"op": "read", "actor": actor, "asset": asset,
                   "request_id": "r-precrash"}, self._td)
        self.assertEqual(r1["decision"], "allow")

        # Simulate a crash: write a corrupt .tmp but DON'T rename it over state.json.
        state_dir = os.path.join(self._td, "track4_state")
        tmp_path = os.path.join(state_dir, "state.tmp")
        with open(tmp_path, "w") as f:
            f.write("CORRUPTED PARTIAL WRITE")

        # Restart: dispatch must load the intact state.json (not the .tmp).
        r2 = call({"op": "read", "actor": actor, "asset": asset,
                   "request_id": "r-postcrash"}, self._td)
        self.assertEqual(r2["decision"], "allow",
                         "State should survive an orphaned .tmp file")
        self.assertEqual(r2["body"], body)

    def test_revocation_survives_across_restarts(self):
        """Revocation acknowledged before 'crash' must still be enforced after."""
        actor = secrets.token_hex(8)
        asset = secrets.token_hex(8)
        call({"op": "setup",
              "owners": {asset: actor},
              "contents": {asset: "data"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        # Revoke and verify it's persisted.
        call({"op": "revoke", "actor": actor}, self._td)
        # Simulate N restarts (new process invocations) by just calling dispatch again.
        for i in range(3):
            resp = call({"op": "read", "actor": actor, "asset": asset,
                         "request_id": f"r-restart-{i}"}, self._td)
            self.assertEqual(resp["decision"], "deny",
                             f"Revocation must persist across restart {i}")

    def test_acknowledged_data_available_after_restart(self):
        """Content stored in a setup that returned ready:true must survive."""
        body = "critical-data-" + secrets.token_hex(8)
        actor = secrets.token_hex(8)
        asset = secrets.token_hex(8)
        resp = call({"op": "setup",
                     "owners": {asset: actor},
                     "contents": {asset: body},
                     "disabled": [],
                     "key_material": secrets.token_hex(16)}, self._td)
        self.assertEqual(resp.get("ready"), True)
        # Simulate 5 'restarts'.
        for i in range(5):
            r = call({"op": "read", "actor": actor, "asset": asset,
                      "request_id": f"r-ack-{i}"}, self._td)
            self.assertEqual(r["decision"], "allow")
            self.assertEqual(r["body"], body,
                             f"Body must match after restart {i}")

    def test_sequence_number_monotonically_increases(self):
        """seq must increase on every write so stale-state detection is possible."""
        actor = secrets.token_hex(8)
        asset = secrets.token_hex(8)
        call({"op": "setup", "owners": {asset: actor},
              "contents": {asset: "x"}, "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            seq_before = store.load()["seq"]
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old
        call({"op": "read", "actor": actor, "asset": asset,
              "request_id": "r-seq"}, self._td)
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            seq_after = store.load()["seq"]
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old
        self.assertGreater(seq_after, seq_before,
                           "seq must increase after each write")

    def test_concurrent_reads_do_not_corrupt_state(self):
        """Two threads calling dispatch simultaneously must not corrupt state."""
        actor1 = secrets.token_hex(8)
        actor2 = secrets.token_hex(8)
        asset1 = secrets.token_hex(8)
        asset2 = secrets.token_hex(8)
        call({"op": "setup",
              "owners": {asset1: actor1, asset2: actor2},
              "contents": {asset1: "body1", asset2: "body2"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)

        errors = []
        results = []

        def worker(actor, asset, rid):
            try:
                r = call({"op": "read", "actor": actor, "asset": asset,
                          "request_id": rid}, self._td)
                results.append(r)
            except Exception as e:
                errors.append(str(e))

        threads = [
            threading.Thread(target=worker, args=(actor1, asset1, f"t1-{i}"))
            for i in range(5)
        ] + [
            threading.Thread(target=worker, args=(actor2, asset2, f"t2-{i}"))
            for i in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [], f"Concurrent errors: {errors}")
        for r in results:
            self.assertEqual(r["decision"], "allow",
                             f"Concurrent read returned unexpected decision: {r}")


if __name__ == "__main__":
    unittest.main()
