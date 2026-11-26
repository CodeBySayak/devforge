"""Phase 1 tests: core ops, policy engine, atomic store, input validation.

Run with:  python -m unittest tests/test_phase1.py
All test data is synthetic and generated at test time (no hard-coded secrets).
"""

import hashlib
import json
import os
import secrets
import sys
import tempfile
import unittest

# Ensure the repo root is on the path.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from team_app import dispatch
from track4 import store


def fresh_env(td: str):
    """Return an env dict that points state at a temp directory."""
    return {"TRACK4_STATE_DIR": td}


def call(request: dict, state_dir: str) -> dict:
    """Call dispatch with the state dir set via env var."""
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = state_dir
    try:
        return dispatch(request)
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


class TestSetup(unittest.TestCase):
    def test_basic_setup_returns_ready(self):
        with tempfile.TemporaryDirectory() as td:
            resp = call({"op": "setup", "owners": {"doc": "alice"},
                         "contents": {"doc": "hello world"},
                         "disabled": [],
                         "key_material": secrets.token_hex(16)}, td)
            self.assertEqual(resp, {"ready": True})

    def test_setup_cannot_reset_initialized_state(self):
        """CRITICAL: setup cannot overwrite an already-initialized state directory.
        A repeated setup must be rejected and must not undo a prior revocation.
        """
        with tempfile.TemporaryDirectory() as td:
            # 1. Initial setup
            km = secrets.token_hex(16)
            resp1 = call({"op": "setup", "owners": {"doc": "alice"},
                          "contents": {"doc": "secret-v1"},
                          "disabled": [],
                          "key_material": km}, td)
            self.assertEqual(resp1, {"ready": True})

            # 2. Revoke alice
            call({"op": "revoke", "actor": "alice"}, td)
            r_denied = call({"op": "read", "actor": "alice", "asset": "doc", "request_id": "r-revoked"}, td)
            self.assertEqual(r_denied["decision"], "deny")

            # 3. Attempt repeated setup to un-revoke alice
            resp2 = call({"op": "setup", "owners": {"doc": "alice"},
                          "contents": {"doc": "secret-reset"},
                          "disabled": [],
                          "key_material": secrets.token_hex(16)}, td)
            self.assertIn("error", resp2)
            self.assertEqual(resp2.get("error"), "state_already_initialized")

            # 4. Verify alice remains revoked and contents are intact
            r_still_denied = call({"op": "read", "actor": "alice", "asset": "doc", "request_id": "r-check"}, td)
            self.assertEqual(r_still_denied["decision"], "deny")

    def test_setup_missing_owners_errors(self):
        with tempfile.TemporaryDirectory() as td:
            resp = call({"op": "setup", "contents": {}, "disabled": []}, td)
            self.assertIn("error", resp)

    def test_setup_oversized_body_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            big = "x" * (1024 * 1024 + 1)
            resp = call({"op": "setup", "owners": {"doc": "alice"},
                         "contents": {"doc": big}, "disabled": []}, td)
            self.assertIn("error", resp)

    def test_setup_null_byte_actor_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            resp = call({"op": "setup", "owners": {"doc": "ali\x00ce"},
                         "contents": {"doc": "x"}, "disabled": []}, td)
            self.assertIn("error", resp)

    def test_key_material_not_in_state_file(self):
        """key_material must NEVER appear in stdout, stderr, state files, audit log or errors."""
        import io
        km = "UNIQUE_MARKER_" + secrets.token_hex(20)
        with tempfile.TemporaryDirectory() as td:
            stdout_trap = io.StringIO()
            stderr_trap = io.StringIO()
            old_stdout = sys.stdout
            old_stderr = sys.stderr
            try:
                sys.stdout = stdout_trap
                sys.stderr = stderr_trap
                resp = call({"op": "setup", "owners": {"doc": "alice"},
                             "contents": {"doc": "data"},
                             "disabled": [], "key_material": km}, td)
                # Also test an error path with key_material
                call({"op": "setup", "owners": "invalid",
                      "disabled": [], "key_material": km}, td)
            finally:
                sys.stdout = old_stdout
                sys.stderr = old_stderr

            stdout_val = stdout_trap.getvalue()
            stderr_val = stderr_trap.getvalue()
            self.assertNotIn(km, stdout_val, "key_material leaked to stdout")
            self.assertNotIn(km, stderr_val, "key_material leaked to stderr")
            self.assertNotIn(km, json.dumps(resp), "key_material leaked to response")

            # Check audit log via export_log
            log_resp = call({"op": "export_log", "format": "json"}, td)
            self.assertNotIn(km, json.dumps(log_resp), "key_material leaked to audit log")

            # Walk every file in the state dir and check for the raw key_material.
            for root, _, files in os.walk(td):
                for fname in files:
                    with open(os.path.join(root, fname), "rb") as fh:
                        content = fh.read()
                    self.assertNotIn(km.encode(), content,
                                     f"key_material found in {fname}")


class TestRead(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.mkdtemp()
        km = secrets.token_hex(16)
        self._actor = secrets.token_hex(8)
        self._peer  = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._other = secrets.token_hex(8)
        self._body  = secrets.token_hex(16)
        self._peer_body = secrets.token_hex(16)
        call({"op": "setup",
              "owners": {self._asset: self._actor, self._other: self._peer},
              "contents": {self._asset: self._body, self._other: self._peer_body},
              "disabled": [],
              "key_material": km}, self._td)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._td, ignore_errors=True)

    def test_owner_can_read(self):
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset, "request_id": "r1"}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._body)

    def test_wrong_actor_denied(self):
        resp = call({"op": "read", "actor": self._peer,
                     "asset": self._asset, "request_id": "r2"}, self._td)
        self.assertEqual(resp["decision"], "deny")
        self.assertNotIn("body", resp)

    def test_deny_does_not_leak_body(self):
        resp = call({"op": "read", "actor": self._peer,
                     "asset": self._asset, "request_id": "r3"}, self._td)
        resp_str = json.dumps(resp)
        self.assertNotIn(self._body, resp_str)
        self.assertNotIn(self._peer_body, resp_str)

    def test_unknown_asset_denied_same_as_wrong_owner(self):
        """We must not distinguish 'unknown asset' from 'wrong owner'."""
        resp_unknown = call({"op": "read", "actor": self._actor,
                              "asset": "nonexistent-" + secrets.token_hex(4),
                              "request_id": "r4"}, self._td)
        resp_wrong   = call({"op": "read", "actor": self._peer,
                              "asset": self._asset, "request_id": "r5"}, self._td)
        self.assertEqual(resp_unknown["decision"], "deny")
        self.assertEqual(resp_wrong["decision"],   "deny")
        # Both must have no body field.
        self.assertNotIn("body", resp_unknown)
        self.assertNotIn("body", resp_wrong)

    def test_missing_resource_content_records_deny_in_audit(self):
        """If owner is valid but content does not exist, response is deny AND audit records deny."""
        old = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = self._td
        try:
            with store.transaction() as state:
                state["contents"].pop(self._asset, None)
        finally:
            if old is None:
                os.environ.pop("TRACK4_STATE_DIR", None)
            else:
                os.environ["TRACK4_STATE_DIR"] = old

        resp_read = call({"op": "read", "actor": self._actor, "asset": self._asset, "request_id": "r-missing-body"}, self._td)
        self.assertEqual(resp_read["decision"], "deny")
        resp_audit = call({"op": "audit", "request_id": "r-missing-body"}, self._td)
        self.assertEqual(resp_audit["decision"], "deny")
        self.assertEqual(resp_audit["rule"], "asset_missing")

    def test_peer_access_unaffected_by_other_read(self):
        # Read actor's asset; peer should still read their own.
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": "r6"}, self._td)
        resp = call({"op": "read", "actor": self._peer,
                     "asset": self._other, "request_id": "r7"}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._peer_body)


class TestRevoke(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._actor = secrets.token_hex(8)
        self._peer  = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._other = secrets.token_hex(8)
        self._body  = secrets.token_hex(16)
        self._peer_body = secrets.token_hex(16)
        call({"op": "setup",
              "owners": {self._asset: self._actor, self._other: self._peer},
              "contents": {self._asset: self._body, self._other: self._peer_body},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._td, ignore_errors=True)

    def test_revoked_actor_denied(self):
        call({"op": "revoke", "actor": self._actor}, self._td)
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset, "request_id": "r-rev1"}, self._td)
        self.assertEqual(resp["decision"], "deny")

    def test_revoke_does_not_affect_peer(self):
        call({"op": "revoke", "actor": self._actor}, self._td)
        resp = call({"op": "read", "actor": self._peer,
                     "asset": self._other, "request_id": "r-rev2"}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._peer_body)

    def test_revocation_persists_across_calls(self):
        """Revocation must survive even if we simulate a new process by reloading state."""
        call({"op": "revoke", "actor": self._actor}, self._td)
        # Another 'process' (same state dir): actor must still be denied.
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset, "request_id": "r-rev3"}, self._td)
        self.assertEqual(resp["decision"], "deny")

    def test_revoke_body_not_in_deny_response(self):
        call({"op": "revoke", "actor": self._actor}, self._td)
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset, "request_id": "r-rev4"}, self._td)
        self.assertNotIn(self._body, json.dumps(resp))

    def test_double_revoke_idempotent(self):
        call({"op": "revoke", "actor": self._actor}, self._td)
        resp2 = call({"op": "revoke", "actor": self._actor}, self._td)
        # Must not crash; must still deny.
        self.assertNotIn("error", resp2)
        resp = call({"op": "read", "actor": self._actor,
                     "asset": self._asset, "request_id": "r-rev5"}, self._td)
        self.assertEqual(resp["decision"], "deny")


class TestAudit(unittest.TestCase):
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
        import shutil
        shutil.rmtree(self._td, ignore_errors=True)

    def test_audit_records_allow(self):
        rid = "audit-allow-" + secrets.token_hex(4)
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": rid}, self._td)
        resp = call({"op": "audit", "request_id": rid}, self._td)
        self.assertEqual(resp["request_id"], rid)
        self.assertEqual(resp["decision"], "allow")

    def test_audit_records_deny_after_revoke(self):
        call({"op": "revoke", "actor": self._actor}, self._td)
        rid = "audit-deny-" + secrets.token_hex(4)
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": rid}, self._td)
        resp = call({"op": "audit", "request_id": rid}, self._td)
        self.assertEqual(resp["request_id"], rid)
        self.assertEqual(resp["decision"], "deny")

    def test_audit_unknown_request_id(self):
        resp = call({"op": "audit", "request_id": "no-such-id"}, self._td)
        self.assertIn(resp.get("error"), ("request_id_not_found", "unknown_request"))

    def test_audit_deny_does_not_leak_body(self):
        """Audit response must NEVER contain protected body content."""
        rid = "audit-leak-" + secrets.token_hex(4)
        call({"op": "read", "actor": self._actor,
              "asset": self._asset, "request_id": rid}, self._td)
        resp = call({"op": "audit", "request_id": rid}, self._td)
        self.assertNotIn(self._body, json.dumps(resp))


class TestInputValidation(unittest.TestCase):
    def test_unsupported_op(self):
        with tempfile.TemporaryDirectory() as td:
            resp = call({"op": "hack"}, td)
            self.assertEqual(resp.get("error"), "unsupported_operation")

    def test_missing_op(self):
        with tempfile.TemporaryDirectory() as td:
            resp = call({"foo": "bar"}, td)
            self.assertEqual(resp.get("error"), "unsupported_operation")

    def test_oversized_actor_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            call({"op": "setup", "owners": {"a": "b"}, "contents": {"a": "x"},
                  "disabled": [], "key_material": "k"}, td)
            resp = call({"op": "read", "actor": "x" * 300,
                         "asset": "a", "request_id": "r"}, td)
            self.assertIn("error", resp)

    def test_null_byte_in_request_id_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            call({"op": "setup", "owners": {"a": "b"}, "contents": {"a": "x"},
                  "disabled": [], "key_material": "k"}, td)
            resp = call({"op": "read", "actor": "b",
                         "asset": "a", "request_id": "r\x00evil"}, td)
            self.assertIn("error", resp)

    def test_non_string_actor_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            call({"op": "setup", "owners": {"a": "b"}, "contents": {"a": "x"},
                  "disabled": [], "key_material": "k"}, td)
            resp = call({"op": "read", "actor": 42,
                         "asset": "a", "request_id": "r"}, td)
            self.assertIn("error", resp)


class TestAtomicStore(unittest.TestCase):
    """Verify that the state store writes atomic files correctly."""

    def test_state_file_created_with_600_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            call({"op": "setup", "owners": {"doc": "alice"},
                  "contents": {"doc": "data"},
                  "disabled": [], "key_material": secrets.token_hex(16)}, td)
            # Find the state file.
            state_path = None
            for root, _, files in os.walk(td):
                for fname in files:
                    if fname.endswith(".json"):
                        state_path = os.path.join(root, fname)
            self.assertIsNotNone(state_path, "State file should exist after setup")
            mode = os.stat(state_path).st_mode & 0o777
            self.assertEqual(mode, 0o600,
                             f"State file permissions should be 0o600, got 0o{mode:o}")

    def test_state_survives_multiple_ops(self):
        """State must be consistent across multiple sequential calls."""
        with tempfile.TemporaryDirectory() as td:
            actor = secrets.token_hex(8)
            asset = secrets.token_hex(8)
            body  = secrets.token_hex(16)
            call({"op": "setup", "owners": {asset: actor},
                  "contents": {asset: body}, "disabled": [],
                  "key_material": secrets.token_hex(16)}, td)
            # Read 5 times — state should be consistent each time.
            for i in range(5):
                resp = call({"op": "read", "actor": actor,
                             "asset": asset, "request_id": f"r-persist-{i}"}, td)
                self.assertEqual(resp["decision"], "allow")
                self.assertEqual(resp["body"], body)


if __name__ == "__main__":
    unittest.main()
