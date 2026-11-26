"""measure_revocation.py — measure revocation propagation time across nodes (Goal 2).

Usage:
    python tools/measure_revocation.py
    python tools/measure_revocation.py --nodes 3 --state-dir /tmp/mytest

What it does:
    1. Sets up N nodes with a synthetic actor and asset.
    2. Revokes the actor on the primary.
    3. Propagates to all replica nodes.
    4. Records the time from revocation to last-node enforcement (ms).
    5. Verifies each node denies the revoked actor.
    6. Verifies the peer actor (not revoked) still has access.

Clock source: time.monotonic_ns() — monotonic, nanosecond resolution.
Clock uncertainty: OS scheduler quantum, approximately 1 ms on Linux/macOS.
"""

import argparse
import os
import secrets
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import nodes, store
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nodes", type=int, default=3,
                        help="Number of simulated nodes (default: 3)")
    parser.add_argument("--state-dir", default=None,
                        help="State directory (uses temp dir if not set)")
    parser.add_argument("--keep", action="store_true",
                        help="Keep the state directory after the run")
    args = parser.parse_args(argv)

    n = args.nodes
    td = args.state_dir
    cleanup = False
    if td is None:
        td = tempfile.mkdtemp(prefix="track4-revoke-measure-")
        cleanup = not args.keep

    try:
        os.environ["TRACK4_STATE_DIR"] = td

        actor = "device-" + secrets.token_hex(6)
        peer  = "peer-"   + secrets.token_hex(6)
        asset = "file-"   + secrets.token_hex(6)
        other = "file-"   + secrets.token_hex(6)

        print(f"[setup] {n} nodes | actor={actor[:18]}… | peer={peer[:18]}…")

        # Setup on the primary.
        call({"op": "setup",
              "owners": {asset: actor, other: peer},
              "contents": {asset: "protected-data", other: "peer-data"},
              "disabled": [],
              "key_material": secrets.token_hex(16)}, td)

        primary_state = store.load()
        assert primary_state is not None

        # Initialise all replica nodes from primary.
        for node_id in range(n):
            ns = dict(primary_state)
            ns["node_id"] = node_id
            ns["node_last_epoch"] = 0
            nodes._save_node_state(node_id, ns)

        # Verify all nodes ALLOW access before revocation.
        for node_id in range(n):
            decision = nodes.check_node_access(node_id, actor, asset)
            print(f"[pre-revoke]  node_{node_id}: {decision}")
            assert decision == "allow", f"node_{node_id} should allow before revoke"

        # Revoke on primary + propagate.
        t0 = time.monotonic_ns()
        call({"op": "revoke", "actor": actor}, td)
        primary_state = store.load()
        result = nodes.propagate_revocation(actor, primary_state, n_nodes=n)
        t1 = time.monotonic_ns()

        # Save updated primary state.
        store.save(primary_state)

        total_ms = (t1 - t0) / 1_000_000
        print(f"\n[revocation] actor revoked on primary")
        print(f"  Clock source      : {result['clock_source']}")
        print(f"  Clock uncertainty : {result['clock_uncertainty_note']}")
        print(f"  Propagation times : { {f'node_{k}': f'{v:.3f} ms' for k,v in result['timing_ms'].items()} }")
        print(f"  Max propagation   : {result['max_propagation_ms']:.3f} ms")
        print(f"  Total elapsed     : {total_ms:.3f} ms")

        # Verify all nodes DENY the revoked actor.
        all_ok = True
        for node_id in range(n):
            decision = nodes.check_node_access(node_id, actor, asset)
            status = "✓ DENY" if decision == "deny" else "✗ ALLOW (BUG)"
            print(f"[post-revoke] node_{node_id}: {status}")
            if decision != "deny":
                all_ok = False

        # Verify peer still has access on all nodes.
        print()
        for node_id in range(n):
            decision = nodes.check_node_access(node_id, peer, other)
            status = "✓ ALLOW" if decision == "allow" else "✗ DENY (BUG)"
            print(f"[peer-check]  node_{node_id}: {status}")
            if decision != "allow":
                all_ok = False

        print()
        if all_ok:
            print("[PASS] All nodes enforced revocation; peer access retained.")
            return 0
        else:
            print("[FAIL] Some nodes did not behave correctly.", file=sys.stderr)
            return 1

    finally:
        if cleanup:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
