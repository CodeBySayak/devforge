#!/usr/bin/env python3
"""tools/operator_cli.py — Security Operator Dashboard for Key Identity Guard.

Provides an authoritative operational inspection view:
 - Active key version & cutoff epoch
 - Disabled / revoked identities list
 - Audit log chain integrity status
 - Security incident signals & telemetry
 - Multi-node replication status
"""

import json
import os
import sys
import tempfile
from pathlib import Path

# Add project root to sys.path
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from track4 import auditlog, keyring, nodes, store


def main():
    state = store.get_state_or_empty()
    if not state:
        print("[!] No state found. State directory is uninitialized.")
        return 1

    print("========================================================================")
    print("      KEY IDENTITY GUARD — SECURITY OPERATOR DASHBOARD                  ")
    print("========================================================================")

    # 1. Key Status
    current_v = keyring.current_version(state)
    cutoff_v = keyring.cutoff_version(state)
    rotations = state.get("key_rotations", [])
    print(f"\n[1] KEY STATUS & ROTATION EPOCHS:")
    print(f"    - Current Key Version : v{current_v}")
    print(f"    - Cutoff Version      : v{cutoff_v} (versions <= {cutoff_v} rejected)")
    print(f"    - Total Rotations Done: {len(rotations)}")

    # 2. Identity Status
    disabled = state.get("disabled", [])
    owners = state.get("owners", {})
    print(f"\n[2] IDENTITY & ACCESS STATUS:")
    print(f"    - Total Assets Managed: {len(owners)}")
    print(f"    - Revoked Identities  : {len(disabled)} {disabled if disabled else '[]'}")

    # 3. Audit Log Integrity
    v_res = auditlog.verify_log(state)
    print(f"\n[3] AUDIT LOG CRYPTOGRAPHIC VERIFICATION:")
    print(f"    - Cryptographic Chain Status : {'VALID' if v_res.get('ok') else 'TAMPERED / BROKEN'}")
    print(f"    - Total Logged Entries       : {v_res.get('entries')}")
    print(f"    - Chain Verification Detail  : {v_res.get('detail')}")

    # 4. Security Incident Telemetry
    alerts = state.get("security_alerts", [])
    events = state.get("events", [])
    dropped = state.get("security_alerts_dropped", 0)
    print(f"\n[4] SECURITY TELEMETRY & INCIDENT ALERTS:")
    print(f"    - Total Security Events      : {len(events)}")
    print(f"    - Active Security Alerts     : {len(alerts)}")
    print(f"    - Dropped Alerts (Cap Guard) : {dropped}")
    if alerts:
        print("    - Recent Alerts:")
        for a in alerts[-5:]:
            print(f"      * [{a.get('event_type')}] actor={a.get('actor')} details={a.get('details')}")

    # 5. Multi-Node Replication Status
    print(f"\n[5] MULTI-NODE REPLICATION:")
    try:
        repl_records = nodes._read_repl_log()
        print(f"    - Journal Integrity          : VALID")
        print(f"    - Total Replicated Records   : {len(repl_records)}")
        if repl_records:
            latest = repl_records[-1]
            print(f"    - Latest Replicated Epoch    : {latest.get('epoch')} (actor: {latest.get('actor')})")
    except nodes.ReplicationJournalError as exc:
        repl_records = []
        print(f"    - Journal Integrity          : INVALID / FAIL-CLOSED")
        print(f"    - Journal Error              : {exc}")

    for node_id in range(3):
        try:
            node_state = nodes._load_node_state(node_id)
            if node_state is None:
                status = "not initialized"
            elif node_state.get("unhealthy"):
                status = "UNHEALTHY / DENY"
            else:
                status = f"healthy, epoch={node_state.get('node_last_epoch', 0)}"
        except nodes.ReplicationJournalError:
            status = "unreadable / DENY"
        print(f"    - Node {node_id} status           : {status}")

    print("\n========================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
