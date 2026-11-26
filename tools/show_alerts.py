#!/usr/bin/env python3
"""tools/show_alerts.py — Display recorded security events from the audit log.

Usage:
    python tools/show_alerts.py
    python tools/show_alerts.py --json

Inspects the hash-chained audit log for security events (event_type != normal read),
such as bursts of denied reads, malformed requests, unknown ops, and bad KEM keys.
Does not disclose sensitive bodies or secret material.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import auditlog, store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="Output raw JSON array")
    args = parser.parse_args(argv)

    state = store.get_state_or_empty()
    alerts = state.get("security_alerts", [])
    dropped = state.get("security_alerts_dropped", 0)

    if args.json:
        print(json.dumps({"alerts": alerts, "dropped_alerts_counter": dropped}, indent=2))
        return 0

    print(f"Recorded Security Alerts: {len(alerts)} (Suppressed/Dropped Counter: {dropped})")
    print("=" * 70)
    if not alerts:
        print("No security alerts recorded.")
        return 0

    for a in alerts:
        print(f"[{a.get('ts')}] #{a.get('idx')} {a.get('event_type')}")
        print(f"  Actor : {a.get('actor')}")
        print(f"  Reason: {a.get('reason')}")
        print("-" * 70)

    return 0


if __name__ == "__main__":
    sys.exit(main())
