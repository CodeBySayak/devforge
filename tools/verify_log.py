"""verify_log.py — CLI to verify the hash-chained audit log.

Usage:
    python tools/verify_log.py
    python tools/verify_log.py --state-dir /path/to/state/dir

What it does:
    Loads the persisted state file and walks every audit log entry,
    checking the SHA-256 hash chain and HMAC-SHA-256 per-entry MAC.

Exit codes:
    0 — all entries verified
    1 — verification failed (reports first broken index)
    2 — no state found or error loading state
"""

import argparse
import json
import os
import sys
import tempfile

# Allow running from repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import auditlog, store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", default=None,
                        help="State directory (default: TRACK4_STATE_DIR env or tempdir)")
    args = parser.parse_args(argv)

    if args.state_dir:
        os.environ["TRACK4_STATE_DIR"] = args.state_dir

    state = store.load()
    if state is None:
        print("ERROR: No state file found. Run a setup first.", file=sys.stderr)
        return 2

    result = auditlog.verify_log(state)

    print(f"Log entries : {result['entries']}")
    print(f"Status      : {'OK' if result['ok'] else 'FAILED'}")
    print(f"Detail      : {result['detail']}")
    print(f"Detects     : {result['detects']}")
    print(f"Cannot detect: {result['cannot_detect']}")

    if not result["ok"]:
        print(f"\nFirst broken index: {result['first_error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
