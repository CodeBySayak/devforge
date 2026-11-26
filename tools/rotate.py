"""rotate.py — CLI for key rotation (Goal 1).

Usage:
    python tools/rotate.py
    python tools/rotate.py --state-dir /path/to/state/dir

What it does:
    Rotates the key version in the persisted state.
    The old version is immediately cut off (no grace period).
    Normal read/revoke/audit ops without an explicit key_version continue
    to work because they always use the current version.

Exit codes:
    0 — rotation successful
    1 — no state found (run setup first)
    2 — error
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from team_app import dispatch


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", default=None,
                        help="State directory (default: TRACK4_STATE_DIR env or tempdir)")
    args = parser.parse_args(argv)

    if args.state_dir:
        os.environ["TRACK4_STATE_DIR"] = args.state_dir

    result = dispatch({"op": "rotate"})

    if result.get("error"):
        print(f"ERROR: {result['error']}", file=sys.stderr)
        return 1
    if result.get("rotated"):
        print(f"Key rotated successfully.")
        print(f"  Old version : {result['old_version']}")
        print(f"  New version : {result['new_version']}")
        print(f"  Cutoff      : {result['cutoff']}  (versions <= cutoff are rejected)")
        print(f"  Grace period: {result['grace_period']}")
        return 0
    print(f"Unexpected response: {result}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
