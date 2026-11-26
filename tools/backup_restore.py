"""backup_restore.py — CLI for backup and restore with independent key verification (Goal 4).

Usage:
    python tools/backup_restore.py backup  --out /tmp/my_backup.json [--key <hex_or_string>]
    python tools/backup_restore.py restore --in  /tmp/my_backup.json [--key <hex_or_string>]
    python tools/backup_restore.py verify  --in  /tmp/my_backup.json [--key <hex_or_string>]
"""

import argparse
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4 import backup, store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["backup", "restore", "verify"])
    parser.add_argument("--out", help="Output path for backup (backup action)")
    parser.add_argument("--in",  dest="src", help="Input backup file (restore/verify)")
    parser.add_argument("--key", default=None, help="Independent verification key (hex or string)")
    parser.add_argument("--state-dir", default=None)
    args = parser.parse_args(argv)

    if args.state_dir:
        os.environ["TRACK4_STATE_DIR"] = args.state_dir

    ver_key = None
    if args.key:
        try:
            ver_key = bytes.fromhex(args.key)
        except ValueError:
            ver_key = args.key.encode("utf-8")

    if args.action == "backup":
        state = store.load()
        if state is None:
            print("ERROR: No state to back up. Run setup first.", file=sys.stderr)
            return 1
        out = args.out or os.path.join(tempfile.gettempdir(), "track4_backup.json")
        info = backup.create_backup(state, out, verification_key=ver_key)
        print("Backup created:")
        print(f"  ID     : {info['backup_id']}")
        print(f"  SHA-256: {info['sha256']}")
        print(f"  Path   : {info['path']}")
        return 0

    elif args.action in ("restore", "verify"):
        if not args.src:
            print("ERROR: --in <backup_file> required.", file=sys.stderr)
            return 1
        if args.action == "restore":
            with store.transaction() as active_state:
                restored_state, err = backup.restore_backup(
                    args.src, verification_key=ver_key, current_state=active_state
                )
                if err:
                    print(f"INTEGRITY CHECK FAILED: {err}", file=sys.stderr)
                    return 1
                active_state.clear()
                active_state.update(restored_state)
            print("Integrity check passed.")
            print("State restored from backup.")
        else:
            state, err = backup.restore_backup(args.src, verification_key=ver_key, current_state=None)
            if err:
                print(f"INTEGRITY CHECK FAILED: {err}", file=sys.stderr)
                return 1
            print("Integrity check passed.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
