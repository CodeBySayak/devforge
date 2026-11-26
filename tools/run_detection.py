"""run_detection.py — run the detection engine on events.csv (Goals 6, 7, 8).

Usage:
    python tools/run_detection.py --events events.csv --approvals approvals.json
    python tools/run_detection.py --events data/synthetic_events.csv \
                                  --approvals data/synthetic_approvals.json

Outputs:
    JSON report to stdout (all alerts + clock notes + summary).
    Nothing sensitive — only event IDs, actor names, service names, rule names.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4.detect.rules import load_approvals_json, load_events_csv, run_detection


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--events",    required=True, help="Path to events.csv")
    parser.add_argument("--approvals", required=True, help="Path to approvals.json")
    parser.add_argument("--pretty",    action="store_true", help="Pretty-print JSON")
    args = parser.parse_args(argv)

    events    = load_events_csv(args.events)
    approvals = load_approvals_json(args.approvals)
    result    = run_detection(events, approvals)

    indent = 2 if args.pretty else None
    print(json.dumps(result, indent=indent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
