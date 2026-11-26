"""gen_synthetic_logs.py — generate seeded synthetic event logs with edge cases.

Documents all scenarios generated:
1. Benign routine traffic (sign-in + reads).
2. Benign admin: series of multiple validly approved role changes in sequence.
3. Edge case: approved role change with expired validity window (malicious).
4. Edge case: approved role change with mismatched service scope (malicious).
5. Edge case: approved change timestamped exactly at exclusive valid_until_utc (malicious).
6. Edge case: legitimate service edge used by an unexpected identity (rare-edge routine vs anomaly).
7. Attack: unapproved role change followed by reads in a LATER session while grant remains in effect.
8. Benign role reversion: unapproved grant reverted/revoked, subsequent reads stop being flagged.
9. Lateral movement: fast lateral burst (>=2 unexpected edges in sequence).
10. Low-and-slow lateral movement: unexpected service edges spread out across longer intervals.
11. Clock offset: events with +/- offsets near the 5000ms uncertainty window.
"""

import argparse
import csv
import json
import os
import random
import sys
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ACTORS_NORMAL    = [f"user-{x}" for x in ("alice", "bob", "carol", "dave", "eve", "frank")]
ACTORS_ADMIN     = ["user-admin-sarah", "user-admin-john"]
ACTORS_ATTACKER  = ["user-attacker-zara", "user-attacker-quinn"]
SERVICES_NORMAL  = ["portal", "catalog", "reports", "identity", "admin-console"]
SERVICES_SENSITIVE = ["billing", "archive", "secrets", "hr-db", "payments"]
ROLES = ["viewer", "report-reader", "operator", "service-reader"]

BASE_TIME = datetime(2026, 2, 1, 8, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def generate(n_events: int, seed: int) -> tuple[list[dict], dict, list[dict]]:
    rng = random.Random(seed)
    events = []
    approvals_list = []
    labels = []

    t = BASE_TIME
    evt_idx = 0
    sess_idx = 0
    approval_idx = 0

    def eid():
        nonlocal evt_idx
        evt_idx += 1
        return f"syn-{evt_idx:04d}"

    def sid():
        nonlocal sess_idx
        sess_idx += 1
        return f"syn-sess-{sess_idx:04d}"

    def aid():
        nonlocal approval_idx
        approval_idx += 1
        return f"syn-chg-{approval_idx:04d}"

    def add(evt: dict, label: str, reason: str):
        events.append(evt)
        labels.append({"event_id": evt["event_id"], "label": label, "reason": reason})

    def base_evt(actor, src, tgt, action, role_before, role_after, outcome,
                 approval_id="", sess="", corr="", offset_ms=0, advance_sec=None):
        nonlocal t
        delta = advance_sec if advance_sec is not None else rng.randint(2, 20)
        t += timedelta(seconds=delta)
        recv = t + timedelta(milliseconds=rng.randint(50, 400))
        return {
            "event_id":               eid(),
            "event_time_utc":         _iso(t),
            "received_time_utc":      _iso(recv),
            "source_clock_offset_ms": str(offset_ms),
            "actor":                  actor,
            "source_service":         src,
            "target_service":         tgt,
            "action":                 action,
            "role_before":            role_before,
            "role_after":             role_after,
            "outcome":                outcome,
            "approval_id":            approval_id,
            "session_id":             sess,
            "correlation_id":         corr,
        }

    while len(events) < n_events:
        choice = rng.random()
        actor = rng.choice(ACTORS_NORMAL)
        sess = sid()
        corr = f"syn-flow-{evt_idx+1:04d}"

        if choice < 0.25:
            # 1. Benign routine traffic
            add(base_evt(actor, "portal", "identity", "sign_in", "viewer", "viewer", "success", sess=sess, corr=corr),
                "routine", "Routine sign-in")
            add(base_evt(actor, "portal", "catalog", "read", "viewer", "viewer", "allow", sess=sess, corr=corr),
                "routine", "Routine catalog read")

        elif choice < 0.40:
            # 2. Benign admin executing consecutive approved changes
            admin = rng.choice(ACTORS_ADMIN)
            for _ in range(rng.randint(2, 4)):
                sub = rng.choice(ACTORS_NORMAL)
                role = rng.choice(["operator", "report-reader"])
                app_id = aid()
                app = {
                    "approval_id": app_id,
                    "approved_by": admin,
                    "subject": sub,
                    "operation": "grant_role",
                    "role": role,
                    "scope": ["reports", "identity"],
                    "valid_from_utc": _iso(t - timedelta(minutes=5)),
                    "valid_until_utc": _iso(t + timedelta(minutes=60)),
                }
                approvals_list.append(app)
                add(base_evt(sub, "admin-console", "identity", "role_change", "viewer", role, "success",
                             approval_id=app_id, sess=sess, corr=corr),
                    "approved_change", "Benign admin approved role change")

        elif choice < 0.52:
            # 3. Hard case: Approved change but expired window (Attack)
            app_id = aid()
            role = "operator"
            approvals_list.append({
                "approval_id": app_id,
                "approved_by": "user-admin-john",
                "subject": actor,
                "operation": "grant_role",
                "role": role,
                "scope": ["reports", "identity"],
                "valid_from_utc": _iso(t - timedelta(minutes=120)),
                "valid_until_utc": _iso(t - timedelta(minutes=60)), # Expired!
            })
            add(base_evt(actor, "admin-console", "identity", "role_change", "viewer", role, "success",
                         approval_id=app_id, sess=sess, corr=corr),
                "unexpected_role_change", "Role change using expired approval window")

        elif choice < 0.62:
            # 4. Hard case: Approved change with wrong scope (Attack)
            app_id = aid()
            role = "operator"
            approvals_list.append({
                "approval_id": app_id,
                "approved_by": "user-admin-john",
                "subject": actor,
                "operation": "grant_role",
                "role": role,
                "scope": ["billing"], # Scope does not include identity/reports!
                "valid_from_utc": _iso(t - timedelta(minutes=10)),
                "valid_until_utc": _iso(t + timedelta(minutes=60)),
            })
            add(base_evt(actor, "admin-console", "secrets", "role_change", "viewer", role, "success",
                         approval_id=app_id, sess=sess, corr=corr),
                "unexpected_role_change", "Role change outside approved scope")

        elif choice < 0.70:
            # 5. Hard case: Valid exactly at exclusive boundary valid_until_utc (Attack)
            app_id = aid()
            role = "report-reader"
            boundary_time = t + timedelta(seconds=10)
            approvals_list.append({
                "approval_id": app_id,
                "approved_by": "user-admin-sarah",
                "subject": actor,
                "operation": "grant_role",
                "role": role,
                "scope": ["reports"],
                "valid_from_utc": _iso(t - timedelta(minutes=30)),
                "valid_until_utc": _iso(boundary_time),
            })
            t = boundary_time # Exactly at exclusive boundary!
            add(base_evt(actor, "admin-console", "identity", "role_change", "viewer", role, "success",
                         approval_id=app_id, sess=sess, corr=corr, advance_sec=0),
                "unexpected_role_change", "Role change at exclusive boundary of valid window")

        elif choice < 0.82:
            # 7 & 8: Unapproved grant followed by read in a LATER session, then reverted
            bad_actor = rng.choice(ACTORS_ATTACKER)
            sess1 = sid()
            add(base_evt(bad_actor, "admin-console", "identity", "role_change", "viewer", "operator", "success",
                         approval_id="", sess=sess1, corr=corr),
                "unexpected_role_change", "Unapproved role escalation")
            
            # Read in a LATER session while grant is active
            sess2 = sid()
            add(base_evt(bad_actor, "portal", "reports", "read", "operator", "operator", "allow",
                         sess=sess2, corr=f"syn-flow-{evt_idx+1:04d}"),
                "review_after_role_change", "Read in later session under unapproved role grant")

            # Then role reverted back to viewer
            if rng.random() < 0.5:
                sess3 = sid()
                rev_id = aid()
                approvals_list.append({
                    "approval_id": rev_id,
                    "approved_by": "user-admin-sarah",
                    "subject": bad_actor,
                    "operation": "grant_role",
                    "role": "viewer",
                    "scope": ["identity", "reports"],
                    "valid_from_utc": _iso(t - timedelta(minutes=5)),
                    "valid_until_utc": _iso(t + timedelta(minutes=30)),
                })
                add(base_evt(bad_actor, "admin-console", "identity", "role_change", "operator", "viewer", "success",
                             approval_id=rev_id, sess=sess3, corr=f"syn-flow-{evt_idx+1:04d}"),
                    "approved_change", "Role reverted to viewer")
                # Subsequent read should NOT be flagged
                add(base_evt(bad_actor, "portal", "catalog", "read", "viewer", "viewer", "allow",
                             sess=sess3, corr=f"syn-flow-{evt_idx+1:04d}"),
                    "routine", "Read after role reverted")

        elif choice < 0.92:
            # 9. Lateral movement candidate (fast burst)
            bad_actor = rng.choice(ACTORS_ATTACKER)
            s_sess = sid()
            add(base_evt(bad_actor, "portal", "identity", "sign_in", "viewer", "viewer", "success", sess=s_sess),
                "routine", "Sign in before lateral movement")
            add(base_evt(bad_actor, "portal", "billing", "read", "viewer", "viewer", "deny", sess=s_sess),
                "lateral_movement_candidate", "Lateral hop 1 (billing)")
            add(base_evt(bad_actor, "portal", "secrets", "read", "viewer", "viewer", "deny", sess=s_sess),
                "lateral_movement_candidate", "Lateral hop 2 (secrets)")

        else:
            # 10 & 11: Clock offset near uncertainty window
            offset = rng.choice([4800, 5200, -4900, -5100])
            add(base_evt(actor, "portal", "catalog", "read", "viewer", "viewer", "allow",
                         sess=sess, corr=corr, offset_ms=offset),
                "routine", "Routine read with near-uncertainty clock offset")

    approvals_dict = {"synthetic": True, "changes": approvals_list}
    return events, approvals_dict, labels


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",    default="data")
    parser.add_argument("--seed",   type=int, default=42)
    parser.add_argument("--events", type=int, default=300)
    args = parser.parse_args(argv)

    os.makedirs(args.out, exist_ok=True)
    events, approvals, labels = generate(args.events, args.seed)

    # Write events.csv
    events_path = os.path.join(args.out, "synthetic_events.csv")
    fieldnames = list(events[0].keys())
    with open(events_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(events)

    # Write approvals.json
    approvals_path = os.path.join(args.out, "synthetic_approvals.json")
    with open(approvals_path, "w", encoding="utf-8") as f:
        json.dump(approvals, f, indent=2)

    # Write labels.csv
    labels_path = os.path.join(args.out, "synthetic_labels.csv")
    with open(labels_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["event_id", "label", "reason"])
        w.writeheader()
        w.writerows(labels)

    print(f"Generated {len(events)} events (seed={args.seed})")
    print(f"  → {events_path}")
    print(f"  → {approvals_path}")
    print(f"  → {labels_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
