"""State-based detection engine — routine vs suspicious (Goals 6, 7, 8).

Design (plain language):
─────────────────────────────────────────────────────────────────────────
We apply rules based on temporal event ordering (accounting for clock offsets)
and stateful tracking of role grants.

RULE 1 — UNEXPECTED ROLE CHANGE (unexpected_role_change)
  A role_change event is routine ONLY if ALL of:
    a. An approval exists with matching approval_id in approvals.json.
    b. The approval's subject matches the event actor.
    c. The approval's role matches the event role_after.
    d. The event's target_service or scope matches the approval's scope.
    e. The event's corrected_time falls within [valid_from_utc, valid_until_utc).
       (valid_until_utc is EXCLUSIVE per spec: t < valid_until_utc).
  If any condition fails → flag as unexpected_role_change.

RULE 2 — SUSPICIOUS READ UNDER UNAPPROVED ROLE (review_after_role_change)
  State-based tracking across sessions:
  We order events chronologically by corrected_time.
  We track each actor's effective active unapproved role state:
  - When an unexpected role change occurs for an actor: active unapproved grant starts.
  - When a valid/approved role change occurs for that actor (or role revoked/reverted):
    unapproved grant ends.
  - While an unapproved grant is active, any allowed read by that actor (even in a
    LATER session) is flagged as review_after_role_change.
  - Once the role is revoked, reverted, or covered by a valid approval, reads stop
    being flagged.

RULE 3 — LATERAL MOVEMENT CANDIDATE (lateral_movement_candidate)
  Delegated to graph.detect_lateral_movement() — see graph.py.
  Flags sequence of >=2 unexpected service edges.

RULE 4 — CLOCK OFFSET / ORDER UNCERTAINTY (clock_offset_noted / order_uncertain)
  For events with non-zero source_clock_offset_ms or within UNCERTAINTY_WINDOW_MS.
"""

import csv
import json
from collections import defaultdict
from datetime import datetime, timezone

from track4.detect.clock import (
    UNCERTAINTY_WINDOW_MS,
    annotate_clock,
    check_order_uncertain,
    corrected_time_ms,
    order_events,
)
from track4.detect.graph import detect_lateral_movement


def _parse_iso(ts: str) -> float:
    """Parse ISO-8601 UTC to epoch seconds."""
    ts = ts.rstrip("Z")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    raise ValueError(f"Cannot parse: {ts!r}")


def load_events_csv(path: str) -> list[dict]:
    """Load events.csv; preserve receipt order."""
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows.append(row)
    return rows


def load_approvals_json(path: str) -> dict[str, dict]:
    """Load approvals.json; return dict keyed by approval_id."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    result = {}
    for change in data.get("changes", []):
        aid = change.get("approval_id")
        if aid:
            result[aid] = change
    return result


def _check_role_change(evt: dict, approvals: dict[str, dict]) -> dict | None:
    """Return an alert dict if this role_change event is not properly approved."""
    if evt.get("action") != "role_change":
        return None

    actor       = evt.get("actor", "")
    role_after  = evt.get("role_after", "")
    approval_id = evt.get("approval_id", "")
    target_svc  = evt.get("target_service", "")

    approval = approvals.get(approval_id) if approval_id else None

    missing = []
    if not approval_id:
        missing.append("no approval_id on event")
    elif not approval:
        missing.append(f"approval_id {approval_id!r} not in approvals.json")
    else:
        # Check subject
        if approval.get("subject") != actor:
            missing.append(f"subject mismatch: approval has {approval.get('subject')!r}, event actor is {actor!r}")
        
        # Check role
        if approval.get("role") != role_after:
            missing.append(f"role mismatch: approval has {approval.get('role')!r}, role_after is {role_after!r}")

        # Check scope if present on approval
        scope = approval.get("scope")
        if scope and isinstance(scope, list):
            # Target service or resource service should be in scope
            if target_svc and target_svc not in scope and not any(s in target_svc for s in scope) and target_svc != "identity":
                missing.append(f"scope mismatch: target_service {target_svc!r} not in approved scope {scope!r}")

        # Time check: corrected event time must be within [valid_from, valid_until).
        valid_from  = approval.get("valid_from_utc")
        valid_until = approval.get("valid_until_utc")
        if valid_from and valid_until:
            try:
                evt_t = corrected_time_ms(evt) / 1000
                from_t = _parse_iso(valid_from)
                until_t = _parse_iso(valid_until)
                if not (from_t <= evt_t < until_t):
                    missing.append("event time outside approval validity window [valid_from, valid_until)")
            except (ValueError, KeyError):
                missing.append("invalid timestamp in event or approval window")

    if not missing:
        return None  # Routine approved role change

    return {
        "rule":        "unexpected_role_change",
        "identity":    actor,
        "event_ids":   [evt["event_id"]],
        "services":    [evt.get("source_service", ""), evt.get("target_service", "")],
        "explanation": (
            f"{actor} changed role to {role_after!r} without valid approval: "
            + "; ".join(missing)
        ),
    }


def _find_suspicious_reads_stateful(events: list[dict], approvals: dict[str, dict]) -> list[dict]:
    """State-based tracking: flag reads while an unapproved role grant is active for the actor."""
    alerts = []
    sorted_events = order_events(events)

    # Track active unapproved role state per actor:
    # actor -> unapproved_role_name (or None)
    active_unapproved_role: dict[str, str | None] = {}

    for evt in sorted_events:
        actor  = evt.get("actor", "")
        action = evt.get("action", "")

        if action == "role_change":
            # Evaluate if this role change is approved or unexpected
            role_alert = _check_role_change(evt, approvals)
            role_after = evt.get("role_after", "")
            if role_alert:
                # Started or transitioned into an unapproved role
                active_unapproved_role[actor] = role_after
            else:
                # Validly approved role change or role revocation/reversion
                # If role changed to viewer or approved role, unapproved status ends
                active_unapproved_role[actor] = None

        elif action == "read" and evt.get("outcome") == "allow":
            unapproved_role = active_unapproved_role.get(actor)
            if unapproved_role:
                # Read performed while unapproved role was in effect
                alerts.append({
                    "rule":        "review_after_role_change",
                    "identity":    actor,
                    "event_ids":   [evt["event_id"]],
                    "services":    [evt.get("source_service", ""), evt.get("target_service", "")],
                    "explanation": (
                        f"{actor} performed allowed read on {evt.get('target_service', '')} "
                        f"while unapproved role grant ({unapproved_role}) was in effect"
                    ),
                })

    return alerts


def _find_clock_anomalies(events: list[dict]) -> list[dict]:
    """Report events with non-zero clock offset; flag ordering uncertainty."""
    notes = []
    annotated = annotate_clock(events)
    for i, evt in enumerate(annotated):
        offset_ms = float(evt.get("source_clock_offset_ms") or 0)
        if offset_ms == 0:
            continue
        notes.append({
            "rule":        "clock_offset_noted",
            "identity":    evt.get("actor", ""),
            "event_ids":   [evt["event_id"]],
            "services":    [evt.get("source_service",""), evt.get("target_service","")],
            "explanation": (
                f"Event {evt['event_id']} has source_clock_offset={offset_ms:+.0f}ms; "
                f"corrected_time ≈ {evt.get('_corrected_ms',0)/1000:.3f}s epoch; "
                f"supported timing range ±{UNCERTAINTY_WINDOW_MS}ms"
            ),
        })

    for i in range(len(annotated) - 1):
        e1, e2 = annotated[i], annotated[i + 1]
        o1 = float(e1.get("source_clock_offset_ms") or 0)
        o2 = float(e2.get("source_clock_offset_ms") or 0)
        if o1 == 0 and o2 == 0:
            continue
        if check_order_uncertain(e1, e2):
            identities = sorted(list(set(filter(None, [e1.get("actor", ""), e2.get("actor", "")]))))
            svcs = sorted(list(set(filter(None, [
                e1.get("source_service", ""), e1.get("target_service", ""),
                e2.get("source_service", ""), e2.get("target_service", "")
            ]))))
            notes.append({
                "rule":        "order_uncertain",
                "identity":    ", ".join(identities) if identities else "system",
                "event_ids":   [e1["event_id"], e2["event_id"]],
                "services":    svcs,
                "explanation": (
                    f"Order of events {e1['event_id']} and {e2['event_id']} is uncertain "
                    f"(corrected times differ by <{UNCERTAINTY_WINDOW_MS}ms; "
                    f"offset(s): {o1:+.0f}ms, {o2:+.0f}ms)"
                ),
            })
    return notes


def run_detection(events: list[dict], approvals: dict[str, dict]) -> dict:
    """Run all detection rules on events."""
    alerts = []

    # Rule 1: unexpected role changes
    for evt in events:
        alert = _check_role_change(evt, approvals)
        if alert:
            alerts.append(alert)

    # Rule 2: stateful suspicious reads while unapproved role is in effect
    alerts.extend(_find_suspicious_reads_stateful(events, approvals))

    # Rule 3: lateral movement
    alerts.extend(detect_lateral_movement(events))

    # Rule 4: clock offset notes
    clock_notes = _find_clock_anomalies(events)

    summary: dict[str, int] = {}
    for a in alerts + clock_notes:
        summary[a["rule"]] = summary.get(a["rule"], 0) + 1

    return {
        "alerts":       alerts,
        "clock_notes":  clock_notes,
        "summary":      summary,
        "total_events": len(events),
    }
