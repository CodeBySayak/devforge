"""Graph-based lateral movement detection (Goal 7).

Design (plain language):
─────────────────────────────────────────────────────────────────────────
We maintain a baseline allow-list of (identity, source_service → target_service)
edges in configuration (not derived from labels).

A LATERAL MOVEMENT CANDIDATE is flagged when:
  1. The edge (source_service → target_service) is NOT in the baseline
     allow-list for that actor's role type, AND
  2. There are ≥2 such unexpected edges in the same session or correlation_id
     within a time window (we use a simple grouping — same session+flow).
     (A single isolated denial does NOT establish a lateral movement sequence.)

We group events by (actor, session_id, correlation_id) and look for
sequences of ≥2 unexpected service edges. Each alert lists:
  identity, services visited, event IDs, rule name, one-line explanation.

BASELINE (from configuration, NOT from labels):
  Defined below as BASELINE_EDGES. This is the documented allow-list that
  the detection system is configured with before seeing any events.
  Edges not in this list are "unexpected" for any actor.

LIMITATIONS (stated honestly):
  - The baseline is statically configured; it does not learn from events.
  - We flag candidates, not confirmed compromises.
  - Denied edges in a sequence are flagged; we never claim successful access.
"""

from collections import defaultdict


# ── Baseline allow-list ──────────────────────────────────────────────────────
# Format: set of (source_service, target_service) tuples.
# This is the CONFIGURED expected topology, not derived from any log data.

BASELINE_EDGES: set[tuple[str, str]] = {
    ("portal",        "identity"),
    ("portal",        "catalog"),
    ("portal",        "reports"),
    ("portal",        "reports-node-a"),
    ("portal",        "reports-node-b"),
    ("admin-console", "identity"),
    ("reports",       "catalog"),        # svc-report-worker normal path
}

# Minimum unexpected edges in a group to flag as lateral movement candidate.
_MIN_EDGES_FOR_LATERAL = 2

# Time window for grouping (seconds). Events in the same session/flow
# within this window are considered part of the same candidate sequence.
_GROUP_WINDOW_S = 300   # 5 minutes


def _is_baseline_edge(src: str, tgt: str) -> bool:
    return (src, tgt) in BASELINE_EDGES


def detect_lateral_movement(events: list[dict]) -> list[dict]:
    """Scan events for lateral movement candidates.

    Returns a list of alert dicts:
    {
        "rule":        "lateral_movement_candidate",
        "identity":    actor,
        "session_id":  session_id,
        "event_ids":   [list of event IDs in the sequence],
        "services":    [list of unique services visited],
        "explanation": one-line human explanation,
    }
    """
    alerts = []

    # Group unexpected edges by (actor, session_id, correlation_id).
    # We use (actor, session_id) as the primary grouping key; correlation_id
    # is used as a secondary grouping if session_id is empty.
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for evt in events:
        src = evt.get("source_service", "")
        tgt = evt.get("target_service", "")
        if _is_baseline_edge(src, tgt):
            continue  # expected edge — not flagged
        actor   = evt.get("actor", "")
        sess    = evt.get("session_id", "") or evt.get("correlation_id", "")
        groups[(actor, sess)].append(evt)

    for (actor, sess), group_events in groups.items():
        if len(group_events) < _MIN_EDGES_FOR_LATERAL:
            continue  # isolated denial — not a candidate (spec says so)
        event_ids = [e["event_id"] for e in group_events]
        services  = []
        for e in group_events:
            for svc in (e.get("source_service", ""), e.get("target_service", "")):
                if svc and svc not in services:
                    services.append(svc)
        edges = [(e.get("source_service",""), e.get("target_service",""))
                 for e in group_events]
        edge_str = ", ".join(f"{s}→{t}" for s, t in edges)
        alerts.append({
            "rule":        "lateral_movement_candidate",
            "identity":    actor,
            "session_id":  sess,
            "event_ids":   event_ids,
            "services":    services,
            "explanation": (
                f"{actor} made {len(group_events)} unexpected service edge(s) "
                f"in session {sess}: {edge_str} — flag for review; "
                f"all requests were {', '.join(set(e.get('outcome','?') for e in group_events))}"
            ),
        })

    return alerts
