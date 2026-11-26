"""Clock-offset handling for detection (Goal 8).

Design (plain language):
─────────────────────────────────────────────────────────────────────────
Each event has two timestamps:
  event_time_utc          — the timestamp recorded by the source system
  received_time_utc       — the timestamp recorded by the collector
  source_clock_offset_ms  — known offset of the source clock relative to
                            the collector clock (can be positive or negative)

Corrected event time = parse(event_time_utc) − source_clock_offset_ms (ms)

This gives us the best estimate of when the event actually happened on the
collector's clock, allowing fair ordering of events from different sources.

UNCERTAINTY WINDOW:
  We state a supported timing range of ±5000 ms (5 seconds). If two events'
  corrected times differ by less than this window, we flag "order uncertain"
  instead of asserting a specific order.  Real systems would measure offset
  uncertainty; we use a conservative fixed window and document it.

WHAT WE DON'T DO:
  - We never infer malicious activity from a negative delivery delay alone.
  - We never discard or reorder the original timestamps.
  - We preserve receipt order for ingestion analysis.
"""

import csv
from datetime import datetime, timezone


UNCERTAINTY_WINDOW_MS = 5000   # stated supported timing range: ±5 s


def _parse_iso(ts: str) -> float:
    """Parse ISO-8601 UTC timestamp to Unix epoch seconds (float)."""
    ts = ts.rstrip("Z")
    # Handle both 'T' and space separators; handle milliseconds.
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    raise ValueError(f"Cannot parse timestamp: {ts!r}")


def corrected_time_ms(event: dict) -> float:
    """Return the corrected event time in milliseconds since epoch.

    corrected = event_time_utc_ms − source_clock_offset_ms
    """
    event_ms = _parse_iso(event["event_time_utc"]) * 1000
    offset_ms = float(event.get("source_clock_offset_ms") or 0)
    return event_ms - offset_ms


def order_events(events: list[dict]) -> list[dict]:
    """Return events sorted by corrected_time_ms, preserving receipt order for ties."""
    return sorted(events, key=lambda e: (corrected_time_ms(e), e.get("_receipt_idx", 0)))


def check_order_uncertain(e1: dict, e2: dict) -> bool:
    """Return True if the ordering of e1 and e2 is within the uncertainty window."""
    diff = abs(corrected_time_ms(e1) - corrected_time_ms(e2))
    return diff < UNCERTAINTY_WINDOW_MS


def annotate_clock(events: list[dict]) -> list[dict]:
    """Add corrected_time_ms and clock_note to each event dict (in-place copy).

    Returns a new list of event dicts with extra fields; original dicts unchanged.
    """
    annotated = []
    for i, evt in enumerate(events):
        e = dict(evt)
        e["_receipt_idx"] = i
        try:
            e["_corrected_ms"] = corrected_time_ms(e)
        except (ValueError, KeyError):
            e["_corrected_ms"] = None

        offset_ms = float(e.get("source_clock_offset_ms") or 0)
        if offset_ms != 0:
            e["_clock_note"] = (
                f"source_clock_offset={offset_ms:+.0f}ms; "
                f"corrected_time={e['_corrected_ms']:.0f}ms"
            )
        else:
            e["_clock_note"] = ""
        annotated.append(e)
    return annotated
