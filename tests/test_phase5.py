"""Phase 5 tests: detection engine, clock handling, evaluation metrics.

Run with:  python -m unittest tests/test_phase5.py
Uses the toolkit's practice data for rule-correctness tests,
and synthetic data (from gen_synthetic_logs) for evaluation metrics.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4.detect.clock import (
    UNCERTAINTY_WINDOW_MS,
    annotate_clock,
    check_order_uncertain,
    corrected_time_ms,
    order_events,
)
from track4.detect.graph import BASELINE_EDGES, detect_lateral_movement
from track4.detect.rules import load_approvals_json, load_events_csv, run_detection
from tools.gen_synthetic_logs import generate
from tools.eval_detection import evaluate, load_labels

# Path to practice data (outside repo — read from toolkit folder for tests).
_TOOLKIT = "/Users/sayakghosh/Downloads/Track-4-Toolkit/Track-4-Toolkit-main/practice"
_PRACTICE_EVENTS    = os.path.join(_TOOLKIT, "events.csv")
_PRACTICE_APPROVALS = os.path.join(_TOOLKIT, "approvals.json")
_PRACTICE_LABELS    = os.path.join(_TOOLKIT, "labels.csv")


def _practice_available() -> bool:
    return (os.path.exists(_PRACTICE_EVENTS) and
            os.path.exists(_PRACTICE_APPROVALS) and
            os.path.exists(_PRACTICE_LABELS))


# ── Clock tests ───────────────────────────────────────────────────────────────

class TestClock(unittest.TestCase):

    def _make_evt(self, event_time, offset_ms=0, received_time=None):
        return {
            "event_id": "test",
            "event_time_utc": event_time,
            "received_time_utc": received_time or event_time,
            "source_clock_offset_ms": str(offset_ms),
        }

    def test_zero_offset_corrected_equals_event_time(self):
        evt = self._make_evt("2026-01-15T09:06:03.000Z", offset_ms=0)
        corrected = corrected_time_ms(evt)
        from track4.detect.clock import _parse_iso
        raw = _parse_iso("2026-01-15T09:06:03.000Z") * 1000
        self.assertAlmostEqual(corrected, raw, places=0)

    def test_positive_offset_subtracts_from_event_time(self):
        # evt-015: event_time=09:06:03Z, offset=+2000ms
        # corrected = 09:06:03Z - 2000ms = 09:06:01Z
        evt = self._make_evt("2026-01-15T09:06:03.000Z", offset_ms=2000)
        corrected_s = corrected_time_ms(evt) / 1000
        # 09:06:01Z epoch
        from track4.detect.clock import _parse_iso
        expected_s = _parse_iso("2026-01-15T09:06:01.000Z")
        self.assertAlmostEqual(corrected_s, expected_s, places=0)

    def test_order_uncertain_within_window(self):
        e1 = self._make_evt("2026-01-15T09:05:01.000Z", offset_ms=0)
        e2 = self._make_evt("2026-01-15T09:05:02.000Z", offset_ms=0)
        # 1 second apart < UNCERTAINTY_WINDOW_MS (5000ms)
        self.assertTrue(check_order_uncertain(e1, e2))

    def test_order_certain_outside_window(self):
        e1 = self._make_evt("2026-01-15T09:00:00.000Z", offset_ms=0)
        e2 = self._make_evt("2026-01-15T09:01:00.000Z", offset_ms=0)
        # 60 seconds apart > UNCERTAINTY_WINDOW_MS
        self.assertFalse(check_order_uncertain(e1, e2))

    def test_annotate_clock_adds_corrected_ms(self):
        events = [
            self._make_evt("2026-01-15T09:00:00.000Z", offset_ms=0),
            self._make_evt("2026-01-15T09:06:03.000Z", offset_ms=2000),
        ]
        annotated = annotate_clock(events)
        self.assertIn("_corrected_ms", annotated[0])
        self.assertIn("_corrected_ms", annotated[1])
        self.assertNotEqual(annotated[0]["_corrected_ms"], annotated[1]["_corrected_ms"])

    def test_order_events_sorts_by_corrected_time(self):
        # evt-015 has offset +2000ms so its corrected time is BEFORE evt-014.
        events = [
            {**self._make_evt("2026-01-15T09:06:03.000Z", offset_ms=2000),
             "event_id": "evt-015", "_receipt_idx": 1},
            {**self._make_evt("2026-01-15T09:05:02.000Z", offset_ms=0),
             "event_id": "evt-014", "_receipt_idx": 0},
        ]
        ordered = order_events(events)
        # evt-014 (09:05:02Z corrected) should come before evt-015 (09:06:01Z corrected)
        self.assertEqual(ordered[0]["event_id"], "evt-014")
        self.assertEqual(ordered[1]["event_id"], "evt-015")


# ── Lateral movement tests ─────────────────────────────────────────────────────

class TestLateralMovement(unittest.TestCase):

    def _evt(self, actor, src, tgt, outcome="deny", sess="sess-1", eid=None):
        return {
            "event_id": eid or f"e-{actor}-{src}-{tgt}",
            "actor": actor,
            "source_service": src,
            "target_service": tgt,
            "outcome": outcome,
            "session_id": sess,
            "correlation_id": "flow-1",
            "event_time_utc": "2026-01-15T09:04:00.000Z",
            "source_clock_offset_ms": "0",
        }

    def test_three_unexpected_edges_flagged(self):
        events = [
            self._evt("svc-worker", "reports", "billing",  sess="sess-1", eid="e1"),
            self._evt("svc-worker", "billing", "archive",  sess="sess-1", eid="e2"),
            self._evt("svc-worker", "archive", "identity", sess="sess-1", eid="e3"),
        ]
        alerts = detect_lateral_movement(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "lateral_movement_candidate")
        self.assertEqual(set(alerts[0]["event_ids"]), {"e1", "e2", "e3"})

    def test_single_unexpected_edge_not_flagged(self):
        """Isolated denial must NOT be flagged as lateral movement."""
        events = [self._evt("user-casey", "portal", "billing", sess="sess-casey")]
        alerts = detect_lateral_movement(events)
        self.assertEqual(len(alerts), 0)

    def test_baseline_edges_not_flagged(self):
        """Edges in the baseline allow-list must never be flagged."""
        events = [
            self._evt("user-alex", "portal", "catalog",  sess="s1", eid="e1"),
            self._evt("user-alex", "portal", "reports",  sess="s1", eid="e2"),
            self._evt("svc-worker", "reports", "catalog", sess="s2", eid="e3"),
        ]
        alerts = detect_lateral_movement(events)
        self.assertEqual(len(alerts), 0)

    def test_different_sessions_not_grouped(self):
        """Unexpected edges in different sessions should be evaluated independently."""
        events = [
            self._evt("svc-worker", "reports", "billing", sess="sess-a", eid="e1"),
            self._evt("svc-worker", "reports", "billing", sess="sess-b", eid="e2"),
        ]
        # Each session has only 1 unexpected edge — neither should fire.
        alerts = detect_lateral_movement(events)
        self.assertEqual(len(alerts), 0)

    def test_alert_contains_required_fields(self):
        events = [
            self._evt("svc-worker", "reports", "billing",  sess="s1", eid="e1"),
            self._evt("svc-worker", "billing", "archive",  sess="s1", eid="e2"),
            self._evt("svc-worker", "archive", "identity", sess="s1", eid="e3"),
        ]
        alerts = detect_lateral_movement(events)
        a = alerts[0]
        self.assertIn("rule", a)
        self.assertIn("identity", a)
        self.assertIn("event_ids", a)
        self.assertIn("services", a)
        self.assertIn("explanation", a)
        # explanation must be a non-empty string
        self.assertIsInstance(a["explanation"], str)
        self.assertGreater(len(a["explanation"]), 0)


# ── Rule-based detection on practice data ────────────────────────────────────

@unittest.skipUnless(_practice_available(), "Practice data not available")
class TestDetectionOnPracticeData(unittest.TestCase):
    """
    Run the detector on the 22 practice events and verify it produces
    alerts that match the known-suspicious labels.
    NOTE: labels.csv is loaded only HERE, never inside detector code.
    """

    def setUp(self):
        self._events    = load_events_csv(_PRACTICE_EVENTS)
        self._approvals = load_approvals_json(_PRACTICE_APPROVALS)
        self._result    = run_detection(self._events, self._approvals)

    def test_detector_never_reads_labels_csv(self):
        """Verify detector modules never reference or import labels.csv."""
        import inspect, track4.detect.rules, track4.detect.graph, track4.detect.clock
        for mod in (track4.detect.rules, track4.detect.graph, track4.detect.clock):
            src = inspect.getsource(mod)
            self.assertNotIn("labels.csv", src.lower(), f"{mod.__name__} references labels.csv!")
            self.assertNotIn("labels", mod.__dict__, f"{mod.__name__} imports or exposes labels!")

    def test_unexpected_role_change_blair_flagged(self):
        """evt-008 (user-blair, no approval) must be flagged."""
        flagged = {eid for a in self._result["alerts"]
                   for eid in a["event_ids"]
                   if a["rule"] == "unexpected_role_change"}
        self.assertIn("evt-008", flagged,
                      f"evt-008 must be flagged; flagged unexpected: {flagged}")

    def test_approved_role_change_alex_not_flagged(self):
        """evt-004 (user-alex, change-100 valid) must NOT be an unexpected_role_change."""
        unexpected = {eid for a in self._result["alerts"]
                      for eid in a["event_ids"]
                      if a["rule"] == "unexpected_role_change"}
        self.assertNotIn("evt-004", unexpected,
                         "evt-004 is an approved change and must not be flagged")

    def test_lateral_movement_candidate_flagged(self):
        """evt-010, evt-011, evt-012 must be flagged as lateral movement candidates."""
        flagged = {eid for a in self._result["alerts"]
                   for eid in a["event_ids"]
                   if a["rule"] == "lateral_movement_candidate"}
        self.assertTrue(
            {"evt-010","evt-011","evt-012"}.issubset(flagged),
            f"Lateral movement events not fully flagged: {flagged}"
        )

    def test_isolated_denial_casey_not_flagged_as_lateral(self):
        """evt-020 (single denial by user-casey) must NOT be lateral movement."""
        lateral = {eid for a in self._result["alerts"]
                   for eid in a["event_ids"]
                   if a["rule"] == "lateral_movement_candidate"}
        self.assertNotIn("evt-020", lateral,
                         "Single isolated denial must not be flagged as lateral movement")

    def test_clock_offset_evt015_noted(self):
        """evt-015 has +2000ms offset — must appear in clock_notes."""
        noted = {eid for n in self._result["clock_notes"]
                 for eid in n["event_ids"]}
        self.assertIn("evt-015", noted,
                      f"evt-015 with +2000ms offset must be clock-noted: {noted}")

    def test_every_alert_has_required_fields(self):
        for a in self._result["alerts"]:
            for field in ("rule", "identity", "event_ids", "services", "explanation"):
                self.assertIn(field, a, f"Alert missing field {field!r}: {a}")
            self.assertIsInstance(a["explanation"], str)
            self.assertGreater(len(a["explanation"]), 0)


# ── Evaluation metrics on synthetic data ─────────────────────────────────────

class TestEvaluationMetrics(unittest.TestCase):
    """Generate synthetic data and verify metrics are computed correctly."""

    def setUp(self):
        events, approvals, labels = generate(300, seed=99)
        label_dict = {lb["event_id"]: lb["label"] for lb in labels}
        # Build approval_map for the evaluator.
        appr_map = {}
        for c in approvals.get("changes", []):
            appr_map[c["approval_id"]] = c
        self._metrics = evaluate(events, appr_map, label_dict)

    def test_f1_between_0_and_1(self):
        f1 = self._metrics["f1"]
        self.assertGreaterEqual(f1, 0.0)
        self.assertLessEqual(f1, 1.0)

    def test_precision_recall_non_negative(self):
        self.assertGreaterEqual(self._metrics["precision"], 0.0)
        self.assertGreaterEqual(self._metrics["recall"], 0.0)

    def test_tp_fp_fn_non_negative(self):
        for k in ("tp", "fp", "fn"):
            self.assertGreaterEqual(self._metrics[k], 0, f"{k} must be >= 0")

    def test_caveat_present(self):
        self.assertIn("caveat", self._metrics)
        self.assertIn("small", self._metrics["caveat"].lower())

    def test_median_tta_non_negative_or_none(self):
        m = self._metrics.get("median_event_to_ingestion_delay_s")
        if m is not None:
            self.assertGreaterEqual(m, 0.0)

    def test_false_alerts_per_1000_non_negative_or_none(self):
        fa = self._metrics["false_alerts_per_1000_benign"]
        if fa is not None:
            self.assertGreaterEqual(fa, 0.0)


if __name__ == "__main__":
    unittest.main()
