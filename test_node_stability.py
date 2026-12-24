from copy import deepcopy
import json
import unittest

from node_stability import MAX_LATENCIES, record_sample, summary


NOW = 1_800_000_000
DAY = 86400
EMPTY = dict(checks=0, successes=0, success_pct=None, median_ms=None, drops=0)


class StabilityTests(unittest.TestCase):
    def test_no_samples_differs_from_failure_or_missing_latency(self):
        self.assertEqual(summary({}, NOW), EMPTY)
        node = {"stability_samples": record_sample({}, NOW, ok=False, latency_ms=180)}
        self.assertEqual(summary(node, NOW), dict(EMPTY, checks=1, success_pct=0))
        for ms in (0, -1):
            node["stability_samples"] = record_sample(node, NOW, ok=True, latency_ms=ms)
        self.assertEqual(summary(node, NOW), dict(EMPTY, checks=3, successes=2, success_pct=66.7))

    def test_only_successful_latency_and_explicit_disconnects_count(self):
        node = {}
        events = [(True, 21, False), (False, 1200, True), (False, 800, False), (True, 40, False)]
        for i, (ok, latency, dropped) in enumerate(events):
            node["stability_samples"] = record_sample(node, NOW + i, ok=ok,
                                                      latency_ms=latency, dropped=dropped)
        self.assertEqual(summary(node, NOW + 3), dict(checks=4, successes=2, success_pct=50,
                                                      median_ms=30.5, drops=1))

    def test_expiry_on_read_and_write_preserves_adjacent_seconds(self):
        node = {}
        for stamp in (NOW - DAY - 1, NOW - DAY, NOW - DAY + 1):
            node["stability_samples"] = record_sample(node, stamp, ok=True, latency_ms=20)
        snapshot = deepcopy(node)
        self.assertEqual(summary(node, NOW), dict(EMPTY, checks=1, successes=1,
                                                  success_pct=100, median_ms=20))
        self.assertEqual(summary(node, NOW + 1), EMPTY)
        rows = record_sample(node, NOW, ok=False, dropped=True)
        self.assertEqual(node, snapshot)
        self.assertEqual(len(rows), 2)
        self.assertEqual(summary({"stability_samples": rows}, NOW + 1),
                         dict(EMPTY, checks=1, success_pct=0, drops=1))

    def test_high_frequency_bursts_keep_exact_counts_and_only_recent_latencies(self):
        node = {}
        for i in range(2000):
            stamp = NOW + i // 1000 + (i % 1000) / 1000
            node["stability_samples"] = record_sample(node, stamp, ok=i % 2 == 0,
                                                      latency_ms=i + 1, dropped=i % 20 == 1)
        rows = node["stability_samples"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum(len(row) - 4 for row in rows), MAX_LATENCIES)
        self.assertEqual(summary(node, NOW + 2),
                         dict(checks=2000, successes=1000, success_pct=50,
                              median_ms=2000 - MAX_LATENCIES, drops=100))

    def test_latency_bound_applies_across_distinct_seconds(self):
        node = {}
        for i in range(MAX_LATENCIES + 20):
            node["stability_samples"] = record_sample(node, NOW + i, ok=True, latency_ms=i + 1)
        self.assertEqual(sum(len(row) - 4 for row in node["stability_samples"]), MAX_LATENCIES)
        stats = summary(node, NOW + MAX_LATENCIES + 20)
        self.assertEqual(stats["checks"], MAX_LATENCIES + 20)
        self.assertEqual(stats["median_ms"], 20 + (MAX_LATENCIES + 1) / 2)

    def test_numeric_json_only_and_no_shared_mutable_state(self):
        node = {"id": "example", "exit_ip": "203.0.113.42", "owner": "example ISP"}
        node["stability_samples"] = record_sample(node, NOW, ok=True, latency_ms=12)
        original = deepcopy(node)
        rows = record_sample(node, NOW, ok=True, latency_ms=24)
        self.assertTrue(all(type(value) is int for row in rows for value in row))
        restored = json.loads(json.dumps({"stability_samples": rows}))
        self.assertEqual(summary(restored, NOW)["median_ms"], 18)
        rows[0].clear()
        self.assertEqual(node, original)

    def test_discards_invalid_or_future_cache_rows(self):
        for invalid in (None, "error", {}, [
            None, [], {}, [NOW, 0, 0, 0], [NOW, 1, 2, 0], [NOW, 1, 0, 2],
            [NOW, 1, 0, -1], [NOW, True, 0, 0], [NOW + 1, 1, 1, 0, 10],
        ]):
            with self.subTest(invalid=invalid):
                node = {"stability_samples": invalid}
                self.assertEqual(summary(node, NOW), EMPTY)
                self.assertEqual(record_sample(node, NOW, ok=True), [[NOW, 1, 1, 0]])


if __name__ == "__main__":
    unittest.main()
