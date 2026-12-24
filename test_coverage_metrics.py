from copy import deepcopy
import json
import unittest

from coverage_metrics import append_snapshot, recent_history, stability_rank
from node_stability import summary


NOW = 1_800_000_000  # Exact five-minute boundary.
COUNTS = dict(reachable_nodes=100, reachable_countries=50, redundant_countries=22,
              valid_nodes=140, valid_countries=64)


class CoverageHistoryTests(unittest.TestCase):
    def test_latest_timestamp_and_last_write_win_in_each_bucket(self):
        early = dict(COUNTS, at=NOW-301)
        middle = dict(COUNTS, at=NOW-1)
        latest = dict(COUNTS, at=NOW)
        rows = [latest, middle, early, dict(COUNTS, at=NOW-300)]
        self.assertEqual(recent_history(rows, NOW), [early, middle, latest])
        changed = dict(COUNTS, reachable_nodes=101, at=NOW)
        self.assertEqual(append_snapshot(rows, changed, NOW+.9), [early, middle, changed])

    def test_rolling_window_is_exact_on_read_and_append(self):
        past = dict(COUNTS, at=NOW-86400+1)
        rows = [past, dict(COUNTS, at=NOW-86400), dict(COUNTS, at=NOW+1)]
        self.assertEqual(recent_history(rows, NOW), [past])
        self.assertEqual(append_snapshot(rows, COUNTS, NOW), [past, dict(COUNTS, at=NOW)])
        self.assertEqual(recent_history([past], NOW+1), [])
        self.assertEqual(append_snapshot([past], COUNTS, NOW+1), [dict(COUNTS, at=NOW+1)])

    def test_corrupt_history_and_impossible_counts_cannot_replace_valid_sample(self):
        for invalid in (None, 12, "str", {}):
            self.assertEqual(recent_history(invalid, NOW), [])
            self.assertEqual(append_snapshot(invalid, COUNTS, NOW), [dict(COUNTS, at=NOW)])
        sample = dict(COUNTS, at=NOW)
        malformed = [None, [], {}, COUNTS, dict(sample, at=True), dict(sample, at=NOW+.5),
                     dict(sample, valid_nodes="30"), dict(sample, reachable_nodes=False),
                     dict(sample, redundant_countries=-1), dict(sample, reachable_nodes=150),
                     dict(sample, valid_countries=200), dict(sample, reachable_countries=65),
                     dict(sample, redundant_countries=51), dict(sample, reachable_nodes=71)]
        self.assertEqual(recent_history([sample, *malformed], NOW), [sample])
        self.assertEqual(append_snapshot([sample], {}, NOW), [sample])
        empty = {k: 0 for k in COUNTS}
        self.assertEqual(append_snapshot([], empty, NOW), [dict(empty, at=NOW)])

    def test_only_public_counts_are_copied_and_inputs_remain_unchanged(self):
        stats = dict(COUNTS, valid_by_country={"Japan": 4}, at=NOW-10)
        history = [dict(stats, at=NOW-500)]
        original = deepcopy((history, stats))
        rows = append_snapshot(history, stats, NOW)
        self.assertEqual(json.loads(json.dumps(rows)), [dict(COUNTS, at=NOW-500), dict(COUNTS, at=NOW)])
        rows[0].clear()
        self.assertEqual((history, stats), original)


class StabilityRankTests(unittest.TestCase):
    @staticmethod
    def rank(checks, successes, drops=0, latency=30):
        row = [NOW, checks, successes, drops, latency]
        return stability_rank(summary({"stability_samples": [row]}, NOW))

    def test_repeated_success_outweighs_one_fast_success(self):
        self.assertLess(self.rank(3, 3, latency=500), self.rank(1, 1, latency=1))
        self.assertLess(self.rank(9, 8), self.rank(1, 1))
        self.assertLess(self.rank(1, 1), stability_rank(summary({}, NOW)))
        self.assertLess(stability_rank(summary({}, NOW)), self.rank(1, 0))

    def test_high_frequency_sampling_has_no_extra_advantage_after_four_checks(self):
        self.assertEqual(self.rank(4, 4), self.rank(2500, 2500))
        self.assertLess(self.rank(4, 4, latency=50), self.rank(2500, 2500, latency=60))
        self.assertLess(self.rank(4, 4), self.rank(2500, 2499))

    def test_ties_use_drop_count_then_median_with_unknown_delay_last(self):
        self.assertLess(self.rank(4, 3, 0, 500), self.rank(4, 3, 1, 10))
        self.assertLess(self.rank(4, 3, 1, 40), self.rank(4, 3, 1, 55))
        self.assertLess(self.rank(4, 3, 1, 55), self.rank(4, 3, 1, 0))


if __name__ == "__main__":
    unittest.main()
