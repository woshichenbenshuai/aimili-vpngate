"""Offline catalog and exit coverage regressions. No live probes."""

from collections import Counter
from copy import deepcopy
import unittest
from unittest.mock import patch

import vpngate_manager as m


NOW = 1_800_000_000


def candidate(index, country="日本", *, ping=10, proto="socks5", port=1080):
    ip = f"198.18.{index // 250}.{1 + index % 250}"
    return dict(id=f"{ip}-{port}-{proto}", source="monosans", transport="proxy",
                ip=ip, remote_port=port, proto=proto, proxy_scheme=proto, country=country,
                ping=ping, probe_status="not_checked", exit_ip="")


def measured(node, exit_ip, reachable):
    return dict(node, probe_status="available", exit_ip=exit_ip, exit_verified_at=NOW - 60,
                exit_country=node["country"], quality="normal", ip_type="residential",
                purity_score=90, purity_status="high", reachability_ok=reachable)


class ExpansionTests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(m.time, "time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        settings = patch.multiple(m, PROBE_RECHECK_INTERVAL_SECONDS=21600,
                                  INVALID_BACKOFF_SECONDS=1800, MIN_PURITY_SCORE=70,
                                  ACCEPTED_EXIT_IP_TYPES={"residential", "mobile"},
                                  CONNECTIVITY_CHECK_ENABLED=True)
        settings.start()
        self.addCleanup(settings.stop)

    def test_limit_prefers_distinct_hosts_then_fills_with_alternate_protocols(self):
        first = candidate(1, ping=1)
        second = candidate(2, ping=100)
        nodes = [first, candidate(1, ping=2, proto="http"), second,
                 candidate(2, ping=110, proto="http")]
        selected = m.limit_proxy_candidates(nodes, 2, {}, NOW)
        self.assertCountEqual(selected, [first, second])
        selected = m.limit_proxy_candidates(nodes, 3, {}, NOW)
        self.assertIn(first, selected)
        self.assertIn(second, selected)
        self.assertEqual(len(selected), 3)
        self.assertEqual(len({m.node_endpoint_key(n) for n in selected}), 3)
        self.assertEqual(sum(n["proto"] == "http" for n in selected), 1)

    def test_uncapped_and_small_directories_pass_through(self):
        nodes = [candidate(1, ping=50), candidate(1, port=8080), candidate(2)]
        for limit in (0, len(nodes), len(nodes) + 1):
            with self.subTest(limit=limit):
                self.assertIs(m.limit_proxy_candidates(nodes, limit, {}, NOW), nodes)

    def test_unchecked_host_precedes_recent_failure(self):
        fast, slow = candidate(1, ping=1), candidate(2, ping=100)
        failed = dict(fast, probe_status="unavailable", last_probe_at=NOW - 30)
        history = {m.node_endpoint_key(fast): failed}
        self.assertEqual(m.limit_proxy_candidates([fast, slow], 1, history, NOW), [slow])

    def test_history_only_informs_ranking_and_never_grants_success(self):
        nodes = [candidate(1), candidate(2)]
        history = {m.node_endpoint_key(n): measured(n, f"203.0.113.{i}", True)
                   for i, n in enumerate(nodes, 1)}
        original_nodes, original_history = deepcopy((nodes, history))
        selected = m.limit_proxy_candidates(nodes, 1, history, NOW)
        self.assertEqual(nodes, original_nodes)
        self.assertEqual(history, original_history)
        self.assertEqual(len(selected), 1)
        self.assertTrue(any(selected[0] is n for n in nodes))
        self.assertEqual(m.verified_exits(selected, NOW), {})

    def test_same_catalog_and_budget_recovers_untested_regions(self):
        # Five lower-latency endpoints per region are still in backoff.
        nodes = [candidate(region * 6 + i, f"地区{region}", ping=i + 1)
                 for region in range(80) for i in range(6)]
        history = {m.node_endpoint_key(n): dict(n, probe_status="unavailable",
                                                last_probe_at=NOW - 20)
                   for n in nodes if n["ping"] <= 5}
        limit, budget = 400, 160

        def queue_counts(directory):
            self.assertEqual(len(directory), limit)
            self.assertEqual(len({n["country"] for n in directory}), 80)
            merged = [m.merge_node_history(n, history.get(m.node_endpoint_key(n)))
                      for n in directory]
            queue = m.select_nodes_for_probe(merged, budget)
            self.assertEqual(m.verified_exits(merged, NOW), {})
            return len(queue), len({n["country"] for n in queue})

        self.assertEqual(queue_counts(m.balanced_slice(nodes, limit, Counter(), NOW)), (0, 0))
        self.assertEqual(queue_counts(m.limit_proxy_candidates(nodes, limit, history, NOW)), (80, 80))

    def test_reachable_stats_require_explicit_success_and_fresh_pure_exit(self):
        one = measured(candidate(1), "203.0.113.1", True)
        nodes = [
            one, measured(candidate(2), one["exit_ip"], True),
            measured(candidate(3), "203.0.113.3", True),
            measured(candidate(4, "德国"), "203.0.113.4", True),
            measured(candidate(5, "法国"), "203.0.113.5", False),
            measured(candidate(6, "英国"), "203.0.113.6", None),
            measured(candidate(7, "加拿大"), "203.0.113.7", 1),
            dict(measured(candidate(8), "203.0.113.8", True), purity_score=30),
            dict(measured(candidate(9), "203.0.113.9", True), exit_verified_at=1),
            dict(measured(candidate(10), "203.0.113.10", True), probe_status="unavailable"),
        ]
        stats = m.pool_stats(nodes)
        self.assertEqual(stats["valid_nodes"], 6)
        self.assertEqual(stats["reachable_nodes"], 3)
        self.assertEqual(stats["reachable_countries"], 2)
        self.assertEqual(stats["reachable_by_country"], {"日本": 2, "德国": 1})

    def test_probe_prefers_region_without_reachable_exit(self):
        covered = measured(candidate(1, "日本"), "203.0.113.1", True)
        missing = measured(candidate(2, "德国"), "203.0.113.2", False)
        fast = candidate(3, "日本", ping=1)
        slow = candidate(4, "德国", ping=100)
        nodes = [covered, missing, fast, slow]
        self.assertEqual(m.pool_stats(nodes)["valid_by_country"], {"日本": 1, "德国": 1})
        self.assertEqual(m.select_nodes_for_probe(nodes, 1), [slow])


if __name__ == "__main__":
    unittest.main()
