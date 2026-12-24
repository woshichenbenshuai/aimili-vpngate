"""Coverage goals, directory caps and distinct backup exits. No live requests."""
from collections import Counter
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import vpngate_manager as m
from test_expansion import NOW, candidate, measured
from test_node_feeds import geo


class CoverageIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for p in (
            patch.object(m.time, "time", return_value=NOW),
            patch.multiple(m, NODES_FILE=root/"nodes.json", STATE_FILE=root/"state.json",
                           DATA_DIR=root, PROBE_RECHECK_INTERVAL_SECONDS=21600,
                           CONNECTIVITY_CHECK_ENABLED=True, active_openvpn_node_id="",
                           TARGET_VALID_NODES=250, TARGET_VALID_COUNTRIES=65,
                           TARGET_REACHABLE_NODES=180, TARGET_REDUNDANT_COUNTRIES=40,
                           PRIORITY_COUNTRIES=("TW", "SG", "DE", "FR", "NL")),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_sample_and_rank_only_fresh_independent_exits(self):
        best = dict(measured(candidate(1, "法国"), "203.0.113.1", True),
                    stability_samples=[[NOW, 4, 4, 0, 40]])
        slow = dict(best, id="slow", exit_ip="203.0.113.2", stability_samples=[[NOW, 3, 3, 0, 400]])
        only = dict(measured(candidate(3, "德国"), "203.0.113.3", True),
                    stability_samples=[[NOW, 1, 1, 0, 20]])
        nodes = [slow, only, best, dict(best, id="duplicate"),
                 dict(best, id="stale", exit_country="日本", exit_verified_at=1, exit_ip="203.0.113.4"),
                 dict(best, id="failed", exit_country="德国", reachability_ok=False, exit_ip="203.0.113.5")]
        stats = m.pool_stats(nodes)
        self.assertEqual((stats["single_exit_countries"], stats["redundant_countries"]), (1, 1))
        m.save_coverage_snapshot(stats)
        m.write_json(m.NODES_FILE, nodes)
        with patch.object(m, "load_ui_config", return_value={}), patch.object(m.time, "time", return_value=NOW+360):
            state = m.get_state()
        self.assertEqual([n["id"] for n in state["stable_leaders"]], [best["id"], "slow"])
        self.assertEqual(len(state["coverage_history"]), 2)
        self.assertEqual(state["coverage_history"][-1]["reachable_nodes"], 3)
        self.assertNotIn("exit_ip", str(state["coverage_history"]))
        self.assertEqual(state["target_redundant_countries"], 40)

    def test_full_refresh_targets_do_not_force_emergency_interval(self):
        stats = dict(valid_nodes=250, valid_countries=66, reachable_nodes=180, reachable_countries=65,
                     redundant_countries=40)
        with patch.object(m, "pool_stats", return_value=stats):
            self.assertFalse(m.needs_refill([], check_reachability=True))
            for field in ("reachable_nodes", "reachable_countries", "redundant_countries"):
                stats[field] -= 1
                self.assertTrue(m.needs_refill([], check_reachability=True))
                self.assertFalse(m.needs_fast_refill([]))
                stats[field] += 1
            stats.update(valid_nodes=140, valid_countries=64)
            self.assertTrue(m.needs_refill([]))
            self.assertFalse(m.needs_fast_refill([]))
            stats["valid_nodes"] = 99
            self.assertTrue(m.needs_fast_refill([]))

    def test_priorities_backups_and_volunteers_share_a_fixed_budget(self):
        current = [measured(candidate(i, f"单区{i}"), f"203.0.113.{i}", True) for i in range(1, 21)]
        current += [measured(candidate(30+i, "日本"), f"203.0.113.{30+i}", True) for i in range(3)]
        featured = [candidate(i+60, m.country_display_name(m.PRIORITY_COUNTRIES[i%5])) for i in range(80)]
        spare = [candidate(i+200, f"单区{1+i%20}") for i in range(200)]
        volunteers = [dict(candidate(500+i), transport="openvpn", source="vpngate_pool",
                           upstream_successes_7d=2, upstream_fresh=True) for i in range(50)]
        other = [candidate(600+i, f"未覆盖{i%40}") for i in range(160)]
        aliases = [dict(candidate(1, "法国", port=444)), dict(candidate(920, "台湾"), exit_ip="203.0.113.1")]
        picked = m.select_nodes_for_probe(current + featured + spare + volunteers + other + aliases, 160)
        self.assertEqual(len(picked), 160)
        self.assertEqual(len({n["ip"] for n in picked}), 160)
        self.assertFalse(any(n in picked for n in aliases))
        self.assertEqual(sum(n in featured for n in picked[:20]), 20)
        self.assertEqual(sum(n in spare for n in picked), 60)
        self.assertEqual(sum(n in volunteers for n in picked), 32)
        self.assertEqual(len({n["country"] for n in picked if n in other}), 40)
        self.assertTrue(all(n["country"] == "德国" for n in m.select_nodes_for_probe(current+featured, 160, "DE")))

    def test_limited_catalog_and_small_budget_never_skip_the_only_gap(self):
        sole = measured(candidate(1, "台湾"), "203.0.113.1", True)
        missing = candidate(2, "日本")
        pool = [sole, missing, *[candidate(i, "台湾") for i in range(3, 28)]]
        self.assertEqual(m.select_nodes_for_probe(pool, 1), [missing])
        self.assertIn(missing, m.select_nodes_for_probe(pool, 20))
        self.assertEqual(len(m.select_nodes_for_probe(pool, 0)), 26)
        self.assertEqual(len(m.select_nodes_for_probe(pool, 160)), 26)

    def test_geo_pages_are_scoped_deduplicated_and_keep_the_shared_limit(self):
        def rows(source, code, page):
            if not code:
                return [geo(f"41.90.1.{i}", "KE") for i in range(1, 21)] if page==1 else []
            if code == "FR":
                raise TimeoutError()
            return [geo("41.90.1.1", code), geo("41.90.1.25", "TW"), geo("41.90.1.26", "DE")]
        with patch.multiple(m, PROXY_POOL_ENABLED=True, VPNGATE_SNAPSHOTS_ENABLED=False,
                            EXTRA_PROXY_SOURCES=("geonode",), EXTRA_PROXY_LIMIT=10), \
             patch.object(m, "_fetch_extra_rows", side_effect=rows) as fetch, patch.object(m, "log_to_json"):
            result, rejected = m.fetch_extra_candidates({}, set(), priority_codes=("FR", "TW"))
            self.assertEqual(fetch.call_count, 4)
            self.assertEqual(rejected["GeoNode_FR_fetch_error"], 1)
            self.assertEqual(len({n["ip"] for n in result}), 10)
            self.assertEqual(Counter(n["country_short"] for n in result), {"TW": 1, "KE": 9})
            fetch.reset_mock()
            m.fetch_extra_candidates({}, set(), "KE", priority_codes=("FR", "TW"))
            fetch.assert_called_once_with("GeoNode", "KE", 1)
