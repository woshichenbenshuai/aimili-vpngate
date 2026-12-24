"""Exercise catalog updates, failover and scheduling with a fixed clock."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import vpngate_manager as m
from test_expansion import NOW, candidate, measured


TTL = 21600


def expiring(i, country, remaining=600):
    return dict(measured(candidate(i, country), f"203.0.113.{i}", True),
                exit_verified_at=NOW - TTL + remaining)


class StabilityIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for context in (
            patch.object(m.time, "time", return_value=NOW),
            patch.multiple(m, DATA_DIR=root, NODES_FILE=root / "nodes.json", BLACKLIST_FILE=root / "blacklist.json",
                           PROBE_RECHECK_INTERVAL_SECONDS=TTL, CHECK_INTERVAL_SECONDS=960,
                           INVALID_BACKOFF_SECONDS=1800, CONNECTIVITY_CHECK_ENABLED=True,
                           MAX_NODE_LIST=0, MIN_PURITY_SCORE=70, active_openvpn_node_id="",
                           ACCEPTED_EXIT_IP_TYPES={"residential", "mobile"}),
        ):
            context.start()
            self.addCleanup(context.stop)

    def test_success_requires_quality_and_when_enabled_explicit_reachability(self):
        node = candidate(1)
        info = dict(ip="203.0.113.1", quality="normal", ip_type="residential", owner="ISP")
        for status in (False, None, True):
            node.update(m.finalize_probe_result(node, True, "test", 30, dict(info, reachability_ok=status)))
            self.assertTrue(m.node_ready(node))
        node.update(m.finalize_probe_result(node, True, "test", 90,
                                            dict(info, reachability_ok=True, is_hosting=True)))
        self.assertFalse(m.node_ready(node))
        self.assertEqual(m.public_node(node, NOW)["stability"],
                         dict(checks=4, successes=1, success_pct=25, median_ms=30, drops=0))
        with patch.object(m, "CONNECTIVITY_CHECK_ENABLED", False):
            node.update(m.finalize_probe_result(node, True, "test", 40, dict(info, is_hosting=False)))
            self.assertEqual(m.public_node(node, NOW)["stability"]["successes"], 2)
            self.assertFalse(m.public_node(node, NOW)["reachable"])

    def test_test_api_redacts_samples_and_reports_freshness(self):
        node = dict(candidate(1), config_text="private", proxy_user="user", proxy_pass="password")
        m.write_json(m.NODES_FILE, [node])
        def probe(n):
            n["_probe_extras"] = {"reachability_ok": True}
            return "203.0.113.1", 25
        def enrich(items):
            items[0].update(quality="normal", ip_type="residential", owner="ISP")
        with patch.object(m, "probe_node", side_effect=probe), patch.object(m.vpn_utils, "enrich_ip_info", enrich):
            result = m.test_node_by_id(node["id"])
        self.assertTrue(result["reachable"])
        self.assertEqual(result["stability"]["successes"], 1)
        self.assertFalse({"config_text", "proxy_user", "proxy_pass", "stability_samples"} & result.keys())
        saved = m.cached_nodes()[0]
        self.assertIn("stability_samples", saved)
        self.assertFalse(m.public_node(saved, NOW + TTL)["reachable"])
        self.assertEqual(m.public_node(saved, NOW + 86400)["stability"]["checks"], 0)

    def test_disconnect_and_failure_preserved_through_removal_without_reviving_exit(self):
        node = candidate(1)
        m.write_json(m.NODES_FILE, [node])
        m.record_connection_result(node["id"], "initial failure")
        m.record_connection_result(node["id"], "lost connection", dropped=True)
        previous = m.cached_nodes()
        m.mark_blacklisted(node, "failed")
        self.assertEqual(m.merge_catalog([node], previous), [])
        m.write_json(m.BLACKLIST_FILE, {})
        restored = m.merge_catalog([node], [])[0]
        self.assertEqual(m.public_node(restored, NOW)["stability"],
                         dict(checks=2, successes=0, success_pct=0, median_ms=None, drops=1))
        self.assertFalse(m.node_ready(restored))
        m.retain_stability_history([restored], [], NOW)
        expired = candidate(1)
        m.retain_stability_history([], [expired], NOW + 86400)
        self.assertNotIn("stability_samples", expired)
        self.assertEqual(m.read_json(m.NODES_FILE.with_name("stability_history.json"), None), {})

    def test_history_never_crosses_protocol_address_or_profile_change(self):
        old = dict(expiring(1, "日本"), config_hash="same", stability_samples=[[NOW, 1, 1, 0, 10]])
        fresh = dict(candidate(1), config_hash="same")
        self.assertEqual(m.merge_node_history(fresh, old)["stability_samples"], old["stability_samples"])
        for fields in (dict(proto="http"), dict(ip="192.0.2.4"), dict(config_hash="new"), dict(remote_port=443)):
            with self.subTest(fields=fields):
                result = m.merge_catalog([dict(fresh, **fields)], [dict(old)])[0]
                self.assertNotIn("stability_samples", result)
                self.assertFalse(m.node_ready(result))

    def test_auto_switch_avoids_unreachable_and_recently_unreliable_hosts(self):
        weak = dict(expiring(1, "美国"), purity_score=99, stability_samples=[[NOW, 4, 1, 1]])
        failed = dict(expiring(2, "加拿大"), reachability_ok=False, purity_score=100)
        stable = dict(expiring(3, "英国"), stability_samples=[[NOW, 4, 4, 0, 230]])
        lucky = dict(expiring(4, "法国"), stability_samples=[[NOW, 1, 1, 0, 10]])
        m.write_json(m.NODES_FILE, [weak, failed, stable, lucky])
        with patch.object(m, "connect_node") as connect, patch.object(m, "log_to_json"), patch("builtins.print"):
            m.auto_switch_node()
        connect.assert_called_once_with(stable["id"])
        self.assertFalse(m.automatic_candidate(weak, NOW))
        self.assertFalse(m.automatic_candidate(failed, NOW))
        self.assertFalse(m.automatic_candidate(dict(failed, reachability_ok=None), NOW))
        self.assertTrue(m.automatic_candidate(dict(weak, stability_samples=[[NOW, 4, 2, 0]]), NOW))
        self.assertTrue(m.automatic_candidate(dict(weak, stability_samples=[[NOW-86400, 4, 1, 1]]), NOW))

    def test_renew_only_last_distinct_exit_within_window_and_budget(self):
        sole = expiring(1, "台湾", 120)
        repeated = dict(expiring(2, "台湾", 80), exit_ip=sole["exit_ip"])
        other_port = candidate(1, "台湾", port=8080)
        protected = [dict(expiring(3, "英国"), active=True), candidate(3, "英国", port=8080),
                     expiring(4, "德国", 2000), expiring(5, "韩国"), expiring(6, "韩国"),
                     dict(expiring(7, "意大利", TTL-60), reachability_ok=False)]
        nodes = [repeated, sole, other_port, expiring(8, "荷兰"), *protected]
        gaps = [candidate(9+i, f"区域{i}") for i in range(10)]
        picked = m.select_nodes_for_probe(nodes + gaps, 4)
        self.assertEqual(picked[0], sole)
        self.assertEqual(len(picked), 4)
        self.assertTrue(all(n in gaps for n in picked[1:]))
        self.assertEqual(m.select_nodes_for_probe(nodes, 160), [sole, nodes[3]])
        self.assertEqual(m.select_nodes_for_probe(nodes, 160, "TW"), [sole])
        self.assertIn(m.select_nodes_for_probe([sole] + gaps, 1)[0], gaps)
        with patch.object(m, "PROBE_RECHECK_INTERVAL_SECONDS", 0):
            self.assertEqual(m.select_nodes_for_probe([sole], 160), [])

    def test_fresh_duplicate_exit_does_not_trigger_renewal(self):
        old = expiring(1, "台湾")
        newer = dict(expiring(2, "台湾", TTL-60), exit_ip=old["exit_ip"])
        self.assertEqual(m.select_nodes_for_probe([old, newer], 160), [])

    def test_missing_region_retries_failed_connectivity_with_backoff(self):
        failed = dict(expiring(1, "台湾", TTL-3600), reachability_ok=False)
        self.assertEqual(m.select_nodes_for_probe([failed], 1), [failed])
        self.assertEqual(m.select_nodes_for_probe([dict(failed, exit_verified_at=NOW-3599)], 1), [])
        self.assertEqual(m.select_nodes_for_probe([failed, expiring(2, "台湾", TTL-20)], 10), [])
        failed["stability_samples"] = [[NOW-3700, 1, 0, 0], [NOW-3600, 1, 0, 0]]
        self.assertEqual(m.select_nodes_for_probe([failed], 10), [])
        failed["exit_verified_at"] = NOW-7200
        self.assertEqual(m.select_nodes_for_probe([failed], 10), [failed])

    def test_every_background_success_counts_before_drop_and_active_node_is_never_dialed(self):
        node = candidate(1)
        m.write_json(m.NODES_FILE, [node])
        success = dict(ok=True, ip="203.0.113.4", quality="normal", ip_type="residential",
                       owner="ISP", reachability_ok=True, latency_ms=50)
        with patch.multiple(m, active_openvpn_node_id=node["id"], pending_health_samples={}), \
             patch.object(m.time, "sleep"), patch.object(m, "log_to_json"), patch.object(m, "set_state"), \
             patch.object(m, "proxy_check_wakeup") as wake, patch.object(m, "auto_switch_node"), \
             patch.object(m, "check_proxy_health", side_effect=[success]*9 + [dict(ok=False)]), \
             patch.object(m, "probe_node") as dial, patch("builtins.print"):
            wake.wait.side_effect = [None]*9 + [StopIteration]
            with self.assertRaises(StopIteration):
                m.background_proxy_checker()
            self.assertEqual(m.test_multiple_nodes([node["id"]]), [])
            dial.assert_not_called()
            self.assertEqual(m.public_node(m.cached_nodes()[0], NOW)["stability"],
                             dict(checks=10, successes=9, success_pct=90, median_ms=50, drops=1))
            self.assertFalse(m.pending_health_samples)

    def test_manual_retest_counts_buffered_health_once_and_is_not_a_drop(self):
        node = candidate(1)
        m.write_json(m.NODES_FILE, [node])
        with patch.multiple(m, active_openvpn_node_id=node["id"],
                            pending_health_samples={node["id"]: [[NOW-30, 1, 1, 0, 45]]}), \
             patch.object(m, "check_proxy_health", return_value=dict(ok=False, error="failed")):
            self.assertEqual(m.public_node(node, NOW)["stability"]["checks"], 1)
            self.assertNotIn("stability_samples", node)
            self.assertFalse(m.retest_active_proxy()["ok"])
            self.assertEqual(m.public_node(m.cached_nodes()[0], NOW)["stability"],
                             dict(checks=2, successes=1, success_pct=50, median_ms=45, drops=0))

    def test_recovery_requires_recent_real_success_backoff_and_limited_retries(self):
        recovery = dict(expiring(1, "法国"), probe_status="unavailable",
                        last_probe_at=NOW-1800, consecutive_failures=1)
        new = candidate(2, "法国")
        self.assertEqual(m.select_nodes_for_probe([recovery, new], 1), [recovery])
        self.assertEqual(m.select_nodes_for_probe([dict(recovery, last_probe_at=NOW-1799)], 20), [])
        for fields in (dict(exit_verified_at=NOW-86400), dict(reachability_ok=False),
                       dict(consecutive_failures=3, last_probe_at=NOW-7200), dict(purity_score=30)):
            self.assertEqual(m.select_nodes_for_probe([dict(recovery, **fields), new], 1), [new])
