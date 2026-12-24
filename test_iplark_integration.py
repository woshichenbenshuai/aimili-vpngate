"""Exit-bound IPLark checks must never change IPPure or the health policy."""
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import iplark
import vpngate_manager as m
from test_expansion import candidate, measured, NOW


IP = "41.90.1.50"
OTHER = "41.90.1.51"
ROUTE = {"dev": "tun7"}
GOOD = iplark.result(IP, 0, NOW)


class IPLarkIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.node = dict(measured(candidate(2), IP, True), owner="ISP", active=True,
                         ippure_status="verified", ippure_is_broadcast=False, ippure_is_residential=True,
                         ippure_ip=IP, ippure_checked_at=NOW, ippure_fraud_score=5,
                         ippure_source_id=m.vpn_utils.ippure_source_id(m.IPPURE_URL))
        self.query = Mock(return_value=GOOD)
        for ctx in (
            patch.multiple(m, STATE_FILE=root/"state.json", NODES_FILE=root/"nodes.json", DATA_DIR=root,
                           IPLARK_ENABLED=True, IPLARK_AUTO_INTERVAL_SECONDS=300, IPLARK_TIMEOUT_SECONDS=30,
                           iplark_cooldown_until=0, iplark_next_sample=0, iplark_pending_ip="",
                           iplark_slot=threading.Lock(), is_connecting=False,
                           active_openvpn_node_id=self.node["id"], CONNECTIVITY_CHECK_ENABLED=True),
            patch.multiple(m.vpn_utils, DATA_DIR=root, IP_CACHE_FILE=root/"ip_cache.json"),
            patch.object(m.iplark_bridge, "query", self.query),
            patch.object(m, "load_ui_config", return_value={}),
            patch.object(m.time, "time", return_value=NOW),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)
        m.write_json(m.NODES_FILE, [self.node])
        m.set_state(proxy_ok=True, proxy_ip=IP)

    def test_active_score_zero_and_cache_roundtrip_do_not_modify_purity(self):
        before = m.get_state()
        reply = m.check_active_iplark()
        self.assertEqual(reply, dict(ok=True, iplark_score=0, iplark_checked_at=NOW, iplark_status="verified"))
        self.query.assert_called_once_with(IP, dict(scheme="socks5", host="127.0.0.1", port=m.LOCAL_PROXY_PORT), 30)
        self.assertEqual(iplark.get_cached(IP), GOOD)
        state = m.get_state()
        self.assertEqual(state["proxy_iplark_score"], 0)
        self.assertEqual(state["iplark_scored_exits"], 1)
        for key in ("proxy_ippure_fraud_score", "proxy_purity_score", "valid_nodes", "reachable_nodes"):
            self.assertEqual(state[key], before[key])
        self.assertTrue(m.check_active_iplark(manual=False)["ok"])
        self.assertEqual(self.query.call_count, 1)
        self.assertTrue(m.check_active_iplark()["ok"])
        self.assertEqual(self.query.call_count, 2)

    def test_mismatches_busy_and_exit_change_during_check(self):
        with m.iplark_slot:
            self.assertEqual(m.check_active_iplark()["iplark_status"], "busy")
            self.query.assert_not_called()
        self.query.return_value = iplark.result(OTHER, 90, NOW)
        self.assertEqual(m.check_active_iplark()["iplark_status"], "mismatch")
        self.assertIsNone(iplark.get_cached(IP))

        def rotate(*args):
            m.set_state(proxy_ip=OTHER)
            return GOOD

        self.query.side_effect = rotate
        self.assertFalse(m.check_active_iplark()["ok"])
        self.assertIsNone(m.get_state()["proxy_iplark_score"])
        self.assertIsNone(m.cached_nodes()[0].get("iplark_score"))

    def test_samples_throttle_and_429_stops_automatic_and_manual_checks(self):
        info = {"reachability_ok": False}
        m.add_probe_iplark({}, IP, ROUTE, info)
        self.query.assert_not_called()
        info["reachability_ok"] = True
        m.add_probe_iplark({}, IP, ROUTE, info)
        self.assertEqual(info["iplark_score"], 0)
        self.query.assert_called_once_with(IP, ROUTE, 30)
        extras = {"reachability_ok": True}
        m.add_probe_iplark({}, OTHER, ROUTE, extras)
        self.assertNotIn("iplark_status", extras)
        self.query.return_value = {"iplark_status": "rate_limited"}
        m.add_probe_iplark({"_manual_iplark": True}, OTHER, ROUTE, extras)
        self.assertEqual(extras["iplark_status"], "rate_limited")
        self.assertEqual(m.check_active_iplark()["iplark_status"], "rate_limited")
        self.assertEqual(self.query.call_count, 2)

    def test_routine_updates_preserve_only_same_exit_and_expire_scores(self):
        previous = dict(self.node, **GOOD)
        info = dict(ip=IP, ip_type="residential", owner="ISP", quality="normal", reachability_ok=True)
        same = m.finalize_probe_result(previous, True, "probe", 47, info)
        self.assertEqual(same["iplark_score"], 0)
        new = m.finalize_probe_result(previous, True, "probe", 47, dict(info, ip=OTHER))
        self.assertIsNone(new["iplark_score"])
        self.assertEqual(new["iplark_status"], "unchecked")
        merged = m.merge_node_history(candidate(2), previous)
        self.assertEqual(merged["iplark_score"], 0)
        self.assertEqual(m.pool_stats([previous, merged])["iplark_scored_exits"], 1)
        view = m.public_node(previous, NOW+iplark.TTL_SECONDS)
        self.assertEqual(view["iplark_status"], "expired")
        self.assertNotIn("iplark_score", view)
        self.assertNotIn("iplark_ip", m.public_node(previous, NOW))
        with patch.object(m, "IPLARK_ENABLED", False):
            self.assertEqual(m.check_active_iplark()["iplark_status"], "disabled")
            self.assertNotIn("iplark_score", m.public_node(previous, NOW))
            self.assertEqual(m.pool_stats([previous])["iplark_scored_exits"], 0)
        self.query.assert_not_called()

    def test_browser_errors_cannot_drop_healthy_exits_or_hold_slot(self):
        self.query.side_effect = RuntimeError("worker stopped")
        with patch("builtins.print"):
            response = m.check_active_iplark()
        self.assertEqual(response, {"ok": False, "iplark_status": "unavailable"})
        self.assertFalse(m.iplark_slot.locked())
        self.assertEqual(m.iplark_pending_ip, "")
        self.assertTrue(m.node_ready(m.cached_nodes()[0]))
        self.assertEqual(m.get_state()["proxy_ippure_fraud_score"], 5)

    def test_failed_refresh_reports_failure_without_renewing_or_losing_valid_score(self):
        self.assertTrue(m.check_active_iplark()["ok"])
        with patch.object(m.time, "time", return_value=NOW + 300):
            for reason in ("timeout", "blocked", "unavailable", "rate_limited"):
                self.query.return_value = {"iplark_status": reason}
                self.assertEqual(m.check_active_iplark(), {"ok": False, "iplark_status": reason})
                state = m.get_state()
                self.assertEqual(state["proxy_iplark_score"], 0)
                self.assertEqual(state["proxy_iplark_checked_at"], NOW)
                self.assertEqual(iplark.get_cached(IP), GOOD)
        with patch.object(m.time, "time", return_value=NOW + iplark.TTL_SECONDS):
            self.assertFalse(m.check_active_iplark()["ok"])
            self.assertIsNone(m.get_state()["proxy_iplark_score"])

    def test_probe_uses_same_exit_cache_during_sample_interval(self):
        self.assertTrue(m.check_active_iplark()["ok"])
        other = dict(candidate(3), active=False)
        m.write_json(m.NODES_FILE, [*m.cached_nodes(), other])
        with patch.object(m, "iplark_next_sample", float("inf")), \
             patch.object(m, "probe_node", return_value=(IP, 35)), \
             patch.object(m.vpn_utils, "enrich_ip_info"):
            node, = m.test_multiple_nodes([other["id"]])
            self.assertEqual(node["iplark_score"], 0)
            self.assertEqual(node["iplark_checked_at"], NOW)
            self.query.assert_called_once()
        info = dict(ip=IP, iplark_status="timeout")
        previous = next(item for item in m.cached_nodes() if item["id"] == other["id"])
        self.assertEqual(m.finalize_probe_result(previous, True, "", 35, info)["iplark_score"], 0)
        for changed in (dict(info, ip=OTHER), dict(info, iplark_status="mismatch")):
            self.assertIsNone(m.finalize_probe_result(previous, True, "", 35, changed)["iplark_score"])

    def test_startup_rechecks_a_fresh_candidate_before_slow_directory_fetch(self):
        node = dict(self.node, active=False)
        with patch.object(m, "active_node_running", return_value=False), \
             patch.object(m, "cached_nodes", return_value=[node]), patch.object(m, "auto_switch_node") as switch:
            m.restore_cached_exit()
            switch.assert_called_once_with()
            node["exit_verified_at"] = 0
            m.restore_cached_exit()
            node.update(exit_verified_at=NOW, reachability_ok=False)
            m.restore_cached_exit()
            node.update(reachability_ok=True, probe_status="unavailable")
            m.restore_cached_exit()
            self.assertEqual(switch.call_count, 1)

    def test_manual_probe_reaches_browser_while_tunnel_is_bound(self):
        self.node.update(transport="openvpn", active=False)
        m.write_json(m.NODES_FILE, [self.node])
        with patch.multiple(m, active_openvpn_node_id="", CONFIG_DIR=m.DATA_DIR,
                            ensure_node_config=Mock(return_value="test"), write_private_config=Mock(),
                            run_openvpn_until_ready=Mock(return_value=(True, "up", object())),
                            get_free_test_index=Mock(return_value=7), release_test_index=Mock(),
                            stop_process=Mock(), measure_exit_ip=Mock(return_value=(IP, 40)),
                            probe_transport_extras=Mock(return_value={})), \
             patch.object(m, "probe_route") as route, patch.object(m.vpn_utils, "enrich_ip_info"):
            route.return_value.__enter__.return_value = "tun7"
            node = m.test_node_by_id(self.node["id"])
            self.assertEqual(node["iplark_score"], 0)
            self.query.assert_called_once_with(IP, ROUTE, 30)
            route.return_value.__exit__.assert_called_once()
            self.assertNotIn("_manual_iplark", m.cached_nodes()[0])
