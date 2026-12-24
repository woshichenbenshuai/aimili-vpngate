"""Offline tests for IPPure over the actual probe paths, storage and dashboard state."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import vpngate_manager as m
import vpn_utils as v
from test_expansion import NOW, candidate, measured


IP = "41.90.1.50"
OTHER = "41.90.1.51"
TUN = ["--noproxy", "*", "--interface", "if!tun8"]
DATA = dict(ip=IP, fraudScore=0, isResidential=True, isBroadcast=False)
NETWORK = dict(ip_type="residential", quality="normal", is_hosting=False, is_proxy=False,
               owner="Sample ISP", exit_country="肯尼亚", reachability_ok=True)


def response(data=DATA, code=200, rc=0):
    body = data if isinstance(data, str) else json.dumps(data)
    return subprocess.CompletedProcess([], rc, stdout=f"{body}\n{code}")


class IPPureIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for ctx in (
            patch.multiple(m, DATA_DIR=root, NODES_FILE=root/"nodes.json", STATE_FILE=root/"state.json",
                           IPPURE_ENABLED=True, IPPURE_URL=v.IPPURE_DEFAULT_URL, IPPURE_MAX_FRAUD_SCORE=50,
                           MIN_PURITY_SCORE=70, active_openvpn_node_id="", active_node_transport="proxy",
                           is_connecting=False, CONNECTIVITY_CHECK_ENABLED=True, pending_health_samples={}),
            patch.multiple(v, DATA_DIR=root, IP_CACHE_FILE=root/"ip_cache.json"),
            patch.object(m, "load_ui_config", return_value={}),
            patch.object(m.time, "time", return_value=NOW),
            patch.object(m.subprocess, "run", return_value=response()),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)

    def checked(self, index=1, **changes):
        node = candidate(index, "肯尼亚")
        info = dict(ip=IP, **NETWORK, **m.fetch_ippure_info(IP, TUN))
        node.update(m.finalize_probe_result(node, True, "ok", 35, info))
        node.update(changes)
        return node

    def test_only_valid_complete_scores_are_accepted_without_rounding(self):
        for key in DATA:
            m.subprocess.run.return_value = response({k: v for k, v in DATA.items() if k != key})
            self.assertEqual(m.fetch_ippure_info(IP, TUN), {"ippure_status": "invalid"})
        for change in (dict(ip=""), dict(ip=1), dict(isResidential=1), dict(isBroadcast="false"),
                       *(dict(fraudScore=x) for x in (True, None, "3", -1, 101, float("inf"), float("nan")))):
            with self.subTest(change=change):
                m.subprocess.run.return_value = response(dict(DATA, **change))
                self.assertEqual(m.fetch_ippure_info(IP, TUN), {"ippure_status": "invalid"})
        self.assertFalse(v.IP_CACHE_FILE.exists())
        for score in (0, 50, 50.4, 100):
            m.subprocess.run.return_value = response(dict(DATA, fraudScore=score))
            result = m.fetch_ippure_info(IP, TUN, refresh=True)
            self.assertEqual(result["ippure_fraud_score"], score)
            node = self.checked()
            self.assertEqual(m.node_ready(node), score <= 50)
            self.assertEqual(node["ippure_fraud_score"], score)
            self.assertEqual(node["ippure_status"], "verified")
            if score == 0:
                self.assertEqual(node["purity_score"], 96)
            if score == 50.4:
                self.assertIn("ippure_high_fraud:50.4", node["purity_reasons"])
        command = m.subprocess.run.call_args.args[0]
        self.assertEqual(command[-5:], [*TUN, v.IPPURE_DEFAULT_URL])
        self.assertNotIn("-k", command)
        self.assertIn("=https", command)

    def test_missing_or_invalid_route_never_uses_server_egress(self):
        for ip, args in (("127.0.0.1", TUN), (IP, []), (IP, ["--noproxy", "*"]),
                         (IP, ["--noproxy", "*", "--proxy", "http://127.0.0.1:9999"]),
                         (IP, ["--noproxy", "", "--proxy", ""]), (IP, [*TUN[:3], "eth0"])):
            self.assertNotEqual(m.fetch_ippure_info(ip, args)["ippure_status"], "verified")
        with patch.object(m, "IPPURE_URL", "http://example.invalid/"):
            self.assertEqual(m.fetch_ippure_info(IP, TUN), {"ippure_status": "invalid"})
        with patch.object(m, "IPPURE_ENABLED", False):
            self.assertEqual(m.fetch_ippure_info(IP, TUN), {"ippure_status": "disabled"})
        m.subprocess.run.assert_not_called()

    def test_transport_failures_are_not_scores_and_connectivity_is_independent(self):
        for item, status in ((response(dict(DATA, ip=OTHER)), "mismatch"),
                             (response(DATA, 429, 22), "rate_limited"),
                             (response(DATA, 302), "unavailable"), (response("", 0, 28), "timeout"),
                             (response("<html>"), "invalid"), (response([]), "invalid"),
                             (OSError(), "unavailable"), (subprocess.TimeoutExpired("curl", 9), "timeout")):
            with self.subTest(status=status), patch.object(m, "measure_reachability", return_value=(True, 19)):
                m.subprocess.run.side_effect = [item]
                extras = m.probe_transport_extras(IP, TUN)
                self.assertEqual(extras, dict(ippure_status=status, reachability_ok=True, reachability_ms=19))
        self.assertFalse(v.IP_CACHE_FILE.exists())

    def test_old_network_and_node_data_never_resurrect_a_score_after_rotation(self):
        before = self.checked()
        m.write_json(m.NODES_FILE, [before])
        v.save_ip_cache({OTHER: dict(NETWORK, cached_at=NOW, ippure_fraud_score=3, ippure_is_broadcast=True)})

        def probe(copy):
            copy["_probe_extras"] = {"ippure_status": "mismatch", "reachability_ok": True}
            return OTHER, 50

        with patch.object(m, "probe_node", side_effect=probe):
            result = m.test_node_by_id(before["id"])
        for node in (result, m.cached_nodes()[0], m.merge_node_history(candidate(1), m.cached_nodes()[0])):
            self.assertEqual(node["exit_ip"], OTHER)
            self.assertEqual(node["ippure_status"], "mismatch")
            self.assertEqual(node["purity_score"], 88)
            for field in (*v.IPPURE_FIELDS, "ippure_ip", "ippure_source_id"):
                self.assertIsNone(node.get(field))

    def test_expired_legacy_and_disabled_scores_are_removed_before_ranking(self):
        node = self.checked()
        for change, status in ((dict(ippure_checked_at=NOW-v.IPPURE_TTL_SECONDS), "expired"),
                               (dict(ippure_status=None), "expired"), (dict(exit_ip=OTHER), "mismatch"),
                               (dict(ippure_source_id="new"), "expired")):
            m.write_json(m.NODES_FILE, [dict(node, **change)])
            for item in (m.cached_nodes()[0], m.public_node(dict(node, **change), NOW)):
                self.assertIsNone(item.get("ippure_fraud_score"))
                self.assertIsNone(item.get("ippure_is_broadcast"))
                self.assertEqual(item["purity_score"], 88)
                self.assertEqual(item["ippure_status"], status)
        m.write_json(m.NODES_FILE, [node])
        with patch.object(m, "IPPURE_ENABLED", False):
            current = m.cached_nodes()[0]
            self.assertEqual(current["ippure_status"], "disabled")
            self.assertEqual(current["purity_score"], 88)
            self.assertIsNone(current.get("ippure_fraud_score"))
            self.assertEqual(m.pool_stats([node])["ippure_scored_exits"], 0)

    def test_failed_geolocation_never_reuses_last_owner_with_a_new_score(self):
        node = self.checked()
        m.subprocess.run.return_value = response(dict(DATA, ip=OTHER))
        node.update(m.finalize_probe_result(node, True, "ok", 29,
                                           dict(ip=OTHER, **m.fetch_ippure_info(OTHER, TUN))))
        exposed = m.public_node(node, NOW)
        self.assertFalse(exposed["ready"])
        self.assertFalse(exposed["owner"])
        self.assertFalse(exposed["exit_country"])
        self.assertEqual(exposed["purity_score"], 0)
        self.assertEqual(exposed["ippure_fraud_score"], 0)

    def test_manual_retest_refreshes_current_exit_and_records_rejected_results(self):
        node = self.checked()
        m.write_json(m.NODES_FILE, [node])
        v.save_ip_cache({IP: dict(v.load_ip_cache()[IP], **NETWORK, cached_at=NOW)})
        m.subprocess.run.reset_mock()
        m.subprocess.run.return_value = response(dict(DATA, fraudScore=72))
        with patch.object(m, "active_openvpn_node_id", node["id"]), \
             patch.object(m, "measure_exit_ip", return_value=(IP, 12)), \
             patch.object(m, "get_host_public_ip", return_value=OTHER), \
             patch.object(m.proxy_server, "get_active_upstream", return_value={}), \
             patch.object(m, "measure_reachability", return_value=(True, 42)):
            self.assertTrue(m.check_proxy_health()["ok"])
            m.subprocess.run.assert_not_called()
            result = m.retest_active_proxy()
            self.assertFalse(result["ok"])
            self.assertEqual(result["ippure_fraud_score"], 72)
            self.assertIn(f"socks5h://127.0.0.1:{m.LOCAL_PROXY_PORT}", m.subprocess.run.call_args.args[0])
            self.assertFalse(m.check_proxy_health()["ok"])
            self.assertEqual(m.subprocess.run.call_count, 1)
            saved = m.cached_nodes()[0]
            self.assertEqual((saved["probe_status"], saved["ippure_fraud_score"]), ("unavailable", 72))

    def test_state_counts_only_distinct_qualifying_exits_and_matches_live_ip(self):
        node = self.checked()
        nodes = [node, self.checked(2), dict(self.checked(3), exit_ip=OTHER),
                 self.checked(4, probe_status="unavailable")]
        m.write_json(m.NODES_FILE, nodes)
        m.write_json(m.STATE_FILE, {"ippure_url": "private", "ippure_max_fraud_score": 1})
        with patch.object(m, "active_openvpn_node_id", node["id"]):
            m.set_state(proxy_ok=True, proxy_ip=IP)
            for state in (m.get_state(), m.read_json(m.STATE_FILE, {})):
                self.assertEqual((state["ippure_scored_exits"], state["valid_nodes"]), (1, 2))
                self.assertNotIn("ippure_url", state)
                self.assertEqual(state["ippure_max_fraud_score"], 50)
                self.assertEqual(state["proxy_ippure_fraud_score"], 0)
                self.assertEqual(state["proxy_ippure_status"], "verified")
            m.set_state(proxy_ip=OTHER)
            self.assertIsNone(m.get_state()["proxy_ippure_fraud_score"])
        public = m.public_node(node, NOW)
        self.assertNotIn("ippure_source_id", public)
        self.assertEqual(public["ippure_checked_at"], NOW)

    def test_renewals_preserve_budget_skip_active_and_do_not_repeat_errors(self):
        rows = [dict(measured(candidate(i), f"41.90.1.{i}", True), ippure_status="expired")
                for i in range(1, 12)]
        rows[0]["active"] = True
        rows[1]["exit_ip"] = rows[0]["exit_ip"]
        rows[2]["ippure_status"] = "timeout"
        rows[3]["ippure_status"] = "verified"
        rows[4]["exit_ip"] = rows[3]["exit_ip"]
        rows[6]["exit_ip"] = rows[5]["exit_ip"]
        fresh = [candidate(50+i, "德国") for i in range(10)]
        selected = m.select_nodes_for_probe(rows + fresh, 8)
        self.assertEqual(len(selected), 8)
        self.assertEqual(selected[:2], [rows[5], rows[7]])
        self.assertTrue(all(n in fresh for n in selected[2:]))
        self.assertEqual(m.select_nodes_for_probe(rows, 8, "DE"), [])
        with patch.object(m, "IPPURE_ENABLED", False):
            self.assertEqual(m.select_nodes_for_probe(rows, 8), [])
