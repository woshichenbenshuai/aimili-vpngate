import base64
from collections import Counter
import hashlib
import time
import unittest
from unittest.mock import Mock, patch

import node_feeds as feeds
import vpngate_manager as m


def geo(host="41.90.1.70", cc="KE", **overrides):
    return dict({"ip": host, "port": "1080", "country": cc, "protocols": ["socks5"],
                 "lastChecked": int(time.time()), "upTime": 90, "upTimeSuccessCount": 2,
                 "org": "Local ISP", "latency": 45.6}, **overrides)


class DirectoryTests(unittest.TestCase):
    def setUp(self):
        context = patch.multiple(m, VPNGATE_SNAPSHOTS_ENABLED=False, PROXY_POOL_ENABLED=True,
                                 EXTRA_PROXY_SOURCES=("geonode",), EXTRA_PROXY_LIMIT=400,
                                 log_to_json=Mock())
        context.start()
        self.addCleanup(context.stop)

    def test_snapshot_template_checks_single_matching_remote_and_unsafe_options(self):
        text = "client\nproto tcp\nremote 41.90.1.70 443\n"
        signature = hashlib.sha256(b"client\nproto tcp\nremote").hexdigest()
        row = {"CountryLong": "Kenya", "CountryShort": "KE", "IP": "41.90.1.70"}

        def snapshot(config):
            return dict(row, OpenVPN_ConfigData_Base64=base64.b64encode(config.encode()).decode())

        with patch.object(feeds, "VPNGATE_TEMPLATES", {signature}):
            node = m._snapshot_node("VPNGate-AbolDev", snapshot("# header\n" + text))
            self.assertEqual(node["config_text"], text)
            self.assertEqual(node["config_hash"], hashlib.sha256(text.encode()).hexdigest())
            self.assertEqual(node["upstream_source"], "VPNGate-AbolDev")
            self.assertEqual(node["country"], "肯尼亚")
            self.assertFalse(m.node_ready(node))
            for bad in (text + "up custom\n", text + "remote 41.90.1.70 443\n",
                        text.replace("443", "65536"), text.replace("1.70", "1.71"),
                        text + "redirect-gateway\n", "client\n"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    m._snapshot_node("VPNGate-AbolDev", snapshot(bad))
            with self.assertRaises(ValueError):
                m._snapshot_node("VPNGate-AbolDev", dict(snapshot(text), IP="127.0.0.1"))

    def test_snapshot_and_proxy_failures_are_isolated(self):
        def rows(source, code, page):
            if source == "GeoNode" and page == 2:
                return [geo(), geo(), {}, None]
            raise TimeoutError()

        with patch.object(m, "VPNGATE_SNAPSHOTS_ENABLED", True), \
             patch.object(m, "_fetch_extra_rows", side_effect=rows):
            nodes, rejected = m.fetch_extra_candidates({}, set())
        self.assertEqual(len(nodes), 1)
        self.assertEqual(rejected["GeoNode_fetch_error"], 1)
        self.assertEqual(rejected["GeoNode_duplicate"], 1)
        self.assertEqual(rejected["GeoNode_invalid_record"], 2)
        for name in feeds.SNAPSHOTS:
            self.assertEqual(rejected[name + "_fetch_error"], 1)

    def test_geonode_targeted_query_and_local_filter(self):
        with patch.object(m, "fetch_json_url", return_value={
                "data": [geo(), geo("179.6.1.80", "PE", protocols=["https"])]}) as fetch:
            nodes, _ = m.fetch_extra_candidates({}, set(), "秘鲁")
        fetch.assert_called_once()
        self.assertIn("country=PE", fetch.call_args.args[0])
        self.assertEqual([(n["country"], n["proto"]) for n in nodes], [("秘鲁", "http")])
        self.assertFalse(m.node_ready(nodes[0]))
        self.assertEqual(nodes[0]["exit_ip"], "")

    def test_geonode_rejects_bad_rows_and_balances_after_deduplication(self):
        rows = [geo("10.1.1.1"), geo("219.100.37.1"), geo("41.90.1.71"), geo("41.90.1.72"),
                geo(org="Amazon AWS"), geo(port=65536), geo(port=12.5), geo(auth="required"),
                geo(protocols=["socks4"]), geo(lastChecked=0), geo(upTime=5), geo(upTime="NaN"),
                geo(latency="Infinity"), geo(), geo("41.90.1.73"), geo("179.6.1.80", "PE")]
        seen = {"41.90.1.72|1080|socks5"}
        with patch.object(m, "_fetch_extra_rows", side_effect=lambda source, cc, page: rows if page == 1 else []), \
             patch.object(m, "EXTRA_PROXY_LIMIT", 2):
            nodes, rejected = m.fetch_extra_candidates({"41.90.1.71": {}}, seen)
        self.assertEqual(Counter(n["country"] for n in nodes), {"肯尼亚": 1, "秘鲁": 1})
        self.assertEqual(len(seen), 3)
        self.assertEqual(rejected["GeoNode_invalid_record"], 4)
        for reason in ("duplicate", "blacklisted", "popular_prefix", "stale", "auth_required",
                       "unsupported_protocol", "datacenter_asn"):
            self.assertEqual(rejected["GeoNode_" + reason], 1)
        self.assertEqual(rejected["GeoNode_low_uptime"], 2)

    def test_publicvpnlist_checks_actual_success_and_caches_export(self):
        now = int(time.time())
        endpoint = dict(ip="41.90.1.70", port=1080, protocol="socks5")
        last = dict(endpoint, ok=True, https_ok=True, checked_at=now)
        row = dict(endpoint, country_code="KE", is_working=True, last_success_at=now,
                   last_check_ok=False, last_successful_result=last, exit_ip="8.8.8.8")
        rows = [row, dict(row, last_success_at=now-48*3600-1),
                dict(row, last_successful_result=dict(last, port=9090)),
                dict(row, last_successful_result=dict(last, https_ok=False))]
        with patch.object(m, "EXTRA_PROXY_SOURCES", ("pvlproxy",)), \
             patch.object(feeds, "_pvl_cache", (0, [])), \
             patch.object(m, "fetch_json_url", return_value={"proxies": rows}) as fetch:
            nodes, rejected = m.fetch_extra_candidates({}, set())
            m.fetch_extra_candidates({}, set(), "KE")
            fetch.assert_called_once()
        self.assertEqual(len(nodes), 1)
        self.assertFalse(nodes[0]["upstream_fresh"])
        self.assertNotEqual(nodes[0]["exit_ip"], row["exit_ip"])
        self.assertEqual(rejected, {"PVLProxy_stale": 1, "PVLProxy_unverified_https": 2})

    def test_fresh_proxy_flags_and_cross_directory_deduplication(self):
        def rows(source, code, page):
            if source == "GeoNode":
                return [geo()] if page == 1 else []
            row = dict(ip="41.90.1.70", port=1080, country_code="KE", socks5="1",
                       ssl="0", checks_up="6", lastseen=20, delay=120)
            return [row, dict(row, socks5="0", ssl="1", port=3128),
                    dict(row, lastseen=20000), dict(row, socks5="0", socks4="1")]

        with patch.object(m, "_fetch_extra_rows", side_effect=rows), \
             patch.object(m, "EXTRA_PROXY_SOURCES", ("geonode", "freshproxy")):
            nodes, rejected = m.fetch_extra_candidates({}, set())
        self.assertEqual([(n["upstream_source"], n["proto"]) for n in nodes],
                         [("GeoNode", "socks5"), ("FreshProxy", "http")])
        self.assertEqual(rejected, {"FreshProxy_duplicate": 1, "FreshProxy_stale": 1,
                                    "FreshProxy_unsupported_protocol": 1})
        self.assertEqual(len(m.select_nodes_for_probe(nodes, 10)), 1)

    def test_iplocate_only_fetches_known_country_and_rejects_credentials(self):
        data = (b"socks5://41.90.1.70:1080\nhttps://41.90.1.71:443\n"
                b"socks5://name:pass@41.90.1.72:1080\nhttp://41.90.1.73:80\n"
                b"socks5://127.0.0.1:80\nsocks5://41.90.1.74:443/path\n")
        with patch.object(m, "EXTRA_PROXY_SOURCES", ("iplocate",)), \
             patch.object(m, "fetch_bytes_url", return_value=data) as fetch:
            self.assertEqual(m.fetch_extra_candidates({}, set()), ([], {}))
            self.assertEqual(m.fetch_extra_candidates({}, set(), "../proxy"), ([], {}))
            fetch.assert_not_called()
            nodes, rejected = m.fetch_extra_candidates({}, set(), "肯尼亚")
        fetch.assert_called_once()
        self.assertIn("/countries/KE/proxies.txt", fetch.call_args.args[0])
        self.assertEqual([n["proto"] for n in nodes], ["socks5", "http"])
        self.assertTrue(all(n["country"] == "肯尼亚" and not m.node_ready(n) for n in nodes))
        self.assertEqual(rejected, {"IPLocate_invalid_record": 1})

    def test_pool_switch_respected_and_no_downloads_when_disabled(self):
        with patch.object(m, "PROXY_POOL_ENABLED", False), patch.object(m, "_fetch_extra_rows") as fetch:
            self.assertEqual(m.fetch_extra_candidates({}, set()), ([], {}))
            fetch.assert_not_called()

    def test_full_fetch_can_succeed_with_only_new_source(self):
        with patch.multiple(m, VPNGATE_MIRRORS_ENABLED=False, AUTOOVPN_ENABLED=False,
                            VPNGATE_POOL_ENABLED=False, MONOSANS_ENABLED=False, PROXYSCRAPE_ENABLED=False,
                            PROXIFLY_ENABLED=False, cached_nodes=Mock(return_value=[{}]),
                            load_blacklist=Mock(return_value={}), set_state=Mock(),
                            fetch_api_text=Mock(side_effect=TimeoutError),
                            fetch_publicvpnlist_candidates=Mock(return_value=([], {})),
                            fetch_json_url=Mock(return_value={"data": [geo()]})):
            nodes = m.fetch_candidates("KE")
        self.assertEqual([n["upstream_source"] for n in nodes], ["GeoNode"])
        self.assertEqual(m.pool_stats(nodes)["valid_nodes"], 0)
