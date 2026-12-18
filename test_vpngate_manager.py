import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import vpngate_manager as manager


class NodeQualityTests(unittest.TestCase):
    def test_mobile_proxy_and_blocked_exit_are_never_promoted(self):
        for change in ({"quality": "proxy"}, {"quality": "datacenter"}, {"ip": "219.100.37.10"}):
            info = dict(ip="203.0.113.9", quality="mobile", ip_type="mobile", owner="ISP")
            info.update(change)
            result = manager.finalize_probe_result({}, True, "", 12, info)
            self.assertEqual(result["probe_status"], "unavailable")
            self.assertFalse(manager.node_ready(result))

    def test_ip_classification_requires_flags_and_normalizes_country_code(self):
        rows = [
            {"status": "success", "query": "203.0.113.1", "isp": "ISP", "country": "澳大利亞",
             "countryCode": "AU", "proxy": False, "hosting": False, "mobile": False},
            {"status": "success", "query": "203.0.113.2", "isp": "Unknown ISP"},
        ]
        data = io.BytesIO(json.dumps(rows).encode())
        nodes = [{"ip": row["query"]} for row in rows]
        with patch.object(manager.vpn_utils, "load_ip_cache", return_value={}), \
             patch.object(manager.vpn_utils, "save_ip_cache"), \
             patch.object(manager.vpn_utils, "fetch_ipwhois_info", return_value=None), \
             patch.object(manager.urllib.request, "urlopen", return_value=data):
            manager.vpn_utils.enrich_ip_info(nodes)
        self.assertEqual(nodes[0]["exit_country"], "澳大利亚")
        self.assertEqual(nodes[0]["ip_type"], "residential")
        self.assertNotIn("ip_type", nodes[1])

    def test_ipwhois_fallback_is_used_when_primary_batch_misses(self):
        class Response:
            def __init__(self, payload=b"", error=None):
                self.payload = payload
                self.error = error

            def __enter__(self):
                if self.error:
                    raise self.error
                return self

            def __exit__(self, *args):
                return None

            def read(self):
                return self.payload

        fallback = Response(json.dumps({
            "success": True,
            "country": "Canada",
            "country_code": "CA",
            "region": "Ontario",
            "city": "Toronto",
            "connection": {"org": "Example ISP", "asn": "AS64500", "isp": "Example ISP"},
            "security": {"proxy": False, "vpn": False, "tor": False, "hosting": False},
        }).encode())
        nodes = [{"ip": "198.51.100.7"}]
        with patch.object(manager.vpn_utils, "load_ip_cache", return_value={}), \
             patch.object(manager.vpn_utils, "save_ip_cache"), \
             patch.object(manager.vpn_utils, "IP_INFO_FALLBACK_WORKERS", 1), \
             patch.object(manager.vpn_utils.urllib.request, "urlopen", side_effect=[Response(error=RuntimeError("ip-api unavailable")), fallback]):
            manager.vpn_utils.enrich_ip_info(nodes)
        self.assertEqual(nodes[0]["exit_country"], "加拿大")
        self.assertEqual(nodes[0]["ip_type"], "residential")
        self.assertEqual(nodes[0]["ip_info_source"], "ipwho.is")

    def test_residential_ip_passes_purity_policy(self) -> None:
        node = manager.apply_purity_score(
            {
                "ip_type": "residential",
                "quality": "normal",
                "owner": "NTT Communications",
                "as_name": "NTT",
            }
        )
        self.assertEqual(node["purity_status"], "high")
        self.assertTrue(manager.node_quality_allowed(node))

    def test_cloud_provider_is_rejected_even_when_classified_residential(self) -> None:
        node = manager.apply_purity_score(
            {
                "ip_type": "residential",
                "quality": "normal",
                "owner": "Amazon Web Services",
                "as_name": "AWS",
            }
        )
        self.assertEqual(node["purity_status"], "low")
        self.assertFalse(manager.node_quality_allowed(node))


class NodeLifecycleTests(unittest.TestCase):
    def test_rare_country_candidate_survives_stale_session_limit(self) -> None:
        import base64
        import csv

        config = "client\nremote 140.111.148.17 992 tcp\n"
        fields = [
            "HostName", "IP", "Score", "Ping", "Speed", "CountryLong", "CountryShort",
            "NumVpnSessions", "Uptime", "TotalUsers", "TotalTraffic", "LogType", "Operator",
            "Message", "OpenVPN_ConfigData_Base64",
        ]
        row = {
            "HostName": "rare.example", "IP": "140.111.148.17", "Score": "932234",
            "Ping": "4", "Speed": "288887504", "CountryLong": "Taiwan", "CountryShort": "TW",
            "NumVpnSessions": "100", "OpenVPN_ConfigData_Base64": base64.b64encode(config.encode()).decode(),
        }
        second = dict(row, IP="140.111.148.18", HostName="rare2.example")
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerow(row)
        writer.writerow(second)
        with patch.object(manager, "fetch_publicvpnlist_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_api_text", return_value=stream.getvalue()), \
             patch.object(manager, "cached_nodes", return_value=[]), \
             patch.object(manager, "set_state"), patch.object(manager, "log_to_json"):
            candidates = manager.fetch_candidates("台湾")
        self.assertEqual(len(candidates), 2)
        self.assertEqual({candidate["country"] for candidate in candidates}, {"台湾"})

    def test_probe_selection_rotates_upstream_sources(self) -> None:
        nodes = []
        for source in ("AutoOVPN", "VPNGate", "IPSpeed"):
            for index in range(3):
                nodes.append(
                    {
                        "id": f"{source}-{index}",
                        "source": "publicvpnlist",
                        "upstream_source": source,
                        "ip": f"192.0.2.{len(nodes) + 1}",
                        "remote_port": 443,
                        "proto": "tcp",
                    }
                )

        selected = manager.select_nodes_for_probe(nodes, 6)
        self.assertEqual(
            [node["upstream_source"] for node in selected],
            ["AutoOVPN", "VPNGate", "IPSpeed", "AutoOVPN", "VPNGate", "IPSpeed"],
        )

    def test_unchecked_node_is_scheduled_before_recent_success(self) -> None:
        nodes = [
            {
                "id": "recent",
                "source": "publicvpnlist",
                "upstream_source": "AutoOVPN",
                "ip": "192.0.2.20",
                "remote_port": 443,
                "proto": "tcp",
                "probe_status": "available",
                "last_probe_at": manager.time.time(),
            },
            {
                "id": "new",
                "source": "publicvpnlist",
                "upstream_source": "AutoOVPN",
                "ip": "192.0.2.21",
                "remote_port": 443,
                "proto": "tcp",
                "probe_status": "not_checked",
                "last_probe_at": 0,
            },
        ]

        selected = manager.select_nodes_for_probe(nodes, 1)
        self.assertEqual(selected[0]["id"], "new")

    def test_merge_preserves_probe_history_for_same_endpoint(self) -> None:
        previous = {
            "id": "old",
            "ip": "198.51.100.10",
            "remote_port": 443,
            "proto": "tcp",
            "first_seen_at": 100,
            "probe_status": "available",
            "probe_successes": 4,
            "purity_score": 88,
            "purity_status": "high",
            "config_text": "client\n",
        }
        candidate = {
            "id": "new",
            "ip": "198.51.100.10",
            "remote_port": 443,
            "proto": "tcp",
            "probe_status": "not_checked",
        }

        merged = manager.merge_node_history(candidate, previous)
        self.assertEqual(merged["first_seen_at"], 100)
        self.assertEqual(merged["probe_status"], "available")
        self.assertEqual(merged["probe_successes"], 4)
        self.assertEqual(merged["purity_score"], 88)
        self.assertEqual(merged["config_text"], "client\n")


class ProfileTests(unittest.TestCase):
    def test_publicvpnlist_html_parser_accepts_current_button_markup(self):
        html = '<button data-id="7" data-download-country="Ecuador" data-download-code="ecuador" data-download-host="203.0.113.7" data-download-ip="203.0.113.7" data-download-speed="Unknown" data-download-latency="120" data-download-proto="TCP" data-download-port="443" data-download-score="25"></button>'
        self.assertEqual(manager.parse_publicvpnlist_entries(html), [{
            "id": "7", "country": "Ecuador", "code": "ecuador",
            "host": "203.0.113.7", "ip": "203.0.113.7", "speed": "Unknown",
            "latency": "120", "proto": "TCP", "port": "443", "score": "25",
        }])

    def test_upstream_tls_trailer_is_preserved_without_relaxing_hash(self):
        for eol in (b"\n", b"\r\n"):
            raw = eol.join([b"client", b"remote 192.0.2.1 443 tcp-client", b""])
            expected = hashlib.sha256(raw).hexdigest()
            delivered = raw + b"remote-cert-tls server" + eol
            for content in (raw, delivered):
                self.assertEqual(manager.validate_openvpn_profile(content, expected), content.decode())
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "cached.ovpn"
                manager.write_private_config(path, delivered.decode())
                self.assertEqual(manager.ensure_node_config({"config_file": str(path), "config_hash": expected}),
                                 delivered.decode())
            for bad in (delivered.replace(b"443", b"444"), delivered + b"verb 9\n", raw + b"remote-cert-tls client\n"):
                with self.assertRaisesRegex(RuntimeError, "hash mismatch"):
                    manager.validate_openvpn_profile(bad, expected)

    def test_blocked_directive_still_rejected_with_matching_hash(self):
        raw = b"client\n--up something\n"
        with self.assertRaisesRegex(RuntimeError, "blocked directive"):
            manager.validate_openvpn_profile(raw, hashlib.sha256(raw).hexdigest())

    def test_inline_proto_takes_precedence(self):
        self.assertEqual(manager.vpn_utils.parse_remote("proto udp\nremote host 443 tcp4-client\n"),
                         ("host", 443, "tcp"))


class PoolTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        patched = patch.multiple(manager, DATA_DIR=root, CONFIG_DIR=root / "configs",
                                 NODES_FILE=root / "nodes.json", STATE_FILE=root / "state.json",
                                 BLACKLIST_FILE=root / "blacklist.json", AUTH_FILE=root / "auth",
                                 active_openvpn_node_id="", MAX_NODE_LIST=0)
        patched.start()
        self.addCleanup(patched.stop)

    @staticmethod
    def node(index, country="日本", **kwargs):
        node = dict(id=str(index), ip=f"192.0.2.{index}", country=country, remote_port=443,
                    proto="tcp", probe_status="not_checked", last_seen_at=manager.time.time())
        node.update(kwargs)
        return node

    def ready(self, index, country="日本", ip="203.0.113.1"):
        node = self.node(index, country)
        info = dict(ip=ip, exit_country=country, quality="normal", ip_type="residential", owner="ISP")
        node.update(manager.finalize_probe_result(node, True, "", 10, info))
        return node

    def test_counts_only_fresh_unique_exits(self):
        one = self.ready(1)
        failed = dict(one, id="3", exit_ip="203.0.113.3", probe_status="unavailable")
        old = dict(one, id="4", exit_ip="203.0.113.4", exit_verified_at=1)
        legacy = dict(one, id="5", exit_ip="")
        legacy.pop("exit_verified_at")
        nodes = [one, self.ready(2), failed, old, legacy, self.ready(6, "德国", "203.0.113.6")]
        stats = manager.pool_stats(nodes)
        self.assertEqual(stats["valid_nodes"], 2)
        self.assertEqual(stats["high_purity_nodes"], 3)
        self.assertEqual(stats["valid_by_country"], {"日本": 1, "德国": 1})
        self.assertEqual(stats["valid_countries"], 2)

    def test_missing_regions_first_deduplicate_hosts_and_honor_backoff(self):
        nodes = [self.node(i) for i in range(1, 21)]
        nodes.extend([self.ready(21), self.node(22, "美国"), self.node(23, "法国"),
                      self.node(24, "美国", ip="192.0.2.22", remote_port=1194),
                      self.node(25, "英国", probe_status="unavailable", last_probe_at=manager.time.time()),
                      self.node(26, "丹麦", active=True)])
        selected = manager.select_nodes_for_probe(nodes, 60)
        self.assertEqual({n["country"] for n in selected[:2]}, {"美国", "法国"})
        self.assertEqual(len(selected), 22)
        self.assertEqual(len({n["ip"] for n in selected}), 22)

    def test_limit_applies_after_country_balancing(self):
        entries = [dict(id=i, ip=f"192.0.2.{i}", port=443, proto="tcp",
                        countryName="Japan" if i < 10 else "Russia") for i in range(1, 11)]
        seen = set()
        with patch.object(manager, "PUBLICVPNLIST_LIMIT", 2):
            nodes, _ = manager.publicvpnlist_nodes(entries, {}, seen, None, {})
        self.assertEqual({n["country"] for n in nodes}, {"日本", "俄罗斯"})
        self.assertEqual(len(seen), 2)

    def test_html_unknown_speed_is_kept_as_a_slow_candidate(self):
        node = manager.publicvpnlist_entry_to_node({
            "id": "1", "ip": "192.0.2.1", "countryName": "Ecuador",
            "port": "443", "proto": "TCP", "speed": "Unknown",
            "latency": "Unknown", "score": "Unknown",
        })
        self.assertEqual(node["speed"], 0)
        self.assertEqual(node["country"], "厄瓜多尔")

    def test_partial_refresh_keeps_other_regions_and_tests_only_selection(self):
        old = [self.ready(1), self.node(2, "美国")]
        result = manager.merge_catalog([self.node(3, "英国")], old, "英国")
        self.assertEqual({n["id"] for n in result}, {"1", "2", "3"})
        self.assertEqual([n["id"] for n in manager.select_nodes_for_probe(result, 20, "GB")], ["3"])

    def test_missing_verified_node_retention_blacklist_and_expiry(self):
        old = [self.ready(i) for i in range(1, 4)]
        old[1]["last_seen_at"] = 1
        manager.mark_blacklisted(old[2], "failed")
        result = manager.merge_catalog([self.node(4, "英国")], old)
        self.assertEqual({n["id"] for n in result}, {"1", "4"})

    def test_changed_profile_drops_verified_exit(self):
        old = dict(self.ready(1), config_hash="old")
        fresh = manager.merge_node_history(self.node(1, config_hash="new"), old)
        self.assertFalse(manager.node_ready(fresh))
        self.assertNotIn("exit_ip", fresh)

    def test_upgrade_retries_legacy_hash_failures_but_not_recent_real_mismatches(self):
        failed = self.node(1, probe_status="unavailable", last_probe_at=manager.time.time(),
                           probe_message="Test exception: PublicVPNList profile hash mismatch: expected x, got y")
        current = dict(failed, id="2", ip="192.0.2.2", probe_message="PublicVPNList profile hash mismatch")
        self.assertEqual(manager.select_nodes_for_probe([failed, current], 20), [failed])

    def test_connection_failure_does_not_retry_same_bad_profile(self):
        manager.write_json(manager.NODES_FILE, [self.ready(1), self.ready(2)])
        with patch.object(manager, "log_to_json"), patch("builtins.print"), \
             patch.object(manager, "ensure_node_config", side_effect=RuntimeError("missing profile")), \
             patch.object(manager, "stop_active_openvpn"), patch.object(manager, "collector_wakeup") as wakeup:
            manager.auto_switch_node()
        self.assertEqual([n["probe_status"] for n in manager.cached_nodes()], ["unavailable"] * 2)
        wakeup.set.assert_called_once()

    def test_html_fallback_keeps_later_countries_and_downloads_lazily(self):
        entries = [dict(id=i, ip=f"192.0.2.{i}", country="Japan" if i < 41 else "Canada",
                        port=443, proto="tcp") for i in range(1, 42)]
        with patch.object(manager, "fetch_text_url", return_value="html"), \
             patch.object(manager, "parse_publicvpnlist_entries", return_value=entries), \
             patch.object(manager, "download_publicvpnlist_config") as download, \
             patch.object(manager, "PUBLICVPNLIST_LIMIT", 0):
            nodes, _ = manager.fetch_publicvpnlist_html_fallback({}, set())
        self.assertEqual(len(nodes), 41)
        self.assertEqual(nodes[-1]["country"], "加拿大")
        download.assert_not_called()

    def test_probe_uses_exit_instead_of_server_and_batches_lookup(self):
        manager.write_json(manager.NODES_FILE, [self.node(1), self.node(2)])
        def enrich(exits):
            for item in exits:
                self.assertEqual(item["ip"], "203.0.113.42")
                item.update(ip_type="mobile", quality="mobile", owner="ISP", exit_country="加拿大")
        with patch.object(manager, "probe_tunnel", return_value=("203.0.113.42", 50)), \
             patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=enrich) as lookup:
            result = manager.test_multiple_nodes(["1", "2"])
        lookup.assert_called_once()
        self.assertEqual(manager.pool_stats(result)["valid_by_country"], {"加拿大": 1})
        self.assertEqual(manager.cached_nodes()[0]["ip"], "192.0.2.1")

    def test_refill_runs_multiple_waves_stops_at_both_targets_and_uses_cache(self):
        nodes = [self.node(i, "美国" if i == 6 else "日本") for i in range(1, 7)]
        manager.write_json(manager.NODES_FILE, nodes)
        def enrich(exits):
            for item in exits:
                country = "英国" if item["ip"].endswith(".3") else "日本"
                item.update(ip_type="residential", quality="normal", owner="ISP", exit_country=country)
        def probe(node):
            return f"203.0.113.{node['id']}", 10
        with patch.multiple(manager, TARGET_VALID_NODES=2, TARGET_VALID_COUNTRIES=2,
                            MAINTENANCE_PROBE_NODES=6, MAX_TEST_NODES=2), \
             patch.object(manager, "fetch_candidates") as fetch, \
             patch.object(manager, "active_openvpn_running", return_value=True), \
             patch.object(manager, "probe_tunnel", side_effect=probe) as test, \
             patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=enrich):
            manager.maintain_valid_nodes(refresh=False)
        fetch.assert_not_called()
        self.assertEqual(test.call_count, 4)
        self.assertEqual(manager.get_state()["valid_nodes"], 4)
        self.assertEqual(manager.get_state()["valid_countries"], 2)

    def test_probe_failure_cleans_only_its_own_route_process_and_temp_file(self):
        process = Mock()
        with patch.object(manager, "ensure_node_config", return_value="client\n"), \
             patch.object(Path, "exists", return_value=False), \
             patch.object(manager, "run_openvpn_until_ready", return_value=(True, "", process)), \
             patch.object(manager, "measure_exit_ip", side_effect=RuntimeError("no exit")) as measure, \
             patch.object(manager.subprocess, "run") as run, \
             patch.object(manager, "stop_process") as stop:
            with self.assertRaisesRegex(RuntimeError, "no exit"):
                manager.probe_tunnel(self.node(1))
        measure.assert_called_once_with("tun1")
        stop.assert_called_once_with(process)
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual([cmd[2:4] for cmd in commands],
                         [["route", "add"], ["rule", "add"], ["rule", "del"], ["route", "del"]])
        self.assertTrue(all("tun1" in cmd and "20001" in cmd for cmd in commands))
        self.assertFalse(manager.active_test_indexes)
        self.assertFalse(list(manager.CONFIG_DIR.glob(".probe_*")))

    def test_exit_probe_never_uses_unbound_or_invalid_result(self):
        outputs = [subprocess.CompletedProcess([], 0, stdout=ip) for ip in ("127.0.0.1", "bad")]
        with patch.object(manager.subprocess, "run", side_effect=outputs) as run:
            with self.assertRaises(RuntimeError):
                manager.measure_exit_ip("tun8")
        for call in run.call_args_list:
            cmd = call.args[0]
            self.assertIn("if!tun8", cmd)
            self.assertIn("--noproxy", cmd)
            self.assertTrue(cmd[-1].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
