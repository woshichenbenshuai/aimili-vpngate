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
        denied = dict(row, IP="219.100.37.99", HostName="denied.example")
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerow(row)
        writer.writerow(second)
        writer.writerow(denied)
        with patch.object(manager, "fetch_publicvpnlist_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_vpngate_mirror_urls", return_value=[]), \
             patch.object(manager, "fetch_autoovpn_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_vpngate_pool_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_monosans_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_proxyscrape_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_proxifly_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_extra_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_api_text", return_value=stream.getvalue()), \
             patch.object(manager, "cached_nodes", return_value=[]), \
             patch.object(manager, "set_state"), patch.object(manager, "log_to_json"):
            candidates = manager.fetch_candidates("台湾")
        self.assertEqual(len(candidates), 2)
        self.assertEqual({candidate["country"] for candidate in candidates}, {"台湾"})
        self.assertNotIn("219.100.37.99", {candidate["ip"] for candidate in candidates})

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
        manager.write_json(manager.NODES_FILE, [dict(self.ready(i), reachability_ok=True) for i in (1, 2)])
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

    def test_full_refresh_continues_to_reachable_goal_within_original_budget(self):
        nodes = [dict(self.ready(1), reachability_ok=False), self.node(2, "德国"),
                 self.node(3, "美国"), self.node(4, "巴西")]
        manager.write_json(manager.NODES_FILE, nodes)
        def probe(n):
            n["_probe_extras"] = {"reachability_ok": True}
            return f"203.0.113.{n['id']}", 10
        def enrich(exits):
            for item in exits:
                item.update(ip_type="residential", quality="normal", owner="ISP", exit_country="德国")
        with patch.multiple(manager, TARGET_VALID_NODES=2, TARGET_VALID_COUNTRIES=2,
                            CONNECTIVITY_CHECK_ENABLED=True, MAINTENANCE_PROBE_NODES=2, MAX_TEST_NODES=1), \
             patch.object(manager, "fetch_candidates", return_value=nodes), \
             patch.object(manager, "active_node_running", return_value=True), \
             patch.object(manager, "probe_tunnel", side_effect=probe) as test, \
             patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=enrich):
            manager.maintain_valid_nodes(refresh=True)
            self.assertEqual(test.call_count, 2)
            current = manager.cached_nodes()
            self.assertFalse(manager.needs_refill(current))
            self.assertTrue(manager.needs_refill(current, check_reachability=True))
            with patch.object(manager, "CONNECTIVITY_CHECK_ENABLED", False):
                self.assertFalse(manager.needs_refill(current, check_reachability=True))

    def test_new_measurement_does_not_inherit_stale_reachability(self):
        node = dict(self.ready(1), reachability_ok=True, reachability_ms=75)
        node.update(manager.finalize_probe_result(node, True, "", 10, dict(
            ip="203.0.113.99", exit_country="日本", quality="normal", ip_type="residential", owner="ISP")))
        self.assertTrue(manager.node_ready(node))
        self.assertEqual(manager.pool_stats([node])["reachable_nodes"], 0)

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


class MultiSourceTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        patched = patch.multiple(
            manager,
            DATA_DIR=root,
            CONFIG_DIR=root / "configs",
            NODES_FILE=root / "nodes.json",
            STATE_FILE=root / "state.json",
            BLACKLIST_FILE=root / "blacklist.json",
            AUTH_FILE=root / "auth",
            active_openvpn_node_id="",
            MAX_NODE_LIST=0,
        )
        patched.start()
        self.addCleanup(patched.stop)

    @staticmethod
    def _pool_fixture(ip="198.51.100.40", country_code="PA", country_name="Panama",
                      port=0, proto="udp", vpn_status="verified", present=True,
                      ovpn_text="client\nproto udp\nremote 198.51.100.40 1194\n"):
        import base64
        commit = "a" * 40
        ovpn_bytes = ovpn_text.encode("utf-8")
        ovpn_sha = hashlib.sha256(ovpn_bytes).hexdigest()
        envelope_bytes = json.dumps({
            "kind": "vpngate-pool-config",
            "schema_version": 1,
            "openvpn_config_base64": base64.b64encode(ovpn_bytes).decode("ascii"),
            "openvpn_config_bytes": len(ovpn_bytes),
            "openvpn_config_sha256": ovpn_sha,
        }).encode("utf-8")
        envelope_sha = hashlib.sha256(envelope_bytes).hexdigest()
        cfg_path = f"pool/configs/{ovpn_sha}.json"
        entry = {
            "id": f"v1:{ovpn_sha}",
            "hostname": "vpn-pa-1",
            "ip": ip,
            "country_code": country_code,
            "country_name": country_name,
            "score": 500000,
            "ping_ms": 42,
            "speed_bps": 16000000,
            "num_vpn_sessions": 5,
            "present_in_latest_source": present,
            "probe_reason": proto,
            "probe_targets": [{"ip": ip, "port": port}] if port else [],
            "tcp_probe": {"status": "reachable" if port else "not_applicable"},
            "vpn_probe": {"status": vpn_status, "protocol": proto},
            "openvpn_config_bytes": len(ovpn_bytes),
            "openvpn_config_sha256": ovpn_sha,
            "config": {"path": cfg_path, "bytes": len(envelope_bytes), "sha256": envelope_sha},
        }
        return commit, entry, envelope_bytes, ovpn_text

    def test_vpngate_mirror_parser_filters_private_and_self_hosts(self):
        html = """
        <a href="http://127.0.0.1:8080/en/">loopback</a>
        <a href="http://10.0.0.5:9000/en/">private</a>
        <a href="http://169.254.169.254/en/">metadata</a>
        <a href="https://www.vpngate.net/en/">self</a>
        <a href="ftp://150.40.105.12:29202/en/">ftp</a>
        <a href="http://150.40.105.12:29202/en/">ok1</a>
        <a href="http://150.40.105.12:29202/en/">dup</a>
        <a href="http://222.118.238.58:29536/en/">ok2</a>
        <a href="https://mirror.example.org/en/">ok3</a>
        """
        urls = manager.parse_vpngate_mirror_urls(html, limit=2)
        self.assertEqual(urls, [
            "http://150.40.105.12:29202/api/iphone/",
            "http://222.118.238.58:29536/api/iphone/",
        ])

    def test_vpngate_fetch_aggregates_primary_and_mirrors_and_deduplicates(self):
        import base64
        import csv

        fields = [
            "HostName", "IP", "Score", "Ping", "Speed", "CountryLong", "CountryShort",
            "NumVpnSessions", "Uptime", "TotalUsers", "TotalTraffic", "LogType", "Operator",
            "Message", "OpenVPN_ConfigData_Base64",
        ]

        def make_csv(rows):
            stream = io.StringIO()
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            for r in rows:
                writer.writerow(r)
            return stream.getvalue()

        cfg1 = base64.b64encode(b"client\nremote 198.51.100.1 443 tcp\n").decode()
        cfg2 = base64.b64encode(b"client\nremote 198.51.100.2 443 tcp\n").decode()
        row1 = {
            "HostName": "jp1", "IP": "198.51.100.1", "Score": "100", "Ping": "10",
            "Speed": "5000000", "CountryLong": "Japan", "CountryShort": "JP",
            "NumVpnSessions": "2", "OpenVPN_ConfigData_Base64": cfg1,
        }
        row2 = {
            "HostName": "de1", "IP": "198.51.100.2", "Score": "100", "Ping": "10",
            "Speed": "5000000", "CountryLong": "Germany", "CountryShort": "DE",
            "NumVpnSessions": "80", "OpenVPN_ConfigData_Base64": cfg2,
        }
        primary_csv = make_csv([row1])
        mirror_csv = make_csv([row1, row2])
        with patch.object(manager, "fetch_publicvpnlist_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_autoovpn_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_vpngate_pool_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_monosans_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_proxyscrape_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_proxifly_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_extra_candidates", return_value=([], {})), \
             patch.object(manager, "fetch_api_text", return_value=primary_csv), \
             patch.object(manager, "fetch_vpngate_mirror_urls", return_value=["http://150.40.105.12:29202/api/iphone/"]), \
             patch.object(manager, "fetch_text_url", return_value=mirror_csv), \
             patch.object(manager, "cached_nodes", return_value=[]), \
             patch.object(manager, "set_state"), patch.object(manager, "log_to_json"):
            candidates = manager.fetch_candidates()
        self.assertEqual({n["ip"] for n in candidates}, {"198.51.100.1", "198.51.100.2"})
        self.assertEqual({n["country"] for n in candidates}, {"日本", "德国"})

    def test_vpngate_pool_verifies_hashes_falls_back_to_raw_and_downloads_lazily(self):
        commit, entry, envelope_bytes, ovpn_text = self._pool_fixture()
        servers_bytes = json.dumps({"servers": [entry]}).encode("utf-8")
        servers_sha = hashlib.sha256(servers_bytes).hexdigest()
        index_obj = {
            "kind": "vpngate-pool",
            "schema_version": 1,
            "data_commit": commit,
            "files": {"pool/servers.json": {"bytes": len(servers_bytes), "sha256": servers_sha}},
        }
        called_urls = []

        def fake_fetch_bytes(url, timeout=45, headers=None, max_bytes=0):
            called_urls.append(url)
            if url == manager.VPNGATE_POOL_INDEX_URL:
                return json.dumps(index_obj).encode("utf-8")
            if "cdn.jsdelivr.net" in url and "servers.json" in url:
                return b"corrupted-cdn-bytes"
            if "raw.githubusercontent.com" in url and "servers.json" in url:
                return servers_bytes
            if entry["config"]["path"] in url:
                return envelope_bytes
            raise AssertionError(f"Unexpected URL: {url}")

        seen = set()
        with patch.object(manager, "fetch_bytes_url", side_effect=fake_fetch_bytes):
            nodes, _ = manager.fetch_vpngate_pool_candidates({}, seen)
            self.assertEqual(len(nodes), 1)
            node = nodes[0]
            self.assertEqual(node["country"], "巴拿马")
            self.assertEqual(node["source"], "vpngate_pool")
            self.assertEqual(node["remote_port"], 0)
            self.assertTrue(node["upstream_fresh"])
            self.assertEqual(node["upstream_successes_7d"], 3)
            # Config must NOT be downloaded during catalog fetch.
            self.assertFalse(any("pool/configs/" in u for u in called_urls))

            # Lazy download on demand verifies envelope + decoded .ovpn hashes and resolves port.
            loaded = manager.ensure_node_config(node)
            self.assertEqual(loaded, ovpn_text)
            self.assertEqual(node["remote_port"], 1194)
            self.assertEqual(node["proto"], "udp")
            self.assertTrue(Path(node["config_file"]).exists())

    def test_skykov_pins_mirror_not_origin_and_verifies_profile_on_every_load(self):
        text = "client\nproto udp\nremote 41.90.1.70 1194\n"
        origin, entry, envelope, _ = self._pool_fixture(ip="41.90.1.70", ovpn_text=text)
        digest = hashlib.sha256(b"client\nproto udp\nremote").hexdigest()
        servers = json.dumps({"servers": [entry]}).encode()
        index = {"kind": "vpngate-pool", "schema_version": 1, "data_commit": origin,
                 "files": {"pool/servers.json": {"bytes": len(servers), "sha256": hashlib.sha256(servers).hexdigest()}}}
        pin = "b"*40
        feeds = manager.node_feeds
        base = feeds.SKYKOV_RAW.format(commit=pin, path="")
        files = {feeds.SKYKOV_REF: json.dumps({"object": {"sha": pin}}).encode(),
                 base+"pool/latest.json": json.dumps(index).encode(), base+"pool/servers.json": servers,
                 base+entry["config"]["path"]: envelope}
        with patch.object(manager, "fetch_bytes_url", side_effect=lambda url, **kw: files[url]) as fetch:
            with patch.object(manager, "SKYKOV_POOL_ENABLED", False):
                self.assertEqual(manager.fetch_vpngate_pool_candidates({}, set(), skykov=True), ([], {}))
                fetch.assert_not_called()
            nodes, _ = manager.fetch_vpngate_pool_candidates({}, set(), skykov=True)
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(nodes[0]["upstream_source"], "VPNGate-Skykov")
            self.assertEqual(nodes[0]["vpngate_pool_commit"], pin)
            with self.assertRaises(ValueError):
                manager.ensure_node_config(nodes[0])
            with patch.object(feeds, "VPNGATE_TEMPLATES", {digest}):
                self.assertEqual(manager.ensure_node_config(nodes[0]), text)
            with self.assertRaises(ValueError):
                manager.ensure_node_config(nodes[0])
            files[base+"pool/servers.json"] = servers[:-1]+b"!"
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                manager.fetch_vpngate_pool_dataset(skykov=True)

    def test_vpngate_pool_rejects_bad_config_path_and_blocked_directives(self):
        commit, entry, _, _ = self._pool_fixture(ovpn_text="client\nremote 198.51.100.40 1194 udp\n--up /bin/sh\n")
        bad_entry = json.loads(json.dumps(entry))
        bad_entry["config"]["path"] = "pool/configs/../../etc/passwd"
        with self.assertRaises(ValueError):
            manager.vpngate_pool_entry_to_node(bad_entry, commit)

        _, unsafe_entry, unsafe_envelope, _ = self._pool_fixture(
            ovpn_text="client\nremote 198.51.100.40 1194 udp\n--up /bin/sh\n"
        )
        node = manager.vpngate_pool_entry_to_node(unsafe_entry, commit)
        with patch.object(manager, "fetch_bytes_url", return_value=unsafe_envelope):
            with self.assertRaisesRegex(RuntimeError, "blocked directive"):
                manager.ensure_node_config(node)

    def test_vpngate_pool_preserves_resolved_port_and_history_across_refresh(self):
        commit, entry, envelope_bytes, _ = self._pool_fixture()
        node = manager.vpngate_pool_entry_to_node(entry, commit)
        manager.write_json(manager.NODES_FILE, [node])

        def fake_probe(probe_node):
            with patch.object(manager, "fetch_bytes_url", return_value=envelope_bytes):
                manager.ensure_node_config(probe_node)
            return "203.0.113.88", 35

        def fake_enrich(items):
            for it in items:
                it.update(ip_type="residential", quality="normal", owner="Panama Telecom", exit_country="巴拿马")

        with patch.object(manager, "probe_tunnel", side_effect=fake_probe), \
             patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=fake_enrich):
            tested = manager.test_multiple_nodes([node["id"]])
        self.assertEqual(len(tested), 1)
        self.assertEqual(tested[0]["remote_port"], 1194)
        self.assertTrue(manager.node_ready(tested[0]))

        # On next catalog refresh, pool/servers.json again reports port=0 for UDP.
        fresh_candidate = manager.vpngate_pool_entry_to_node(entry, commit)
        self.assertEqual(fresh_candidate["remote_port"], 0)
        merged = manager.merge_catalog([fresh_candidate], manager.cached_nodes())
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["remote_port"], 1194)
        self.assertTrue(manager.node_ready(merged[0]))

    def test_vpngate_pool_orders_verified_before_unknown_before_failed(self):
        commit, e_ver, _, _ = self._pool_fixture(ip="198.51.100.10", country_code="MA", country_name="Morocco", vpn_status="verified", present=False)
        _, e_unk, _, _ = self._pool_fixture(ip="198.51.100.11", country_code="MA", country_name="Morocco", vpn_status="unknown", present=False)
        _, e_fail, _, _ = self._pool_fixture(ip="198.51.100.12", country_code="MA", country_name="Morocco", vpn_status="failed", present=False)
        nodes = [
            manager.vpngate_pool_entry_to_node(e_fail, commit),
            manager.vpngate_pool_entry_to_node(e_unk, commit),
            manager.vpngate_pool_entry_to_node(e_ver, commit),
        ]
        selected = manager.select_nodes_for_probe(nodes, 3)
        self.assertEqual([n["ip"] for n in selected], ["198.51.100.10", "198.51.100.11", "198.51.100.12"])
        self.assertEqual({n["country"] for n in selected}, {"摩洛哥"})

    def test_vpngate_pool_deduplicates_port_zero_udp_against_existing_endpoint(self):
        commit, entry, _, _ = self._pool_fixture(ip="198.51.100.40", port=0, proto="udp")
        seen = {"198.51.100.40|1194|udp"}
        with patch.object(manager, "fetch_vpngate_pool_dataset", return_value=(commit, [entry])):
            nodes, rejected = manager.fetch_vpngate_pool_candidates({}, seen)
        self.assertEqual(nodes, [])
        self.assertEqual(rejected.get("duplicate"), 1)

    def test_autoovpn_parses_feed_falls_back_and_filters_unsafe_and_denied(self):
        import base64
        good_cfg = base64.b64encode(b"client\nremote 198.51.100.55 443 tcp\n").decode()
        bad_cfg = base64.b64encode(b"client\nremote 198.51.100.56 443 tcp\nup /bin/sh\n").decode()
        denied_cfg = base64.b64encode(b"client\nremote 219.100.37.88 443 tcp\n").decode()
        payload = [
            {
                "servers": [
                    {
                        "hostname": "mx-1", "ip": "198.51.100.55", "score": "1000", "ping": "20",
                        "speed": "8000000", "countrylong": "Mexico", "countryshort": "MX",
                        "numvpnsessions": "4", "openvpn_configdata_base64": good_cfg,
                    },
                    {
                        "hostname": "unsafe", "ip": "198.51.100.56", "score": "1000", "ping": "20",
                        "speed": "8000000", "countrylong": "Mexico", "countryshort": "MX",
                        "numvpnsessions": "4", "openvpn_configdata_base64": bad_cfg,
                    },
                    {
                        "hostname": "denied", "ip": "219.100.37.88", "score": "1000", "ping": "20",
                        "speed": "8000000", "countrylong": "Japan", "countryshort": "JP",
                        "numvpnsessions": "4", "openvpn_configdata_base64": denied_cfg,
                    },
                ]
            },
            1797669334416,
        ]
        seen = set()

        def fake_fetch_json(url, timeout=30, max_bytes=0):
            if url == manager.AUTOOVPN_URL:
                raise RuntimeError("primary raw unavailable")
            return payload

        with patch.object(manager, "fetch_json_url", side_effect=fake_fetch_json):
            nodes, rejected = manager.fetch_autoovpn_candidates({}, seen)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["country"], "墨西哥")
        self.assertEqual(nodes[0]["source"], "autoovpn")
        self.assertEqual(nodes[0]["upstream_source"], "AutoOVPN")
        self.assertEqual(rejected.get("unsafe_config"), 1)
        self.assertEqual(rejected.get("popular_prefix"), 1)

    def test_new_country_aliases_normalize_consistently(self):
        cases = {
            "PA": "巴拿马",
            "Panama": "巴拿马",
            "Iran (Islamic Republic of)": "伊朗",
            "Lao People's Democratic Republic": "老挝",
            "MA": "摩洛哥",
            "CY": "塞浦路斯",
            "Venezuela (Bolivarian Republic of)": "委内瑞拉",
        }
        for raw, expected in cases.items():
            self.assertEqual(manager.country_display_name(raw), expected)

    def test_dockerfile_and_compose_defaults_match_python(self):
        root = Path(__file__).resolve().parent
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
        expected_pairs = {
            "VPNGATE_MIRRORS_ENABLED": "1",
            "VPNGATE_MIRRORS_URL": manager.VPNGATE_MIRRORS_URL,
            "VPNGATE_MIRROR_LIMIT": str(manager.VPNGATE_MIRROR_LIMIT),
            "VPNGATE_POOL_ENABLED": "1",
            "SKYKOV_POOL_ENABLED": "1",
            "VPNGATE_POOL_INDEX_URL": manager.VPNGATE_POOL_INDEX_URL,
            "VPNGATE_POOL_CDN_BASE": manager.VPNGATE_POOL_CDN_BASE,
            "VPNGATE_POOL_RAW_BASE": manager.VPNGATE_POOL_RAW_BASE,
            "VPNGATE_POOL_LIMIT": str(manager.VPNGATE_POOL_LIMIT),
            "VPNGATE_POOL_ONLY_VERIFIED": "1",
            "VPNGATE_POOL_MAX_CATALOG_BYTES": str(manager.VPNGATE_POOL_MAX_CATALOG_BYTES),
            "AUTOOVPN_ENABLED": "1",
            "AUTOOVPN_URL": manager.AUTOOVPN_URL,
            "AUTOOVPN_FALLBACK_URL": manager.AUTOOVPN_FALLBACK_URL,
            "PROXY_POOL_ENABLED": "1",
            "PROXY_TEST_TIMEOUT_SECONDS": str(manager.PROXY_TEST_TIMEOUT_SECONDS),
            "MONOSANS_ENABLED": "1",
            "MONOSANS_URL": manager.MONOSANS_URL,
            "MONOSANS_FALLBACK_URL": manager.MONOSANS_FALLBACK_URL,
            "MONOSANS_LIMIT": str(manager.MONOSANS_LIMIT),
            "PROXYSCRAPE_ENABLED": "1",
            "PROXYSCRAPE_URL": manager.PROXYSCRAPE_URL,
            "PROXYSCRAPE_LIMIT": str(manager.PROXYSCRAPE_LIMIT),
            "VPNGATE_SNAPSHOTS_ENABLED": str(int(manager.VPNGATE_SNAPSHOTS_ENABLED)),
            "EXTRA_PROXY_SOURCES": "GeoNode,PVLProxy,FreshProxy,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix",
            "EXTRA_PROXY_LIMIT": str(manager.EXTRA_PROXY_LIMIT),
            "PROXIFLY_ENABLED": "0",
            "PROXIFLY_SOCKS5_URL": manager.PROXIFLY_SOCKS5_URL,
            "PROXIFLY_HTTPS_URL": manager.PROXIFLY_HTTPS_URL,
            "PROXIFLY_LIMIT": str(manager.PROXIFLY_LIMIT),
            "MAINTENANCE_PROBE_NODES": str(manager.MAINTENANCE_PROBE_NODES),
            "TARGET_VALID_NODES": str(manager.TARGET_VALID_NODES),
            "TARGET_VALID_COUNTRIES": str(manager.TARGET_VALID_COUNTRIES),
            "TARGET_REACHABLE_NODES": str(manager.TARGET_REACHABLE_NODES),
            "TARGET_REDUNDANT_COUNTRIES": str(manager.TARGET_REDUNDANT_COUNTRIES),
            "PRIORITY_COUNTRIES": ",".join(manager.PRIORITY_COUNTRIES),
            "ALLOW_OPENVPN_PROXY_FLAG": "0",
            "IPPURE_ENABLED": "1",
            "IPPURE_URL": manager.IPPURE_URL,
            "IPPURE_TIMEOUT_SECONDS": str(manager.IPPURE_TIMEOUT_SECONDS),
            "IPPURE_MAX_FRAUD_SCORE": str(manager.IPPURE_MAX_FRAUD_SCORE),
            "IPLARK_ENABLED": str(int(manager.IPLARK_ENABLED)),
            "IPLARK_TIMEOUT_SECONDS": str(manager.IPLARK_TIMEOUT_SECONDS),
            "IPLARK_AUTO_INTERVAL_SECONDS": str(manager.IPLARK_AUTO_INTERVAL_SECONDS),
            "CONNECTIVITY_CHECK_ENABLED": "1",
            "CONNECTIVITY_CHECK_URL": manager.CONNECTIVITY_CHECK_URL,
            "CONNECTIVITY_CHECK_TIMEOUT_SECONDS": str(manager.CONNECTIVITY_CHECK_TIMEOUT_SECONDS),
            "PROXY_DEGRADE_FAIL_THRESHOLD": str(manager.proxy_server.PROXY_DEGRADE_FAIL_THRESHOLD),
            "PROXY_DEGRADE_WINDOW_SECONDS": str(manager.proxy_server.PROXY_DEGRADE_WINDOW_SECONDS),
            "PROXY_DEGRADE_MIN_DIALS": str(manager.proxy_server.PROXY_DEGRADE_MIN_DIALS),
            "PROXY_DEGRADE_MAX_SUCCESS_RATE": str(manager.proxy_server.PROXY_DEGRADE_MAX_SUCCESS_RATE),
            "PROXY_DEGRADE_SLOW_MS": str(manager.proxy_server.PROXY_DEGRADE_SLOW_MS),
        }
        for key, value in expected_pairs.items():
            self.assertIn(f"{key}={value}", dockerfile)
            self.assertTrue(
                f'{key}: "{value}"' in compose or f"{key}: {value}" in compose,
                f"Missing or mismatched {key} in docker-compose.yml",
            )
        self.assertIn("node_feeds.py", dockerfile)
        self.assertEqual(tuple(k.lower() for k in expected_pairs["EXTRA_PROXY_SOURCES"].split(",")),
                         manager.EXTRA_PROXY_SOURCES)
        for token in (*manager.node_feeds.SNAPSHOTS, *manager.node_feeds.PROXY_PARSERS):
            self.assertIn(token.casefold(), manager.SOURCE_PROBE_ORDER)
        for config in (dockerfile, compose):
            order = next(line for line in config.splitlines() if "SOURCE_PROBE_ORDER" in line)
            self.assertIn(",".join(manager.SOURCE_PROBE_ORDER), order.casefold())

    def test_vpngate_pool_only_verified_drops_failed_and_stale_unknown_nodes(self):
        commit, e_ver, _, _ = self._pool_fixture(ip="198.51.100.10", country_code="DE", country_name="Germany", vpn_status="verified", present=False)
        _, e_pres, _, _ = self._pool_fixture(ip="198.51.100.11", country_code="FR", country_name="France", vpn_status="unknown", present=True)
        _, e_fail, _, _ = self._pool_fixture(ip="198.51.100.12", country_code="IT", country_name="Italy", vpn_status="failed", present=False)
        _, e_stale, _, _ = self._pool_fixture(ip="198.51.100.13", country_code="ES", country_name="Spain", vpn_status="unknown", present=False)
        with patch.object(manager, "fetch_vpngate_pool_dataset", return_value=(commit, [e_ver, e_pres, e_fail, e_stale])), \
             patch.object(manager, "VPNGATE_POOL_ONLY_VERIFIED", True):
            nodes, rejected = manager.fetch_vpngate_pool_candidates({}, set())
        self.assertEqual({n["ip"] for n in nodes}, {"198.51.100.10", "198.51.100.11"})
        self.assertEqual(rejected.get("unverified_or_stale"), 2)

        with patch.object(manager, "fetch_vpngate_pool_dataset", return_value=(commit, [e_ver, e_pres, e_fail, e_stale])), \
             patch.object(manager, "VPNGATE_POOL_ONLY_VERIFIED", False):
            all_nodes, _ = manager.fetch_vpngate_pool_candidates({}, set())
        self.assertEqual(len(all_nodes), 4)

    def test_allow_openvpn_proxy_flag_only_relaxes_non_hosting_openvpn_nodes(self):
        base_ovpn = {"id": "ovpn-1", "ip": "198.51.100.20"}
        base_proxy = {"id": "prx-1", "ip": "198.51.100.21", "transport": "proxy", "proxy_scheme": "socks5"}
        residential_proxy_info = {
            "ip": "203.0.113.50", "exit_country": "德国", "ip_type": "proxy", "quality": "proxy",
            "is_proxy": True, "is_hosting": False, "is_mobile": False, "owner": "Deutsche Telekom AG",
        }
        hosting_proxy_info = dict(residential_proxy_info, is_hosting=True)
        cloud_proxy_info = dict(residential_proxy_info, owner="Amazon Web Services")

        # Default (ALLOW_OPENVPN_PROXY_FLAG=False): strictly rejected.
        with patch.object(manager, "ALLOW_OPENVPN_PROXY_FLAG", False):
            res_strict = manager.finalize_probe_result(base_ovpn, True, "", 25, residential_proxy_info)
            self.assertEqual(res_strict["probe_status"], "unavailable")
            self.assertFalse(manager.node_ready({**base_ovpn, **res_strict}))

        # Enabled (ALLOW_OPENVPN_PROXY_FLAG=True): allows non-hosting residential OpenVPN only.
        with patch.object(manager, "ALLOW_OPENVPN_PROXY_FLAG", True):
            res_ok = manager.finalize_probe_result(base_ovpn, True, "", 25, residential_proxy_info)
            self.assertEqual(res_ok["probe_status"], "available")
            self.assertGreaterEqual(res_ok["purity_score"], manager.MIN_PURITY_SCORE)
            self.assertTrue(manager.node_ready({**base_ovpn, **res_ok}))

            res_hosting = manager.finalize_probe_result(base_ovpn, True, "", 25, hosting_proxy_info)
            self.assertEqual(res_hosting["probe_status"], "unavailable")

            res_cloud = manager.finalize_probe_result(base_ovpn, True, "", 25, cloud_proxy_info)
            self.assertEqual(res_cloud["probe_status"], "unavailable")

            # Proxy-transport nodes must ALWAYS stay strict even when flag is True.
            res_prx = manager.finalize_probe_result(base_proxy, True, "", 25, residential_proxy_info)
            self.assertEqual(res_prx["probe_status"], "unavailable")
            self.assertFalse(manager.node_ready({**base_proxy, **res_prx}))

    def test_monosans_and_proxifly_filter_private_ips_datacenter_asns_and_balance(self):
        ms_entries = [
            {
                "protocol": "socks5", "host": "41.90.1.70", "port": 1080, "timeout": 0.4,
                "geolocation": {"country": {"iso_code": "KE", "names": {"en": "Kenya"}}},
                "asn": {"autonomous_system_number": 33771, "autonomous_system_organization": "Safaricom Limited"},
            },
            {
                "protocol": "http", "host": "138.68.1.71", "port": 8080, "timeout": 0.5,
                "geolocation": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}},
                "asn": {"autonomous_system_number": 14061, "autonomous_system_organization": "DigitalOcean, LLC"},
            },
            {
                "protocol": "socks5", "host": "127.0.0.1", "port": 1080, "timeout": 0.1,
                "geolocation": {"country": {"iso_code": "US", "names": {"en": "United States"}}},
            },
            {
                "protocol": "socks5", "host": "198.51.100.70", "port": 1080, "timeout": 0.1,
                "geolocation": {"country": {"iso_code": "US", "names": {"en": "United States"}}},
            },
            {
                "protocol": "socks4", "host": "177.8.1.72", "port": 1080, "timeout": 0.2,
                "geolocation": {"country": {"iso_code": "BR", "names": {"en": "Brazil"}}},
            },
        ]
        with patch.object(manager, "fetch_monosans_dataset", return_value=ms_entries):
            ms_nodes, ms_rej = manager.fetch_monosans_candidates({}, set())
        self.assertEqual(len(ms_nodes), 1)
        self.assertEqual(ms_nodes[0]["country"], "肯尼亚")
        self.assertEqual(ms_nodes[0]["transport"], "proxy")
        self.assertEqual(ms_nodes[0]["proxy_scheme"], "socks5")
        self.assertEqual(ms_rej.get("datacenter_asn"), 1)
        self.assertEqual(ms_rej.get("invalid_record"), 2)
        self.assertEqual(ms_rej.get("unsupported_protocol"), 1)

        pf_entries = [
            {"protocol": "socks5", "ip": "179.6.1.80", "port": 1080, "geolocation": {"country": "PE"}},
            {"protocol": "https", "ip": "105.112.1.81", "port": 8080, "geolocation": {"country": "NG"}},
            {"protocol": "socks5", "ip": "10.0.0.5", "port": 1080, "geolocation": {"country": "US"}},
        ]
        with patch.object(manager, "PROXIFLY_ENABLED", True), \
             patch.object(manager, "fetch_proxifly_dataset", return_value=pf_entries):
            pf_nodes, pf_rej = manager.fetch_proxifly_candidates({}, set())
        self.assertEqual({n["country"] for n in pf_nodes}, {"秘鲁", "尼日利亚"})
        self.assertEqual({n["proxy_scheme"] for n in pf_nodes}, {"socks5", "http"})
        self.assertEqual(pf_rej.get("invalid_record"), 1)

        ps_entries = [
            {
                "alive": True, "protocol": "socks5", "ssl": True, "ip": "89.230.243.11", "port": 1080,
                "average_timeout": 850,
                "ip_data": {"countryCode": "PL", "country": "Poland", "isp": "Play", "as": "AS39603 P4", "hosting": False, "proxy": False},
            },
            {
                "alive": True, "protocol": "http", "ssl": True, "ip": "45.131.118.43", "port": 3128,
                "average_timeout": 920,
                "ip_data": {"countryCode": "BA", "country": "Bosnia and Herzegovina", "isp": "BH Telecom", "as": "AS9146 BH", "hosting": False, "proxy": False},
            },
            {
                "alive": True, "protocol": "http", "ssl": False, "ip": "41.90.1.77", "port": 8080,
                "ip_data": {"countryCode": "KE", "hosting": False, "proxy": False},
            },
            {
                "alive": True, "protocol": "socks5", "ssl": True, "ip": "138.68.1.77", "port": 1080,
                "ip_data": {"countryCode": "DE", "isp": "DigitalOcean", "hosting": True, "proxy": False},
            },
            {
                "alive": True, "protocol": "socks5", "ssl": True, "ip": "41.90.1.78", "port": 1080,
                "ip_data": {"countryCode": "KE", "isp": "Safaricom", "hosting": False, "proxy": True},
            },
            {
                "alive": False, "protocol": "socks5", "ssl": True, "ip": "41.90.1.79", "port": 1080,
                "ip_data": {"countryCode": "KE", "hosting": False, "proxy": False},
            },
        ]
        with patch.object(manager, "fetch_proxyscrape_dataset", return_value=ps_entries):
            ps_nodes, ps_rej = manager.fetch_proxyscrape_candidates({}, set())
        self.assertEqual({n["country"] for n in ps_nodes}, {"波兰", "波黑"})
        self.assertEqual({n["proxy_scheme"] for n in ps_nodes}, {"socks5", "http"})
        self.assertEqual(ps_rej.get("no_ssl"), 1)
        self.assertEqual(ps_rej.get("hosting_ip"), 1)
        self.assertEqual(ps_rej.get("proxy_ip"), 1)
        self.assertEqual(ps_rej.get("offline"), 1)

    def test_probe_proxy_uses_proxy_url_and_rejects_host_ip_leak(self):
        node = manager.proxy_entry_to_node(
            source="monosans", upstream_source="Monosans", scheme="socks5",
            host="41.90.1.90", port=1080, country_code="KE",
        )
        ok_proc = subprocess.CompletedProcess([], 0, stdout="41.90.1.90\n")
        with patch.object(manager, "get_host_public_ip", return_value="93.184.216.34"), \
             patch.object(manager.subprocess, "run", return_value=ok_proc) as run:
            ip, latency = manager.probe_proxy(node)
        self.assertEqual(ip, "41.90.1.90")
        self.assertGreaterEqual(latency, 1)
        cmd = run.call_args.args[0]
        self.assertIn("--proxy", cmd)
        self.assertIn("socks5h://41.90.1.90:1080", cmd)

        # Reject if proxy leaks host's own public IP.
        leak_proc = subprocess.CompletedProcess([], 0, stdout="93.184.216.34\n")
        with patch.object(manager, "get_host_public_ip", return_value="93.184.216.34"), \
             patch.object(manager.subprocess, "run", return_value=leak_proc):
            with self.assertRaisesRegex(RuntimeError, "本机公网 IP"):
                manager.probe_proxy(node)

    def test_proxy_server_chains_socks5_and_http_connect_and_clears_on_stop(self):
        import socket
        import threading

        # 1. Mock SOCKS5 upstream server on loopback
        received_socks5 = {}
        s5_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s5_srv.bind(("127.0.0.1", 0))
        s5_srv.listen(1)
        s5_port = s5_srv.getsockname()[1]

        def serve_socks5():
            conn, _ = s5_srv.accept()
            try:
                ver_n = manager.proxy_server.recv_exact(conn, 2)
                manager.proxy_server.recv_exact(conn, ver_n[1])
                conn.sendall(b"\x05\x00")
                head = manager.proxy_server.recv_exact(conn, 4)
                received_socks5["atyp"] = head[3]
                dlen = manager.proxy_server.recv_exact(conn, 1)[0]
                received_socks5["host"] = manager.proxy_server.recv_exact(conn, dlen).decode()
                received_socks5["port"] = int.from_bytes(manager.proxy_server.recv_exact(conn, 2), "big")
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.sendall(b"HELLO-S5")
            finally:
                conn.close()
                s5_srv.close()

        t1 = threading.Thread(target=serve_socks5, daemon=True)
        t1.start()
        try:
            manager.proxy_server.set_active_upstream({"scheme": "socks5", "host": "127.0.0.1", "port": s5_port})
            sock = manager.proxy_server.create_connection(("example.com", 443), timeout=5)
            try:
                self.assertEqual(sock.recv(8), b"HELLO-S5")
            finally:
                sock.close()
            t1.join(timeout=3)
            self.assertEqual(received_socks5, {"atyp": 3, "host": "example.com", "port": 443})
        finally:
            manager.proxy_server.set_active_upstream(None)

        # 2. Mock HTTP CONNECT upstream server on loopback (verifying byte-accurate boundary)
        http_req = {}
        h_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        h_srv.bind(("127.0.0.1", 0))
        h_srv.listen(1)
        h_port = h_srv.getsockname()[1]

        def serve_http():
            conn, _ = h_srv.accept()
            try:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += conn.recv(1024)
                http_req["line"] = buf.split(b"\r\n", 1)[0].decode()
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nFIRST-BYTE")
            finally:
                conn.close()
                h_srv.close()

        t2 = threading.Thread(target=serve_http, daemon=True)
        t2.start()
        try:
            manager.proxy_server.set_active_upstream({"scheme": "http", "host": "127.0.0.1", "port": h_port})
            sock = manager.proxy_server.create_connection(("example.com", 443), timeout=5)
            try:
                self.assertEqual(sock.recv(10), b"FIRST-BYTE")
            finally:
                sock.close()
            t2.join(timeout=3)
            self.assertEqual(http_req["line"], "CONNECT example.com:443 HTTP/1.1")
        finally:
            manager.proxy_server.set_active_upstream(None)

        # 3. connect_node on proxy node sets upstream & stop_active_openvpn clears it
        proxy_node = manager.proxy_entry_to_node(
            source="monosans", upstream_source="Monosans", scheme="socks5",
            host="179.6.1.91", port=1080, country_code="PE",
        )
        manager.write_json(manager.NODES_FILE, [proxy_node])
        fake_health = {
            "ok": True, "ip": "179.6.1.91", "latency_ms": 40,
            "ip_type": "residential", "quality": "normal", "owner": "Telefonica del Peru",
            "exit_country": "秘鲁", "is_proxy": False, "is_hosting": False,
            "purity_score": 88, "purity_status": "high",
        }
        try:
            with patch.object(manager, "check_proxy_health", return_value=fake_health), \
                 patch.object(manager.vpn_utils, "ping_latency_ms", return_value=40), \
                 patch.object(manager, "cleanup_policy_routing"), \
                 patch.object(manager, "log_to_json"):
                msg = manager.connect_node(proxy_node["id"])
            self.assertIn(proxy_node["id"], msg)
            self.assertEqual(manager.active_node_transport, "proxy")
            self.assertTrue(manager.active_node_running())
            self.assertEqual(manager.proxy_server.get_active_upstream()["host"], "179.6.1.91")
        finally:
            with patch.object(manager, "cleanup_policy_routing"):
                manager.stop_active_openvpn()
        self.assertIsNone(manager.proxy_server.get_active_upstream())
        self.assertEqual(manager.active_node_transport, "")
        self.assertFalse(manager.active_node_running())

    def test_async_maintenance_endpoints_separate_refresh_from_probe_and_prevent_overlap(self):
        import json
        import threading
        import urllib.request

        # Seed catalog so /api/check uses refresh=False instead of empty-catalog auto-refresh.
        seed_node = manager.proxy_entry_to_node(
            source="monosans", upstream_source="Monosans", scheme="socks5",
            host="41.90.1.92", port=1080, country_code="KE",
        )
        manager.write_json(manager.NODES_FILE, [seed_node])

        calls = []
        gate = threading.Event()
        entered = threading.Event()

        def fake_maintain(force=False, country_filter=None, refresh=True):
            calls.append({"force": force, "country_filter": country_filter, "refresh": refresh})
            entered.set()
            gate.wait(timeout=3)
            return "done"

        server = manager.ThreadingHTTPServer(("127.0.0.1", 0), manager.Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with patch.object(manager, "_maintain_valid_nodes", side_effect=fake_maintain), \
                 patch.object(manager, "load_ui_config", return_value={"username": "", "password": "", "port": port}):
                # 1. GET / serves refactored console with a single primary refill button and no Google Fonts
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                    html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn('id="btn_refill"', html)
                self.assertIn("立即补齐", html)
                self.assertIn('id="btn_force_refresh"', html)
                self.assertIn("强制重拉上游目录", html)
                self.assertIn('id="transport_filter"', html)
                self.assertIn('id="source_chips"', html)
                self.assertNotIn("fonts.googleapis.com", html)
                self.assertNotIn("fonts.googleapis.com", manager.LOGIN_HTML)

                # 2. POST /api/refresh_nodes forces refresh=True asynchronously
                req1 = urllib.request.Request(f"http://127.0.0.1:{port}/api/refresh_nodes", data=b"{}", method="POST")
                with urllib.request.urlopen(req1, timeout=5) as resp1:
                    body1 = json.loads(resp1.read().decode("utf-8"))
                self.assertTrue(body1["ok"])
                self.assertTrue(body1["started"])
                self.assertTrue(entered.wait(timeout=2))
                self.assertTrue(manager.get_state()["is_maintaining"])

                # 3. Overlapping POST /api/check returns immediately with started=False
                req_dup = urllib.request.Request(f"http://127.0.0.1:{port}/api/check", data=b"{}", method="POST")
                with urllib.request.urlopen(req_dup, timeout=5) as resp_dup:
                    body_dup = json.loads(resp_dup.read().decode("utf-8"))
                self.assertTrue(body_dup["ok"])
                self.assertFalse(body_dup["started"])
                self.assertEqual(len(calls), 1)

                # Release first worker and wait for lock to clear
                gate.set()
                for _ in range(50):
                    if not manager.maintenance_lock.locked():
                        break
                    manager.time.sleep(0.02)
                self.assertFalse(manager.get_state()["is_maintaining"])

                # 4. POST /api/check skips catalog re-fetch (refresh=False) when catalog is fresh
                manager.set_state(last_full_fetch_at=manager.time.time())
                entered.clear()
                req2 = urllib.request.Request(f"http://127.0.0.1:{port}/api/check", data=b"{}", method="POST")
                with urllib.request.urlopen(req2, timeout=5) as resp2:
                    body2 = json.loads(resp2.read().decode("utf-8"))
                self.assertTrue(body2["ok"])
                self.assertTrue(body2["started"])
                self.assertTrue(entered.wait(timeout=2))
                for _ in range(50):
                    if not manager.maintenance_lock.locked():
                        break
                    manager.time.sleep(0.02)

                # 5. POST /api/check auto-refreshes (refresh=True) when catalog is stale
                manager.set_state(last_full_fetch_at=0)
                entered.clear()
                req3 = urllib.request.Request(f"http://127.0.0.1:{port}/api/check", data=b"{}", method="POST")
                with urllib.request.urlopen(req3, timeout=5) as resp3:
                    body3 = json.loads(resp3.read().decode("utf-8"))
                self.assertTrue(body3["ok"])
                self.assertTrue(body3["started"])
                self.assertTrue(entered.wait(timeout=2))
                for _ in range(50):
                    if not manager.maintenance_lock.locked():
                        break
                    manager.time.sleep(0.02)

                self.assertEqual(calls, [
                    {"force": False, "country_filter": None, "refresh": True},
                    {"force": False, "country_filter": None, "refresh": False},
                    {"force": False, "country_filter": None, "refresh": True},
                ])
        finally:
            gate.set()
            server.shutdown()
            server.server_close()

    def test_ippure_scoring_native_vs_broadcast_high_fraud_and_caching(self):
        base_res = {
            "ip": "41.90.1.50", "exit_ip": "41.90.1.50",
            "ip_type": "residential", "quality": "normal",
            "owner": "Safaricom Limited", "is_proxy": False, "is_hosting": False,
        }
        # 1. Native ultra-clean boosts residential score to 96
        native = manager.apply_purity_score({
            **base_res,
            "ippure_fraud_score": 4, "ippure_is_residential": True, "ippure_is_broadcast": False,
        })
        self.assertEqual(native["purity_score"], 96)
        self.assertEqual(native["purity_status"], "high")
        self.assertTrue(manager.node_quality_allowed(native))

        # 2. Broadcast residential gets penalized (-6) below native but remains usable
        bcast = manager.apply_purity_score({
            **base_res,
            "ippure_fraud_score": 8, "ippure_is_residential": True, "ippure_is_broadcast": True,
        })
        self.assertEqual(bcast["purity_score"], 82)
        self.assertIn("broadcast_ip", bcast["purity_reasons"])
        self.assertTrue(manager.node_quality_allowed(bcast))
        self.assertGreater(native["purity_score"], bcast["purity_score"])

        # 3. High fraud score (> IPPURE_MAX_FRAUD_SCORE) is rejected
        dirty = manager.apply_purity_score({
            **base_res,
            "ippure_fraud_score": 78, "ippure_is_residential": True, "ippure_is_broadcast": False,
        })
        self.assertLessEqual(dirty["purity_score"], 35)
        self.assertIn("ippure_high_fraud:78", dirty["purity_reasons"])
        self.assertFalse(manager.node_quality_allowed(dirty))

        # 4. Non-residential flagged by IPPure drops below threshold
        non_res = manager.apply_purity_score({
            **base_res,
            "ippure_fraud_score": 10, "ippure_is_residential": False, "ippure_is_broadcast": False,
        })
        self.assertEqual(non_res["purity_score"], 66)
        self.assertIn("ippure_non_residential", non_res["purity_reasons"])
        self.assertFalse(manager.node_quality_allowed(non_res))

        # 5. fetch_ippure_info caches result and rejects mismatched rotating IP
        cache_file = manager.DATA_DIR / "ip_cache.json"
        good_json = '{"ip":"41.90.1.50","fraudScore":6,"isResidential":true,"isBroadcast":false}'
        wrong_ip_json = '{"ip":"41.90.1.99","fraudScore":2,"isResidential":true,"isBroadcast":false}'
        with patch.object(manager.vpn_utils, "DATA_DIR", manager.DATA_DIR), \
             patch.object(manager.vpn_utils, "IP_CACHE_FILE", cache_file):
            route = ["--noproxy", "*", "--interface", "if!tun8"]
            with patch.object(manager.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=wrong_ip_json+"\n200")):
                self.assertEqual(manager.fetch_ippure_info("41.90.1.50", route), {"ippure_status": "mismatch"})
            with patch.object(manager.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=good_json+"\n200")) as run:
                first = manager.fetch_ippure_info("41.90.1.50", route)
                second = manager.fetch_ippure_info("41.90.1.50", route)
            self.assertEqual(run.call_count, 1)
            self.assertGreater(first["ippure_checked_at"], 0)
            self.assertEqual(first, {
                "ippure_fraud_score": 6, "ippure_is_residential": True, "ippure_is_broadcast": False,
                "ippure_status": "verified", "ippure_ip": "41.90.1.50", "ippure_checked_at": first["ippure_checked_at"],
                "ippure_source_id": manager.vpn_utils.ippure_source_id(manager.IPPURE_URL),
            })
            self.assertEqual(second, first)

    def test_reachability_check_and_anti_downgrade_stability_ranking(self):
        with patch.object(manager.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="204")):
            ok, ms = manager.measure_reachability(["--noproxy", "*"])
        self.assertTrue(ok)
        self.assertGreaterEqual(ms, 1)

        with patch.object(manager.subprocess, "run", return_value=subprocess.CompletedProcess([], 28, stdout="000")):
            ok_fail, ms_fail = manager.measure_reachability(["--noproxy", "*"])
        self.assertFalse(ok_fail)
        self.assertEqual(ms_fail, 0)

        now = manager.time.time()
        base = {
            "probe_status": "available", "ip_type": "residential", "quality": "normal",
            "is_hosting": False, "purity_status": "high", "exit_verified_at": now,
            "source": "monosans", "upstream_source": "Monosans", "transport": "proxy",
        }
        incumbent = {
            **base, "id": "incumbent", "ip": "41.90.1.1", "exit_ip": "41.90.1.1",
            "purity_score": 96, "ippure_is_broadcast": False,
            "reachability_ok": True, "reachability_ms": 180, "latency_ms": 180, "probe_successes": 4,
        }
        newcomer = {
            **base, "id": "newcomer", "ip": "41.90.1.2", "exit_ip": "41.90.1.2",
            "purity_score": 96, "ippure_is_broadcast": False,
            "reachability_ok": True, "reachability_ms": 90, "latency_ms": 90, "probe_successes": 1,
        }
        broadcast = {
            **base, "id": "broadcast", "ip": "41.90.1.3", "exit_ip": "41.90.1.3",
            "purity_score": 82, "ippure_is_broadcast": True,
            "reachability_ok": True, "reachability_ms": 70, "latency_ms": 70, "probe_successes": 5,
        }
        unreachable = {
            **base, "id": "unreachable", "ip": "41.90.1.4", "exit_ip": "41.90.1.4",
            "purity_score": 78, "ippure_is_broadcast": False,
            "reachability_ok": False, "latency_ms": 60, "probe_successes": 2,
        }
        ranked = manager.sort_all_nodes([unreachable, broadcast, newcomer, incumbent])
        self.assertEqual([n["id"] for n in ranked], ["incumbent", "newcomer", "broadcast", "unreachable"])

    def test_proxy_server_sliding_window_degradation_triggers_immediate_wakeup(self):
        ps = manager.proxy_server
        ps.reset_dial_stats()
        manager.proxy_check_wakeup.clear()
        events = []

        def fake_cb(reason, stats):
            events.append((reason, stats))
            manager.on_proxy_degraded(reason, stats)

        ps.set_degrade_callback(fake_cb)
        try:
            with patch.object(manager, "active_openvpn_node_id", "node-1"), \
                 patch.object(manager, "is_connecting", False), \
                 patch.object(manager, "log_to_json"):
                base_ts = 10000.0
                # 1. Consecutive failure threshold triggers immediate wakeup
                for i in range(ps.PROXY_DEGRADE_FAIL_THRESHOLD):
                    st = ps.record_dial_result(False, 500, now=base_ts + i)
                self.assertTrue(st["degraded"])
                self.assertTrue(st["degrade_reason"].startswith("consecutive_failures:"))
                self.assertTrue(manager.proxy_check_wakeup.is_set())
                self.assertEqual(len(events), 1)

                # 2. Sliding-window low success rate (2/10 = 20% <= 25%) without hitting consecutive cap
                ps.reset_dial_stats()
                manager.proxy_check_wakeup.clear()
                events.clear()
                pattern = [False, False, False, False, True, False, False, False, True, False]
                for i, ok in enumerate(pattern):
                    st2 = ps.record_dial_result(ok, 200, now=base_ts + 100 + i)
                self.assertTrue(st2["degraded"])
                self.assertEqual(st2["degrade_reason"], "low_success_rate:2/10")
                self.assertTrue(manager.proxy_check_wakeup.is_set())
                self.assertEqual(len(events), 1)
        finally:
            ps.set_degrade_callback(None)
            ps.reset_dial_stats()
            manager.proxy_check_wakeup.clear()
        self.assertEqual(ps.get_dial_stats()["total"], 0)
        self.assertFalse(ps.get_dial_stats()["degraded"])


if __name__ == "__main__":
    unittest.main()
