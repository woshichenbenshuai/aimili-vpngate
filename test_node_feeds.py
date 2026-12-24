import base64
from collections import Counter
import hashlib
import json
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
            self.assertEqual(rejected[name + "_fetch_error"], 3 if name == "VPNGate-Grank" else 1)

    def test_grank_validates_each_header_before_applying_scan_cap(self):
        now = int(time.time())
        data = ("*vpn_servers\r\n#IP,OpenVPN_ConfigData_Base64\r\n"
                "41.90.1.70,abc\r\n41.90.1.71,def\r\n*\r\n")
        def download(platform, stamp=now, count=2):
            return (f"# snapshot epoch={stamp} source=github-{platform} rows={count}\n" + data).encode()

        for page, platform in enumerate(("linux", "windows", "macos"), 1):
            with patch.object(m, "fetch_bytes_url", return_value=download(platform)) as fetch, \
                 patch.object(m, "MAX_SCAN_ROWS", 1):
                rows = m._fetch_extra_rows("VPNGate-Grank", "", page)
                self.assertIn(f"/snap-{platform}/servers.csv", fetch.call_args.args[0])
                self.assertEqual([r["IP"] for r in rows], ["41.90.1.70"])
        for raw in (download("windows"), download("linux", now - 86401), download("linux", now + 900),
                    download("linux", count=3), data.encode()):
            with patch.object(m, "fetch_bytes_url", return_value=raw), self.assertRaises(ValueError):
                m._fetch_extra_rows("VPNGate-Grank", "", 1)

    def test_grank_pages_share_one_source_and_reject_unsafe_profiles(self):
        profile = "client\nproto tcp\nremote 41.90.1.70 443\n"
        def fetch(url, **kwargs):
            if "snap-windows" in url:
                raise TimeoutError()
            platform = "linux" if "snap-linux" in url else "macos"
            rows = [base64.b64encode(text.encode()).decode() for text in (profile, profile + "up script\n")]
            return (f"# snapshot epoch={int(time.time())} source=github-{platform} rows=2\n"
                    "*vpn_servers\n#IP,CountryShort,OpenVPN_ConfigData_Base64\n"
                    + "".join(f"41.90.1.70,KE,{row}\n" for row in rows)).encode()

        name = "VPNGate-Grank"
        signature = hashlib.sha256(b"client\nproto tcp\nremote").hexdigest()
        with patch.object(feeds, "SNAPSHOTS", {name: feeds.SNAPSHOTS[name]}), \
             patch.object(feeds, "VPNGATE_TEMPLATES", {signature}), \
             patch.multiple(m, PROXY_POOL_ENABLED=False, VPNGATE_SNAPSHOTS_ENABLED=True,
                            fetch_bytes_url=Mock(side_effect=fetch)):
            nodes, rejected = m.fetch_extra_candidates({}, set(), "KE")
        self.assertEqual([m.node_source_name(n) for n in nodes], [name])
        self.assertFalse(m.node_ready(nodes[0]))
        self.assertEqual(rejected, {name+"_fetch_error": 1, name+"_unsafe_profile": 2, name+"_duplicate": 1})

    def test_geonode_targeted_query_and_local_filter(self):
        with patch.object(m, "fetch_json_url", return_value={
                "data": [geo(), geo("179.6.1.80", "PE", protocols=["https"])]}) as fetch:
            nodes, _ = m.fetch_extra_candidates({}, set(), "秘鲁")
        fetch.assert_called_once()
        self.assertIn("country=PE", fetch.call_args.args[0])
        self.assertEqual([(n["country"], n["proto"]) for n in nodes], [("秘鲁", "http")])
        self.assertFalse(m.node_ready(nodes[0]))
        self.assertEqual(nodes[0]["exit_ip"], "")

    def test_geonode_stops_at_short_page_and_never_exceeds_six(self):
        for last in (3, 6):
            def rows(source, cc, page):
                count = 1 if page == last and last < 6 else 2
                return [geo(f"41.90.1.{page * 2 + i}") for i in range(count)]
            with patch.object(feeds, "GEONODE_PAGE_SIZE", 2), \
                 patch.object(m, "_fetch_extra_rows", side_effect=rows) as fetch:
                nodes, rejected = m.fetch_extra_candidates({}, set())
            self.assertEqual(fetch.call_count, last)
            self.assertFalse(rejected)
            self.assertEqual(len(nodes), 5 if last == 3 else 12)

    def test_zdev_filters_each_timestamp_and_country_before_cap(self):
        now = int(time.time())
        line = 'host,41.90.1.70,10,20,30,Kenya,KE,0,0,0,0,log,op,"hi, all",abc'
        data = {"old": [now-172801, line], "bad": [now, "incomplete"], "future": [now+600, line],
                "other": [now, line.replace("Kenya,KE", "Peru,PE")], "ok": [now-600, line]}
        self.assertEqual(len(feeds.zdev_rows(data, now)), 2)
        with patch.object(m, "fetch_json_url", return_value=data) as fetch, patch.object(m, "MAX_SCAN_ROWS", 1):
            rows = m._fetch_extra_rows("VPNGate-Zdev", "KE", 1)
        self.assertEqual([r["Message"] for r in rows], ["hi, all"])
        self.assertEqual([r["CountryShort"] for r in rows], ["KE"])
        self.assertEqual(fetch.call_args.kwargs["max_bytes"], 16 * 1024 * 1024)
        with self.assertRaises(ValueError):
            feeds.zdev_rows({"old": data["old"]}, now)

    def test_thiha_requires_current_matching_metadata(self):
        raw = b"*vpn_servers\n#IP,CountryShort,OpenVPN_ConfigData_Base64\n41.90.1.70,KE,abc\n*\n"
        data = dict(last_updated_utc=self._utc(2), total_servers=1)
        with patch.object(m, "fetch_bytes_url", return_value=raw), \
             patch.object(m, "fetch_json_url", return_value=data) as meta:
            self.assertEqual(len(m._fetch_extra_rows("VPNGate-Thiha", "", 1)), 1)
            for bad in (dict(data, total_servers=2), dict(data, total_servers=True),
                        dict(data, last_updated_utc=self._utc(25))):
                meta.return_value = bad
                with self.assertRaises(ValueError):
                    m._fetch_extra_rows("VPNGate-Thiha", "", 1)

    @staticmethod
    def _ajx_snapshot(entries, stamp, **changes):
        payload = dict(schema_version=1, last_successful_refresh=stamp, stale=False,
                       last_refresh_error=None, servers=entries)
        payload.update(changes)
        raw = json.dumps(payload).encode()
        source = dict(url="https://www.vpngate.net/api/iphone/", retrieved_at=stamp)
        file_info = dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        return raw, dict(schema_version=1, source=source, server_count=len(entries),
                         file_hashes={"servers.json": file_info})

    def test_ajx_requires_fresh_matching_manifest_and_complete_snapshot(self):
        now = int(time.time())
        stamp = now * 1000
        raw, meta = self._ajx_snapshot([{}], stamp)
        info = meta["file_hashes"]["servers.json"]
        bad_meta = [
            None, {}, dict(meta, server_count=True), dict(meta, server_count=2), dict(meta, schema_version=True),
            dict(meta, source=dict(meta["source"], url="https://invalid.example/")),
            dict(meta, file_hashes={"servers.json": dict(info, size=len(raw)+1)}),
            dict(meta, file_hashes={"servers.json": dict(info, sha256="0"*64)}),
        ]
        for bad in bad_meta:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                feeds.ajx_rows(raw, bad, now)
        for pair in (self._ajx_snapshot([{}], stamp - 86401000),
                     self._ajx_snapshot([{}], stamp + 301000),
                     self._ajx_snapshot([{}], stamp, last_successful_refresh=stamp-1),
                     self._ajx_snapshot([{}], stamp, stale=True),
                     self._ajx_snapshot([{}], stamp, last_refresh_error="timeout"),
                     self._ajx_snapshot([{}], stamp, schema_version=True),
                     self._ajx_snapshot([{}], stamp, schema_version=2),
                     self._ajx_snapshot([], stamp)):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                feeds.ajx_rows(*pair, now)

    def test_ajx_filters_before_cap_and_checks_port_protocol_and_template(self):
        text = b"client\nproto tcp\nremote 41.90.1.70 443\n"
        entry = dict(ip="41.90.1.70", country_code="KE", hostname="test", protocol="tcp", port=443,
                     ping=18, sessions=5, openvpn_config_base64=base64.b64encode(text).decode(),
                     verification={"status": "verified"}, exit_ip="8.8.8.8")
        raw, meta = self._ajx_snapshot([dict(entry, country_code="PE"), entry, entry], int(time.time()*1000))
        name = "VPNGate-AJX"
        with patch.object(m, "fetch_json_url", return_value=meta) as metadata, \
             patch.object(m, "fetch_bytes_url", return_value=raw) as download, patch.object(m, "MAX_SCAN_ROWS", 1):
            rows = m._fetch_extra_rows(name, "KE", 1)
        metadata.assert_called_once_with(feeds.AJX_METADATA, timeout=8, max_bytes=32*1024)
        download.assert_called_once_with(feeds.SNAPSHOTS[name], timeout=12, max_bytes=4*1024*1024)
        self.assertEqual([r["CountryShort"] for r in rows], ["KE"])
        sig = hashlib.sha256(b"client\nproto tcp\nremote").hexdigest()
        with patch.object(feeds, "VPNGATE_TEMPLATES", {sig}):
            row = rows[0]
            node = m._snapshot_node(name, row)
            self.assertEqual((node["host_name"], node["ping"], node["sessions"]), ("test", 18, 5))
            self.assertFalse(m.node_ready(node))
            self.assertEqual(node["exit_ip"], "")
            for change in (dict(Protocol="udp"), dict(Port=443.0), dict(Port=80), dict(IP="41.90.1.71"),
                           dict(OpenVPN_ConfigData_Base64=base64.b64encode(text+b"up custom\n").decode())):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    m._snapshot_node(name, dict(row, **change))

    def test_new_mirrors_isolate_bad_digest_and_share_deduplication(self):
        names = ("VPNGate-AJX", "VPNGate-Ezedin63", "VPNGate-Aura")
        mirrors = {name: feeds.SNAPSHOTS[name] for name in names}
        sig = hashlib.sha256(b"client\nproto tcp\nremote").hexdigest()

        def csv_row(ip):
            config = f"client\nproto tcp\nremote {ip} 443\n".encode()
            return f"{ip},KE,{base64.b64encode(config).decode()}\n"

        def download(url, **kwargs):
            if url == mirrors["VPNGate-AJX"]:
                return b"{}"
            header = "*vpn_servers\n#IP,CountryShort,OpenVPN_ConfigData_Base64\n"
            ips = (70, 71) if url == mirrors["VPNGate-Ezedin63"] else (71, 72)
            return (header + "".join(csv_row(f"41.90.1.{i}") for i in ips) + "*\n").encode()

        seen = {"41.90.1.70|443|tcp"}
        _, meta = self._ajx_snapshot([{}], int(time.time()*1000))
        with patch.object(feeds, "SNAPSHOTS", mirrors), patch.object(feeds, "VPNGATE_TEMPLATES", {sig}), \
             patch.multiple(m, PROXY_POOL_ENABLED=False, VPNGATE_SNAPSHOTS_ENABLED=True,
                            fetch_bytes_url=Mock(side_effect=download), fetch_json_url=Mock(return_value=meta)):
            nodes, rejected = m.fetch_extra_candidates({}, seen)
        self.assertEqual([(n["upstream_source"], n["ip"]) for n in nodes],
                         [("VPNGate-Ezedin63", "41.90.1.71"), ("VPNGate-Aura", "41.90.1.72")])
        self.assertTrue(all(not m.node_ready(n) for n in nodes))
        self.assertEqual(rejected, {"VPNGate-AJX_fetch_error": 1, "VPNGate-Ezedin63_duplicate": 1,
                                    "VPNGate-Aura_duplicate": 1})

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

    @staticmethod
    def _utc(hours_ago=0):
        return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - hours_ago * 3600))

    def _directory(self, source, data, seen=None):
        with patch.object(m, "EXTRA_PROXY_SOURCES", (source.casefold(),)), \
             patch.object(m, "fetch_json_url", return_value=data) as fetch:
            nodes, _ = m.fetch_extra_candidates({}, set() if seen is None else seen)
        fetch.assert_called()
        for n in nodes:
            self.assertEqual(n["upstream_source"], source)
            self.assertFalse(n.get("exit_ip"))
            self.assertFalse(m.node_ready(n))
        self.assertEqual(m.pool_stats(nodes)["valid_nodes"], 0)
        return nodes

    def test_litport_requires_recent_https_and_limits_shared_exits(self):
        row = dict(ip="41.90.1.70", port=1080, country="ke", protocol="socks5",
                   https=True, last_checked=self._utc(2), uptime_24h=50, checks_7d=2,
                   exit_shared=2, exit_ip="8.8.8.8", asn_org="Local ISP", latency_ms=57)
        bad = [dict(https="true"), dict(https=False), dict(protocol="socks4"),
               dict(last_checked=self._utc(4)), dict(last_checked="invalid"),
               dict(uptime_24h=49), dict(checks_7d=1), dict(exit_shared=3),
               dict(asn_org="Amazon AWS")]
        rows = [row, row, dict(row, protocol="http", port=3128)]
        rows.extend(dict(row, port=port, **change) for port, change in enumerate(bad, 2000))
        nodes = self._directory("Litport", rows)
        self.assertCountEqual([(n["country"], n["proto"], n["ping"]) for n in nodes],
                              [("肯尼亚", "socks5", 57), ("肯尼亚", "http", 57)])

    def test_hproxy_fresh_directory_keeps_long_running_servers(self):
        recent = dict(ip="41.90.1.70", port=1080, protocols=["socks5"], country="KE",
                      alive=True, checks=5, uptime_24h=60, status_since=self._utc(20),
                      latency_ms=83)
        stable = dict(recent, ip="179.6.1.80", country="PE", protocols=["https"],
                      status_since=self._utc(24 * 30))
        self.assertFalse(self._directory("HProxy", [stable, dict(recent, status_since=self._utc(25))]))
        rows = [stable, recent, dict(recent, port=1081, alive=1), dict(recent, port=1082, alive=False),
                dict(recent, port=1083, checks=4), dict(recent, port=1084, uptime_24h=59),
                dict(recent, port=1085, protocols=["socks4", "http"])]
        nodes = self._directory("HProxy", rows)
        self.assertCountEqual([(n["country"], n["proto"]) for n in nodes],
                              [("肯尼亚", "socks5"), ("秘鲁", "http")])

    def test_proxmint_requires_current_snapshot_and_deduplicates_existing_hosts(self):
        row = dict(ip="41.90.1.70", port=1080, protocol="socks5", country="ke",
                   uptimePct=50, latencyMs=89)
        data = dict(updatedAt=self._utc(4), proxies=[row])
        self.assertFalse(self._directory("Proxmint", data))
        rows = [row, dict(row, port=1081), dict(row, port=1082, uptimePct=49),
                dict(row, port=1083, protocol="http"), dict(row, port=1084, protocol="https"),
                dict(row, port=1085, protocol="socks4")]
        seen = {"41.90.1.70|1080|socks5"}
        nodes = self._directory("Proxmint", dict(updatedAt=self._utc(2), proxies=rows), seen)
        self.assertEqual([(n["remote_port"], n["ping"]) for n in nodes], [(1081, 89)])
        self.assertIn("41.90.1.70|1081|socks5", seen)

    def test_proxy_monster_snapshot_freshness_count_and_download_bound(self):
        now = int(time.time())
        snapshot = dict(updated_at=now, count=1, proxies=[{}])
        fetch = Mock(return_value=snapshot)
        self.assertEqual(feeds.json_directory("ProxyMonster", fetch), [{}])
        fetch.assert_called_once_with(feeds.JSON_DIRECTORIES["ProxyMonster"][0],
                                      timeout=15, max_bytes=8*1024*1024)
        for change in (dict(updated_at=now-10801), dict(updated_at=now+600),
                       dict(updated_at=str(now)), dict(count=True), dict(count=2),
                       dict(count=0, proxies=[]), dict(proxies={})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                feeds.json_directory("ProxyMonster", Mock(return_value=dict(snapshot, **change)))

    def test_proxy_monster_requires_recent_checks_uptime_and_nontransparent_protocol(self):
        now = int(time.time())
        row = dict(ip="41.90.1.70", port=443, protocol="https", country="de", checks=2,
                   checked_at=now-3600, uptime=50.0, latency_ms=83, anonymity=None)
        rows = [row, dict(row, protocol="socks5", port=1080, anonymity="elite")]
        bad = [dict(protocol="http"), dict(protocol="socks4"), dict(checked_at=now-10801),
               dict(checked_at=now+600), dict(checked_at=str(now)), dict(uptime=49.99),
               dict(uptime=101), dict(uptime=float("nan")), dict(uptime="75"), dict(checks=1),
               dict(checks=2.5), dict(anonymity=" Transparent "), dict(latency_ms=True),
               dict(ip="127.0.0.1"), dict(username="user"), dict(auth=True), dict(country="ZZ")]
        rows.extend(dict(row, port=i, **change) for i, change in enumerate(bad, 2000))
        nodes = self._directory("ProxyMonster", dict(updated_at=now, count=len(rows), proxies=rows))
        self.assertCountEqual([(n["country"], n["proto"], n["ping"]) for n in nodes],
                              [("德国", "socks5", 83), ("德国", "http", 83)])

    def _feix_row(self):
        return dict(proxy="41.90.1.70:1080", ptype="socks5", country="de", org="Local ISP",
                    asn=8765, hosting=False, blocklisted=False, https=True, streak=2, latency=239,
                    checked_at=self._utc(2), checks={k: {"state": "passed"}
                                                    for k in ("basic", "confirm", "content", "https")})

    def test_feix_requires_numeric_endpoint_and_preserves_auth_rejections(self):
        row = self._feix_row()
        fetch = Mock(return_value=[row])
        self.assertEqual(feeds.json_directory("Feix", fetch), [dict(row, ip="41.90.1.70", port=1080)])
        fetch.assert_called_once_with(feeds.JSON_DIRECTORIES["Feix"][0], timeout=15, max_bytes=16*1024*1024)
        self.assertNotIn("ip", row)
        bad = ["https://41.90.1.70:443", "user:pass@41.90.1.70:443", "41.90.1.70:443/path",
               "example.com:443", "41.90.1.80:0", "41.90.1.80:65536", "41.90.1.80:12.1",
               "999.9.9.9:89", "127.0.0.1:443", "[::1]:443", "10.0.0.1:3128", 5, None]
        rows = [row, None, {}, dict(row, proxy="41.90.1.71:443", ptype="http"),
                dict(row, proxy="41.90.1.72:443", password="secret")]
        rows.extend(dict(row, proxy=endpoint, ip="41.90.1.73", port=1080) for endpoint in bad)
        nodes = self._directory("Feix", rows)
        self.assertCountEqual([(n["country_short"], n["proto"], n["remote_port"]) for n in nodes],
                              [("DE", "socks5", 1080), ("DE", "http", 443)])

    def test_feix_requires_all_checks_and_explicit_low_risk(self):
        row = self._feix_row()
        bad = [dict(checks=None), dict(checks=[]), dict(https=1), dict(https=False),
               dict(hosting=True), dict(hosting=None), dict(hosting=0), dict(blocklisted=True),
               dict(blocklisted=None), dict(streak=1), dict(streak=2.5), dict(latency=-1),
               dict(checked_at=self._utc(4)), dict(checked_at=self._utc()[:-1]),
               dict(ptype="socks4"), dict(org="Amazon AWS"), dict(country="ZZ")]
        bad.extend(dict(checks={**row["checks"], name: {"state": "failed"}}) for name in row["checks"])
        rows = [row] + [dict(row, proxy=f"41.90.1.70:{i}", **change) for i, change in enumerate(bad, 2000)]
        nodes = self._directory("Feix", rows)
        self.assertEqual([(n["owner"], n["asn"], n["ping"]) for n in nodes], [("Local ISP", "8765", 239)])

    def test_new_json_directories_isolate_bad_metadata_and_share_host_deduplication(self):
        now = int(time.time())
        monster_row = dict(ip="41.90.1.70", port=1080, country="DE", protocol="socks5",
                           checks=4, uptime=60, checked_at=now, latency_ms=98)
        snapshot = dict(updated_at=now, count=1, proxies=[monster_row])
        feix = self._feix_row()
        def fetch(url, **kwargs):
            if url == feeds.JSON_DIRECTORIES["ProxyMonster"][0]:
                return snapshot
            return [feix, dict(feix, proxy="41.90.1.71:1080", country="KE")]
        with patch.object(m, "EXTRA_PROXY_SOURCES", ("proxymonster", "feix")), \
             patch.object(m, "fetch_json_url", side_effect=fetch):
            nodes, rejected = m.fetch_extra_candidates({}, set(), "DE")
            self.assertEqual([n["upstream_source"] for n in nodes], ["ProxyMonster"])
            self.assertEqual(rejected, {"Feix_duplicate": 1})
            snapshot["count"] = 2
            nodes, rejected = m.fetch_extra_candidates({}, set(), "DE")
            self.assertEqual([n["upstream_source"] for n in nodes], ["Feix"])
            self.assertEqual(rejected, {"ProxyMonster_fetch_error": 1})

    def test_proxyhealth_requires_matching_probe_and_low_risk_network(self):
        row = dict(host="41.90.1.70", port=1080, protocol="socks5", country="KE",
                   checkType="socks5_probe", supportsHttps=True, networkType="residential",
                   threat="none", consecutiveSuccesses=2, lastChecked=self._utc(2),
                   latencyMs=64, asnOrg="Local ISP", exit_ip="8.8.8.8")
        bad = [dict(checkType="http_probe"), dict(supportsHttps=1), dict(supportsHttps=False),
               dict(threat="unknown"), dict(networkType="hosting"), dict(consecutiveSuccesses=1),
               dict(lastChecked=self._utc(4)), dict(asnOrg="Amazon AWS"), dict(host="127.0.0.1")]
        rows = [row, dict(row, port=443, protocol="https", checkType="https_connect_probe"),
                dict(row, port=3128, protocol="http", checkType="http_probe", networkType="wireless")]
        rows.extend(dict(row, port=port, **change) for port, change in enumerate(bad, 2000))
        nodes = self._directory("ProxyHealth", rows)
        self.assertCountEqual([(n["remote_port"], n["proto"]) for n in nodes],
                              [(1080, "socks5"), (443, "http"), (3128, "http")])
