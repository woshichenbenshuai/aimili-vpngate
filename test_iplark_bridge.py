"""Exercise the IPLark bridge without a live socket, browser or child process."""

import io
import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import iplark_bridge as bridge
import iplark_worker as worker


IP = "1.1.1.1"
ROUTE = {"dev": "tun7"}
RELAY = "a" * 32 + ".sock"


class ExitRouteTests(unittest.TestCase):
    IPLARK_HOSTS = ("iplark.com", "www.iplark.com", "cdn-1.assets.iplark.com")
    EXACT_HOSTS = ("cap.gatix.link", "cap.gatix.si")

    @staticmethod
    def request(line):
        conn = Mock()
        bridge.Connect.handle(SimpleNamespace(
            connection=conn, server=SimpleNamespace(route=ROUTE),
            rfile=io.BytesIO(line + b" HTTP/1.1\r\n\r\n"),
        ))
        return conn.sendall.call_args.args[0]

    def test_connect_relays_allowed_https_hosts_through_the_selected_exit(self):
        for host in self.IPLARK_HOSTS + self.EXACT_HOSTS:
            with self.subTest(host=host), patch.object(bridge, "dial") as dial, \
                 patch.object(bridge.proxy_server, "relay") as relay:
                self.assertIn(b"200", self.request(f"CONNECT {host}:443".encode()))
                dial.assert_called_once_with(host, ROUTE)
                relay.assert_called_once()

    def test_connect_rejects_other_authorities_before_dialing(self):
        denied = ["GET /", "CONNECT 127.0.0.1:443", "CONNECT other.example:443", "CONNECT notiplark.com:443",
                  "CONNECT gatix.link:443", "CONNECT gatix.si:443", "CONNECT v.arkcap.net:443",
                  "CONNECT aa.gatix.si:443", "CONNECT aa.gatix.link:443", "CONNECT www.google-analytics.com:443"]
        for host in self.EXACT_HOSTS:
            denied.extend((f"CONNECT sub.{host}:443", f"CONNECT not{host}:443"))
        for host in self.IPLARK_HOSTS + self.EXACT_HOSTS:
            denied.extend((
                f"CONNECT {host}", f"CONNECT {host}:80", f"CONNECT {host}:8443",
                f"CONNECT {host}.example:443",
                f"CONNECT user:pass@{host}:443", f"CONNECT {host}@other.example:443",
            ))
        with patch.object(bridge, "dial") as dial, patch.object(bridge.proxy_server, "relay") as relay:
            for line in denied:
                with self.subTest(line=line):
                    self.assertIn(b"403", self.request(line.encode()))
            dial.assert_not_called()
            relay.assert_not_called()

    def test_missing_route_or_tunnel_dns_never_uses_host_resolver_or_socket(self):
        with patch.object(bridge.proxy_server, "resolve_dns_over_tun0") as resolve, \
             patch.object(bridge.socket, "getaddrinfo") as system_dns, \
             patch.object(bridge.socket, "create_connection") as direct, \
             patch.object(bridge.socket, "socket") as sock:
            for route in ({}, {"dev": "eth0"}, {"dev": "tun"}):
                with self.assertRaises(OSError):
                    bridge.dial("iplark.com", route)
            resolve.assert_not_called()
            for address in (None, "", "127.0.0.1", "10.0.0.1"):
                resolve.return_value = address
                with self.assertRaises(OSError):
                    bridge.dial("iplark.com", ROUTE)
                resolve.assert_called_with("iplark.com", device="tun7")
            system_dns.assert_not_called()
            direct.assert_not_called()
            sock.assert_not_called()

    def test_dns_binding_failure_closes_socket_before_any_packet(self):
        with patch.object(bridge.socket, "SO_BINDTODEVICE", 25, create=True), \
             patch.object(bridge.socket, "socket") as sock:
            dns = sock.return_value
            dns.setsockopt.side_effect = OSError("no device")
            with self.assertRaises(OSError):
                bridge.dial("iplark.com", ROUTE)
            sock.assert_called_once_with(bridge.socket.AF_INET, bridge.socket.SOCK_DGRAM)
            dns.setsockopt.assert_called_once_with(bridge.socket.SOL_SOCKET, 25, b"tun7")
            dns.sendto.assert_not_called()
            dns.close.assert_called_once()

    def test_tcp_binding_failure_never_connects_unbound(self):
        with patch.object(bridge.proxy_server, "resolve_dns_over_tun0", return_value=IP), \
             patch.object(bridge.socket, "SO_BINDTODEVICE", 25, create=True), \
             patch.object(bridge.socket, "socket") as sock:
            tcp = sock.return_value
            tcp.setsockopt.side_effect = OSError("no device")
            with self.assertRaises(OSError):
                bridge.dial("iplark.com", ROUTE)
            tcp.connect.assert_not_called()
            tcp.close.assert_called_once()

    def test_upstream_proxy_receives_hostname_without_tunnel_lookup(self):
        with patch.object(bridge, "proxy_server") as server:
            for scheme, connect in (("http", server._connect_via_http_connect),
                                    ("socks5", server._connect_via_socks5)):
                route = {"scheme": scheme}
                self.assertIs(bridge.dial("iplark.com", route), connect.return_value)
                connect.assert_called_once_with(route, "iplark.com", 443, 8)
            server.resolve_dns_over_tun0.assert_not_called()


class BrowserJobTests(unittest.TestCase):
    def test_missing_control_socket_never_starts_relay(self):
        with patch.object(bridge, "CONTROL") as control, patch.object(bridge, "socketserver") as server:
            control.is_socket.return_value = False
            self.assertEqual(bridge.query(IP, ROUTE, 30), {"iplark_status": "unavailable"})
            control.is_socket.return_value = True
            with patch.object(bridge, "socket", SimpleNamespace()):
                self.assertEqual(bridge.query(IP, ROUTE, 30), {"iplark_status": "unavailable"})
            server.ThreadingUnixStreamServer.assert_not_called()

    def query(self, response):
        # Replace module references, including Unix-only AF_UNIX, chown and server APIs.
        with patch.object(bridge, "CONTROL") as control, patch.object(bridge, "IPC") as ipc, \
             patch.object(bridge, "os"), patch.object(bridge, "socket") as sockets, \
             patch.object(bridge, "socketserver") as server, patch.object(bridge, "threading") as threads:
            control.is_socket.return_value = True
            client = sockets.socket.return_value.__enter__.return_value
            if isinstance(response, Exception):
                client.connect.side_effect = response
            else:
                client.makefile.return_value = io.BytesIO(json.dumps(response).encode() + b"\n")
            data = bridge.query(IP, ROUTE, 30)
            server.ThreadingUnixStreamServer.return_value.__enter__.return_value.shutdown.assert_called_once()
            threads.Thread.return_value.join.assert_called_once()
            ipc.__truediv__.return_value.unlink.assert_called_once_with(missing_ok=True)
            return data

    def test_accept_only_matching_valid_browser_results_and_release_relay(self):
        good = dict(iplark_status="verified", iplark_ip=IP, iplark_score=0)
        self.assertEqual(self.query(good)["iplark_score"], 0)
        for response, expected in ((dict(good, iplark_ip="8.8.8.8"), "mismatch"),
                                   (dict(good, iplark_score=True), "invalid"), ([], "invalid"),
                                   (dict(iplark_status="blocked"), "blocked"),
                                   (TimeoutError(), "timeout"), (OSError(), "unavailable")):
            self.assertEqual(self.query(response), {"iplark_status": expected})

    def test_worker_accepts_only_public_ips_and_generated_socket_names(self):
        request = dict(ip=IP, relay=RELAY, timeout=30)
        with patch.object(worker.subprocess, "Popen") as start:
            for change in (dict(ip="127.0.0.1"), dict(ip="224.0.0.1"), dict(ip="::1"),
                           dict(relay="../"+RELAY), dict(relay="invalid.sock"), dict(relay=RELAY+"/")):
                with self.assertRaises(ValueError):
                    worker.check({**request, **change})
            start.assert_not_called()

    def test_worker_limits_timeout_and_terminates_child_group_without_real_signals(self):
        with patch.object(worker.subprocess, "Popen") as start, patch.object(worker, "os") as os_mock, \
             patch.object(worker, "signal") as signals:
            proc = start.return_value.__enter__.return_value
            proc.communicate.side_effect = subprocess.TimeoutExpired("browser", 63)
            self.assertEqual(worker.check(dict(ip=IP, relay=RELAY, timeout=1000)), {"iplark_status": "timeout"})
            proc.communicate.assert_called_once_with(timeout=63)
            os_mock.killpg.assert_called_once_with(proc.pid, signals.SIGKILL)
