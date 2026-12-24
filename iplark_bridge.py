"""One browser job, one short-lived HTTPS proxy pinned to a measured exit."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import threading
import time
import uuid

import iplark
import proxy_server

IPC = Path("/run/iplark")
CONTROL = IPC / "worker" / "browser.sock"
# The public check page loads its connection check from these exact hosts.
# All connections, including these dependencies, use the measured exit.
CHECK_HOSTS = frozenset(("cap.gatix.link", "cap.gatix.si"))


def dial(host: str, route: dict) -> socket.socket:
    if route.get("scheme") == "socks5":
        return proxy_server._connect_via_socks5(route, host, 443, 8)
    if route.get("scheme") == "http":
        return proxy_server._connect_via_http_connect(route, host, 443, 8)
    dev = route.get("dev") or ""
    if not re.fullmatch(r"tun[0-9]+", dev):
        raise OSError("No bound exit")
    address = proxy_server.resolve_dns_over_tun0(host, device=dev)
    if not address or not ipaddress.IPv4Address(address).is_global:
        raise OSError("No public IPv4 address from the tunnel")
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        conn.settimeout(8)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode("ascii"))
        conn.connect((address, 443))
        return conn
    except OSError:
        conn.close()
        raise


class Connect(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            request = self.rfile.readline(1024)
            match = re.fullmatch(rb"CONNECT ([a-z0-9-]+(?:\.[a-z0-9-]+)*):443 HTTP/1\.[01]\r\n", request)
            host = match[1].decode("ascii") if match else ""
            if host != "iplark.com" and not host.endswith(".iplark.com") and host not in CHECK_HOSTS:
                self.connection.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            for _ in range(48):
                if self.rfile.readline(2048) == b"\r\n":
                    break
            else:
                return
            with dial(host, self.server.route) as peer:
                self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                proxy_server.relay(self.connection, peer)
        except OSError:
            return


def query(expected_ip: str, route: dict, timeout: int) -> dict:
    if not CONTROL.is_socket() or not hasattr(socket, "AF_UNIX"):
        return {"iplark_status": "unavailable"}
    name = uuid.uuid4().hex + ".sock"
    path = IPC / name
    try:
        with socketserver.ThreadingUnixStreamServer(str(path), Connect) as proxy:
            proxy.route = route.copy()
            proxy.daemon_threads = True
            os.chown(path, -1, 10001)
            path.chmod(0o660)
            thread = threading.Thread(target=proxy.serve_forever, args=(0.1,), daemon=True)
            thread.start()
            try:
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(timeout + 5)
                    sock.connect(str(CONTROL))
                    job = {"ip": expected_ip, "relay": name, "timeout": timeout}
                    sock.sendall(json.dumps(job).encode() + b"\n")
                    with sock.makefile("rb") as stream:
                        data = json.loads(stream.readline(512))
            finally:
                proxy.shutdown()
                thread.join()
        if not isinstance(data, dict):
            return {"iplark_status": "invalid"}
        if data.get("iplark_status") == "verified":
            if data.get("iplark_ip") != expected_ip:
                return {"iplark_status": "mismatch"}
            return iplark.result(expected_ip, data.get("iplark_score"), time.time())
        return {"iplark_status": iplark.status(data, expected_ip, time.time())}
    except TimeoutError:
        return {"iplark_status": "timeout"}
    except (OSError, ValueError):
        return {"iplark_status": "unavailable"}
    finally:
        path.unlink(missing_ok=True)
