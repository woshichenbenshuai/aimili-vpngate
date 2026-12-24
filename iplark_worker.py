"""Unprivileged, network-less browser service. The manager owns the exit route."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

IPC = Path("/run/iplark")
CONTROL = IPC / "worker" / "browser.sock"


class Relay(socketserver.BaseRequestHandler):
    """Bridge Chromium's private loopback proxy to the per-job Unix socket."""

    def remaining(self) -> float:
        seconds = self.server.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    def handle(self):
        try:
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(self.remaining())
                peer.connect(self.server.path)
                while True:
                    ready, _, _ = select.select([peer, self.request], [], [], self.remaining())
                    if not ready:
                        return
                    for conn in ready:
                        conn.settimeout(self.remaining())
                        data = conn.recv(65536)
                        if not data:
                            return
                        target = peer if conn is self.request else self.request
                        target.settimeout(self.remaining())
                        target.sendall(data)
        except OSError:
            return


def run_once():
    from iplark_browser import run_check

    ip, name, seconds_text = sys.argv[1:]
    seconds = int(seconds_text)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as bridge:
        bridge.daemon_threads = True
        bridge.path = str(IPC / name)
        # Late connections and ongoing transfers share the original job budget.
        bridge.deadline = time.monotonic() + seconds
        threading.Thread(target=bridge.serve_forever, daemon=True).start()
        proxy = f"http://127.0.0.1:{bridge.server_address[1]}"
        print(json.dumps(run_check(ip, proxy, seconds)))


def check(request):
    ip = ipaddress.IPv4Address(request["ip"])
    name = request["relay"]
    if not ip.is_global or ip.is_multicast or not re.fullmatch(r"[a-f0-9]{32}\.sock", name):
        raise ValueError("Invalid check")
    seconds = max(5, min(60, int(request["timeout"])))
    with subprocess.Popen([sys.executable, __file__, str(ip), name, str(seconds)],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=seconds + 3)
            if proc.returncode == 0:
                return json.loads(output)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            return {"iplark_status": "timeout"}
    return {"iplark_status": "unavailable"}


class Job(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            result = check(json.loads(self.rfile.readline(512)))
        except (OSError, TypeError, ValueError, KeyError):
            result = {"iplark_status": "unavailable"}
        try:
            self.wfile.write(json.dumps(result).encode() + b"\n")
        except OSError:
            pass


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run_once()
    else:
        CONTROL.unlink(missing_ok=True)
        with socketserver.UnixStreamServer(str(CONTROL), Job) as server:
            server.serve_forever()
