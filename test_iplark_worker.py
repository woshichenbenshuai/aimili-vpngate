"""Check the IPLark relay deadline with an in-memory clock and no live sockets."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import iplark_browser
import iplark_worker as worker


class RelayDeadlineTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.bridge = SimpleNamespace(path="offline.sock", deadline=self.now + 30)
        self.client, self.peer = Mock(), Mock()
        patches = patch.multiple(worker, time=Mock(monotonic=lambda: self.now),
                                 socket=Mock(), select=Mock())
        patches.start()
        self.addCleanup(patches.stop)
        conn = worker.socket.socket.return_value
        conn.__enter__ = Mock(return_value=self.peer)
        conn.__exit__ = Mock(return_value=False)
        self.close = conn.__exit__

    def run_relay(self):
        worker.Relay(self.client, ("127.0.0.1", 1234), self.bridge)
        self.close.assert_called_once()

    def test_idle_18_seconds_then_traffic_in_both_directions(self):
        waits = []
        events = iter(((18, self.peer), (3, self.client), (9, None)))

        def select(readers, writers, errors, timeout):
            waits.append(timeout)
            elapsed, ready = next(events)
            self.assertGreaterEqual(timeout, elapsed)
            self.now += elapsed
            return ([ready] if ready else []), [], []

        worker.select.select.side_effect = select
        self.peer.recv.return_value = b"response"
        self.client.recv.return_value = b"request"
        self.run_relay()
        self.assertEqual(waits, [30, 12, 9])
        self.client.sendall.assert_called_once_with(b"response")
        self.peer.sendall.assert_called_once_with(b"request")
        self.assertEqual(self.peer.settimeout.call_args_list, [call(30), call(12), call(9)])
        self.assertEqual(self.client.settimeout.call_args_list, [call(12), call(9)])

    def test_late_connection_does_not_restart_the_clock(self):
        self.now += 27.5
        worker.select.select.return_value = ([], [], [])
        self.run_relay()
        self.peer.settimeout.assert_called_once_with(2.5)
        worker.select.select.assert_called_once_with([self.peer, self.client], [], [], 2.5)

    def test_expired_connection_stops_before_dial(self):
        self.now = self.bridge.deadline
        self.run_relay()
        self.peer.connect.assert_not_called()
        worker.select.select.assert_not_called()

    def test_transfer_stops_when_read_exhausts_budget(self):
        def read(size):
            self.now = self.bridge.deadline
            return b"late"

        self.peer.recv.side_effect = read
        worker.select.select.return_value = ([self.peer], [], [])
        self.run_relay()
        self.client.sendall.assert_not_called()
        worker.select.select.assert_called_once()

    def test_job_sets_deadline_before_starting_loopback_relay(self):
        args = ["worker", "203.0.113.20", "offline.sock", "30"]
        with patch.object(worker.sys, "argv", args), patch.object(worker, "threading") as threads, \
             patch.object(worker.socketserver, "ThreadingTCPServer") as listen, \
             patch.object(iplark_browser, "run_check", return_value={"iplark_status": "timeout"}) as run, \
             patch("builtins.print"):
            server = listen.return_value.__enter__.return_value
            server.server_address = ("127.0.0.1", 8090)
            threads.Thread.return_value.start.side_effect = lambda: self.assertEqual(server.deadline, 130)
            worker.run_once()
            threads.Thread.return_value.start.assert_called_once()
            run.assert_called_once_with(args[1], "http://127.0.0.1:8090", 30)


if __name__ == "__main__":
    unittest.main()
