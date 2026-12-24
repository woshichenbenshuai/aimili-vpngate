import argparse
import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import socks5_link as remote


class RemoteGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls = []
        self.gateway_closed = asyncio.Event()
        self.sessions = set()
        self.auth = b"\x01\x04user\x06secret"
        self.config = {"username": "user", "password": "secret"}
        self.gateway = await asyncio.start_server(self.handle_gateway, remote.LOOPBACK, 0)
        self.gateway_port = self.gateway.sockets[0].getsockname()[1]
        self.server = await asyncio.start_server(self.handle_client, remote.LOOPBACK, 0)
        self.config["port"] = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for server in (self.server, self.gateway):
            server.close()
            await server.wait_closed()
        if self.sessions:
            await asyncio.wait_for(asyncio.gather(*self.sessions), 3)

    async def handle_client(self, reader, writer):
        self.sessions.add(asyncio.current_task())
        await remote.forward(reader, writer, self.gateway_port, remote.verifier(b"user", b"secret"))

    async def handle_gateway(self, reader, writer):
        self.sessions.add(asyncio.current_task())
        self.calls.append(await reader.readexactly(3))
        writer.write(b"\x05\x00")
        data = await reader.read(1024)
        if data:
            self.calls.append(data)
            writer.write(b"\x05\x00\x00\x01" + bytes(6) + b"reply")
            await writer.drain()
        writer.close()
        self.gateway_closed.set()

    async def connect(self, greeting=b"\x05\x02\x00\x02"):
        reader, writer = await asyncio.open_connection(remote.LOOPBACK, self.config["port"])
        writer.write(greeting)
        self.addCleanup(writer.close)
        return reader, writer

    async def test_authenticated_request_is_relayed_to_loopback_only(self):
        reader, writer = await self.connect()
        self.assertEqual(await reader.readexactly(2), b"\x05\x02")
        request = b"\x05\x01\x00\x03\x0bexample.org\x01\xbb"
        writer.write(self.auth + request)
        self.assertEqual(await reader.readexactly(2), b"\x01\x00")
        self.assertEqual(await asyncio.wait_for(reader.read(), 3), b"\x05\x00\x00\x01" + bytes(6) + b"reply")
        self.assertEqual(self.calls, [b"\x05\x01\x00", request])

    async def test_no_anonymous_http_or_wrong_credentials_reach_gateway(self):
        reader, _ = await self.connect(b"\x05\x01\x00")
        self.assertEqual(await reader.read(), b"\x05\xff")
        reader, _ = await self.connect(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(await reader.read(), b"")
        for auth in (self.auth[:-1] + b"x", self.auth.replace(b"user", b"xxxx"),
                     b"\x02" + self.auth[1:], b"\x01\x00\x00"):
            reader, writer = await self.connect()
            self.assertEqual(await reader.readexactly(2), b"\x05\x02")
            writer.write(auth)
            self.assertEqual(await reader.read(), b"\x01\x01")
        self.assertEqual(self.calls, [])

    async def test_gateway_down_closes_authenticated_connection(self):
        self.gateway.close()
        await self.gateway.wait_closed()
        reader, writer = await self.connect()
        self.assertEqual(await reader.readexactly(2), b"\x05\x02")
        writer.write(self.auth)
        self.assertEqual(await asyncio.wait_for(reader.read(), 3), b"\x01\x00")

    async def test_cli_checks_gateway_and_entry_over_tcp(self):
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, remote.check_gateway, self.gateway_port)
        await asyncio.wait_for(self.gateway_closed.wait(), 2)
        self.gateway_closed.clear()
        await loop.run_in_executor(None, remote.check_entry, self.config)
        await asyncio.wait_for(self.gateway_closed.wait(), 2)
        self.assertEqual(self.calls, [b"\x05\x01\x00"] * 2)


class LinkManagementTests(unittest.TestCase):
    def test_shared_443_keeps_backend_private_across_rotation_and_reenable(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             patch.multiple(remote, CONFIG=Path(tmp)/"config", UNIT=Path(tmp)/"unit", PROGRAM=Path(tmp)/"program"), \
             patch.object(remote, "check_gateway"), patch.object(remote, "check_entry"), \
             patch.object(remote, "check_exit", return_value="1.1.1.1"), \
             patch.object(remote.socket, "socket") as probe, patch.object(remote, "systemctl"):
            args = argparse.Namespace(action="enable", port=None, gateway_port=None,
                                      host="vpn.example.org", shared_443=True)
            remote.manage(args)
            probe.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 18446))
            args.shared_443 = False
            for args.action in ("rotate", "enable", "show"):
                remote.manage(args)
                config = json.loads(remote.CONFIG.read_text())
                self.assertTrue(remote.link(config, remote.LOOPBACK).endswith("@127.0.0.1:18446"))
                unit = remote.UNIT.read_text()
                self.assertIn("serve 18446 8317", unit)
                self.assertIn(" 127.0.0.1\n", unit)
                self.assertNotIn("0.0.0.0", unit)
            self.assertEqual(output.getvalue().count("@vpn.example.org:443\n"), 4)
            args.action, args.port = "enable", 8318
            with self.assertRaises(ValueError):
                remote.manage(args)

    def test_default_link_uses_server_address_and_separate_port(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             patch.multiple(remote, CONFIG=Path(tmp)/"config", UNIT=Path(tmp)/"unit", PROGRAM=Path(tmp)/"program"), \
             patch("vpngate_manager.get_host_public_ip", return_value="8.8.8.8"), \
             patch.object(remote, "check_gateway") as gateway, patch.object(remote, "check_entry"), \
             patch.object(remote, "check_exit", return_value="1.1.1.1"), \
             patch.object(remote.socket, "socket"), patch.object(remote, "systemctl"):
            args = argparse.Namespace(action="enable", port=None, gateway_port=None, host=None)
            remote.manage(args)
            gateway.assert_called_once_with(8317)
            self.assertTrue(output.getvalue().strip().endswith("@8.8.8.8:8318"))
            for port in (0, 8317, 65536):
                args.port = port
                with self.assertRaises(ValueError):
                    remote.manage(args)

    def test_enable_show_rotate_disable_without_disclosing_credentials_to_systemd(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as probe:
            root = Path(tmp)
            probe.bind((remote.LOOPBACK, 0))
            port = probe.getsockname()[1]
            probe.close()
            args = argparse.Namespace(action="enable", port=port, host="vpn.example.org", gateway_port=8317)
            with patch.multiple(remote, CONFIG=root/"config", UNIT=root/"service", PROGRAM=root/"script"), \
                 patch.object(remote, "check_gateway") as local, patch.object(remote, "check_entry"), \
                 patch.object(remote, "check_exit", return_value="1.1.1.1"), \
                 patch.object(remote, "systemctl") as ctl, contextlib.redirect_stderr(io.StringIO()) as logs:
                def run(action):
                    args.action = action
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        remote.manage(args)
                    return out.getvalue().strip()

                url = run("enable")
                local.assert_called_once_with(8317)
                config = json.loads(remote.CONFIG.read_text())
                self.assertEqual(url, remote.link(config))
                self.assertTrue(url.endswith(f"@vpn.example.org:{port}"))
                self.assertTrue(url.startswith("socks5://aimili_"))
                self.assertGreaterEqual(len(config["password"]), 32)
                if os.name == "posix":
                    self.assertEqual(remote.CONFIG.stat().st_mode & 0o777, 0o600)
                unit = remote.UNIT.read_text()
                self.assertIn("DynamicUser=yes", unit)
                self.assertNotIn(config["password"], unit)
                self.assertEqual(run("enable"), url)
                self.assertEqual(run("show"), url)
                self.assertNotEqual(run("rotate"), url)
                self.assertNotEqual(remote.UNIT.read_text(), unit)
                self.assertNotIn(config["password"], logs.getvalue() + str(ctl.call_args_list))
                run("disable")
                ctl.assert_any_call("disable", "--now", remote.SERVICE)
                self.assertFalse(remote.CONFIG.exists())
                self.assertFalse(remote.UNIT.exists())
                self.assertFalse(remote.PROGRAM.exists())

    def test_reject_malformed_servers_and_local_addresses(self):
        for host in ("127.0.0.1", "0.0.0.0", "10.1.2.3", "999.10.1.2", "a@example.org",
                     "https://host.example", "host.example:9000", "host.example\nx"):
            with self.assertRaises(ValueError, msg=host):
                remote.public_host(host)

    def test_test_url_is_not_in_process_arguments_and_uses_remote_dns(self):
        cfg = dict(username="test", password="secret", host="vpn.example.org", port=8318)
        with patch.object(remote.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "1.1.1.1"
            self.assertEqual(remote.check_exit(cfg), "1.1.1.1")
            self.assertNotIn("secret", str(run.call_args.args))
            self.assertIn("socks5h://test:secret@127.0.0.1:8318", run.call_args.kwargs["input"])


if __name__ == "__main__":
    unittest.main()
