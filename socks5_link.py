#!/usr/bin/env python3
"""Opt-in, password-protected SOCKS5 access to the host's AimiliVPN gateway."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

SERVICE = "aimilivpn-socks5.service"
UNIT = Path("/etc/systemd/system") / SERVICE
PROGRAM = Path("/usr/local/lib/aimilivpn-socks5.py")
CONFIG = Path("/etc/aimilivpn-socks5.json")
LOOPBACK = "127.0.0.1"
MAX_CLIENTS = 128
SHARED_BACKEND_PORT = 18446


def verifier(user: bytes, password: bytes) -> str:
    # Both fields are machine-generated, with 192 random bits in the password.
    # Only the verifier is given to the unprivileged service.
    return hashlib.sha256(bytes([len(user)]) + user + password).hexdigest()


async def authenticate(reader, writer, expected: str) -> bool:
    if await reader.readexactly(1) != b"\x05":
        return False
    count = (await reader.readexactly(1))[0]
    methods = await reader.readexactly(count)
    if 2 not in methods:
        writer.write(b"\x05\xff")
        await writer.drain()
        return False
    writer.write(b"\x05\x02")
    await writer.drain()
    version, size = await reader.readexactly(2)
    user = await reader.readexactly(size)
    size = (await reader.readexactly(1))[0]
    password = await reader.readexactly(size)
    valid = version == 1 and secrets.compare_digest(verifier(user, password), expected)
    writer.write(b"\x01\x00" if valid else b"\x01\x01")
    await writer.drain()
    return valid


async def pipe(reader, writer) -> None:
    while True:
        block = await reader.read(65536)
        if not block:
            return
        writer.write(block)
        await writer.drain()


async def forward(reader, writer, gateway_port: int, expected: str) -> None:
    gateway = None
    tasks = []
    try:
        if not await asyncio.wait_for(authenticate(reader, writer, expected), 10):
            return
        # Complete a separate SOCKS greeting on loopback. Only the existing
        # gateway parses CONNECT and selects an exit. Never dial targets here.
        upstream, gateway = await asyncio.wait_for(
            asyncio.open_connection(LOOPBACK, gateway_port), 5
        )
        gateway.write(b"\x05\x01\x00")
        if await asyncio.wait_for(upstream.readexactly(2), 5) != b"\x05\x00":
            return
        tasks = [asyncio.create_task(pipe(reader, gateway)),
                 asyncio.create_task(pipe(upstream, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        if gateway:
            gateway.close()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def serve(port: int, gateway_port: int, expected: str, bind: str = "0.0.0.0") -> None:
    active = 0

    async def accept(reader, writer):
        nonlocal active
        if active >= MAX_CLIENTS:
            writer.close()
            return
        active += 1
        try:
            await forward(reader, writer, gateway_port, expected)
        finally:
            active -= 1

    async with await asyncio.start_server(accept, bind, port) as server:
        await server.serve_forever()


def link(config: dict, host: str = "") -> str:
    user = quote(config["username"], safe="")
    password = quote(config["password"], safe="")
    port = 443 if config.get("shared_443") and not host else config['port']
    return f"socks5://{user}:{password}@{host or config['host']}:{port}"


def listen_host(config: dict) -> str:
    return LOOPBACK if config.get("shared_443") else "0.0.0.0"


def public_host(value: str) -> str:
    if not value:
        from vpngate_manager import get_host_public_ip
        value = get_host_public_ip()
    if not value:
        raise ValueError("无法检测服务器公网 IPv4，请用 --host 指定服务器地址")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        name = value.encode("idna").decode("ascii")
        if (not 1 <= len(name) <= 253 or "." not in name or re.fullmatch(r"[\d.]+", name)
                or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                           for label in name.split("."))):
            raise ValueError("请填写服务器的公网 IPv4 或域名") from None
        return name
    if not ip.is_global or ip.is_multicast:
        raise ValueError("请使用服务器公网 IPv4")
    return str(ip)


def service_unit(config: dict) -> str:
    expected = verifier(config["username"].encode(), config["password"].encode())
    return f"""[Unit]
Description=AimiliVPN authenticated SOCKS5 entry
After=network.target

[Service]
ExecStart=/usr/bin/python3 -I {PROGRAM} serve {int(config['port'])} {int(config['gateway_port'])} {expected} {listen_host(config)}
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_UNIX
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def write_atomic(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(temp.name)
    try:
        with temp:
            temp.write(data)
        tmp.chmod(mode)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def check_gateway(port: int) -> None:
    try:
        with socket.create_connection((LOOPBACK, port), timeout=3) as sock, sock.makefile("rb") as response:
            sock.sendall(b"\x05\x01\x00")
            if response.read(2) != b"\x05\x00":
                raise RuntimeError(f"本机 {port} 端口不是免认证 SOCKS5 网关")
    except OSError as exc:
        raise RuntimeError(f"请确认 AimiliVPN 正在监听 {LOOPBACK}:{port}，或用 --gateway-port 指定端口") from exc


def check_entry(config: dict) -> None:
    for _ in range(30):
        try:
            sock = socket.create_connection((LOOPBACK, config["port"]), timeout=2)
            break
        except ConnectionRefusedError:
            time.sleep(0.1)
    else:
        raise RuntimeError(f"远程入口启动失败，请检查 systemctl status {SERVICE}")
    user, password = config["username"].encode(), config["password"].encode()
    with sock, sock.makefile("rb") as response:
        sock.sendall(b"\x05\x02\x00\x02")
        if response.read(2) != b"\x05\x02":
            raise RuntimeError("远程入口未要求密码认证")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        if response.read(2) != b"\x01\x00":
            raise RuntimeError("远程入口认证失败")


def check_exit(config: dict) -> str:
    # Pass the local test URL over stdin, keeping credentials out of ps and logs.
    proxy = link(config, LOOPBACK).replace("socks5://", "socks5h://", 1)
    result = subprocess.run(
        ["curl", "-q", "-4", "-fsS", "--max-time", "12", "--max-filesize", "128",
         "--noproxy", "", "--config", "-", "https://api.ipify.org"],
        input=f'proxy = "{proxy}"\n', text=True, capture_output=True, timeout=15,
    )
    if result.returncode == 0:
        ip = ipaddress.IPv4Address(result.stdout.strip())
        if ip.is_global and not ip.is_multicast:
            return str(ip)
    return ""


def systemctl(*args: str) -> None:
    subprocess.run(["systemctl", *args], check=True)


def manage(args) -> None:
    if args.action == "disable":
        if UNIT.exists():
            systemctl("disable", "--now", SERVICE)
            UNIT.unlink()
            systemctl("daemon-reload")
        CONFIG.unlink(missing_ok=True)
        PROGRAM.unlink(missing_ok=True)
        print("已关闭远程 SOCKS5 并撤销链接，本机代理保持原状。")
        return

    config = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    if args.action != "enable" and not config:
        raise RuntimeError("请先运行 python3 socks5_link.py enable")
    if args.action == "enable":
        if getattr(args, "shared_443", False) or config.get("shared_443"):
            if args.port is not None:
                raise ValueError("共享 443 模式使用固定回环端口，请省略 --port")
            config["shared_443"] = True
            port = SHARED_BACKEND_PORT
        else:
            port = args.port if args.port is not None else config.get("port", 8318)
        gateway = args.gateway_port if args.gateway_port is not None else config.get("gateway_port", 8317)
        if not 1024 <= port <= 65535 or not 1 <= gateway <= 65535 or port == gateway:
            raise ValueError("远程端口须在 1024 到 65535 之间，且不能与本机网关端口相同")
        check_gateway(gateway)
        if port != config.get("port"):
            with socket.socket() as probe:
                probe.bind((listen_host(config), port))
        config.update(host=public_host(args.host or config.get("host", "")),
                      port=port, gateway_port=gateway)
    if args.action != "show":
        if args.action == "rotate" or not config.get("password"):
            config.update(username="aimili_" + secrets.token_hex(4),
                          password=secrets.token_urlsafe(24))
        write_atomic(PROGRAM, Path(__file__).read_bytes(), 0o644)
        write_atomic(CONFIG, json.dumps(config).encode(), 0o600)
        write_atomic(UNIT, service_unit(config).encode(), 0o644)
        systemctl("daemon-reload")
        systemctl("enable", SERVICE)
        systemctl("restart", SERVICE)
    systemctl("is-active", "--quiet", SERVICE)
    check_entry(config)
    print(link(config), flush=True)
    if config.get("shared_443"):
        print("本机认证通过。公网入口依赖 443 分流，无需开放后端端口。SOCKS5 本身不加密。", file=sys.stderr)
    else:
        print(f"本机认证通过。请仅向自己的设备 IP 放行 TCP {config['port']}。SOCKS5 本身不加密。", file=sys.stderr)
    try:
        exit_ip = check_exit(config)
    except (ValueError, OSError, subprocess.TimeoutExpired):
        exit_ip = ""
    if exit_ip and exit_ip == config["host"]:
        print("警告，出口与服务器地址相同，请核对上游节点后再使用。", file=sys.stderr)
    elif not exit_ip:
        print("出口检测未通过，请检查 AimiliVPN 当前节点。", file=sys.stderr)
    else:
        print(f"实测代理出口 {exit_ip}", file=sys.stderr)


def main() -> None:
    if len(sys.argv) in (5, 6) and sys.argv[1] == "serve":
        bind = sys.argv[5] if len(sys.argv) == 6 else "0.0.0.0"
        asyncio.run(serve(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], bind))
        return
    parser = argparse.ArgumentParser(description="管理 AimiliVPN 远程 SOCKS5 链接")
    commands = parser.add_subparsers(dest="action", required=True)
    enable = commands.add_parser("enable", help="开启并生成链接")
    enable.add_argument("--host", help="服务器公网 IPv4 或域名，默认自动检测")
    enable.add_argument("--port", type=int, help="远程端口，默认 8318")
    enable.add_argument("--shared-443", action="store_true",
                        help="由外部 TCP 分流器接入 443，本服务仅监听 127.0.0.1:18446")
    enable.add_argument("--gateway-port", type=int, help="本机代理端口，默认 8317")
    commands.add_parser("show", help="查看链接并检测出口")
    commands.add_parser("rotate", help="更换账号密码并撤销旧链接")
    commands.add_parser("disable", help="关闭远程入口并撤销链接")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        parser.error("请在使用 systemd 的 Linux 宿主机上以 root 身份运行")
    try:
        manage(args)
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"操作失败，{exc}\n")


if __name__ == "__main__":
    main()
