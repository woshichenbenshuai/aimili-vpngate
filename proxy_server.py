#!/usr/bin/env python3
from __future__ import annotations
import base64
from collections import deque
import os
import select
import socket
import threading
import urllib.parse
import time
from typing import Any, Callable

_upstream_lock = threading.RLock()
_active_upstream: dict[str, Any] | None = None

PROXY_DEGRADE_FAIL_THRESHOLD = int(os.environ.get("PROXY_DEGRADE_FAIL_THRESHOLD", "5"))
PROXY_DEGRADE_WINDOW_SECONDS = int(os.environ.get("PROXY_DEGRADE_WINDOW_SECONDS", "300"))
PROXY_DEGRADE_MIN_DIALS = int(os.environ.get("PROXY_DEGRADE_MIN_DIALS", "10"))
PROXY_DEGRADE_MAX_SUCCESS_RATE = float(os.environ.get("PROXY_DEGRADE_MAX_SUCCESS_RATE", "0.25"))
PROXY_DEGRADE_SLOW_MS = int(os.environ.get("PROXY_DEGRADE_SLOW_MS", "3500"))
PROXY_DEGRADE_COOLDOWN_SECONDS = 15.0

_stats_lock = threading.RLock()
_dial_events: deque[tuple[float, bool, int]] = deque(maxlen=256)
_consecutive_failures = 0
_last_degrade_notify_at = 0.0
_degrade_callback: Callable[[str, dict[str, Any]], None] | None = None


def set_degrade_callback(callback: Callable[[str, dict[str, Any]], None] | None) -> None:
    global _degrade_callback
    with _stats_lock:
        _degrade_callback = callback


def reset_dial_stats() -> None:
    global _consecutive_failures, _last_degrade_notify_at
    with _stats_lock:
        _dial_events.clear()
        _consecutive_failures = 0
        _last_degrade_notify_at = 0.0


def _compute_dial_stats_locked(now: float) -> dict[str, Any]:
    cutoff = now - max(10, PROXY_DEGRADE_WINDOW_SECONDS)
    while _dial_events and _dial_events[0][0] < cutoff:
        _dial_events.popleft()
    total = len(_dial_events)
    ok_count = sum(1 for _, ok, _ in _dial_events if ok)
    fail_count = total - ok_count
    slow_count = sum(1 for _, ok, ms in _dial_events if ok and ms >= PROXY_DEGRADE_SLOW_MS)
    latencies = [ms for _, ok, ms in _dial_events if ok and ms > 0]
    avg_ms = int(round(sum(latencies) / len(latencies))) if latencies else 0
    success_rate = round(ok_count / total, 4) if total > 0 else 1.0

    reason = ""
    if PROXY_DEGRADE_FAIL_THRESHOLD > 0 and _consecutive_failures >= PROXY_DEGRADE_FAIL_THRESHOLD:
        reason = f"consecutive_failures:{_consecutive_failures}"
    elif total >= max(1, PROXY_DEGRADE_MIN_DIALS):
        if (ok_count / total) <= PROXY_DEGRADE_MAX_SUCCESS_RATE:
            reason = f"low_success_rate:{ok_count}/{total}"
        elif ((fail_count + slow_count) / total) >= 0.85 and (ok_count / total) <= 0.5:
            reason = f"severe_slow_degrade:{fail_count + slow_count}/{total}"

    return {
        "window_seconds": PROXY_DEGRADE_WINDOW_SECONDS,
        "total": total,
        "ok": ok_count,
        "failed": fail_count,
        "slow": slow_count,
        "success_rate": success_rate,
        "consecutive_failures": _consecutive_failures,
        "avg_latency_ms": avg_ms,
        "degraded": bool(reason),
        "degrade_reason": reason,
    }


def get_dial_stats(now: float | None = None) -> dict[str, Any]:
    current = time.time() if now is None else now
    with _stats_lock:
        return _compute_dial_stats_locked(current)


def record_dial_result(ok: bool, latency_ms: int, now: float | None = None) -> dict[str, Any]:
    global _consecutive_failures, _last_degrade_notify_at
    current = time.time() if now is None else now
    cb: Callable[[str, dict[str, Any]], None] | None = None
    notify_reason = ""
    with _stats_lock:
        _dial_events.append((current, bool(ok), max(0, int(latency_ms))))
        _consecutive_failures = 0 if ok else (_consecutive_failures + 1)
        stats = _compute_dial_stats_locked(current)
        if stats["degraded"] and _degrade_callback is not None:
            if current - _last_degrade_notify_at >= PROXY_DEGRADE_COOLDOWN_SECONDS:
                _last_degrade_notify_at = current
                cb = _degrade_callback
                notify_reason = stats["degrade_reason"]
    if cb is not None and notify_reason:
        try:
            cb(notify_reason, stats)
        except Exception:
            pass
    return stats


def set_active_upstream(upstream: dict[str, Any] | None) -> None:
    """Switch outbound gateway between OpenVPN tun0 (None) and an upstream proxy."""
    global _active_upstream
    with _upstream_lock:
        if not upstream:
            _active_upstream = None
            reset_dial_stats()
            return
        scheme = str(upstream.get("scheme") or "").strip().lower()
        host = str(upstream.get("host") or "").strip()
        port = parse_int(upstream.get("port"))
        if scheme not in ("socks5", "http") or not host or not (1 <= port <= 65535):
            raise ValueError(f"Invalid upstream proxy configuration: {upstream!r}")
        _active_upstream = {
            "scheme": scheme,
            "host": host,
            "port": port,
            "username": str(upstream.get("username") or ""),
            "password": str(upstream.get("password") or ""),
        }
        reset_dial_stats()


def get_active_upstream() -> dict[str, Any] | None:
    with _upstream_lock:
        return dict(_active_upstream) if _active_upstream else None

def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Unexpected disconnect.")
        data += chunk
    return data

def resolve_dns_over_tun0(host: str, dns_server: str = "8.8.8.8", timeout: float = 3.0,
                          *, device: str = "tun0") -> str | None:
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass

    import random
    tx_id = random.getrandbits(16).to_bytes(2, "big")
    flags = b"\x01\x00"
    questions = b"\x00\x01"
    rrs = b"\x00\x00\x00\x00\x00\x00"
    qname = b""
    for part in host.split("."):
        if not part:
            continue
        part_bytes = part.encode("idna")
        qname += len(part_bytes).to_bytes(1, "big") + part_bytes
    qname += b"\x00"

    qtype_qclass = b"\x00\x01\x00\x01"
    packet = tx_id + flags + questions + rrs + qname + qtype_qclass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii"))
        except OSError:
            return None
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(2048)
    except Exception:
        return None
    finally:
        sock.close()

    if len(resp) < 12:
        return None
    if resp[:2] != tx_id:
        return None

    rcode = resp[3] & 0x0F
    if rcode != 0:
        return None

    offset = 12
    while offset < len(resp):
        length = resp[offset]
        if length == 0:
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            offset += 2
            break
        else:
            offset += 1 + length
    offset += 4

    answers_count = int.from_bytes(resp[6:8], "big")
    if answers_count == 0:
        return None

    for _ in range(answers_count):
        if offset >= len(resp):
            break
        while offset < len(resp):
            length = resp[offset]
            if length == 0:
                offset += 1
                break
            elif (length & 0xC0) == 0xC0:
                offset += 2
                break
            else:
                offset += 1 + length
        if offset + 10 > len(resp):
            break
        atype = int.from_bytes(resp[offset : offset + 2], "big")
        aclass = int.from_bytes(resp[offset + 2 : offset + 4], "big")
        rdlength = int.from_bytes(resp[offset + 8 : offset + 10], "big")
        offset += 10
        if offset + rdlength > len(resp):
            break
        if atype == 1 and aclass == 1 and rdlength == 4:
            ip_bytes = resp[offset : offset + 4]
            return socket.inet_ntoa(ip_bytes)
        offset += rdlength
    return None

def _connect_via_socks5(
    upstream: dict[str, Any],
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    sock = socket.create_connection((upstream["host"], int(upstream["port"])), timeout=timeout)
    try:
        sock.settimeout(timeout)
        username = str(upstream.get("username") or "")
        password = str(upstream.get("password") or "")
        if username or password:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        ver, method = recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise OSError(f"Upstream SOCKS5 rejected auth methods: ver={ver}, method={method}")
        if method == 0x02:
            u_bytes = username.encode("utf-8")
            p_bytes = password.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise OSError("Upstream SOCKS5 credentials too long")
            sock.sendall(b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
            auth_ver, auth_status = recv_exact(sock, 2)
            if auth_ver != 1 or auth_status != 0:
                raise OSError(f"Upstream SOCKS5 authentication failed: status={auth_status}")
        elif method != 0x00:
            raise OSError(f"Unsupported upstream SOCKS5 auth method: {method}")

        addr_payload: bytes
        try:
            addr_payload = b"\x01" + socket.inet_pton(socket.AF_INET, target_host)
        except OSError:
            try:
                addr_payload = b"\x04" + socket.inet_pton(socket.AF_INET6, target_host)
            except OSError:
                host_bytes = target_host.encode("idna")
                if not host_bytes or len(host_bytes) > 255:
                    raise OSError("Invalid target hostname for SOCKS5")
                addr_payload = b"\x03" + bytes([len(host_bytes)]) + host_bytes

        sock.sendall(b"\x05\x01\x00" + addr_payload + int(target_port).to_bytes(2, "big"))
        r_ver, rep, _, atyp = recv_exact(sock, 4)
        if r_ver != 5:
            raise OSError(f"Invalid SOCKS5 reply version: {r_ver}")
        if atyp == 1:
            recv_exact(sock, 4)
        elif atyp == 3:
            recv_exact(sock, recv_exact(sock, 1)[0])
        elif atyp == 4:
            recv_exact(sock, 16)
        else:
            raise OSError(f"Invalid SOCKS5 reply address type: {atyp}")
        recv_exact(sock, 2)
        if rep != 0:
            raise OSError(f"Upstream SOCKS5 connect failed: rep={rep}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _connect_via_http_connect(
    upstream: dict[str, Any],
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    if any(ch in target_host for ch in ("\r", "\n", " ")):
        raise OSError("Invalid target host for HTTP CONNECT")
    sock = socket.create_connection((upstream["host"], int(upstream["port"])), timeout=timeout)
    try:
        sock.settimeout(timeout)
        formatted_host = f"[{target_host}]" if ":" in target_host else target_host
        authority = f"{formatted_host}:{int(target_port)}"
        req_lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: keep-alive",
        ]
        username = str(upstream.get("username") or "")
        password = str(upstream.get("password") or "")
        if username or password:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            req_lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1"))

        header = b""
        while b"\r\n\r\n" not in header and len(header) < 16384:
            chunk = sock.recv(1)
            if not chunk:
                break
            header += chunk
        if b"\r\n\r\n" not in header:
            raise OSError("Incomplete HTTP CONNECT response from upstream proxy")
        status_line = header.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        parts = status_line.split(" ", 2)
        code = parse_int(parts[1]) if len(parts) >= 2 else 0
        if not (200 <= code < 300):
            raise OSError(f"Upstream HTTP CONNECT rejected target: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _dial_outbound(address: tuple[str, int], timeout: float) -> socket.socket:
    host, port = address
    upstream = get_active_upstream()
    if upstream is not None:
        scheme = upstream.get("scheme")
        if scheme == "socks5":
            return _connect_via_socks5(upstream, host, port, timeout)
        if scheme == "http":
            return _connect_via_http_connect(upstream, host, port, timeout)
        raise OSError(f"Unsupported upstream proxy scheme: {scheme!r}")

    resolved_ip = resolve_dns_over_tun0(host)
    if resolved_ip:
        host = resolved_ip

    err = None
    for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        af, socktype, proto, canonname, sa = res
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"tun0")
            sock.connect(sa)
            return sock
        except OSError as e:
            err = e
            if sock is not None:
                sock.close()
    if err is not None:
        raise err
    else:
        raise OSError("getaddrinfo returns empty list")


def create_connection(address: tuple[str, int], timeout: float = 20) -> socket.socket:
    started = time.monotonic()
    try:
        sock = _dial_outbound(address, timeout)
    except Exception:
        elapsed = max(1, int((time.monotonic() - started) * 1000))
        record_dial_result(False, elapsed)
        raise
    elapsed = max(1, int((time.monotonic() - started) * 1000))
    record_dial_result(True, elapsed)
    return sock

def relay(left: socket.socket, right: socket.socket) -> None:
    sockets = [left, right]
    while True:
        readable, _, errored = select.select(sockets, [], sockets, 120)
        if errored:
            return
        for source in readable:
            target = right if source is left else left
            data = source.recv(65536)
            if not data:
                return
            target.sendall(data)

def socks5_client(client: socket.socket, first_byte: bytes) -> None:
    upstream = None
    try:
        methods_count = recv_exact(client, 1)[0]
        recv_exact(client, methods_count)
        client.sendall(b"\x05\x00")
        version, command, _, address_type = recv_exact(client, 4)
        if version != 5 or command != 1:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        if address_type == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif address_type == 3:
            host = recv_exact(client, recv_exact(client, 1)[0]).decode("idna")
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = int.from_bytes(recv_exact(client, 2), "big")
        try:
            upstream = create_connection((host, port), timeout=20)
        except Exception:
            try:
                client.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
            raise
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        relay(client, upstream)
    finally:
        client.close()
        if upstream:
            upstream.close()

def read_http_header(client: socket.socket, first_byte: bytes) -> bytes:
    data = first_byte
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = client.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

def http_client(client: socket.socket, first_byte: bytes) -> None:
    upstream = None
    try:
        header = read_http_header(client, first_byte)
        head, rest = header.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
        if method.upper() == "CONNECT":
            host, _, port_text = target.partition(":")
            port = parse_int(port_text) or 443
            upstream = create_connection((host, port), timeout=20)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            relay(client, upstream)
            return

        parsed = urllib.parse.urlsplit(target)
        if not parsed.hostname:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        headers = [line for line in lines[1:] if not line.lower().startswith(("proxy-connection:", "connection:"))]
        request = f"{method} {path} {version}\r\n" + "\r\n".join(headers) + "\r\nConnection: close\r\n\r\n"
        upstream = create_connection((parsed.hostname, port), timeout=20)
        upstream.sendall(request.encode("iso-8859-1") + rest)
        relay(client, upstream)
    except Exception:
        try:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
    finally:
        client.close()
        if upstream:
            upstream.close()

def proxy_client(client: socket.socket, address: tuple[str, int]) -> None:
    try:
        client.settimeout(30)
        first = recv_exact(client, 1)
        if first == b"\x05":
            socks5_client(client, first)
        else:
            http_client(client, first)
    except Exception:
        try:
            client.close()
        except OSError:
            pass

def start_proxy_server(host: str, port: int) -> None:
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(256)
        print(f"HTTP/SOCKS5 proxy listening on {host}:{port}", flush=True)
    except Exception as e:
        print(f"[ERROR] Failed to start HTTP/SOCKS5 proxy on {host}:{port}: {e}", flush=True)
        return

    while True:
        try:
            client, address = server.accept()
            threading.Thread(target=proxy_client, args=(client, address), daemon=True).start()
        except Exception as e:
            print(f"[ERROR] Proxy accept failed: {e}", flush=True)
            time.sleep(0.5)
