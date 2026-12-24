"""Adapters for public node directories. Directory claims never verify an exit."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import csv
import hashlib
import ipaddress
import json
import re
import time
from typing import Any
import urllib.parse


SNAPSHOTS = {
    "VPNGate-AbolDev": "https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
    "VPNGate-Douyuyin": "https://raw.githubusercontent.com/douyuyin123-bit/vpngate-us-mirror/main/vpngate-us.csv",
    "VPNGate-LuckyLukam": "https://raw.githubusercontent.com/luckylukam/vpngate_servers/main/data/vpngate-all.csv",
    "VPNGate-Sinspired": "https://raw.githubusercontent.com/sinspired/VpngateAPI/main/servers.csv",
    "VPNGate-Grank": "https://raw.githubusercontent.com/grank473/vpngate-snapshots/snap-{platform}/servers.csv",
    "VPNGate-Zdev": "https://raw.githubusercontent.com/zdevpratik/vpn-list/main/seen.json",
    "VPNGate-Thiha": "https://raw.githubusercontent.com/thihabobo/vpngate-cache/main/servers.csv",
    "VPNGate-AJX": "https://raw.githubusercontent.com/atajanofficial/ajx-vpn-server-list/main/servers.json",
    "VPNGate-Ezedin63": "https://raw.githubusercontent.com/ezedin63/vpngate-mirror/main/data/vpngate.csv",
    "VPNGate-Aura": "https://raw.githubusercontent.com/mazenosman968-maker/aura-vpn/main/mirror/vpngate.csv",
}
THIHA_METADATA = "https://raw.githubusercontent.com/thihabobo/vpngate-cache/main/metadata.json"
AJX_METADATA = "https://raw.githubusercontent.com/atajanofficial/ajx-vpn-server-list/main/metadata.json"
SKYKOV_REF = "https://api.github.com/repos/skykov/gate-pool/git/ref/heads/main"
SKYKOV_RAW = "https://raw.githubusercontent.com/skykov/gate-pool/{commit}/{path}"
GRANK_PLATFORMS = ("linux", "windows", "macos")
JSON_DIRECTORIES = {
    "Litport": ("https://raw.githubusercontent.com/litportnet/free-proxy-list/live/proxies/all.json", 6),
    "ProxyHealth": ("https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/all/data.json", 16),
    "HProxy": ("https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/live.json", 6),
    "Proxmint": ("https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json", 2),
    "ProxyMonster": ("https://raw.githubusercontent.com/proxy-monster/free-proxy-list/main/all.json", 8),
    "Feix": ("https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/proxies.json", 16),
}
GEONODE = "https://proxylist.geonode.com/api/proxy-list"
GEONODE_PAGE_SIZE = 500
GEONODE_MAX_PAGES = 6
FRESH_PROXY = "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/proxylist.json"
IPLOCATE = "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/countries/{country}/proxies.txt"
PVL_PROXY = "https://publicvpnlist.com/proxies/export.php?format=json"

# SHA-256 of the public VPNGate API's TCP and UDP profiles, with comments,
# blank lines and the endpoint removed. A changed template needs review.
VPNGATE_TEMPLATES = {
    "2d66f8e13abdc478eb931bc550bab35b3614cca2ffc3c147d7b27bdb1ce3b8f4",
    "b86ff549ff98877fc24b8b1c6dc3cc0fd4d4c3b6c5f8278b4c1efed7373c4fd2",
}


def snapshot_profile(text: str, ip: str) -> str:
    lines = [s.strip() for s in text.splitlines() if s.strip() and not s.strip().startswith(("#", ";"))]
    positions = [i for i, line in enumerate(lines) if line.startswith("remote ")]
    if len(positions) != 1:
        raise ValueError("Expected one remote")
    i = positions[0]
    remote = lines[i]
    match = re.fullmatch(r"remote ([0-9.]+) ([0-9]{1,5})", remote)
    if not match or match[1] != ip or not 1 <= int(match[2]) <= 65535:
        raise ValueError("Invalid VPNGate endpoint")
    lines[i] = "remote"
    if hashlib.sha256("\n".join(lines).encode()).hexdigest() not in VPNGATE_TEMPLATES:
        raise ValueError("Unexpected VPNGate profile template")
    lines[i] = remote
    return "\n".join(lines) + "\n"


def geonode_url(page: int, country: str = "") -> str:
    params = dict(limit=GEONODE_PAGE_SIZE, page=page, sort_by="lastChecked", sort_type="desc", protocols="socks5,https")
    if country:
        params["country"] = country
    return GEONODE + "?" + urllib.parse.urlencode(params)


@dataclass(frozen=True)
class Proxy:
    scheme: str
    country: str
    latency: int
    owner: str = ""
    asn: str = ""
    fresh: bool = True


def _recent(when: Any, now: float, hours: int) -> bool:
    return -300 <= now - int(when or 0) <= hours * 3600


def _recent_iso(value: Any, now: float, hours: int) -> bool:
    if not isinstance(value, str):
        return False
    try:
        stamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        return stamp.tzinfo is not None and _recent(stamp.timestamp(), now, hours)
    except (ValueError, OverflowError, OSError):
        return False


def grank_csv(text: str, platform: str, now: float) -> tuple[str, int]:
    header, _, csv_text = text.partition("\n")
    match = re.fullmatch(r"# snapshot epoch=([0-9]{10}) source=github-([a-z]+) rows=([0-9]{1,5})", header.strip())
    if not match or match[2] != platform or not _recent(match[1], now, 24):
        raise ValueError("Invalid or stale VPNGate-Grank snapshot")
    return csv_text, int(match[3])


def thiha_count(metadata: Any, now: float) -> int:
    if not isinstance(metadata, dict) or not _recent_iso(metadata.get("last_updated_utc"), now, 24):
        raise ValueError("Missing or stale VPNGate-Thiha metadata")
    count = metadata.get("total_servers")
    if type(count) is not int or count < 1:
        raise ValueError("Invalid VPNGate-Thiha row count")
    return count


def ajx_rows(raw: bytes, metadata: Any, now: float) -> list[dict]:
    """Check that this is one complete AJX refresh. Profiles still need snapshot_profile."""
    if (not isinstance(metadata, dict) or type(metadata.get("schema_version")) is not int
            or metadata["schema_version"] != 1):
        raise ValueError("Invalid VPNGate-AJX metadata")
    source = metadata.get("source")
    if not isinstance(source, dict) or source.get("url") != "https://www.vpngate.net/api/iphone/":
        raise ValueError("Invalid VPNGate-AJX source")
    stamp = source.get("retrieved_at")
    if type(stamp) is not int or not _recent(stamp // 1000, now, 24):
        raise ValueError("Missing or stale VPNGate-AJX timestamp")
    hashes = metadata.get("file_hashes")
    info = hashes.get("servers.json") if isinstance(hashes, dict) else None
    if (not isinstance(info, dict) or type(info.get("size")) is not int or info["size"] != len(raw)
            or info.get("sha256") != hashlib.sha256(raw).hexdigest()):
        raise ValueError("VPNGate-AJX file mismatch")
    data = json.loads(raw.decode("utf-8"))
    count = metadata.get("server_count")
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1
            or data.get("stale") is not False or data.get("last_refresh_error") is not None
            or type(data.get("last_successful_refresh")) is not int or data["last_successful_refresh"] != stamp
            or type(count) is not int or count < 1
            or not isinstance(data.get("servers"), list) or len(data["servers"]) != count):
        raise ValueError("Invalid VPNGate-AJX snapshot")
    rows = []
    for item in data["servers"]:
        if (not isinstance(item, dict) or not isinstance(item.get("hostname", ""), str)
                or not isinstance(item.get("country", ""), str)):
            rows.append({})
            continue
        rows.append({
            "IP": item.get("ip"), "CountryShort": item.get("country_code"),
            "HostName": item.get("hostname", ""), "CountryLong": item.get("country", ""),
            "Score": item.get("score"), "Ping": item.get("ping"), "Speed": item.get("speed"),
            "NumVpnSessions": item.get("sessions"), "OpenVPN_ConfigData_Base64": item.get("openvpn_config_base64"),
            "Protocol": item.get("protocol"), "Port": item.get("port"),
        })
    return rows


def zdev_rows(data: Any, now: float) -> list[dict]:
    """The rolling directory stores [last_seen_epoch, VPN Gate CSV record]."""
    fields = ("HostName", "IP", "Score", "Ping", "Speed", "CountryLong", "CountryShort",
              "NumVpnSessions", "Uptime", "TotalUsers", "TotalTraffic", "LogType",
              "Operator", "Message", "OpenVPN_ConfigData_Base64")
    if not isinstance(data, dict):
        raise ValueError("Invalid VPNGate-Zdev directory")
    rows = []
    for pair in data.values():
        if not isinstance(pair, list) or len(pair) != 2:
            continue
        stamp, line = pair
        if type(stamp) is not int or not _recent(stamp, now, 48) or not isinstance(line, str):
            continue
        try:
            values = next(csv.reader([line], strict=True))
        except (csv.Error, StopIteration):
            continue
        if len(values) == len(fields):
            rows.append(dict(zip(fields, values)))
    if not rows:
        raise ValueError("Missing or stale VPNGate-Zdev records")
    return rows


def geonode(row: dict, now: float) -> Proxy:
    protocols = row.get("protocols")
    if not isinstance(protocols, list) or not ("socks5" in protocols or "https" in protocols):
        raise ValueError("unsupported_protocol")
    if not _recent(row.get("lastChecked"), now, 24):
        raise ValueError("stale")
    if not 50 <= float(row.get("upTime", 0)) <= 100 or int(row.get("upTimeSuccessCount", 0)) < 1:
        raise ValueError("low_uptime")
    return Proxy("socks5" if "socks5" in protocols else "http", row.get("country"),
                 int(float(row.get("latency") or 0)), str(row.get("org") or row.get("isp") or ""),
                 str(row.get("asn") or ""))


def fresh_proxy(row: dict, now: float) -> Proxy:
    # lastseen is seconds since success in this directory, not a Unix timestamp.
    if str(row.get("socks5")) == "1":
        scheme = "socks5"
    elif str(row.get("ssl")) == "1":
        scheme = "http"
    else:
        raise ValueError("unsupported_protocol")
    if not 0 <= int(row.get("lastseen", -1)) <= 10800 or int(row.get("checks_up", 0)) <= 0:
        raise ValueError("stale")
    return Proxy(scheme, row.get("country_code"), int(row.get("delay") or 0))


def pvl_proxy(row: dict, now: float) -> Proxy:
    scheme = row.get("protocol")
    if scheme not in ("http", "socks5"):
        raise ValueError("unsupported_protocol")
    if row.get("is_working") is not True or not _recent(row.get("last_success_at"), now, 48):
        raise ValueError("stale")
    latest = row.get("last_check_ok") is True and row.get("https_ok") is True
    if not latest:
        last = row.get("last_successful_result")
        if (not isinstance(last, dict) or last.get("https_ok") is not True or last.get("ok") is not True
                or any(str(row.get(k)) != str(last.get(k)) for k in ("ip", "port", "protocol"))
                or not _recent(last.get("checked_at"), now, 48)):
            raise ValueError("unverified_https")
    return Proxy(scheme, row.get("country_code"), int(row.get("last_success_latency_ms") or 0),
                 fresh=latest)


def iplocate_rows(raw: bytes, code: str) -> list[dict]:
    # Per-country files are the only ones with a known region. Do not ingest
    # credentials, URLs with paths, plain HTTP listings or SOCKS4 endpoints.
    rows = []
    for line in raw.decode("utf-8-sig").splitlines():
        match = re.fullmatch(r"(socks5|https)://([0-9.]+):([0-9]{1,5})", line.strip())
        if match:
            rows.append(dict(scheme=match[1], ip=match[2], port=match[3], country=code))
    return rows


def iplocate(row: dict, now: float) -> Proxy:
    return Proxy(row["scheme"], row["country"], 0, fresh=False)


def litport(row: dict, now: float) -> Proxy:
    protocol = row.get("protocol")
    if protocol not in ("http", "socks5") or row.get("https") is not True:
        raise ValueError("unsupported_protocol")
    if not _recent_iso(row.get("last_checked"), now, 3):
        raise ValueError("stale")
    if not 50 <= float(row.get("uptime_24h", 0)) <= 100 or int(row.get("checks_7d", 0)) < 2:
        raise ValueError("low_uptime")
    if not 0 <= int(row["exit_shared"]) <= 2:
        raise ValueError("shared_exit")
    return Proxy(protocol, row.get("country"), int(row.get("latency_ms") or 0),
                 str(row.get("asn_org") or ""), str(row.get("asn") or ""))


def proxy_health(row: dict, now: float) -> Proxy:
    protocol = row.get("protocol")
    checks = {"https": "https_connect_probe", "socks5": "socks5_probe", "http": "http_probe"}
    if (protocol not in checks or row.get("checkType") != checks[protocol]
            or row.get("supportsHttps") is not True):
        raise ValueError("unsupported_protocol")
    if not _recent_iso(row.get("lastChecked"), now, 3):
        raise ValueError("stale")
    if row.get("threat") != "none" or row.get("networkType") not in ("residential", "wireless"):
        raise ValueError("network_risk")
    if int(row.get("consecutiveSuccesses", 0)) < 2:
        raise ValueError("low_uptime")
    return Proxy(protocol, row.get("country"), int(row.get("latencyMs") or 0),
                 str(row.get("asnOrg") or ""), str(row.get("asn") or ""))


def hproxy(row: dict, now: float) -> Proxy:
    protocols = row.get("protocols")
    if not isinstance(protocols, list) or not ("socks5" in protocols or "https" in protocols):
        raise ValueError("unsupported_protocol")
    if row.get("alive") is not True:
        raise ValueError("offline")
    if not 60 <= float(row.get("uptime_24h", 0)) <= 100 or int(row.get("checks", 0)) < 5:
        raise ValueError("low_uptime")
    return Proxy("socks5" if "socks5" in protocols else "http", row.get("country"),
                 int(row.get("latency_ms") or 0), fresh=False)


def proxmint(row: dict, now: float) -> Proxy:
    if row.get("protocol") != "socks5":
        raise ValueError("unsupported_protocol")
    if not 50 <= float(row.get("uptimePct", 0)) <= 100:
        raise ValueError("low_uptime")
    return Proxy("socks5", row.get("country"), int(row.get("latencyMs") or 0), fresh=False)


def proxy_monster(row: dict, now: float) -> Proxy:
    protocol = row.get("protocol")
    if protocol not in ("https", "socks5"):
        raise ValueError("unsupported_protocol")
    if type(row.get("checked_at")) is not int or not _recent(row["checked_at"], now, 3):
        raise ValueError("stale")
    uptime = row.get("uptime")
    if (type(row.get("checks")) is not int or row["checks"] < 2
            or type(uptime) not in (int, float) or not 50 <= uptime <= 100):
        raise ValueError("low_uptime")
    anonymity = row.get("anonymity")
    if anonymity is not None and (not isinstance(anonymity, str) or anonymity.strip().casefold() == "transparent"):
        raise ValueError("network_risk")
    latency = row.get("latency_ms")
    if type(latency) is not int or latency < 0:
        raise ValueError("invalid_record")
    return Proxy("http" if protocol == "https" else protocol, row.get("country"), latency,
                 str(row.get("org") or ""), str(row.get("asn") or ""))


def _feix_endpoint(row: Any) -> dict:
    # Normalize the endpoint only. Preserve authentication flags for the
    # shared checks and count malformed entries individually.
    if not isinstance(row, dict) or not isinstance(row.get("proxy"), str):
        return {}
    endpoint = re.fullmatch(r"([0-9.]{7,15}):([0-9]{1,5})", row["proxy"])
    if not endpoint or not 1 <= int(endpoint[2]) <= 65535:
        return {}
    try:
        host = str(ipaddress.IPv4Address(endpoint[1]))
    except ValueError:
        return {}
    return dict(row, ip=host, port=int(endpoint[2]))


def feix(row: dict, now: float) -> Proxy:
    protocol = row.get("ptype")
    if protocol not in ("socks5", "http"):
        raise ValueError("unsupported_protocol")
    if not _recent_iso(row.get("checked_at"), now, 3):
        raise ValueError("stale")
    if row.get("hosting") is not False or row.get("blocklisted") is not False:
        raise ValueError("network_risk")
    if type(row.get("streak")) is not int or row["streak"] < 2:
        raise ValueError("low_uptime")
    checks = row.get("checks")
    if (row.get("https") is not True or not isinstance(checks, dict) or not all(
            isinstance(checks.get(k), dict) and checks[k].get("state") == "passed"
            for k in ("basic", "confirm", "content", "https"))):
        raise ValueError("unverified_https")
    latency = row.get("latency")
    if type(latency) is not int or latency < 0:
        raise ValueError("invalid_record")
    return Proxy(protocol, row.get("country"), latency, str(row.get("org") or ""),
                 str(row.get("asn") or ""))


PROXY_PARSERS = {
    "GeoNode": geonode, "FreshProxy": fresh_proxy, "PVLProxy": pvl_proxy, "IPLocate": iplocate,
    "Litport": litport, "ProxyHealth": proxy_health, "HProxy": hproxy, "Proxmint": proxmint,
    "ProxyMonster": proxy_monster, "Feix": feix,
}


def public_rows(data: Any, key: str = "") -> list:
    rows = data.get(key) if key and isinstance(data, dict) else data
    if not isinstance(rows, list) or not rows:
        raise ValueError("Missing or empty directory")
    return rows


def json_directory(source: str, fetch_json) -> list:
    url, max_mib = JSON_DIRECTORIES[source]
    data = fetch_json(url, timeout=15, max_bytes=max_mib * 1024 * 1024)
    now = time.time()
    if source == "ProxyMonster":
        if (not isinstance(data, dict) or type(data.get("updated_at")) is not int
                or not _recent(data["updated_at"], now, 3)):
            raise ValueError("Missing or stale ProxyMonster snapshot")
        rows = public_rows(data, "proxies")
        if type(data.get("count")) is not int or data["count"] != len(rows):
            raise ValueError("Invalid ProxyMonster row count")
        return rows
    if source == "Feix":
        return [_feix_endpoint(row) for row in public_rows(data)]
    if source == "Proxmint":
        if not isinstance(data, dict) or not _recent_iso(data.get("updatedAt"), now, 3):
            raise ValueError("Missing or stale Proxmint snapshot")
        return public_rows(data, "proxies")
    rows = public_rows(data)
    # HProxy's status_since is a state transition, not a check time. A stable
    # endpoint can be weeks old even in a newly published live list.
    if source == "HProxy" and not any(
        isinstance(row, dict) and row.get("alive") is True and _recent_iso(row.get("status_since"), now, 24)
        for row in rows
    ):
        raise ValueError("No recent activity in HProxy live list")
    return rows


_pvl_cache: tuple[float, list] = (0, [])


def pvl_proxy_directory(fetch_json) -> list:
    """Respect the export's one-hour cache across full and country refreshes."""
    global _pvl_cache
    until, rows = _pvl_cache
    if time.monotonic() >= until:
        data = fetch_json(PVL_PROXY, timeout=15, max_bytes=16 * 1024 * 1024)
        rows = public_rows(data, "proxies")
        _pvl_cache = (time.monotonic() + 3600, rows)
    return rows
