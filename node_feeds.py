"""Adapters for public node directories. Directory claims never verify an exit."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import time
from typing import Any
import urllib.parse


SNAPSHOTS = {
    "VPNGate-AbolDev": "https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
    "VPNGate-Douyuyin": "https://raw.githubusercontent.com/douyuyin123-bit/vpngate-us-mirror/main/vpngate-us.csv",
}
GEONODE = "https://proxylist.geonode.com/api/proxy-list"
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
    params = dict(limit=500, page=page, sort_by="lastChecked", sort_type="desc", protocols="socks5,https")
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


PROXY_PARSERS = {"GeoNode": geonode, "FreshProxy": fresh_proxy, "PVLProxy": pvl_proxy, "IPLocate": iplocate}


def public_rows(data: Any, key: str = "") -> list:
    rows = data.get(key) if key and isinstance(data, dict) else data
    if not isinstance(rows, list) or not rows:
        raise ValueError("Missing or empty directory")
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
