"""IPLark score evidence for one IPv4 exit, separate from IPPure and geolocation."""

from __future__ import annotations

import ipaddress
import time

import vpn_utils


URL = "https://iplark.com/check"
TTL_SECONDS = 7 * 86400
FIELDS = ("iplark_status", "iplark_score", "iplark_checked_at", "iplark_ip")
_NO_SCORE = ("unchecked", "disabled", "timeout", "mismatch", "invalid", "unavailable",
             "rate_limited", "expired", "blocked", "busy", "pending")


def _ipv4(ip: str) -> bool:
    try:
        return isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


def _timestamp(value: object) -> bool:
    return type(value) in (int, float) and 0 < value < float("inf")


def status(info: dict, expected_ip: str, now: float) -> str:
    if not isinstance(info, dict):
        return "invalid"
    state = info.get("iplark_status", "unchecked")
    if state != "verified":
        return state if state in _NO_SCORE else "invalid"
    if not _ipv4(info.get("iplark_ip")):
        return "invalid"
    if info["iplark_ip"] != expected_ip:
        return "mismatch"
    score, checked = info.get("iplark_score"), info.get("iplark_checked_at")
    if type(score) not in (int, float) or not 0 <= score <= 100:
        return "invalid"
    if not _timestamp(checked) or not _timestamp(now) or checked > now:
        return "invalid"
    return "expired" if now - checked >= TTL_SECONDS else "verified"


def result(ip: str, score: float, now: float) -> dict:
    data = dict(iplark_status="verified", iplark_ip=ip, iplark_score=score, iplark_checked_at=now)
    state = status(data, ip, now)
    return data if state == "verified" else {"iplark_status": state}


def node_fields(previous: dict, check: dict, ip: str, now: float) -> dict:
    """Keep the last valid same-exit measurement through a temporary outage."""
    old = previous if previous.get("exit_ip") == ip else {}
    chosen = check if "iplark_status" in check else old
    state = status(chosen, ip, now)
    if state in ("timeout", "blocked", "rate_limited", "unavailable") and status(old, ip, now) == "verified":
        chosen, state = old, "verified"
    if state == "verified":
        return {key: chosen[key] for key in FIELDS}
    return dict(iplark_status=state, iplark_score=None, iplark_ip=None, iplark_checked_at=None)


def get_cached(ip: str, *, cache: dict | None = None) -> dict | None:
    if not _ipv4(ip):
        return None
    row = (cache if cache is not None else vpn_utils.load_ip_cache()).get(ip)
    if status(row, ip, time.time()) != "verified":
        return None
    return {key: row[key] for key in FIELDS}


def save_cached(data: dict) -> None:
    ip = data.get("iplark_ip") if isinstance(data, dict) else None
    now = time.time()
    if status(data, ip, now) != "verified":
        return
    with vpn_utils.ip_cache_lock:
        cache = vpn_utils.load_ip_cache()
        row = cache.get(ip)
        if not isinstance(row, dict):
            row = {}
        if status(row, ip, now) == "verified" and row["iplark_checked_at"] > data["iplark_checked_at"]:
            return
        cache[ip] = {**row, **{key: data[key] for key in FIELDS}}
        vpn_utils.save_ip_cache(cache)
