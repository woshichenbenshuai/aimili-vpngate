#!/usr/bin/env python3
from __future__ import annotations

import base64
from collections import Counter, defaultdict
from contextlib import contextmanager
import csv
import gzip
import hashlib
import ipaddress
import json
import os
import queue
import random
import re
import select
import shlex
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import concurrent.futures
import html as html_lib
from html.parser import HTMLParser
import sys
import uuid

# Prefer IPv4 lookups to avoid slow or unusable AAAA paths on minimal VPS installs.
_orig_getaddrinfo = socket.getaddrinfo
def _ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if family == 0:
        family = socket.AF_INET
    return _orig_getaddrinfo(host, port, family, type, proto, flags)
socket.getaddrinfo = _ipv4_getaddrinfo

import vpn_utils
import proxy_server
import node_feeds
import node_stability
import coverage_metrics
import iplark
import iplark_bridge

API_URL = "https://www.vpngate.net/api/iphone/"
PUBLICVPNLIST_URL = os.environ.get("PUBLICVPNLIST_URL", "https://publicvpnlist.com/")
PUBLICVPNLIST_DATA_URL = os.environ.get(
    "PUBLICVPNLIST_DATA_URL",
    urllib.parse.urljoin(PUBLICVPNLIST_URL, "local/api/vpn-data.php"),
)
PUBLICVPNLIST_LIMIT = int(os.environ.get("PUBLICVPNLIST_LIMIT", "0"))
PUBLICVPNLIST_FILTER_CANDIDATES = os.environ.get(
    "PUBLICVPNLIST_FILTER_CANDIDATES", "0"
).strip().lower() in {"1", "true", "yes", "on"}
PUBLICVPNLIST_MAX_CONFIG_BYTES = int(os.environ.get("PUBLICVPNLIST_MAX_CONFIG_BYTES", "262144"))
PUBLICVPNLIST_MAX_COUNTRY_PAGES = int(os.environ.get("PUBLICVPNLIST_MAX_COUNTRY_PAGES", "80"))
VPNGATE_MIRRORS_ENABLED = os.environ.get("VPNGATE_MIRRORS_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
VPNGATE_MIRRORS_URL = os.environ.get("VPNGATE_MIRRORS_URL", "https://www.vpngate.net/en/sites.aspx")
VPNGATE_MIRROR_LIMIT = int(os.environ.get("VPNGATE_MIRROR_LIMIT", "4"))
VPNGATE_POOL_ENABLED = os.environ.get("VPNGATE_POOL_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
SKYKOV_POOL_ENABLED = os.environ.get("SKYKOV_POOL_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
VPNGATE_POOL_INDEX_URL = os.environ.get(
    "VPNGATE_POOL_INDEX_URL",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/latest.json",
)
VPNGATE_POOL_CDN_BASE = os.environ.get(
    "VPNGATE_POOL_CDN_BASE",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@{commit}/{path}",
)
VPNGATE_POOL_RAW_BASE = os.environ.get(
    "VPNGATE_POOL_RAW_BASE",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/{commit}/{path}",
)
VPNGATE_POOL_LIMIT = int(os.environ.get("VPNGATE_POOL_LIMIT", "0"))
VPNGATE_POOL_ONLY_VERIFIED = os.environ.get("VPNGATE_POOL_ONLY_VERIFIED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
VPNGATE_POOL_MAX_CATALOG_BYTES = int(
    os.environ.get("VPNGATE_POOL_MAX_CATALOG_BYTES", str(32 * 1024 * 1024))
)
AUTOOVPN_ENABLED = os.environ.get("AUTOOVPN_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
AUTOOVPN_URL = os.environ.get(
    "AUTOOVPN_URL",
    "https://raw.githubusercontent.com/9xN/auto-ovpn/main/json/data.json",
)
AUTOOVPN_FALLBACK_URL = os.environ.get(
    "AUTOOVPN_FALLBACK_URL",
    "https://cdn.jsdelivr.net/gh/9xN/auto-ovpn@main/json/data.json",
)
PROXY_POOL_ENABLED = os.environ.get("PROXY_POOL_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
PROXY_TEST_TIMEOUT_SECONDS = int(os.environ.get("PROXY_TEST_TIMEOUT_SECONDS", "8"))
MONOSANS_ENABLED = os.environ.get("MONOSANS_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
MONOSANS_URL = os.environ.get(
    "MONOSANS_URL",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
)
MONOSANS_FALLBACK_URL = os.environ.get(
    "MONOSANS_FALLBACK_URL",
    "https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies.json",
)
MONOSANS_LIMIT = int(os.environ.get("MONOSANS_LIMIT", "0"))
PROXYSCRAPE_ENABLED = os.environ.get("PROXYSCRAPE_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
PROXYSCRAPE_URL = os.environ.get(
    "PROXYSCRAPE_URL",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json",
)
PROXYSCRAPE_LIMIT = int(os.environ.get("PROXYSCRAPE_LIMIT", "800"))
VPNGATE_SNAPSHOTS_ENABLED = os.environ.get("VPNGATE_SNAPSHOTS_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
EXTRA_PROXY_SOURCES = tuple(
    s.strip().casefold() for s in os.environ.get("EXTRA_PROXY_SOURCES", "GeoNode,PVLProxy,FreshProxy,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix").split(",")
    if s.strip()
)
EXTRA_PROXY_LIMIT = int(os.environ.get("EXTRA_PROXY_LIMIT", "400"))
PROXIFLY_ENABLED = os.environ.get("PROXIFLY_ENABLED", "0").strip().lower() not in {
    "0", "false", "no", "off",
}
PROXIFLY_SOCKS5_URL = os.environ.get(
    "PROXIFLY_SOCKS5_URL",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.json",
)
PROXIFLY_HTTPS_URL = os.environ.get(
    "PROXIFLY_HTTPS_URL",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/https/data.json",
)
PROXIFLY_LIMIT = int(os.environ.get("PROXIFLY_LIMIT", "800"))
MAX_NODE_LIST = int(os.environ.get("MAX_NODE_LIST", "0"))
MAX_TEST_NODES = int(os.environ.get("MAX_TEST_NODES", "20"))
MAX_TEST_WORKERS = int(os.environ.get("MAX_TEST_WORKERS", "10"))
MAINTENANCE_PROBE_NODES = int(
    os.environ.get("MAINTENANCE_PROBE_NODES", "160")
)
REFILL_INTERVAL_SECONDS = int(os.environ.get("REFILL_INTERVAL_SECONDS", "90"))
FETCH_INTERVAL_SECONDS = int(os.environ.get("FETCH_INTERVAL_SECONDS", "960"))
CHECK_INTERVAL_SECONDS = int(os.environ.get("CHECK_INTERVAL_SECONDS", "960"))
PROBE_RECHECK_INTERVAL_SECONDS = int(
    os.environ.get("PROBE_RECHECK_INTERVAL_SECONDS", str(6 * 60 * 60))
)
TARGET_VALID_NODES = int(os.environ.get("TARGET_VALID_NODES", "250"))
TARGET_VALID_COUNTRIES = int(os.environ.get("TARGET_VALID_COUNTRIES", "65"))
TARGET_REACHABLE_NODES = int(os.environ.get("TARGET_REACHABLE_NODES", "180"))
TARGET_REDUNDANT_COUNTRIES = int(os.environ.get("TARGET_REDUNDANT_COUNTRIES", "40"))
PRIORITY_COUNTRIES = tuple(dict.fromkeys(
    code.strip().upper() for code in os.environ.get("PRIORITY_COUNTRIES", "TW,SG,DE,FR,NL").split(",")
    if code.strip().upper() in vpn_utils.COUNTRY_CODES
))
NODE_RETENTION_SECONDS = int(os.environ.get("NODE_RETENTION_SECONDS", "86400"))
MAX_SCAN_ROWS = int(os.environ.get("MAX_SCAN_ROWS", "1000"))
OPENVPN_TEST_TIMEOUT_SECONDS = int(os.environ.get("OPENVPN_TEST_TIMEOUT_SECONDS", "35"))
OPENVPN_CMD = os.environ.get("OPENVPN_CMD", "openvpn")
OPENVPN_AUTH_USER = os.environ.get("OPENVPN_AUTH_USER", "vpn")
OPENVPN_AUTH_PASS = os.environ.get("OPENVPN_AUTH_PASS", "vpn")
LOCAL_PROXY_HOST = os.environ.get("LOCAL_PROXY_HOST", "127.0.0.1")
LOCAL_PROXY_PORT = int(os.environ.get("LOCAL_PROXY_PORT", "8317"))
UI_HOST_ENV = os.environ.get("UI_HOST")
UI_PORT_ENV = os.environ.get("UI_PORT")
UI_HOST = UI_HOST_ENV or "127.0.0.1"
UI_PORT = int(UI_PORT_ENV or "17002")
INVALID_BACKOFF_SECONDS = int(os.environ.get("INVALID_BACKOFF_SECONDS", str(30 * 60)))
BLACKLIST_TTL_SECONDS = int(os.environ.get("BLACKLIST_TTL_SECONDS", str(6 * 60 * 60)))
MAX_NODE_SESSIONS = int(os.environ.get("MAX_NODE_SESSIONS", "30"))
MAX_NODE_PING = int(os.environ.get("MAX_NODE_PING", "350"))
MIN_NODE_SPEED = int(os.environ.get("MIN_NODE_SPEED", "1000000"))
DENY_NODE_IP_PREFIXES = tuple(
    item.strip()
    for item in os.environ.get("DENY_NODE_IP_PREFIXES", "219.100.37.,219.100.36.").split(",")
    if item.strip()
)
ACCEPTED_EXIT_IP_TYPES = {
    item.strip().lower()
    for item in os.environ.get("ACCEPTED_EXIT_IP_TYPES", "residential,mobile").split(",")
    if item.strip()
}
MIN_PURITY_SCORE = int(os.environ.get("MIN_PURITY_SCORE", "70"))
ALLOW_OPENVPN_PROXY_FLAG = os.environ.get("ALLOW_OPENVPN_PROXY_FLAG", "0").strip().lower() in {
    "1", "true", "yes", "on",
}
IPPURE_ENABLED = os.environ.get("IPPURE_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
IPPURE_URL = os.environ.get("IPPURE_URL", vpn_utils.IPPURE_DEFAULT_URL).strip()
IPPURE_NODE_FIELDS = (*vpn_utils.IPPURE_FIELDS, "ippure_status", "ippure_ip", "ippure_source_id")
IPPURE_TIMEOUT_SECONDS = int(os.environ.get("IPPURE_TIMEOUT_SECONDS", "8"))
IPPURE_MAX_FRAUD_SCORE = int(os.environ.get("IPPURE_MAX_FRAUD_SCORE", "50"))
IPLARK_ENABLED = os.environ.get("IPLARK_ENABLED", "1").strip().lower() not in {"0", "false", "no", "off"}
IPLARK_TIMEOUT_SECONDS = max(5, min(60, int(os.environ.get("IPLARK_TIMEOUT_SECONDS", "30"))))
IPLARK_AUTO_INTERVAL_SECONDS = max(0, int(os.environ.get("IPLARK_AUTO_INTERVAL_SECONDS", "300")))
CONNECTIVITY_CHECK_ENABLED = os.environ.get("CONNECTIVITY_CHECK_ENABLED", "1").strip().lower() not in {
    "0", "false", "no", "off",
}
CONNECTIVITY_CHECK_URL = os.environ.get(
    "CONNECTIVITY_CHECK_URL",
    "https://www.gstatic.com/generate_204",
)
CONNECTIVITY_CHECK_TIMEOUT_SECONDS = int(os.environ.get("CONNECTIVITY_CHECK_TIMEOUT_SECONDS", "5"))
SOURCE_PROBE_ORDER = tuple(
    item.strip().casefold()
    for item in os.environ.get(
        "SOURCE_PROBE_ORDER",
        "Monosans,ProxyScrape,GeoNode,PVLProxy,FreshProxy,AutoOVPN,VPNGate,VPNGatePool,VPNGate-AbolDev,VPNGate-Douyuyin,IPSpeed,RiseupVPN,CoopVPN,CynegeirusOVPN,ZoultOVPN,publicvpnlist,Proxifly,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix,VPNGate-LuckyLukam,VPNGate-Sinspired,VPNGate-Grank,VPNGate-Skykov,VPNGate-Zdev,VPNGate-Thiha,VPNGate-AJX,VPNGate-Ezedin63,VPNGate-Aura",
    ).split(",")
    if item.strip()
)
DATACENTER_PROVIDER_KEYWORDS = tuple(
    item.strip().casefold()
    for item in os.environ.get(
        "DATACENTER_PROVIDER_KEYWORDS",
        "amazon,aws,google cloud,microsoft azure,azure,digitalocean,vultr,linode,hetzner,ovh,contabo,leaseweb,oracle cloud,alibaba,aliyun,tencent cloud,racknerd,choopa,colo,datacenter,data center,hosting,vps,server,cloud",
    ).split(",")
    if item.strip()
)

PUBLICVPNLIST_COUNTRY_SLUGS = {
    "Korea Republic of": "south-korea",
    "Korea": "south-korea",
    "South Korea": "south-korea",
    "Republic of Korea": "south-korea",
    "Russian Federation": "russia",
    "Russian": "russia",
    "United States": "usa",
    "USA": "usa",
    "US": "usa",
    "United Kingdom": "united-kingdom",
    "UK": "united-kingdom",
    "Viet Nam": "vietnam",
    "Taiwan Province of China": "taiwan",
    "United Arab Emirates": "united-arab-emirates",
    "UAE": "united-arab-emirates",
    "Czech Republic": "czech-republic",
}

COUNTRY_DISPLAY_ALIASES = {
    "Russia": "俄罗斯",
    "Croatia (LOCAL Name: Hrvatska)": "克罗地亚",
    "Myanmar": "缅甸",
    "Costa Rica": "哥斯达黎加",
    "Grenada": "格林纳达",
    "Bangladesh": "孟加拉国",
    "Ecuador": "厄瓜多尔",
    "Costa Rica": "哥斯达黎加",
    "Croatia": "克罗地亚",
    "Myanmar": "缅甸",
    "Belarus": "白俄罗斯",
    "Peru": "秘鲁",
    "South Korea": "韩国",
    "USA": "美国",
    "US": "美国",
    "UK": "英国",
    "Czechia": "捷克",
    "Moldova": "摩尔多瓦",
    "Serbia": "塞尔维亚",
    "Slovakia": "斯洛伐克",
    "Slovenia": "斯洛文尼亚",
    "Croatia": "克罗地亚",
    "Bulgaria": "保加利亚",
    "Lithuania": "立陶宛",
    "Latvia": "拉脱维亚",
    "Estonia": "爱沙尼亚",
}

COUNTRY_NAMES = {**vpn_utils.COUNTRY_TRANSLATIONS, **COUNTRY_DISPLAY_ALIASES}

ROOT_DIR = Path(sys.executable).resolve().parent if globals().get("__compiled__") else Path(__file__).resolve().parent
DATA_DIR = Path(os.environ["VPNGATE_DATA_DIR"]).resolve() if os.environ.get("VPNGATE_DATA_DIR") else ROOT_DIR / "vpngate_data"
CONFIG_DIR = DATA_DIR / "configs"
NODES_FILE = DATA_DIR / "nodes.json"
STATE_FILE = DATA_DIR / "state.json"
AUTH_FILE = DATA_DIR / "vpngate_auth.txt"
BLACKLIST_FILE = DATA_DIR / "blacklist.json"

lock = threading.RLock()
maintenance_lock = threading.Lock()
collector_wakeup = threading.Event()
proxy_check_wakeup = threading.Event()
active_sessions: dict[str, float] = {}
active_openvpn_process: subprocess.Popen[str] | None = None
active_openvpn_node_id = ""
active_node_transport = ""
is_connecting = False
last_active_ping_time = 0.0
last_active_latency = 0
pending_health_samples: dict[str, list[list[int]]] = {}
iplark_slot = threading.Lock()
iplark_next_sample = 0.0
iplark_cooldown_until = 0.0
iplark_pending_ip = ""
_host_public_ip: str | None = None

def ensure_dirs() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    CONFIG_DIR.mkdir(exist_ok=True)
    stale_before = time.time() - 2 * 60 * 60
    for probe_path in CONFIG_DIR.glob(".probe_*.ovpn"):
        try:
            if probe_path.stat().st_mtime < stale_before:
                probe_path.unlink()
        except OSError:
            pass
    if not AUTH_FILE.exists():
        AUTH_FILE.write_text(f"{OPENVPN_AUTH_USER}\n{OPENVPN_AUTH_PASS}\n", encoding="utf-8")
        try:
            AUTH_FILE.chmod(0o600)
        except OSError:
            pass

def write_json(path: Path, data: Any) -> None:
    with lock:
        path.parent.mkdir(exist_ok=True, parents=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
        try:
            path.chmod(0o600)
        except OSError:
            pass

def write_private_config(path: Path, content: str) -> None:
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(content.encode("utf-8"))
    try:
        path.chmod(0o600)
    except OSError:
        pass

def read_json(path: Path, default: Any) -> Any:
    with lock:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

def generate_random_password() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        pwd = "".join(random.choices(chars, k=12))
        # Ensure it contains at least one lowercase, one uppercase, and one digit
        has_lower = any(c.islower() for c in pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        if has_lower and has_upper and has_digit:
            return pwd

def generate_random_username() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        uname = "".join(random.choices(chars, k=12))
        if uname[0].isalpha() and any(c.islower() for c in uname) and any(c.isupper() for c in uname) and any(c.isdigit() for c in uname):
            return uname

def load_ui_config() -> dict[str, Any]:
    with lock:
        auth_file = DATA_DIR / "ui_auth.json"
        config = {
            "username": "",
            "password": "",
            "host": UI_HOST,
            "port": UI_PORT
        }
        updated = False
        if auth_file.exists():
            try:
                data = json.loads(auth_file.read_text(encoding="utf-8-sig"))
                for key, val in data.items():
                    config[key] = val
            except Exception:
                pass

        if "secret_path" in config:
            config.pop("secret_path", None)
            updated = True

        if UI_HOST_ENV is not None and config.get("host") != UI_HOST:
            config["host"] = UI_HOST
            updated = True

        if UI_PORT_ENV is not None:
            try:
                current_port = int(config.get("port", UI_PORT))
            except Exception:
                current_port = UI_PORT
            if current_port != UI_PORT:
                config["port"] = UI_PORT
                updated = True

        if not config.get("username"):
            config["username"] = generate_random_username()
            updated = True
        
        if not config.get("password"):
            config["password"] = generate_random_password()
            updated = True
            
        if not auth_file.exists() or updated:
            try:
                DATA_DIR.mkdir(exist_ok=True, parents=True)
                auth_file.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
                auth_file.chmod(0o600)
            except Exception:
                pass
        else:
            try:
                auth_file.chmod(0o600)
            except OSError:
                pass
                
        return config

def get_session_token(password: str, username: str = "admin") -> str:
    salt = "aimilivpn_secure_salt_2026"
    return hashlib.sha256((username + ":" + password + salt).encode("utf-8")).hexdigest()

def create_session_token() -> str:
    token = uuid.uuid4().hex
    with lock:
        active_sessions[token] = time.time() + 30 * 24 * 3600
    return token

def revoke_session_token(token: str) -> None:
    if not token:
        return
    with lock:
        active_sessions.pop(token, None)

def session_token_valid(token: str) -> bool:
    if not token:
        return False
    now = time.time()
    with lock:
        expires_at = active_sessions.get(token)
        if expires_at is not None and expires_at > now:
            return True
        if expires_at is not None:
            active_sessions.pop(token, None)
    return False

def cleanup_old_logs(logs_dir: Path) -> None:
    try:
        now = time.time()
        three_days_sec = 3 * 24 * 60 * 60
        for path in logs_dir.glob("*.json"):
            match = re.match(r"^(\d{4}-\d{2}-\d{2})\.json$", path.name)
            if match:
                date_str = match.group(1)
                try:
                    file_time = time.mktime(time.strptime(date_str, "%Y-%m-%d"))
                    today_str = time.strftime("%Y-%m-%d", time.localtime())
                    today_time = time.mktime(time.strptime(today_str, "%Y-%m-%d"))
                    if today_time - file_time >= three_days_sec:
                        path.unlink()
                        print(f"[清理] 已删除3天前的旧日志文件: {path.name}", flush=True)
                except Exception:
                    if now - path.stat().st_mtime > three_days_sec:
                        path.unlink()
    except Exception as e:
        print(f"[清理错误] 清理旧日志失败: {e}", flush=True)

def log_to_json(level: str, module: str, message: str) -> None:
    try:
        logs_dir = DATA_DIR / "logs"
        logs_dir.mkdir(exist_ok=True, parents=True)
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        log_file = logs_dir / f"{date_str}.json"
        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "level": level,
            "module": module,
            "message": message
        }
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        cleanup_old_logs(logs_dir)
    except Exception as e:
        print(f"[Log Error] Failed to write JSON log: {e}", flush=True)

def set_state(**updates: Any) -> None:
    with lock:
        write_json(STATE_FILE, get_state(updates))

def get_state(updates: dict[str, Any] | None = None) -> dict[str, Any]:
    global active_openvpn_node_id, is_connecting
    state = read_json(STATE_FILE, {})
    state["active_openvpn_node_id"] = active_openvpn_node_id
    state["active_node_transport"] = active_node_transport
    state["is_connecting"] = is_connecting
    state.setdefault("api_url", API_URL)
    state["target_valid_nodes"] = TARGET_VALID_NODES
    state["target_valid_countries"] = TARGET_VALID_COUNTRIES
    state["target_reachable_nodes"] = TARGET_REACHABLE_NODES
    state["target_redundant_countries"] = TARGET_REDUNDANT_COUNTRIES
    state.setdefault("publicvpnlist_url", PUBLICVPNLIST_URL)
    state.setdefault("publicvpnlist_data_url", PUBLICVPNLIST_DATA_URL)
    state.setdefault("publicvpnlist_limit", PUBLICVPNLIST_LIMIT)
    state.setdefault("publicvpnlist_filter_candidates", PUBLICVPNLIST_FILTER_CANDIDATES)
    state.setdefault("publicvpnlist_max_config_bytes", PUBLICVPNLIST_MAX_CONFIG_BYTES)
    state.setdefault("publicvpnlist_max_country_pages", PUBLICVPNLIST_MAX_COUNTRY_PAGES)
    state.setdefault("vpngate_mirrors_enabled", VPNGATE_MIRRORS_ENABLED)
    state.setdefault("vpngate_mirrors_url", VPNGATE_MIRRORS_URL)
    state.setdefault("vpngate_mirror_limit", VPNGATE_MIRROR_LIMIT)
    state.setdefault("vpngate_pool_enabled", VPNGATE_POOL_ENABLED)
    state.setdefault("vpngate_pool_index_url", VPNGATE_POOL_INDEX_URL)
    state.setdefault("vpngate_pool_cdn_base", VPNGATE_POOL_CDN_BASE)
    state.setdefault("vpngate_pool_raw_base", VPNGATE_POOL_RAW_BASE)
    state.setdefault("vpngate_pool_limit", VPNGATE_POOL_LIMIT)
    state.setdefault("vpngate_pool_only_verified", VPNGATE_POOL_ONLY_VERIFIED)
    state.setdefault("autoovpn_enabled", AUTOOVPN_ENABLED)
    state.setdefault("autoovpn_url", AUTOOVPN_URL)
    state.setdefault("autoovpn_fallback_url", AUTOOVPN_FALLBACK_URL)
    state.setdefault("proxy_pool_enabled", PROXY_POOL_ENABLED)
    state.setdefault("proxy_test_timeout_seconds", PROXY_TEST_TIMEOUT_SECONDS)
    state.setdefault("monosans_enabled", MONOSANS_ENABLED)
    state.setdefault("monosans_url", MONOSANS_URL)
    state.setdefault("monosans_limit", MONOSANS_LIMIT)
    state.setdefault("proxyscrape_enabled", PROXYSCRAPE_ENABLED)
    state.setdefault("proxyscrape_url", PROXYSCRAPE_URL)
    state.setdefault("proxyscrape_limit", PROXYSCRAPE_LIMIT)
    state["vpngate_snapshots_enabled"] = VPNGATE_SNAPSHOTS_ENABLED
    state["extra_proxy_sources"] = list(EXTRA_PROXY_SOURCES) if PROXY_POOL_ENABLED else []
    state["extra_proxy_limit"] = EXTRA_PROXY_LIMIT
    state.setdefault("proxifly_enabled", PROXIFLY_ENABLED)
    state.setdefault("proxifly_socks5_url", PROXIFLY_SOCKS5_URL)
    state.setdefault("proxifly_https_url", PROXIFLY_HTTPS_URL)
    state.setdefault("proxifly_limit", PROXIFLY_LIMIT)
    state.setdefault("allow_openvpn_proxy_flag", ALLOW_OPENVPN_PROXY_FLAG)
    state.pop("ippure_url", None)  # A custom URL may contain private query parameters.
    state["ippure_enabled"] = bool(IPPURE_ENABLED and IPPURE_URL)
    state["ippure_timeout_seconds"] = IPPURE_TIMEOUT_SECONDS
    state["ippure_max_fraud_score"] = IPPURE_MAX_FRAUD_SCORE
    state["iplark_enabled"] = IPLARK_ENABLED
    state.setdefault("connectivity_check_enabled", CONNECTIVITY_CHECK_ENABLED)
    state.setdefault("connectivity_check_url", CONNECTIVITY_CHECK_URL)
    state.setdefault("connectivity_check_timeout_seconds", CONNECTIVITY_CHECK_TIMEOUT_SECONDS)
    state.setdefault("proxy_degrade_fail_threshold", proxy_server.PROXY_DEGRADE_FAIL_THRESHOLD)
    state.setdefault("proxy_degrade_window_seconds", proxy_server.PROXY_DEGRADE_WINDOW_SECONDS)
    state.setdefault("proxy_degrade_min_dials", proxy_server.PROXY_DEGRADE_MIN_DIALS)
    state.setdefault("proxy_degrade_max_success_rate", proxy_server.PROXY_DEGRADE_MAX_SUCCESS_RATE)
    state.setdefault("ip_info_fallback_url", vpn_utils.IP_INFO_FALLBACK_URL)
    state.setdefault("ip_info_fallback_workers", vpn_utils.IP_INFO_FALLBACK_WORKERS)
    state.setdefault("max_node_list", MAX_NODE_LIST)
    state.setdefault("max_test_nodes", MAX_TEST_NODES)
    state.setdefault("max_test_workers", MAX_TEST_WORKERS)
    state.setdefault("maintenance_probe_nodes", MAINTENANCE_PROBE_NODES)
    state.setdefault("fetch_interval_seconds", FETCH_INTERVAL_SECONDS)
    state.setdefault("check_interval_seconds", CHECK_INTERVAL_SECONDS)
    state.setdefault("probe_recheck_interval_seconds", PROBE_RECHECK_INTERVAL_SECONDS)
    state.setdefault("local_proxy", f"http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}")
    state.setdefault("accepted_exit_ip_types", sorted(ACCEPTED_EXIT_IP_TYPES))
    state["min_purity_score"] = MIN_PURITY_SCORE
    state.setdefault("source_probe_order", list(SOURCE_PROBE_ORDER))
    state.setdefault("max_node_sessions", MAX_NODE_SESSIONS)
    state.setdefault("max_node_ping", MAX_NODE_PING)
    state.setdefault("min_node_speed", MIN_NODE_SPEED)
    state.setdefault("deny_node_ip_prefixes", list(DENY_NODE_IP_PREFIXES))
    state.setdefault("last_fetch_status", "not_started")
    state.setdefault("last_check_message", "")
    state.setdefault("blacklisted_nodes", 0)
    
    # Pre-populate settings inputs in UI
    ui_cfg = load_ui_config()
    state["username"] = ui_cfg.get("username", "")
    state["port"] = ui_cfg.get("port", UI_PORT)
    if updates:
        state.update(updates)
    nodes = cached_nodes()
    active = next((n for n in nodes if active_openvpn_node_id and n.get("id") == active_openvpn_node_id
                   and n.get("exit_ip") and n["exit_ip"] == state.get("proxy_ip")), {})
    state["proxy_ippure_status"] = ippure_status(active, time.time())
    if active and state.get("proxy_ok"):
        state["proxy_purity_score"] = active.get("purity_score")
        state["proxy_purity_status"] = active.get("purity_status")
    for key in vpn_utils.IPPURE_FIELDS:
        state["proxy_" + key] = active.get(key) if state["proxy_ippure_status"] == "verified" else None
    live = iplark_fields(active, active.get("exit_ip", ""), time.time())
    state["proxy_iplark_status"] = live["iplark_status"]
    state["proxy_iplark_score"] = live.get("iplark_score")
    state["proxy_iplark_checked_at"] = live.get("iplark_checked_at")
    state["source_stats"] = source_stats(nodes)
    state.update(pool_stats(nodes))
    now = time.time()
    state["coverage_history"] = coverage_metrics.append_snapshot(
        read_json(NODES_FILE.with_name("coverage_history.json"), []), state, now)
    state["stable_leaders"] = stable_leaders(nodes, now)
    state["available_nodes"] = state["high_purity_nodes"]
    state["is_maintaining"] = maintenance_lock.locked()
    state["is_connecting"] = bool(is_connecting)
    state["active_node_transport"] = active_node_transport
    state["proxy_dial_stats"] = proxy_server.get_dial_stats()

    return state

def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return value.strip("._") or "node"

def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def parse_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0

def fetch_api_text() -> str:
    return fetch_text_url(API_URL, accept="text/plain,*/*")

def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    lines = [line for line in text.splitlines() if line and not line.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    return list(csv.DictReader(lines))

def decode_config(encoded: str) -> str:
    return base64.b64decode(encoded.encode("ascii"), validate=False).decode("utf-8", errors="replace")

def fetch_bytes_url(
    url: str,
    timeout: int = 45,
    headers: dict[str, str] | None = None,
    max_bytes: int = 0,
) -> bytes:
    request_headers = {
        "User-Agent": "Mozilla/5.0 vpngate-openvpn-manager/2.0",
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
    }
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        resp_headers = getattr(response, "headers", None)
        encoding = str((resp_headers.get("Content-Encoding") if resp_headers else "") or "").strip().lower()
        if encoding == "gzip":
            with gzip.GzipFile(fileobj=response) as gz:
                data = gz.read(max_bytes + 1) if max_bytes > 0 else gz.read()
        else:
            data = response.read(max_bytes + 1) if max_bytes > 0 else response.read()
    if max_bytes > 0 and len(data) > max_bytes:
        raise RuntimeError(f"Response from {url} exceeded {max_bytes} bytes")
    return data


def fetch_text_url(url: str, timeout: int = 45, accept: str = "text/html,*/*") -> str:
    return fetch_bytes_url(url, timeout=timeout, headers={"Accept": accept}).decode("utf-8", errors="replace")


def fetch_json_url(
    url: str,
    timeout: int = 45,
    headers: dict[str, str] | None = None,
    max_bytes: int = 0,
) -> Any:
    request_headers = {"Accept": "application/json,*/*"}
    if headers:
        request_headers.update(headers)
    raw = fetch_bytes_url(url, timeout=timeout, headers=request_headers, max_bytes=max_bytes)
    return json.loads(raw.decode("utf-8", errors="replace"))


_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_POOL_CONFIG_PATH_RE = re.compile(r"^pool/configs/[0-9a-f]{64}\.json$")


def is_safe_public_mirror_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in {"localhost", "vpngate.net", "www.vpngate.net"}:
        return False
    if host.endswith((".vpngate.net", ".local", ".internal")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global and not ip.is_multicast
    except ValueError:
        return "." in host


def parse_vpngate_mirror_urls(html: str, limit: int | None = None) -> list[str]:
    cap = VPNGATE_MIRROR_LIMIT if limit is None else limit
    if cap <= 0:
        return []
    urls: list[str] = []
    seen: set[str] = set()
    pattern = re.compile(r'href=["\'](https?://[^"\']+?/en/?)["\']', re.IGNORECASE)
    for match in pattern.finditer(html):
        raw_url = match.group(1).strip()
        if not is_safe_public_mirror_url(raw_url):
            continue
        api_url = re.sub(r"/en/?$", "/api/iphone/", raw_url, flags=re.IGNORECASE)
        if api_url not in seen:
            seen.add(api_url)
            urls.append(api_url)
            if len(urls) >= cap:
                break
    return urls


def fetch_vpngate_mirror_urls() -> list[str]:
    if not VPNGATE_MIRRORS_ENABLED or VPNGATE_MIRROR_LIMIT <= 0:
        return []
    html = fetch_text_url(VPNGATE_MIRRORS_URL, timeout=15)
    return parse_vpngate_mirror_urls(html, VPNGATE_MIRROR_LIMIT)


def vpngate_pool_urls(commit: str, rel_path: str, *, skykov: bool = False) -> list[str]:
    commit_clean = str(commit or "").strip().lower()
    rel_clean = str(rel_path or "").strip().lstrip("/")
    if not _HEX40_RE.fullmatch(commit_clean):
        raise RuntimeError(f"Invalid VPNGatePool commit SHA: {commit!r}")
    if not rel_clean or ".." in rel_clean.split("/"):
        raise RuntimeError(f"Invalid VPNGatePool path: {rel_path!r}")
    urls: list[str] = []
    bases = (node_feeds.SKYKOV_RAW,) if skykov else (VPNGATE_POOL_CDN_BASE, VPNGATE_POOL_RAW_BASE)
    for template in bases:
        if not template:
            continue
        candidate = template.format(commit=commit_clean, path=rel_clean)
        if candidate not in urls:
            urls.append(candidate)
    if not urls:
        raise RuntimeError("No VPNGatePool download base URL configured")
    return urls


def fetch_vpngate_pool_verified_bytes(
    commit: str,
    rel_path: str,
    expected_bytes: int,
    expected_sha256: str,
    max_bytes: int,
    timeout: int = 30,
    *,
    skykov: bool = False,
) -> bytes:
    sha_clean = str(expected_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(sha_clean):
        raise RuntimeError(f"Invalid VPNGatePool SHA-256 for {rel_path}")
    if expected_bytes <= 0 or (max_bytes > 0 and expected_bytes > max_bytes):
        raise RuntimeError(f"VPNGatePool file size out of range for {rel_path}: {expected_bytes}")
    last_error: Exception | None = None
    for url in vpngate_pool_urls(commit, rel_path, skykov=skykov):
        try:
            raw = fetch_bytes_url(
                url,
                timeout=timeout,
                headers={"Accept": "application/json,text/plain,*/*"},
                max_bytes=max(expected_bytes, max_bytes) if max_bytes > 0 else expected_bytes,
            )
            if len(raw) != expected_bytes:
                raise RuntimeError(
                    f"VPNGatePool byte length mismatch for {rel_path}: expected {expected_bytes}, got {len(raw)}"
                )
            digest = hashlib.sha256(raw).hexdigest()
            if digest != sha_clean:
                raise RuntimeError(f"VPNGatePool SHA-256 mismatch for {rel_path}")
            return raw
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"VPNGatePool fetch failed for {rel_path}: {last_error}")


def fetch_vpngate_pool_dataset(*, skykov: bool = False) -> tuple[str, list[dict[str, Any]]]:
    index_url = VPNGATE_POOL_INDEX_URL
    revision = ""
    if skykov:
        # The mirror's data_commit belongs to its origin, not to GitHub.
        # Pin the mirror revision before reading the index or any of its files.
        ref = fetch_json_url(node_feeds.SKYKOV_REF, timeout=10, max_bytes=8192)
        obj = ref.get("object") if isinstance(ref, dict) else None
        revision = str(obj.get("sha", "")) if isinstance(obj, dict) else ""
        if not _HEX40_RE.fullmatch(revision):
            raise RuntimeError("Invalid Skykov mirror revision")
        index_url = node_feeds.SKYKOV_RAW.format(commit=revision, path="pool/latest.json")
    index = fetch_json_url(index_url, timeout=20, max_bytes=65536)
    if not isinstance(index, dict):
        raise RuntimeError("VPNGatePool index response was not a JSON object")
    if index.get("kind") != "vpngate-pool" or index.get("schema_version") != 1:
        raise RuntimeError(
            f"Unsupported VPNGatePool index schema: kind={index.get('kind')!r}, version={index.get('schema_version')!r}"
        )
    commit = revision or str(index.get("data_commit") or "").strip().lower()
    if not _HEX40_RE.fullmatch(commit):
        raise RuntimeError("VPNGatePool index missing valid 40-char data_commit")
    files = index.get("files")
    servers_meta = files.get("pool/servers.json") if isinstance(files, dict) else None
    if not isinstance(servers_meta, dict):
        raise RuntimeError("VPNGatePool index missing pool/servers.json metadata")
    raw = fetch_vpngate_pool_verified_bytes(
        commit=commit,
        rel_path="pool/servers.json",
        expected_bytes=parse_int(servers_meta.get("bytes")),
        expected_sha256=str(servers_meta.get("sha256") or ""),
        max_bytes=VPNGATE_POOL_MAX_CATALOG_BYTES,
        timeout=45,
        skykov=skykov,
    )
    payload = json.loads(raw.decode("utf-8"))
    servers = payload.get("servers") if isinstance(payload, dict) else None
    if not isinstance(servers, list):
        raise RuntimeError("VPNGatePool servers.json missing servers array")
    return commit, [entry for entry in servers if isinstance(entry, dict)]


def vpngate_pool_entry_to_node(entry: dict[str, Any], commit: str) -> dict[str, Any]:
    ip = str(entry.get("ip") or "").strip()
    if not ip:
        raise ValueError("Missing IP")
    cfg = entry.get("config")
    if not isinstance(cfg, dict):
        raise ValueError("Missing config descriptor")
    cfg_path = str(cfg.get("path") or "").strip()
    cfg_sha256 = str(cfg.get("sha256") or "").strip().lower()
    cfg_bytes = parse_int(cfg.get("bytes"))
    ovpn_sha256 = str(entry.get("openvpn_config_sha256") or "").strip().lower()
    ovpn_bytes = parse_int(entry.get("openvpn_config_bytes"))
    if not _POOL_CONFIG_PATH_RE.fullmatch(cfg_path):
        raise ValueError(f"Invalid config path: {cfg_path!r}")
    if not _HEX64_RE.fullmatch(cfg_sha256) or cfg_bytes <= 0:
        raise ValueError("Invalid config envelope hash or size")
    if not _HEX64_RE.fullmatch(ovpn_sha256) or ovpn_bytes <= 0 or ovpn_bytes > PUBLICVPNLIST_MAX_CONFIG_BYTES:
        raise ValueError("Invalid decoded OpenVPN hash or size")

    country_code = str(entry.get("country_code") or "").strip().upper()
    country_name = str(entry.get("country_name") or "").strip()
    country_display = (
        country_display_name(country_name)
        or country_display_name(country_code)
        or country_name
        or country_code
    )

    remote_port = 0
    probe_targets = entry.get("probe_targets")
    if isinstance(probe_targets, list):
        for target in probe_targets:
            if isinstance(target, dict) and parse_int(target.get("port")) > 0:
                remote_port = parse_int(target.get("port"))
                break

    vpn_probe = entry.get("vpn_probe") if isinstance(entry.get("vpn_probe"), dict) else {}
    tcp_probe = entry.get("tcp_probe") if isinstance(entry.get("tcp_probe"), dict) else {}
    vpn_status = str(vpn_probe.get("status") or "").strip().lower()
    tcp_status = str(tcp_probe.get("status") or "").strip().lower()
    present = entry.get("present_in_latest_source") is True

    raw_proto = (
        vpn_probe.get("protocol")
        or entry.get("probe_reason")
        or ("tcp" if remote_port > 0 else "udp")
    )
    proto = vpn_utils.normalize_proto(str(raw_proto or ""))
    if proto not in ("tcp", "udp"):
        proto = "tcp" if remote_port > 0 else "udp"

    if vpn_status == "verified":
        upstream_fresh = True
        upstream_successes_7d = 3 if present else 2
    elif (tcp_status == "reachable" or present) and vpn_status != "failed":
        upstream_fresh = True
        upstream_successes_7d = 1
    elif vpn_status != "failed":
        upstream_fresh = False
        upstream_successes_7d = 1
    else:
        upstream_fresh = False
        upstream_successes_7d = 0

    node_id = safe_name(
        "_".join(["VGP", country_code or "XX", ip, str(remote_port), proto, ovpn_sha256[:8]])
    )
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    return {
        "id": node_id,
        "source": "vpngate_pool",
        "upstream_source": "VPNGatePool",
        "country": country_display,
        "country_short": country_code,
        "host_name": str(entry.get("hostname") or ""),
        "ip": ip,
        "score": parse_int(entry.get("score")),
        "ping": parse_int(entry.get("ping_ms")),
        "speed": parse_int(entry.get("speed_bps")) // 8,
        "sessions": parse_int(entry.get("num_vpn_sessions")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": "",
        "config_available": True,
        "config_hash": ovpn_sha256,
        "vpngate_pool_commit": commit,
        "vpngate_pool_config_path": cfg_path,
        "vpngate_pool_config_sha256": cfg_sha256,
        "vpngate_pool_config_bytes": cfg_bytes,
        "vpngate_pool_ovpn_bytes": ovpn_bytes,
        "upstream_fresh": upstream_fresh,
        "upstream_successes_7d": upstream_successes_7d,
        "proto": proto,
        "remote_host": ip,
        "remote_port": remote_port,
        "exit_ip": "",
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "last_probe_at": 0,
        "probe_successes": 0,
        "probe_failures": 0,
        "consecutive_failures": 0,
        "purity_score": 0,
        "purity_status": "unknown",
        "purity_reasons": [],
        "first_seen_at": time.time(),
        "last_seen_at": time.time(),
    }


def download_vpngate_pool_config(node: dict[str, Any]) -> str:
    skykov = node_source_name(node) == "VPNGate-Skykov"
    commit = str(node.get("vpngate_pool_commit") or "").strip().lower()
    cfg_path = str(node.get("vpngate_pool_config_path") or "").strip()
    cfg_sha256 = str(node.get("vpngate_pool_config_sha256") or "").strip().lower()
    cfg_bytes = parse_int(node.get("vpngate_pool_config_bytes"))
    expected_ovpn_hash = str(node.get("config_hash") or "").strip().lower()
    expected_ovpn_bytes = parse_int(node.get("vpngate_pool_ovpn_bytes"))
    if not _POOL_CONFIG_PATH_RE.fullmatch(cfg_path):
        raise RuntimeError(f"VPNGatePool node {node.get('id', '')} has invalid config path")
    raw = fetch_vpngate_pool_verified_bytes(
        commit=commit,
        rel_path=cfg_path,
        expected_bytes=cfg_bytes,
        expected_sha256=cfg_sha256,
        max_bytes=PUBLICVPNLIST_MAX_CONFIG_BYTES * 2,
        timeout=30,
        skykov=skykov,
    )
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("kind") != "vpngate-pool-config" or payload.get("schema_version") != 1:
        raise RuntimeError("VPNGatePool config envelope schema mismatch")
    encoded = str(payload.get("openvpn_config_base64") or "").strip()
    if not encoded:
        raise RuntimeError("VPNGatePool config envelope missing openvpn_config_base64")
    profile_bytes = base64.b64decode(encoded.encode("ascii"), validate=False)
    if expected_ovpn_bytes > 0 and len(profile_bytes) != expected_ovpn_bytes:
        raise RuntimeError(
            f"VPNGatePool profile size mismatch: expected {expected_ovpn_bytes}, got {len(profile_bytes)}"
        )
    text = validate_openvpn_profile(profile_bytes, expected_ovpn_hash)
    if skykov:
        node_feeds.snapshot_profile(text, node["ip"])
    return text


def fetch_vpngate_pool_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
    *,
    skykov: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not VPNGATE_POOL_ENABLED or (skykov and not SKYKOV_POOL_ENABLED):
        return [], rejected

    commit, entries = fetch_vpngate_pool_dataset(skykov=skykov)
    nodes: list[dict[str, Any]] = []
    observed = seen_endpoints.copy()
    observed_host_protos = {
        (parts[0], parts[2])
        for ep in observed
        if len(parts := ep.split("|")) == 3 and parts[0] and parts[2]
    }
    for entry in entries:
        if country_filter and not country_matches(
            country_filter,
            entry.get("country_name"),
            entry.get("country_code"),
        ):
            continue
        if VPNGATE_POOL_ONLY_VERIFIED:
            vpn_probe = entry.get("vpn_probe") if isinstance(entry.get("vpn_probe"), dict) else {}
            tcp_probe = entry.get("tcp_probe") if isinstance(entry.get("tcp_probe"), dict) else {}
            vpn_status = str(vpn_probe.get("status") or "").strip().lower()
            tcp_status = str(tcp_probe.get("status") or "").strip().lower()
            present = entry.get("present_in_latest_source") is True
            if vpn_status == "failed" or not (vpn_status == "verified" or tcp_status == "reachable" or present):
                rejected["unverified_or_stale"] = rejected.get("unverified_or_stale", 0) + 1
                continue
        try:
            node = vpngate_pool_entry_to_node(entry, commit)
            if skykov:
                if not is_public_ipv4(node["ip"]):
                    raise ValueError("Non-public address")
                node["upstream_source"] = "VPNGate-Skykov"
        except Exception as exc:
            rejected["invalid_record"] = rejected.get("invalid_record", 0) + 1
            print(f"[vpngate_pool] invalid record {entry.get('ip')}: {exc}", flush=True)
            continue
        endpoint_key = node_endpoint_key(node)
        host_proto = (str(node.get("ip") or ""), str(node.get("proto") or ""))
        if not endpoint_key or endpoint_key in observed or (
            parse_int(node.get("remote_port")) == 0 and host_proto in observed_host_protos
        ):
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        nodes.append(node)
        observed.add(endpoint_key)
        observed_host_protos.add(host_proto)

    if 0 < VPNGATE_POOL_LIMIT < len(nodes):
        nodes = balanced_slice(nodes, VPNGATE_POOL_LIMIT, Counter(), time.time())
    seen_endpoints.update(node_endpoint_key(node) for node in nodes)
    return nodes, rejected


def fetch_autoovpn_dataset() -> list[dict[str, Any]]:
    urls = [url for url in (AUTOOVPN_URL, AUTOOVPN_FALLBACK_URL) if url]
    last_error: Exception | None = None
    data: Any = None
    for url in dict.fromkeys(urls):
        try:
            data = fetch_json_url(url, timeout=30, max_bytes=VPNGATE_POOL_MAX_CATALOG_BYTES)
            break
        except Exception as exc:
            last_error = exc
    if data is None:
        raise RuntimeError(f"AutoOVPN fetch failed: {last_error}")

    if isinstance(data, list) and data and isinstance(data[0], dict) and isinstance(data[0].get("servers"), list):
        raw_servers = data[0]["servers"]
    elif isinstance(data, dict) and isinstance(data.get("servers"), list):
        raw_servers = data["servers"]
    elif isinstance(data, list):
        raw_servers = data
    else:
        raise RuntimeError("AutoOVPN dataset response had unexpected format")
    return [entry for entry in raw_servers if isinstance(entry, dict)]


def autoovpn_entry_to_node(entry: dict[str, Any], config_text: str) -> dict[str, Any]:
    lowered = {str(k).lower(): v for k, v in entry.items()}
    ip = str(lowered.get("ip") or "").strip()
    country_short = str(lowered.get("countryshort") or lowered.get("country_short") or "").strip().upper()
    country_long = str(lowered.get("countrylong") or lowered.get("country_long") or lowered.get("country") or "").strip()
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip)
    node_id = safe_name("_".join(["AOV", country_short or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    country_zh = (
        country_display_name(country_long)
        or country_display_name(country_short)
        or country_long
        or country_short
    )
    return {
        "id": node_id,
        "source": "autoovpn",
        "upstream_source": "AutoOVPN",
        "country": country_zh,
        "country_short": country_short,
        "host_name": str(lowered.get("hostname") or ""),
        "ip": ip or remote_host,
        "score": parse_int(lowered.get("score")),
        "ping": parse_int(lowered.get("ping")),
        "speed": parse_int(lowered.get("speed")) // 8,
        "sessions": parse_int(lowered.get("numvpnsessions") or lowered.get("sessions")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "config_hash": hashlib.sha256(config_text.encode("utf-8")).hexdigest(),
        "upstream_fresh": True,
        "upstream_successes_7d": 1,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "exit_ip": "",
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "last_probe_at": 0,
        "probe_successes": 0,
        "probe_failures": 0,
        "consecutive_failures": 0,
        "purity_score": 0,
        "purity_status": "unknown",
        "purity_reasons": [],
        "first_seen_at": time.time(),
        "last_seen_at": time.time(),
    }


def fetch_autoovpn_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not AUTOOVPN_ENABLED:
        return [], rejected

    entries = fetch_autoovpn_dataset()
    nodes: list[dict[str, Any]] = []
    for entry in entries:
        lowered = {str(k).lower(): v for k, v in entry.items()}
        country_long = lowered.get("countrylong") or lowered.get("country_long") or lowered.get("country")
        country_short = lowered.get("countryshort") or lowered.get("country_short")
        if country_filter and not country_matches(country_filter, country_long, country_short):
            continue
        ip = str(lowered.get("ip") or "").strip()
        encoded = str(lowered.get("openvpn_configdata_base64") or "").strip()
        if not ip or not encoded:
            continue
        try:
            config_text = validate_openvpn_profile(decode_config(encoded).encode("utf-8"))
        except Exception as exc:
            rejected["unsafe_config"] = rejected.get("unsafe_config", 0) + 1
            print(f"[autoovpn] rejected unsafe profile {ip}: {exc}", flush=True)
            continue
        node = autoovpn_entry_to_node(entry, config_text)
        endpoint_key = node_endpoint_key(node)
        if not endpoint_key or endpoint_key in seen_endpoints:
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        nodes.append(node)
        seen_endpoints.add(endpoint_key)
    return nodes, rejected


def is_public_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
        return bool(ip.is_global and not ip.is_multicast)
    except ValueError:
        return False


def node_transport(node: dict[str, Any]) -> str:
    return "proxy" if str(node.get("transport") or "").strip().lower() == "proxy" else "openvpn"


def proxy_entry_to_node(
    *,
    source: str,
    upstream_source: str,
    scheme: str,
    host: str,
    port: int,
    country_code: str = "",
    country_name: str = "",
    ping_ms: int = 0,
    owner: str = "",
    asn: str = "",
    upstream_fresh: bool = True,
    upstream_successes_7d: int = 1,
) -> dict[str, Any]:
    normalized_scheme = str(scheme or "").strip().lower()
    if normalized_scheme == "https":
        normalized_scheme = "http"
    if normalized_scheme not in ("socks5", "http"):
        raise ValueError(f"Unsupported proxy scheme: {scheme!r}")
    if not is_public_ipv4(host):
        raise ValueError(f"Non-public proxy host rejected: {host!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid proxy port: {port!r}")

    cc = str(country_code or "").strip().upper()
    cname = str(country_name or "").strip()
    country_zh = country_display_name(cname) or country_display_name(cc) or cname or cc
    prefix = {"monosans": "MS", "proxyscrape": "PS", "proxifly": "PF",
              "geonode": "GN", "pvlproxy": "PVP", "freshproxy": "FP", "iplocate": "IPL",
              "litport": "LP", "proxyhealth": "PH", "hproxy": "HP", "proxmint": "PM",
              "proxymonster": "PMO", "feix": "FX"}.get(source, "PRX")
    node_id = safe_name("_".join([prefix, cc or "XX", host, str(port), normalized_scheme]))
    now = time.time()
    return {
        "id": node_id,
        "source": source,
        "upstream_source": upstream_source,
        "transport": "proxy",
        "proxy_scheme": normalized_scheme,
        "country": country_zh,
        "country_short": cc,
        "host_name": "",
        "ip": host,
        "score": 0,
        "ping": max(0, parse_int(ping_ms)),
        "speed": 0,
        "sessions": 0,
        "owner": owner,
        "asn": asn,
        "as_name": owner,
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": "",
        "config_text": "",
        "config_hash": "",
        "upstream_fresh": upstream_fresh,
        "upstream_successes_7d": upstream_successes_7d,
        "proto": normalized_scheme,
        "remote_host": host,
        "remote_port": port,
        "exit_ip": "",
        "fetched_at": now,
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "last_probe_at": 0,
        "probe_successes": 0,
        "probe_failures": 0,
        "consecutive_failures": 0,
        "purity_score": 0,
        "purity_status": "unknown",
        "purity_reasons": [],
        "first_seen_at": now,
        "last_seen_at": now,
    }


def fetch_monosans_dataset() -> list[dict[str, Any]]:
    urls = [url for url in (MONOSANS_URL, MONOSANS_FALLBACK_URL) if url]
    last_error: Exception | None = None
    data: Any = None
    for url in dict.fromkeys(urls):
        try:
            data = fetch_json_url(url, timeout=30, max_bytes=VPNGATE_POOL_MAX_CATALOG_BYTES)
            break
        except Exception as exc:
            last_error = exc
    if not isinstance(data, list):
        raise RuntimeError(f"Monosans proxy dataset fetch failed: {last_error}")
    return [entry for entry in data if isinstance(entry, dict)]


def fetch_monosans_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not PROXY_POOL_ENABLED or not MONOSANS_ENABLED:
        return [], rejected

    entries = fetch_monosans_dataset()
    nodes: list[dict[str, Any]] = []
    observed = seen_endpoints.copy()
    for entry in entries:
        protocol = str(entry.get("protocol") or "").strip().lower()
        if protocol not in ("socks5", "http"):
            rejected["unsupported_protocol"] = rejected.get("unsupported_protocol", 0) + 1
            continue
        if entry.get("username") or entry.get("password"):
            rejected["auth_required"] = rejected.get("auth_required", 0) + 1
            continue
        geo = entry.get("geolocation") if isinstance(entry.get("geolocation"), dict) else {}
        country_obj = geo.get("country") if isinstance(geo.get("country"), dict) else {}
        cc = str(country_obj.get("iso_code") or "").strip().upper()
        cname = str((country_obj.get("names") or {}).get("en") or "") if isinstance(country_obj.get("names"), dict) else ""
        if country_filter and not country_matches(country_filter, cname, cc):
            continue
        asn_obj = entry.get("asn") if isinstance(entry.get("asn"), dict) else {}
        org_name = str(asn_obj.get("autonomous_system_organization") or "").strip()
        asn_num = asn_obj.get("autonomous_system_number")
        asn_str = f"AS{asn_num}" if asn_num else ""
        if org_name and any(kw in org_name.casefold() for kw in DATACENTER_PROVIDER_KEYWORDS):
            rejected["datacenter_asn"] = rejected.get("datacenter_asn", 0) + 1
            continue
        try:
            node = proxy_entry_to_node(
                source="monosans",
                upstream_source="Monosans",
                scheme=protocol,
                host=str(entry.get("host") or "").strip(),
                port=parse_int(entry.get("port")),
                country_code=cc,
                country_name=cname,
                ping_ms=int(parse_float(entry.get("timeout")) * 1000),
                owner=org_name,
                asn=asn_str,
                upstream_fresh=True,
                upstream_successes_7d=2,
            )
        except Exception:
            rejected["invalid_record"] = rejected.get("invalid_record", 0) + 1
            continue
        endpoint_key = node_endpoint_key(node)
        if not endpoint_key or endpoint_key in observed:
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        nodes.append(node)
        observed.add(endpoint_key)

    if 0 < MONOSANS_LIMIT < len(nodes):
        nodes = balanced_slice(nodes, MONOSANS_LIMIT, Counter(), time.time())
    seen_endpoints.update(node_endpoint_key(node) for node in nodes)
    return nodes, rejected


def fetch_proxyscrape_dataset() -> list[dict[str, Any]]:
    data = fetch_json_url(PROXYSCRAPE_URL, timeout=25, max_bytes=VPNGATE_POOL_MAX_CATALOG_BYTES)
    proxies = data.get("proxies") if isinstance(data, dict) else data
    if not isinstance(proxies, list):
        raise RuntimeError("ProxyScrape v4 response missing proxies list")
    return [entry for entry in proxies if isinstance(entry, dict)]


def fetch_proxyscrape_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
    history: dict[str, dict] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not PROXY_POOL_ENABLED or not PROXYSCRAPE_ENABLED:
        return [], rejected

    entries = fetch_proxyscrape_dataset()
    nodes: list[dict[str, Any]] = []
    observed = seen_endpoints.copy()
    for entry in entries:
        if entry.get("alive") is False:
            rejected["offline"] = rejected.get("offline", 0) + 1
            continue
        protocol = str(entry.get("protocol") or "").strip().lower()
        if protocol not in ("socks5", "http"):
            rejected["unsupported_protocol"] = rejected.get("unsupported_protocol", 0) + 1
            continue
        if protocol == "http" and entry.get("ssl") is not True:
            rejected["no_ssl"] = rejected.get("no_ssl", 0) + 1
            continue
        ip_data = entry.get("ip_data") if isinstance(entry.get("ip_data"), dict) else {}
        if ip_data.get("hosting") is True:
            rejected["hosting_ip"] = rejected.get("hosting_ip", 0) + 1
            continue
        if ip_data.get("proxy") is True:
            rejected["proxy_ip"] = rejected.get("proxy_ip", 0) + 1
            continue
        isp_name = str(ip_data.get("isp") or ip_data.get("org") or "").strip()
        as_text = str(ip_data.get("as") or "").strip()
        provider_text = f"{isp_name} {as_text}".casefold()
        if provider_text.strip() and any(kw in provider_text for kw in DATACENTER_PROVIDER_KEYWORDS):
            rejected["datacenter_asn"] = rejected.get("datacenter_asn", 0) + 1
            continue
        cc = str(ip_data.get("countryCode") or "").strip().upper()
        cname = str(ip_data.get("country") or "").strip()
        if country_filter and not country_matches(country_filter, cname, cc):
            continue
        asn_token = as_text.split(" ", 1)[0] if as_text.upper().startswith("AS") else ""
        avg_timeout = parse_float(entry.get("average_timeout") or entry.get("timeout"))
        try:
            node = proxy_entry_to_node(
                source="proxyscrape",
                upstream_source="ProxyScrape",
                scheme=protocol,
                host=str(entry.get("ip") or "").strip(),
                port=parse_int(entry.get("port")),
                country_code=cc,
                country_name=cname,
                ping_ms=int(avg_timeout) if avg_timeout > 20 else int(avg_timeout * 1000),
                owner=isp_name,
                asn=asn_token,
                upstream_fresh=True,
                upstream_successes_7d=2,
            )
        except Exception:
            rejected["invalid_record"] = rejected.get("invalid_record", 0) + 1
            continue
        endpoint_key = node_endpoint_key(node)
        if not endpoint_key or endpoint_key in observed:
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        nodes.append(node)
        observed.add(endpoint_key)

    if 0 < PROXYSCRAPE_LIMIT < len(nodes):
        nodes = limit_proxy_candidates(nodes, PROXYSCRAPE_LIMIT, history or {}, time.time())
    seen_endpoints.update(node_endpoint_key(node) for node in nodes)
    return nodes, rejected


def fetch_proxifly_dataset() -> list[dict[str, Any]]:
    combined: list[dict[str, Any]] = []
    errors: list[str] = []
    for default_scheme, url in (("socks5", PROXIFLY_SOCKS5_URL), ("http", PROXIFLY_HTTPS_URL)):
        if not url:
            continue
        try:
            data = fetch_json_url(url, timeout=30, max_bytes=VPNGATE_POOL_MAX_CATALOG_BYTES)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        copied = dict(item)
                        copied.setdefault("_default_scheme", default_scheme)
                        combined.append(copied)
        except Exception as exc:
            errors.append(f"{url}: {exc}")
    if not combined and errors:
        raise RuntimeError(f"Proxifly fetch failed: {'; '.join(errors)}")
    return combined


def fetch_proxifly_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not PROXY_POOL_ENABLED or not PROXIFLY_ENABLED:
        return [], rejected

    entries = fetch_proxifly_dataset()
    nodes: list[dict[str, Any]] = []
    observed = seen_endpoints.copy()
    for entry in entries:
        raw_proto = str(entry.get("protocol") or entry.get("_default_scheme") or "").strip().lower()
        scheme = "http" if raw_proto in ("http", "https") else raw_proto
        if scheme not in ("socks5", "http"):
            rejected["unsupported_protocol"] = rejected.get("unsupported_protocol", 0) + 1
            continue
        geo = entry.get("geolocation") if isinstance(entry.get("geolocation"), dict) else {}
        cc = str(geo.get("country") or "").strip().upper()
        if cc == "ZZ":
            cc = ""
        if country_filter and not country_matches(country_filter, cc):
            continue
        try:
            node = proxy_entry_to_node(
                source="proxifly",
                upstream_source="Proxifly",
                scheme=scheme,
                host=str(entry.get("ip") or "").strip(),
                port=parse_int(entry.get("port")),
                country_code=cc,
                upstream_fresh=True,
                upstream_successes_7d=2 if raw_proto == "https" else 1,
            )
        except Exception:
            rejected["invalid_record"] = rejected.get("invalid_record", 0) + 1
            continue
        endpoint_key = node_endpoint_key(node)
        if not endpoint_key or endpoint_key in observed:
            rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        nodes.append(node)
        observed.add(endpoint_key)

    if 0 < PROXIFLY_LIMIT < len(nodes):
        nodes = balanced_slice(nodes, PROXIFLY_LIMIT, Counter(), time.time())
    seen_endpoints.update(node_endpoint_key(node) for node in nodes)
    return nodes, rejected

def load_blacklist() -> dict[str, dict[str, Any]]:
    raw = read_json(BLACKLIST_FILE, {})
    if not isinstance(raw, dict):
        return {}
    now = time.time()
    cleaned = {
        str(key): value
        for key, value in raw.items()
        if isinstance(value, dict) and now - float(value.get("at", 0)) < BLACKLIST_TTL_SECONDS
    }
    if len(cleaned) != len(raw):
        write_json(BLACKLIST_FILE, cleaned)
    return cleaned

def mark_blacklisted(node: dict[str, Any], message: str) -> None:
    key = str(node.get("ip") or node.get("remote_host") or node.get("id") or "").strip()
    if not key:
        return
    blacklist = load_blacklist()
    blacklist[key] = {
        "id": node.get("id", ""),
        "ip": node.get("ip", ""),
        "remote_host": node.get("remote_host", ""),
        "reason": message,
        "at": time.time(),
    }
    write_json(BLACKLIST_FILE, blacklist)

def is_blacklisted(node: dict[str, Any], blacklist: dict[str, dict[str, Any]]) -> bool:
    keys = {
        str(node.get("id") or ""),
        str(node.get("ip") or ""),
        str(node.get("remote_host") or ""),
    }
    return any(key and key in blacklist for key in keys)

def exit_type_allowed(ip_type: str | None) -> bool:
    normalized = (ip_type or "normal").strip().lower() or "normal"
    return normalized in ACCEPTED_EXIT_IP_TYPES

def node_source_name(node: dict[str, Any]) -> str:
    source = node.get("upstream_source") or node.get("source") or "other"
    return str(source).strip() or "other"

def node_endpoint_key(node: dict[str, Any]) -> str:
    host = str(node.get("ip") or node.get("remote_host") or node.get("host") or "").strip()
    port = parse_int(node.get("remote_port") or node.get("port"))
    proto = vpn_utils.normalize_proto(node.get("proto") or node.get("transport") or "")
    return f"{host}|{port}|{proto}" if host else ""

def ippure_status(info: dict[str, Any], now: float) -> str:
    """A score is meaningful only for the measured exit and the configured provider."""
    if not IPPURE_ENABLED or not IPPURE_URL:
        return "disabled"
    status = info.get("ippure_status")
    if status != "verified":
        if status in ("mismatch", "invalid", "timeout", "unavailable", "rate_limited", "expired"):
            return status
        # Legacy measurements did not record the responding IP or check time.
        return "expired" if info.get("ippure_fraud_score") is not None else "unchecked"
    ip = info.get("exit_ip", info.get("ip"))
    if not ip or ip != info.get("ippure_ip"):
        return "mismatch"
    if info.get("ippure_source_id") != vpn_utils.ippure_source_id(IPPURE_URL):
        return "expired"
    if not vpn_utils.valid_ippure_fields(info, now):
        return "expired"
    return "verified"


def normalize_ippure(node: dict[str, Any], now: float) -> None:
    """Discard stale persisted evidence before ranking or exposing a node."""
    if ("ippure_status" not in node and "ippure_fraud_score" not in node
            and "ippure_is_broadcast" not in node and "ippure_is_residential" not in node):
        return
    status = ippure_status(node, now)
    node["ippure_status"] = status
    if status != "verified":
        had_score = node.get("ippure_fraud_score") is not None
        for key in (*vpn_utils.IPPURE_FIELDS, "ippure_ip", "ippure_source_id"):
            node.pop(key, None)
        if not had_score:
            return
    # Re-evaluate if a score expired or the operator changed the risk threshold.
    apply_purity_score(node, allow_proxy_flag=openvpn_proxy_flag_allowed(node))


def apply_purity_score(info: dict[str, Any], allow_proxy_flag: bool = False) -> dict[str, Any]:
    ip_type = str(info.get("ip_type") or "").strip().lower()
    quality = str(info.get("quality") or "").strip().lower()
    is_hosting = info.get("is_hosting")
    if is_hosting is None:
        is_hosting = ip_type == "hosting" or quality == "datacenter"
    is_hosting = bool(is_hosting)
    is_proxy = bool(info.get("is_proxy")) or ip_type == "proxy" or quality == "proxy"
    proxy_relaxed = bool(allow_proxy_flag and not is_hosting and is_proxy)
    provider_text = " ".join(
        str(info.get(key) or "")
        for key in ("owner", "asn", "as_name")
    ).casefold()
    reasons: list[str] = []

    if is_hosting or ip_type == "hosting" or quality == "datacenter":
        score = 0
        reasons.append("hosting_detected")
    elif ip_type == "proxy" or quality == "proxy":
        if proxy_relaxed:
            score = 75
        else:
            score = 5
            reasons.append("proxy_detected")
    elif ip_type == "residential":
        score = 88
    elif ip_type == "mobile":
        score = 82
    else:
        score = 0
        reasons.append("network_type_unknown")

    matched_keywords = [
        keyword
        for keyword in DATACENTER_PROVIDER_KEYWORDS
        if keyword in provider_text
    ]
    if matched_keywords:
        score = min(score, 15)
        reasons.append("provider:" + "+".join(matched_keywords[:3]))

    if not str(info.get("owner") or "").strip() and not str(info.get("as_name") or "").strip():
        score = min(score, 40)
        reasons.append("network_owner_unknown")

    if not exit_type_allowed(ip_type) and not proxy_relaxed:
        reasons.append("exit_type_not_allowed")
    if str(info.get("exit_ip") or info.get("ip") or "").startswith(DENY_NODE_IP_PREFIXES):
        score = 0
        reasons.append("blocked_exit_prefix")

    fraud_val = info.get("ippure_fraud_score")
    if (IPPURE_ENABLED and IPPURE_URL and vpn_utils.valid_ippure_score(fraud_val)
            and info.get("ippure_status", "verified") == "verified"):
        is_res = info.get("ippure_is_residential")
        is_bcast = info.get("ippure_is_broadcast")
        if is_res is False:
            score -= 22
            reasons.append("ippure_non_residential")
        if is_bcast is True:
            score -= 6
            reasons.append("broadcast_ip")
        if score > 0:
            if fraud_val > IPPURE_MAX_FRAUD_SCORE:
                score = min(score, 35)
                reasons.append(f"ippure_high_fraud:{fraud_val}")
            elif fraud_val > 35:
                score -= 12
                reasons.append(f"ippure_elevated_risk:{fraud_val}")
            elif fraud_val > 20:
                score -= 4
            elif fraud_val <= 10 and is_res is True and is_bcast is False:
                score += 8
            elif fraud_val <= 20 and is_res is True and is_bcast is False:
                score += 4

    if info.get("reachability_ok") is False:
        score -= 10
        reasons.append("reachability_failed")

    score = max(0, min(100, int(score)))
    if not ip_type or ip_type == "normal":
        status = "unknown"
    elif score >= MIN_PURITY_SCORE:
        status = "high"
    elif score >= 45:
        status = "medium"
    else:
        status = "low"

    info["is_hosting"] = is_hosting
    info["is_proxy"] = is_proxy
    info["purity_score"] = score
    info["purity_status"] = status
    info["purity_reasons"] = reasons
    return info

def openvpn_proxy_flag_allowed(node: dict[str, Any]) -> bool:
    return bool(
        ALLOW_OPENVPN_PROXY_FLAG
        and node_transport(node) == "openvpn"
        and node.get("is_hosting") is False
        and (
            str(node.get("ip_type") or "").strip().lower() == "proxy"
            or node.get("quality") == "proxy"
        )
    )

def node_quality_allowed(node: dict[str, Any]) -> bool:
    if node.get("quality") == "datacenter" or node.get("is_hosting") is True:
        return False
    strict_ok = exit_type_allowed(node.get("ip_type")) and node.get("quality") != "proxy"
    if not strict_ok and not openvpn_proxy_flag_allowed(node):
        return False
    return (
        str(node.get("purity_status") or "") == "high"
        and parse_int(node.get("purity_score")) >= MIN_PURITY_SCORE
    )

def node_ready(node: dict[str, Any], now: float | None = None) -> bool:
    """Only a successful, recent measurement through the tunnel counts."""
    if node.get("probe_status") != "available" or not node_quality_allowed(node):
        return False
    verified = float(node.get("exit_verified_at") or 0)
    current = time.time() if now is None else now
    return bool(
        node.get("exit_ip") and verified
        and (PROBE_RECHECK_INTERVAL_SECONDS <= 0 or current - verified < PROBE_RECHECK_INTERVAL_SECONDS)
        and not str(node["exit_ip"]).startswith(DENY_NODE_IP_PREFIXES)
        and not hard_candidate_reject_reason(node)
    )

def verified_exits(nodes: list[dict[str, Any]], now: float) -> dict[str, str]:
    exits: dict[str, str] = {}
    for node in nodes:
        if node_ready(node, now):
            exits[node["exit_ip"]] = node.get("exit_country") or exits.get(node["exit_ip"], "")
    return exits


def iplark_fields(info: dict, ip: str, now: float) -> dict:
    status = iplark.status(info, ip, now) if IPLARK_ENABLED else "disabled"
    if status == "verified":
        return {key: info[key] for key in iplark.FIELDS}
    if IPLARK_ENABLED and ip and ip == iplark_pending_ip:
        status = "pending"
    return {"iplark_status": status}

def pool_stats(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    now = time.time()
    ready = [n for n in nodes if node_ready(n, now)]
    exits = verified_exits(ready, now)
    reachable = verified_exits([n for n in ready if n.get("reachability_ok") is True], now)
    countries = Counter(country for country in exits.values() if country)
    connected = Counter(country for country in reachable.values() if country)
    return {
        "high_purity_nodes": len(ready),
        "valid_nodes": len(exits),
        "ippure_scored_exits": len({n["exit_ip"] for n in ready if ippure_status(n, now) == "verified"}),
        "iplark_scored_exits": len({n["exit_ip"] for n in ready
                                     if IPLARK_ENABLED and iplark.status(n, n["exit_ip"], now) == "verified"}),
        "valid_countries": len(countries),
        "valid_by_country": dict(countries),
        "reachable_nodes": len(reachable),
        "reachable_countries": len(connected),
        "reachable_by_country": dict(connected),
        "single_exit_countries": sum(value == 1 for value in connected.values()),
        "redundant_countries": sum(value >= 2 for value in connected.values()),
    }

def save_coverage_snapshot(stats: dict[str, Any]) -> None:
    path = NODES_FILE.with_name("coverage_history.json")
    with lock:
        rows = coverage_metrics.append_snapshot(read_json(path, []), stats, time.time())
        write_json(path, rows)


def coverage_loop() -> None:
    while True:
        try:
            nodes = cached_nodes()
            if nodes:
                save_coverage_snapshot(pool_stats(nodes))
        except OSError as exc:
            print(f"[coverage] {exc}", flush=True)
        time.sleep(coverage_metrics.BUCKET_SECONDS)


def stable_leaders(nodes: list[dict], now: float) -> list[dict]:
    ranked = []
    for node in nodes:
        if node.get("reachability_ok") is not True or not node_ready(node, now):
            continue
        stats = public_node(node, now)["stability"]
        if stats["checks"] >= 3 and stats["successes"] * 2 >= stats["checks"]:
            ranked.append((coverage_metrics.stability_rank(stats), node, stats))
    leaders = []
    seen = set()
    for _, node, stats in sorted(ranked, key=lambda item: item[0]):
        if node["exit_ip"] in seen:
            continue
        seen.add(node["exit_ip"])
        leaders.append({"id": node["id"], "country": node.get("exit_country", ""), **stats})
        if len(leaders) == 5:
            break
    return leaders


def needs_refill(nodes: list[dict[str, Any]], *, check_reachability: bool = False) -> bool:
    stats = pool_stats(nodes)
    if stats["valid_nodes"] < TARGET_VALID_NODES or stats["valid_countries"] < TARGET_VALID_COUNTRIES:
        return True
    return bool(check_reachability and CONNECTIVITY_CHECK_ENABLED and (
        stats["reachable_nodes"] < min(TARGET_VALID_NODES, TARGET_REACHABLE_NODES)
        or stats["reachable_countries"] < TARGET_VALID_COUNTRIES
        or stats["redundant_countries"] < min(TARGET_VALID_COUNTRIES, TARGET_REDUNDANT_COUNTRIES)
    ))


def needs_fast_refill(nodes: list[dict[str, Any]]) -> bool:
    # Keep the emergency interval independent of the higher coverage goals.
    stats = pool_stats(nodes)
    return (stats["valid_nodes"] < min(100, TARGET_VALID_NODES)
            or stats["valid_countries"] < min(50, TARGET_VALID_COUNTRIES))

def finalize_probe_result(
    base: dict[str, Any],
    ok: bool,
    message: str,
    latency_ms: int,
    enrichment: dict[str, Any] | None = None,
    *,
    dropped: bool = False,
) -> dict[str, Any]:
    now = time.time()
    result: dict[str, Any] = {
        "latency_ms": latency_ms,
        "probe_message": message,
        "probed_at": now,
        "last_probe_at": now,
    }
    if enrichment is not None:
        result["exit_ip"] = enrichment.get("ip", "")
        # A previous endpoint's reachability is not evidence for a new check.
        result["reachability_ok"] = enrichment.get("reachability_ok")
        result["reachability_ms"] = enrichment.get("reachability_ms", 0)
        for key in ("owner", "asn", "as_name", "location", "ip_type", "quality", "exit_country"):
            result[key] = enrichment.get(key, "")
        for key in ("is_proxy", "is_hosting", "is_mobile"):
            result[key] = enrichment.get(key)
        # node.update() must replace the whole previous assessment, even on a miss.
        status = ippure_status(enrichment, now)
        if status == "verified" and result["exit_ip"] != enrichment.get("ippure_ip"):
            status = "mismatch"
        result.update({key: enrichment.get(key) if status == "verified" else None
                       for key in IPPURE_NODE_FIELDS})
        result["ippure_status"] = status
        # Browser checks run separately from routine health tests. Reuse a
        # result only for the same measured exit, never for a rotating IP.
        result.update(iplark.node_fields(base, enrichment, result["exit_ip"], now))
        allow_proxy = bool(ALLOW_OPENVPN_PROXY_FLAG and node_transport(base) == "openvpn")
        apply_purity_score(result, allow_proxy_flag=allow_proxy)
        effective = {**base, **result}
        if ok and (not result["exit_ip"] or not node_quality_allowed(effective)):
            ok = False
            reasons = ", ".join(result.get("purity_reasons") or []) or "quality_policy"
            result["probe_message"] = f"Rejected by IP quality policy: {reasons}"
    else:
        ok = False
        for key in (
            "owner", "asn", "as_name", "location", "ip_type", "quality",
            "is_proxy", "is_hosting", "is_mobile",
            *IPPURE_NODE_FIELDS,
            "reachability_ok", "reachability_ms",
            "purity_score", "purity_status", "purity_reasons",
        ):
            if key in base:
                result[key] = base.get(key)

    result["probe_status"] = "available" if ok else "unavailable"
    successes = parse_int(base.get("probe_successes"))
    failures = parse_int(base.get("probe_failures"))
    if ok:
        successes += 1
        result["last_success_at"] = now
        result["exit_verified_at"] = now
        result["consecutive_failures"] = 0
    else:
        failures += 1
        result["last_failure_at"] = now
        result["consecutive_failures"] = parse_int(base.get("consecutive_failures")) + 1
    result["probe_successes"] = successes
    result["probe_failures"] = failures
    usable = ok and (not CONNECTIVITY_CHECK_ENABLED or result.get("reachability_ok") is True)
    result["stability_samples"] = node_stability.record_sample(
        base, now, ok=usable, latency_ms=latency_ms, dropped=dropped,
    )
    return result

def include_pending_health(node: dict, *, consume: bool = False) -> None:
    """Fold buffered active checks into a copy for the UI, or into the next save."""
    with lock:
        nid = node.get("id")
        rows = pending_health_samples.pop(nid, None) if consume else pending_health_samples.get(nid)
        if rows:
            node["stability_samples"] = [*(node.get("stability_samples") or []), *rows]


def public_node(node: dict[str, Any], now: float) -> dict[str, Any]:
    """Use the same freshness and summary rules for lists and individual checks."""
    item = node.copy()
    normalize_ippure(item, now)
    item["ippure_status"] = ippure_status(item, now)
    lark = iplark_fields(item, item.get("exit_ip", ""), now)
    for key in iplark.FIELDS:
        item.pop(key, None)
    item.update(lark)
    item.pop("iplark_ip", None)
    if item.get("id") == active_openvpn_node_id:
        include_pending_health(item)
    item["stability"] = node_stability.summary(item, now)
    item["ready"] = node_ready(item, now)
    for field in ("config_text", "stability_samples", "proxy_user", "proxy_pass", "ippure_ip", "ippure_source_id"):
        item.pop(field, None)
    item["reachable"] = item["ready"] and node.get("reachability_ok") is True
    if item.get("probe_status") == "available" and not item["ready"]:
        item["probe_status"] = "not_checked"
    item["active"] = bool(active_openvpn_node_id and item.get("id") == active_openvpn_node_id)
    if item["active"] and last_active_latency > 0:
        item["latency_ms"] = last_active_latency
    return item

def enrich_exit_ip(
    ip: str,
    allow_proxy_flag: bool = False,
    extra_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "ip": ip,
        "remote_host": ip,
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
    }
    if ip:
        vpn_utils.enrich_ip_info([info])
    if extra_info:
        for key, value in extra_info.items():
            if value is not None:
                info[key] = value
    info["ip_type"] = (info.get("ip_type") or "normal").lower()
    return apply_purity_score(info, allow_proxy_flag=allow_proxy_flag)

def row_to_node(row: dict[str, str], config_text: str) -> dict[str, Any]:
    ip = row.get("IP", "")
    country_short = row.get("CountryShort", "")
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip)
    node_id = safe_name("_".join([country_short or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    
    country_long = row.get("CountryLong", "")
    country_zh = country_display_name(country_long) or country_long
    return {
        "id": node_id,
        "source": "vpngate",
        "upstream_source": "VPNGate",
        "country": country_zh,
        "country_short": country_short,
        "host_name": row.get("HostName", ""),
        "ip": ip,
        "score": parse_int(row.get("Score")),
        "ping": parse_int(row.get("Ping")),
        "speed": parse_int(row.get("Speed")),
        "sessions": parse_int(row.get("NumVpnSessions")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "exit_ip": "",
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "last_probe_at": 0,
        "probe_successes": 0,
        "probe_failures": 0,
        "consecutive_failures": 0,
        "purity_score": 0,
        "purity_status": "unknown",
        "purity_reasons": [],
        "first_seen_at": time.time(),
        "last_seen_at": time.time(),
    }

def hard_candidate_reject_reason(node: dict[str, Any]) -> str:
    ip = str(node.get("ip") or node.get("remote_host") or "")
    if DENY_NODE_IP_PREFIXES and any(ip.startswith(prefix) for prefix in DENY_NODE_IP_PREFIXES):
        return "popular_prefix"
    return ""

def clean_candidate_reject_reason(node: dict[str, Any]) -> str:
    hard_reason = hard_candidate_reject_reason(node)
    if hard_reason:
        return hard_reason
    sessions = parse_int(node.get("sessions"))
    if MAX_NODE_SESSIONS > 0 and sessions > MAX_NODE_SESSIONS:
        return "too_many_sessions"
    ping = parse_int(node.get("ping"))
    if MAX_NODE_PING > 0 and ping > MAX_NODE_PING:
        return "high_ping"
    speed = parse_int(node.get("speed"))
    if MIN_NODE_SPEED > 0 and speed > 0 and speed < MIN_NODE_SPEED:
        return "low_speed"
    return ""

def clean_node_sort_key(node: dict[str, Any]) -> tuple[int, int, int, int]:
    sessions = parse_int(node.get("sessions"))
    ping = parse_int(node.get("ping")) or 999999
    speed = parse_int(node.get("speed"))
    score = parse_int(node.get("score"))
    return (sessions, ping, -speed, -score)

def normalize_country_key(value: Any) -> str:
    text = str(value or "").strip().casefold()
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", text)

def has_cjk_text(value: Any) -> bool:
    return bool(re.search(r"[\u4e00-\u9fff]", str(value or "")))

COUNTRY_INDEX = {
    normalize_country_key(name): display
    for name, display in {**COUNTRY_NAMES, **vpn_utils.COUNTRY_CODES}.items()
}

def country_display_name(value: Any) -> str:
    raw = str(value or "").strip()
    return COUNTRY_INDEX.get(normalize_country_key(raw)) or (raw if has_cjk_text(raw) else "")


def country_matches(country_filter: str | None, *values: Any) -> bool:
    if not country_filter:
        return True
    wanted = normalize_country_key(country_display_name(country_filter) or country_filter)
    return bool(wanted) and any(
        wanted == normalize_country_key(country_display_name(value) or value)
        for value in values
    )


def publicvpnlist_country_slug(country_filter: str | None) -> str:
    raw = str(country_filter or "").strip()
    if not raw:
        return ""

    raw_key = normalize_country_key(raw)
    for english, display in COUNTRY_NAMES.items():
        if raw_key in {normalize_country_key(english), normalize_country_key(display)}:
            return PUBLICVPNLIST_COUNTRY_SLUGS.get(english, re.sub(r"[^a-z0-9]+", "-", english.lower()).strip("-"))

    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,40}", raw):
        return re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return ""

def parse_publicvpnlist_country_links(html: str, country_filter: str | None) -> list[str]:
    if not country_filter:
        return []
    urls: list[str] = []
    seen: set[str] = set()
    pattern = re.compile(r'<a[^>]+href=["\'](?P<href>/country/(?P<slug>[^/"\']+)/?)["\'][^>]*>(?P<label>.*?)</a>', re.IGNORECASE | re.DOTALL)
    for match in pattern.finditer(html):
        label = re.sub(r"<[^>]+>", " ", match.group("label"))
        label = html_lib.unescape(re.sub(r"\s+", " ", label)).strip()
        slug = match.group("slug")
        if country_matches(country_filter, label, slug):
            url = urllib.parse.urljoin(PUBLICVPNLIST_URL, match.group("href"))
            if url not in seen:
                urls.append(url)
                seen.add(url)
    return urls

def publicvpnlist_country_urls(country_filter: str | None, home_html: str) -> list[str]:
    urls = parse_publicvpnlist_country_links(home_html, country_filter)
    slug = publicvpnlist_country_slug(country_filter)
    if slug:
        url = urllib.parse.urljoin(PUBLICVPNLIST_URL, f"country/{urllib.parse.quote(slug)}/")
        if url not in urls:
            urls.append(url)
    return urls


def publicvpnlist_all_country_urls(home_html: str) -> list[str]:
    """Return every same-origin country page advertised by the directory."""
    urls: list[str] = []
    seen: set[str] = set()
    pattern = re.compile(
        r'<a[^>]+href=["\'](?P<href>/country/(?P<slug>[^/"\']+)/?)["\']',
        re.IGNORECASE,
    )
    for match in pattern.finditer(home_html):
        url = urllib.parse.urljoin(PUBLICVPNLIST_URL, match.group("href"))
        if url not in seen and publicvpnlist_same_origin(url):
            urls.append(url)
            seen.add(url)
    return urls[:PUBLICVPNLIST_MAX_COUNTRY_PAGES]

def known_country_options() -> list[str]:
    countries: dict[str, str] = {}
    for value in list(vpn_utils.COUNTRY_TRANSLATIONS.keys()) + list(COUNTRY_DISPLAY_ALIASES.keys()):
        display = country_display_name(value)
        if display and has_cjk_text(display):
            countries.setdefault(normalize_country_key(display), display)
    for node in cached_nodes():
        display = node.get("exit_country") or node.get("country") or node.get("country_short")
        if display:
            countries.setdefault(normalize_country_key(display), display)
    return sorted(countries.values())

class _PublicVPNListEntryParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.entries: list[dict[str, Any]] = []
        self.seen: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in {"a", "button"}:
            return
        values = {str(key).lower(): str(value or "") for key, value in attrs}
        prefix = "data-download-"
        if not values.get(prefix + "country"):
            return
        item_id = values.get("data-id", "")
        if not item_id:
            href = values.get("href", "")
            match = re.search(r"/download/(\d+)/?", href)
            item_id = match.group(1) if match else ""
        if not item_id or item_id in self.seen:
            return
        item = {
            "id": item_id,
            "country": values.get(prefix + "country", ""),
            "code": values.get(prefix + "code", ""),
            "host": values.get(prefix + "host", ""),
            "ip": values.get(prefix + "ip", ""),
            "speed": values.get(prefix + "speed", ""),
            "latency": values.get(prefix + "latency", ""),
            "proto": values.get(prefix + "proto", ""),
            "port": values.get(prefix + "port", ""),
            "score": values.get(prefix + "score", ""),
        }
        self.entries.append(item)
        self.seen.add(item_id)


def parse_publicvpnlist_entries(html: str) -> list[dict[str, Any]]:
    parser = _PublicVPNListEntryParser()
    parser.feed(html)
    parser.close()
    return parser.entries

def publicvpnlist_same_origin(url: str) -> bool:
    base = urllib.parse.urlsplit(PUBLICVPNLIST_URL)
    candidate = urllib.parse.urlsplit(url)
    if not base.scheme or not base.hostname or candidate.scheme != base.scheme or candidate.hostname != base.hostname:
        return False
    base_port = base.port or (443 if base.scheme == "https" else 80)
    candidate_port = candidate.port or (443 if candidate.scheme == "https" else 80)
    return candidate_port == base_port

def profile_hash_matches(profile_bytes: bytes, expected: str) -> bool:
    if not expected or hashlib.sha256(profile_bytes).hexdigest() == expected:
        return True
    # PublicVPNList hashes the original file, then may append this TLS safeguard.
    # Accept that exact standalone line only. Keep it in the cached/running profile.
    for suffix in (b"remote-cert-tls server\n", b"remote-cert-tls server\r\n"):
        if profile_bytes.endswith(b"\n" + suffix):
            return hashlib.sha256(profile_bytes[:-len(suffix)]).hexdigest() == expected
    return False


def validate_openvpn_profile(profile_bytes: bytes, expected_hash: str = "") -> str:
    if len(profile_bytes) > PUBLICVPNLIST_MAX_CONFIG_BYTES:
        raise RuntimeError(
            f"PublicVPNList profile is too large: {len(profile_bytes)} bytes"
        )
    expected = str(expected_hash or "").strip().lower()
    if not profile_hash_matches(profile_bytes, expected):
        raise RuntimeError("PublicVPNList profile hash mismatch")

    profile_text = profile_bytes.decode("utf-8")
    dangerous_directives = {
        "config",
        "cd",
        "daemon",
        "log",
        "log-append",
        "writepid",
        "status",
        "iproute",
        "auth-user-pass-verify",
        "client-connect",
        "down",
        "learn-address",
        "management",
        "management-client",
        "management-query-passwords",
        "plugin",
        "route-pre-down",
        "route-up",
        "script-security",
        "tls-verify",
        "up",
    }
    for raw_line in profile_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        directive = line.split(None, 1)[0].lower().strip("'\"")
        if directive.startswith("--"):
            directive = directive[2:]
        if directive in dangerous_directives:
            raise RuntimeError(f"PublicVPNList profile contains blocked directive: {directive}")
    return profile_text

def download_publicvpnlist_config(entry_id: str, expected_hash: str = "") -> str:
    token_url = urllib.parse.urljoin(PUBLICVPNLIST_URL, "get_token.php")
    form_data = urllib.parse.urlencode({"id": str(entry_id)}).encode("utf-8")
    request = urllib.request.Request(
        token_url,
        data=form_data,
        headers={
            "User-Agent": "Mozilla/5.0 vpngate-openvpn-manager/2.0",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        token_data = json.loads(response.read().decode("utf-8", errors="replace"))
    download_url = token_data.get("url")
    token = token_data.get("token")
    if not download_url and token:
        download_url = f"download.php?token={urllib.parse.quote(str(token))}"
    if not download_url:
        error = token_data.get("error") or token_data.get("message")
        detail = f": {error}" if error else "."
        raise RuntimeError(f"PublicVPNList token response did not include a download URL{detail}")
    download_url = urllib.parse.urljoin(PUBLICVPNLIST_URL, str(download_url))
    if not publicvpnlist_same_origin(str(download_url)):
        raise RuntimeError(f"PublicVPNList returned an off-site profile URL: {download_url}")
    profile_request = urllib.request.Request(
        str(download_url),
        headers={
            "User-Agent": "Mozilla/5.0 vpngate-openvpn-manager/2.0",
            "Accept": "application/x-openvpn-profile,text/plain,*/*",
            "Cache-Control": "no-cache",
        },
    )
    with urllib.request.urlopen(profile_request, timeout=30) as response:
        final_url = str(response.geturl() or download_url)
        if not publicvpnlist_same_origin(final_url):
            raise RuntimeError(f"PublicVPNList profile redirected off-site: {final_url}")
        profile_bytes = response.read(PUBLICVPNLIST_MAX_CONFIG_BYTES + 1)
    return validate_openvpn_profile(profile_bytes, expected_hash)

def publicvpnlist_endpoint_key(entry: dict[str, Any]) -> str:
    return node_endpoint_key(entry)

def publicvpnlist_entry_to_node(entry: dict[str, Any], config_text: str = "") -> dict[str, Any]:
    ip = str(entry.get("ip") or entry.get("host") or "")
    country_name = str(entry.get("countryName") or entry.get("country") or "")
    country_code = str(entry.get("code") or entry.get("country") or "").upper().replace("-", "_")
    country_display = country_display_name(country_name) or country_display_name(country_code) or country_name or country_code
    entry_port = parse_int(entry.get("port"))
    entry_proto = vpn_utils.normalize_proto(entry.get("proto") or entry.get("transport") or "unknown")
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip) if config_text else (ip, entry_port, entry_proto)
    if not remote_host:
        remote_host = ip
    if not remote_port:
        remote_port = entry_port
    if not proto or proto == "unknown":
        proto = entry_proto

    speed_mbps = entry.get("checkerMeasuredThroughputMbps")
    if speed_mbps is None:
        speed_mbps = entry.get("speed")
    if speed_mbps is None:
        speed_mbps = entry.get("sourceReportedSpeedMbps") or 0
    latency = entry.get("checkerMeasuredTunnelRttMs")
    if latency is None:
        latency = entry.get("latency")
    if latency is None:
        latency = entry.get("sourceReportedPingMs") or 0
    pvl_id = str(entry.get("id") or "")
    node_id = safe_name("_".join(["PVL", pvl_id or country_code or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    upstream_source = str(entry.get("source") or entry.get("source_name") or "").strip()
    detail_url = str(entry.get("detailUrl") or entry.get("server_page_url") or "")
    if detail_url.startswith("/"):
        detail_url = urllib.parse.urljoin(PUBLICVPNLIST_URL, detail_url)
    return {
        "id": node_id,
        "source": "publicvpnlist",
        "upstream_source": upstream_source,
        "country": country_display,
        "country_short": country_code,
        "host_name": str(entry.get("host") or ""),
        "ip": ip,
        "score": parse_int(entry.get("technicalQualityScore") or entry.get("score")),
        "ping": parse_int(latency),
        "speed": int(parse_float(speed_mbps) * 1000 * 1000 / 8),
        "sessions": parse_int(entry.get("sessions")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "config_available": bool(entry.get("configAvailable", True)),
        "config_hash": str(entry.get("configHash") or entry.get("config_sha256") or ""),
        "upstream_fresh": entry.get("isFresh") is True and entry.get("lastCheckOk") is True,
        "upstream_successes_7d": parse_int(entry.get("successfulChecks7d")),
        "publicvpnlist_numeric_id": parse_int(entry.get("id")),
        "publicvpnlist_detail_url": detail_url,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "exit_ip": "",
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "last_probe_at": 0,
        "probe_successes": 0,
        "probe_failures": 0,
        "consecutive_failures": 0,
        "purity_score": 0,
        "purity_status": "unknown",
        "purity_reasons": [],
        "first_seen_at": time.time(),
        "last_seen_at": time.time(),
    }

def fetch_publicvpnlist_dataset() -> list[dict[str, Any]]:
    separator = "&" if "?" in PUBLICVPNLIST_DATA_URL else "?"
    url = f"{PUBLICVPNLIST_DATA_URL}{separator}v={int(time.time())}"
    data = fetch_json_url(
        url,
        timeout=60,
        headers={
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": PUBLICVPNLIST_URL,
        },
    )
    if not isinstance(data, list):
        raise RuntimeError("PublicVPNList full dataset response was not a JSON array")
    return [entry for entry in data if isinstance(entry, dict)]

def ensure_node_config(node: dict[str, Any]) -> str:
    def validated_cached(raw: bytes) -> str:
        text = validate_openvpn_profile(raw, str(node.get("config_hash") or "").strip().lower())
        if node_source_name(node) == "VPNGate-Skykov":
            node_feeds.snapshot_profile(text, node["ip"])
        return text

    config_text = str(node.get("config_text") or "")
    if config_text.strip():
        return validated_cached(config_text.encode("utf-8"))

    config_file = str(node.get("config_file") or "").strip()
    if config_file:
        config_path = Path(config_file)
        try:
            with config_path.open("rb") as stream:
                cached_bytes = stream.read(PUBLICVPNLIST_MAX_CONFIG_BYTES + 1)
            expected_hash = str(node.get("config_hash") or "").strip().lower()
            if cached_bytes.strip() and profile_hash_matches(cached_bytes, expected_hash):
                cached_config = validated_cached(cached_bytes)
                node["config_text"] = cached_config
                return cached_config
        except OSError:
            pass

    source_kind = str(node.get("source") or "").lower()
    expected_port = parse_int(node.get("remote_port"))
    expected_proto = vpn_utils.normalize_proto(node.get("proto") or "unknown")
    if source_kind == "publicvpnlist":
        numeric_id = parse_int(node.get("publicvpnlist_numeric_id"))
        if numeric_id <= 0:
            raise RuntimeError(f"PublicVPNList node {node.get('id', '')} has no downloadable profile ID")
        config_text = download_publicvpnlist_config(
            str(numeric_id),
            expected_hash=str(node.get("config_hash") or ""),
        )
        if not config_text.strip():
            raise RuntimeError(f"PublicVPNList node {numeric_id} returned an empty profile")
    elif source_kind == "vpngate_pool":
        config_text = download_vpngate_pool_config(node)
        if not config_text.strip():
            raise RuntimeError(f"VPNGatePool node {node.get('id', '')} returned an empty profile")
    else:
        raise RuntimeError(f"Node {node.get('id', '')} has no OpenVPN configuration")

    remote_host, remote_port, proto = vpn_utils.parse_remote(
        config_text,
        str(node.get("ip") or node.get("remote_host") or ""),
    )
    node["config_text"] = config_text
    node["remote_host"] = remote_host or node.get("ip") or ""
    node["remote_port"] = remote_port or parse_int(node.get("remote_port"))
    node["proto"] = proto if proto != "unknown" else node.get("proto") or "unknown"

    if expected_port and remote_port and expected_port != remote_port:
        raise RuntimeError(
            f"{source_kind} profile port mismatch: expected {expected_port}, got {remote_port}"
        )
    if expected_proto != "unknown" and proto != "unknown" and expected_proto != proto:
        raise RuntimeError(
            f"{source_kind} profile protocol mismatch: expected {expected_proto}, got {proto}"
        )

    if not config_file:
        raise RuntimeError(f"Node {node.get('id', '')} has no config path")
    config_path = Path(config_file)
    config_path.parent.mkdir(exist_ok=True, parents=True)
    write_private_config(config_path, config_text)
    return config_text

def fetch_publicvpnlist_html_fallback(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    home_html = fetch_text_url(PUBLICVPNLIST_URL, timeout=45)
    page_htmls: list[str] = []
    if country_filter:
        for url in publicvpnlist_country_urls(country_filter, home_html):
            try:
                page_htmls.append(fetch_text_url(url, timeout=45))
            except Exception as exc:
                rejected["country_page_failed"] = rejected.get("country_page_failed", 0) + 1
                print(f"[publicvpnlist] country page failed {url}: {exc}", flush=True)
        if not page_htmls:
            page_htmls.append(home_html)
    else:
        # The home page only shows a small sample. If the JSON endpoint is
        # unavailable, fan out across all advertised country pages so rare
        # regions remain discoverable instead of being silently dropped.
        country_urls = publicvpnlist_all_country_urls(home_html)
        page_htmls.append(home_html)
        if country_urls:
            def fetch_country_page(url: str) -> str:
                return fetch_text_url(url, timeout=20)

            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(12, len(country_urls))
            ) as executor:
                futures = {executor.submit(fetch_country_page, url): url for url in country_urls}
                for future in concurrent.futures.as_completed(futures):
                    url = futures[future]
                    try:
                        page_htmls.append(future.result())
                    except Exception as exc:
                        rejected["country_page_failed"] = rejected.get("country_page_failed", 0) + 1
                        print(f"[publicvpnlist] country page failed {url}: {exc}", flush=True)

    entries: list[dict[str, Any]] = []
    seen_entry_ids: set[str] = set()
    for html in page_htmls:
        for entry in parse_publicvpnlist_entries(html):
            entry_id = str(entry.get("id") or "")
            if not entry_id or entry_id in seen_entry_ids:
                continue
            if country_filter and not country_matches(country_filter, entry.get("country"), entry.get("code")):
                continue
            entries.append(entry)
            seen_entry_ids.add(entry_id)

    return publicvpnlist_nodes(entries, blacklist, seen_endpoints, country_filter, rejected)


def fetch_publicvpnlist_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    try:
        entries = fetch_publicvpnlist_dataset()
    except Exception as exc:
        print(f"[publicvpnlist] full dataset failed, using HTML fallback: {exc}", flush=True)
        fallback_nodes, fallback_rejected = fetch_publicvpnlist_html_fallback(
            blacklist,
            seen_endpoints,
            country_filter,
        )
        fallback_rejected["full_dataset_fallback"] = 1
        return fallback_nodes, fallback_rejected

    return publicvpnlist_nodes(entries, blacklist, seen_endpoints, country_filter, {})

def publicvpnlist_nodes(
    entries: list[dict[str, Any]],
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None,
    rejected: dict[str, int],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    nodes = []
    observed = seen_endpoints.copy()
    for entry in entries:
        if not entry.get("active", True):
            rejected["inactive"] = rejected.get("inactive", 0) + 1
            continue
        if entry.get("configAvailable") is False:
            rejected["no_config"] = rejected.get("no_config", 0) + 1
            continue
        if country_filter and not country_matches(
            country_filter,
            entry.get("countryName"),
            entry.get("country"),
            entry.get("code"),
        ):
            continue
        ip = str(entry.get("ip") or entry.get("host") or "")
        endpoint_key = publicvpnlist_endpoint_key(entry)
        if not ip or not endpoint_key or endpoint_key in observed:
            if endpoint_key and endpoint_key in observed:
                rejected["duplicate"] = rejected.get("duplicate", 0) + 1
            continue
        try:
            node = publicvpnlist_entry_to_node(entry)
        except Exception as exc:
            rejected["invalid_record"] = rejected.get("invalid_record", 0) + 1
            print(f"[publicvpnlist] invalid record {entry.get('id')}: {exc}", flush=True)
            continue
        if is_blacklisted(node, blacklist):
            rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
            continue
        hard_reason = hard_candidate_reject_reason(node)
        if hard_reason:
            rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
            continue
        if PUBLICVPNLIST_FILTER_CANDIDATES:
            reject_reason = clean_candidate_reject_reason(node)
            if reject_reason:
                rejected[reject_reason] = rejected.get(reject_reason, 0) + 1
                continue
        nodes.append(node)
        observed.add(endpoint_key)
    if 0 < PUBLICVPNLIST_LIMIT < len(nodes):
        nodes = balanced_slice(nodes, PUBLICVPNLIST_LIMIT, Counter(), time.time())
    seen_endpoints.update(node_endpoint_key(node) for node in nodes)
    return nodes, rejected

def _fetch_extra_rows(source: str, country_code: str, page: int) -> list:
    if source in node_feeds.SNAPSHOTS:
        platform = node_feeds.GRANK_PLATFORMS[page - 1] if source == "VPNGate-Grank" else ""
        url = node_feeds.SNAPSHOTS[source].format(platform=platform)
        if source == "VPNGate-Zdev":
            payload = fetch_json_url(url, timeout=18, max_bytes=16 * 1024 * 1024)
            rows = node_feeds.zdev_rows(payload, time.time())
        elif source == "VPNGate-AJX":
            metadata = fetch_json_url(node_feeds.AJX_METADATA, timeout=8, max_bytes=32 * 1024)
            raw = fetch_bytes_url(url, timeout=12, max_bytes=4 * 1024 * 1024)
            rows = node_feeds.ajx_rows(raw, metadata, time.time())
        else:
            raw = fetch_bytes_url(url, timeout=12, max_bytes=4 * 1024 * 1024)
            text = raw.decode("utf-8-sig")
            expected = None
            if platform:
                text, expected = node_feeds.grank_csv(text, platform, time.time())
            elif source == "VPNGate-Thiha":
                metadata = fetch_json_url(node_feeds.THIHA_METADATA, timeout=8, max_bytes=32 * 1024)
                expected = node_feeds.thiha_count(metadata, time.time())
            rows = parse_vpngate_rows(text)
            if (not rows or "OpenVPN_ConfigData_Base64" not in rows[0]
                    or (expected is not None and len(rows) != expected)):
                raise ValueError("Invalid VPNGate snapshot")
        if country_code:
            rows = [r for r in rows if r.get("CountryShort") == country_code]
        return rows[:MAX_SCAN_ROWS] if MAX_SCAN_ROWS > 0 else rows
    if source in node_feeds.JSON_DIRECTORIES:
        return node_feeds.json_directory(source, fetch_json_url)
    if source == "PVLProxy":
        return node_feeds.pvl_proxy_directory(fetch_json_url)
    if source == "GeoNode":
        url = node_feeds.geonode_url(page, country_code)
        payload = fetch_json_url(url, timeout=12, max_bytes=2 * 1024 * 1024)
        if page > 1 and isinstance(payload, dict) and payload.get("data") == []:
            return []
        return node_feeds.public_rows(payload, "data")
    if source == "FreshProxy":
        return node_feeds.public_rows(fetch_json_url(node_feeds.FRESH_PROXY, timeout=12, max_bytes=4 * 1024 * 1024))
    if source == "IPLocate":
        if country_code not in vpn_utils.COUNTRY_CODES:
            return []
        url = node_feeds.IPLOCATE.format(country=country_code)
        return node_feeds.iplocate_rows(fetch_bytes_url(url, timeout=12, max_bytes=512 * 1024), country_code)
    raise ValueError("Unknown directory")


def _snapshot_node(source: str, row: dict) -> dict:
    ip = row["IP"]
    if not is_public_ipv4(ip) or not re.fullmatch(r"[A-Z]{2}", row["CountryShort"]):
        raise ValueError("invalid_record")
    encoded = row["OpenVPN_ConfigData_Base64"]
    try:
        raw = base64.b64decode(encoded, validate=True)
        text = node_feeds.snapshot_profile(validate_openvpn_profile(raw), ip)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise ValueError("unsafe_profile") from exc
    node = row_to_node(row, text)
    if source == "VPNGate-AJX" and (type(row["Port"]) is not int or row["Port"] != node["remote_port"]
                                    or row["Protocol"] != node["proto"]):
        raise ValueError("invalid_record")
    node["source"] = "vpngate_snapshot"
    node["upstream_source"] = source
    node["country"] = country_display_name(row["CountryShort"]) or node["country"]
    node["config_hash"] = hashlib.sha256(text.encode()).hexdigest()
    return node


def _extra_proxy_node(source: str, row: dict, now: float) -> dict:
    host = row.get("host" if source == "ProxyHealth" else "ip")
    if not host or not row.get("port"):
        raise ValueError("invalid_record")
    if any(row.get(key) for key in ("username", "password", "user", "auth", "has_auth", "auth_user", "auth_pass")):
        raise ValueError("auth_required")
    record = node_feeds.PROXY_PARSERS[source](row, now)
    cc = str(record.country or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", cc) or cc == "ZZ":
        raise ValueError("invalid_record")
    provider = f"{record.owner} {row.get('isp') or ''} {record.asn}".casefold()
    if any(keyword in provider for keyword in DATACENTER_PROVIDER_KEYWORDS):
        raise ValueError("datacenter_asn")
    port = str(row["port"])
    if not re.fullmatch(r"[0-9]{1,5}", port):
        raise ValueError("invalid_record")
    return proxy_entry_to_node(
        source=source.casefold(), upstream_source=source, scheme=record.scheme,
        host=str(host).strip(), port=int(port), country_code=cc,
        ping_ms=record.latency, owner=record.owner, asn=record.asn,
        upstream_fresh=record.fresh, upstream_successes_7d=0,
    )


def fetch_extra_candidates(blacklist: dict, seen_endpoints: set[str],
                           country_filter: str | None = None,
                           history: dict[str, dict] | None = None,
                           priority_codes: tuple[str, ...] = ()) -> tuple[list[dict], dict]:
    """Fetch independently, then deduplicate in fixed order regardless of network timing."""
    sources = list(node_feeds.SNAPSHOTS) if VPNGATE_SNAPSHOTS_ENABLED else []
    if PROXY_POOL_ENABLED:
        sources.extend(s for s in node_feeds.PROXY_PARSERS if s.casefold() in EXTRA_PROXY_SOURCES)
    code = ""
    if country_filter:
        code = next((cc for cc in vpn_utils.COUNTRY_CODES if country_matches(country_filter, cc)), "")
    if not code and "IPLocate" in sources:
        sources.remove("IPLocate")
    if not sources:
        return [], {}
    groups = defaultdict(list)
    rejected = Counter()
    pages = {"VPNGate-Grank": range(1, len(node_feeds.GRANK_PLATFORMS) + 1)}
    priority = set()
    if not code:
        pages["GeoNode"] = range(1, 3)
        if not country_filter and "GeoNode" in sources:
            priority = {cc for cc in priority_codes[:5] if cc in vpn_utils.COUNTRY_CODES}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        jobs = [(source, page, executor.submit(_fetch_extra_rows, source, code, page))
                for source in sources for page in pages.get(source, (1,))]
        regional = [(cc, executor.submit(_fetch_extra_rows, "GeoNode", cc, 1)) for cc in sorted(priority)]
        for source, page, future in jobs:
            try:
                rows = future.result()
                groups[source].extend(rows)
                if (source == "GeoNode" and not code and 2 <= page < node_feeds.GEONODE_MAX_PAGES
                        and len(rows) == node_feeds.GEONODE_PAGE_SIZE):
                    jobs.append((source, page + 1, executor.submit(_fetch_extra_rows, source, code, page + 1)))
            except Exception as exc:
                rejected[f"{source}_fetch_error"] += 1
                log_to_json("WARNING", "Main", f"{source} directory failed: {exc}")
        for cc, future in regional:
            try:
                groups["GeoNode"].extend(row for row in future.result()
                                         if isinstance(row, dict) and row.get("country") == cc)
            except Exception as exc:
                rejected[f"GeoNode_{cc}_fetch_error"] += 1
                log_to_json("WARNING", "Main", f"GeoNode {cc} directory failed: {exc}")

    now = time.time()
    nodes = []
    for source in sources:
        snapshot = source in node_feeds.SNAPSHOTS
        observed = set()
        batch = []
        for row in groups[source]:
            if not isinstance(row, dict):
                rejected[f"{source}_invalid_record"] += 1
                continue
            try:
                node = _snapshot_node(source, row) if snapshot else _extra_proxy_node(source, row, now)
            except (TypeError, KeyError, ValueError, OverflowError) as exc:
                reason = str(exc)
                if reason not in {"unsafe_profile", "unsupported_protocol", "low_uptime", "invalid_record",
                                  "datacenter_asn", "auth_required", "stale", "unverified_https",
                                  "shared_exit", "network_risk", "offline"}:
                    reason = "invalid_record"
                rejected[f"{source}_{reason}"] += 1
                continue
            if country_filter and not country_matches(country_filter, node["country_short"], node["country"]):
                continue
            key = node_endpoint_key(node)
            if key in seen_endpoints or key in observed:
                rejected[f"{source}_duplicate"] += 1
                continue
            reason = "blacklisted" if is_blacklisted(node, blacklist) else hard_candidate_reject_reason(node)
            if reason:
                rejected[f"{source}_{reason}"] += 1
                continue
            observed.add(key)
            batch.append(node)
        if not snapshot and 0 < EXTRA_PROXY_LIMIT < len(batch):
            quota = EXTRA_PROXY_LIMIT // 5 if source == "GeoNode" and priority else 0
            preferred = []
            if quota:
                preferred = limit_proxy_candidates(
                    [n for n in batch if n["country_short"] in priority], quota, history or {}, now)
                used = {n["ip"] for n in preferred}
                batch = [n for n in batch if n["ip"] not in used]
            batch = preferred + limit_proxy_candidates(batch, EXTRA_PROXY_LIMIT - len(preferred), history or {}, now)
        seen_endpoints.update(node_endpoint_key(n) for n in batch)
        nodes.extend(batch)
        log_to_json("INFO", "Main", f"{source} returned {len(batch)} new candidate endpoints.")
    return nodes, dict(rejected)


def fetch_candidates(country_filter: str | None = None) -> list[dict[str, Any]]:
    blacklist = load_blacklist()
    candidates: list[dict[str, Any]] = []
    seen_endpoints: set[str] = set()
    rejected: dict[str, int] = {}
    cached = cached_nodes()
    history = {node_endpoint_key(n): n for n in cached if n.get("ip")}
    has_cache = bool(cached)
    max_attempts = 1 if has_cache else 2
    attempts_used = 0
    vpngate_last_error: Exception | None = None

    log_to_json("INFO", "Main", "Fetching public VPN node sources...")
    log_to_json("INFO", "Main", "Fetching PublicVPNList candidates...")
    try:
        pvl_nodes, pvl_rejected = fetch_publicvpnlist_candidates(blacklist, seen_endpoints, country_filter)
        candidates.extend(pvl_nodes)
        for key, value in pvl_rejected.items():
            rejected[f"publicvpnlist_{key}"] = rejected.get(f"publicvpnlist_{key}", 0) + value
        log_to_json("INFO", "Main", f"PublicVPNList returned {len(pvl_nodes)} candidates.")
    except Exception as exc:
        rejected["publicvpnlist_error"] = rejected.get("publicvpnlist_error", 0) + 1
        print(f"[publicvpnlist] source failed: {exc}", flush=True)
        log_to_json("WARNING", "Main", f"PublicVPNList source failed: {exc}")

    log_to_json("INFO", "Main", "Fetching VPNGate candidates...")
    vpngate_rows: list[dict[str, str]] = []
    for i in range(max_attempts):
        attempts_used = i + 1
        if i > 0:
            time.sleep(1.5)
        try:
            api_text = fetch_api_text()
            vpngate_rows.extend(parse_vpngate_rows(api_text))
            vpngate_last_error = None
            break
        except Exception as e:
            vpngate_last_error = e
            print(f"[fetch_candidates] Fetch {i+1} failed: {e}", flush=True)
            log_to_json("WARNING", "Main", f"第 {i+1} 次拉取 API 节点失败: {e}")

    if VPNGATE_MIRRORS_ENABLED and VPNGATE_MIRROR_LIMIT > 0:
        try:
            mirror_urls = fetch_vpngate_mirror_urls()
            if mirror_urls:
                def fetch_mirror_rows(mirror_url: str) -> list[dict[str, str]]:
                    return parse_vpngate_rows(
                        fetch_text_url(mirror_url, timeout=12, accept="text/plain,*/*")
                    )

                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(4, len(mirror_urls))
                ) as executor:
                    futures = {
                        executor.submit(fetch_mirror_rows, url): url
                        for url in mirror_urls
                    }
                    for future in concurrent.futures.as_completed(futures):
                        mirror_url = futures[future]
                        try:
                            vpngate_rows.extend(future.result())
                        except Exception as exc:
                            rejected["vpngate_mirror_error"] = rejected.get("vpngate_mirror_error", 0) + 1
                            print(f"[vpngate] mirror failed {mirror_url}: {exc}", flush=True)
        except Exception as exc:
            rejected["vpngate_mirror_list_error"] = rejected.get("vpngate_mirror_list_error", 0) + 1
            print(f"[vpngate] mirror discovery failed: {exc}", flush=True)

    if vpngate_rows:
        deduped_rows: list[dict[str, str]] = []
        seen_raw_rows: set[tuple[str, str]] = set()
        for row in vpngate_rows:
            if country_filter and not country_matches(country_filter, row.get("CountryLong"), row.get("CountryShort")):
                continue
            ip = row.get("IP", "")
            encoded = row.get("OpenVPN_ConfigData_Base64", "")
            if not ip or not encoded:
                continue
            raw_key = (ip, hashlib.sha256(encoded.encode("ascii", errors="ignore")).hexdigest())
            if raw_key in seen_raw_rows:
                continue
            seen_raw_rows.add(raw_key)
            deduped_rows.append(row)
        scan_rows = deduped_rows[:MAX_SCAN_ROWS] if MAX_SCAN_ROWS > 0 else deduped_rows
        country_counts = Counter(
            country_display_name(row.get("CountryLong")) or row.get("CountryShort") or ""
            for row in scan_rows
        )
        vpngate_added = 0
        for row in scan_rows:
            ip = row.get("IP", "")
            encoded = row.get("OpenVPN_ConfigData_Base64", "")
            try:
                config_text = validate_openvpn_profile(decode_config(encoded).encode("utf-8"))
            except Exception as exc:
                rejected["unsafe_config"] = rejected.get("unsafe_config", 0) + 1
                print(f"[vpngate] rejected unsafe profile {ip}: {exc}", flush=True)
                continue
            node = row_to_node(row, config_text)
            endpoint_key = publicvpnlist_endpoint_key(node)
            if not endpoint_key or endpoint_key in seen_endpoints:
                continue
            if is_blacklisted(node, blacklist):
                rejected["blacklisted"] = rejected.get("blacklisted", 0) + 1
                continue
            hard_reason = hard_candidate_reject_reason(node)
            if hard_reason:
                rejected[hard_reason] = rejected.get(hard_reason, 0) + 1
                continue
            reject_reason = clean_candidate_reject_reason(node)
            # An explicit country refresh or a rare region should not be dropped
            # solely due to stale advertised sessions/speed/ping; defer to real probing.
            country_key = country_display_name(row.get("CountryLong")) or row.get("CountryShort") or ""
            if country_filter or (reject_reason and country_counts[country_key] <= 5):
                reject_reason = ""
            if reject_reason:
                rejected[reject_reason] = rejected.get(reject_reason, 0) + 1
                continue
            candidates.append(node)
            seen_endpoints.add(endpoint_key)
            vpngate_added += 1
        log_to_json("INFO", "Main", f"VPNGate (primary + mirrors) returned {vpngate_added} candidates.")

    if AUTOOVPN_ENABLED:
        log_to_json("INFO", "Main", "Fetching AutoOVPN candidates...")
        try:
            auto_nodes, auto_rejected = fetch_autoovpn_candidates(blacklist, seen_endpoints, country_filter)
            candidates.extend(auto_nodes)
            for key, value in auto_rejected.items():
                rejected[f"autoovpn_{key}"] = rejected.get(f"autoovpn_{key}", 0) + value
            log_to_json("INFO", "Main", f"AutoOVPN returned {len(auto_nodes)} candidates.")
        except Exception as exc:
            rejected["autoovpn_error"] = rejected.get("autoovpn_error", 0) + 1
            print(f"[autoovpn] source failed: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"AutoOVPN source failed: {exc}")

    if VPNGATE_POOL_ENABLED:
        pools = ["vpngate_pool"]
        if SKYKOV_POOL_ENABLED:
            pools.append("skykov")
        for pool in pools:
            try:
                pool_nodes, pool_rejected = fetch_vpngate_pool_candidates(
                    blacklist, seen_endpoints, country_filter, skykov=pool == "skykov")
                candidates.extend(pool_nodes)
                rejected.update({f"{pool}_{key}": value for key, value in pool_rejected.items()})
                log_to_json("INFO", "Main", f"{pool} returned {len(pool_nodes)} candidates.")
            except Exception as exc:
                rejected[f"{pool}_error"] = 1
                log_to_json("WARNING", "Main", f"{pool} source failed: {exc}")

    if PROXY_POOL_ENABLED and MONOSANS_ENABLED:
        log_to_json("INFO", "Main", "Fetching Monosans SOCKS5/HTTP proxy candidates...")
        try:
            ms_nodes, ms_rejected = fetch_monosans_candidates(blacklist, seen_endpoints, country_filter)
            candidates.extend(ms_nodes)
            for key, value in ms_rejected.items():
                rejected[f"monosans_{key}"] = rejected.get(f"monosans_{key}", 0) + value
            log_to_json("INFO", "Main", f"Monosans returned {len(ms_nodes)} candidates.")
        except Exception as exc:
            rejected["monosans_error"] = rejected.get("monosans_error", 0) + 1
            print(f"[monosans] source failed: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"Monosans source failed: {exc}")

    if PROXY_POOL_ENABLED and PROXYSCRAPE_ENABLED:
        log_to_json("INFO", "Main", "Fetching ProxyScrape v4 SOCKS5/HTTPS proxy candidates...")
        try:
            ps_nodes, ps_rejected = fetch_proxyscrape_candidates(blacklist, seen_endpoints, country_filter, history)
            candidates.extend(ps_nodes)
            for key, value in ps_rejected.items():
                rejected[f"proxyscrape_{key}"] = rejected.get(f"proxyscrape_{key}", 0) + value
            log_to_json("INFO", "Main", f"ProxyScrape returned {len(ps_nodes)} candidates.")
        except Exception as exc:
            rejected["proxyscrape_error"] = rejected.get("proxyscrape_error", 0) + 1
            print(f"[proxyscrape] source failed: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"ProxyScrape source failed: {exc}")

    if PROXY_POOL_ENABLED and PROXIFLY_ENABLED:
        log_to_json("INFO", "Main", "Fetching Proxifly SOCKS5/HTTPS proxy candidates...")
        try:
            pf_nodes, pf_rejected = fetch_proxifly_candidates(blacklist, seen_endpoints, country_filter)
            candidates.extend(pf_nodes)
            for key, value in pf_rejected.items():
                rejected[f"proxifly_{key}"] = rejected.get(f"proxifly_{key}", 0) + value
            log_to_json("INFO", "Main", f"Proxifly returned {len(pf_nodes)} candidates.")
        except Exception as exc:
            rejected["proxifly_error"] = rejected.get("proxifly_error", 0) + 1
            print(f"[proxifly] source failed: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"Proxifly source failed: {exc}")

    counts = pool_stats(cached)["reachable_by_country" if CONNECTIVITY_CHECK_ENABLED else "valid_by_country"]
    priority = tuple(cc for cc in PRIORITY_COUNTRIES if counts.get(country_display_name(cc), 0) < 2)
    extra_nodes, extra_rejected = fetch_extra_candidates(blacklist, seen_endpoints, country_filter, history, priority)
    candidates.extend(extra_nodes)
    rejected.update(extra_rejected)
    if not candidates and vpngate_last_error is not None:
        log_to_json("ERROR", "Main", f"获取官方 API 节点失败: {vpngate_last_error}")
        raise vpngate_last_error

    candidates.sort(key=clean_node_sort_key)
    reject_summary = ", ".join(f"{k}={v}" for k, v in sorted(rejected.items())) or "none"
    set_state(
        last_fetch_at=time.time(),
        last_fetch_status="ok",
        last_fetch_message=f"Fetched {len(candidates)} candidates across {attempts_used} attempt(s). Rejected: {reject_summary}.",
        blacklisted_nodes=len(blacklist),
    )
    log_to_json("INFO", "Main", f"成功获取节点，共 {len(candidates)} 个候选节点")
    return candidates

def cached_nodes() -> list[dict[str, Any]]:
    nodes = read_json(NODES_FILE, [])
    now = time.time()
    for node in nodes:
        normalize_ippure(node, now)
    return nodes

def source_stats(nodes: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for node in nodes:
        source = node_source_name(node)
        entry = stats.setdefault(
            source,
            {"total": 0, "available": 0, "high_purity": 0, "unavailable": 0},
        )
        entry["total"] += 1
        if node_ready(node):
            entry["available"] += 1
            entry["high_purity"] += 1
        if node.get("probe_status") == "unavailable":
            entry["unavailable"] += 1
    return stats

def source_priority(node: dict[str, Any]) -> int:
    source = node_source_name(node).casefold()
    try:
        return SOURCE_PROBE_ORDER.index(source)
    except ValueError:
        return len(SOURCE_PROBE_ORDER)

_openvpn_version = None

def get_openvpn_version() -> float:
    global _openvpn_version
    if _openvpn_version is not None:
        return _openvpn_version
    try:
        cmd = shlex.split(OPENVPN_CMD, posix=False) or ["openvpn"]
        res = subprocess.run([cmd[0], "--version"], capture_output=True, text=True, timeout=2)
        match = re.search(r"OpenVPN\s+(\d+\.\d+)", res.stdout or res.stderr)
        if match:
            _openvpn_version = float(match.group(1))
            return _openvpn_version
    except Exception:
        pass
    _openvpn_version = 2.4
    return _openvpn_version

def openvpn_command(config_file: str, route_nopull: bool, dev: str = "tun0") -> list[str]:
    command = shlex.split(OPENVPN_CMD, posix=False) or ["openvpn"]
    command.extend(
        [
            "--config",
            config_file,
            "--dev",
            dev,
            "--dev-type",
            "tun",
            "--pull-filter",
            "ignore",
            "route-ipv6",
            "--pull-filter",
            "ignore",
            "ifconfig-ipv6",
            "--route-delay",
            "2",
            "--connect-retry-max",
            "1",
            "--connect-timeout",
            "15",
            "--auth-user-pass",
            str(AUTH_FILE),
            "--auth-nocache",
        ]
    )
    
    version = get_openvpn_version()
    if version >= 2.5:
        command.extend(["--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])
    else:
        command.extend(["--ncp-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])

    command.extend(["--verb", "3"])
    
    try:
        content = Path(config_file).read_text(encoding="utf-8", errors="replace")
        if vpn_utils.is_config_tcp(content):
            ptype, host, port = vpn_utils.get_upstream_proxy()
            if ptype == "socks" and host and port:
                command.extend(["--socks-proxy", host, str(port)])
            elif ptype == "http" and host and port:
                command.extend(["--http-proxy", host, str(port)])
    except Exception:
        pass
        
    if route_nopull:
        command.extend(["--route-nopull", "--route-noexec"])
    return command

def stop_process(process: subprocess.Popen[str] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()

def kill_existing_openvpn_processes() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        # Terminate existing openvpn processes managing tun0 or using our vpngate configuration
        subprocess.run(["pkill", "-f", "openvpn.*tun0"], capture_output=True, timeout=2)
        subprocess.run(["pkill", "-f", "openvpn.*vpngate_data"], capture_output=True, timeout=2)
        print("[Cleanup] Terminated existing AimiliVPN OpenVPN processes.", flush=True)
    except Exception as e:
        print(f"[Cleanup Error] Failed to kill existing OpenVPN processes: {e}", flush=True)

def update_handshake_status(line_lower: str) -> None:
    status_map = {
        "resolving": ("解析域名", "正在解析服务器域名与 IP 地址..."),
        "udp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tcp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tls: initial packet": ("证书握手", "已成功发送首包，正在与远程服务器建立 TLS 安全通道..."),
        "verify ok": ("证书校验", "服务器证书校验成功，正在进行身份验证..."),
        "peer connection initiated": ("协商加密", "控制通道已建立，已初始化与服务器的加密对等连接..."),
        "push_request": ("请求配置", "正在向服务器发送 PUSH_REQUEST 请求配置参数与 IP 分配..."),
        "push_reply": ("应用配置", "已接收服务器 PUSH_REPLY，获取到 IP 分配，正在准备配置网卡..."),
        "tun/tap device": ("创建网卡", "正在创建虚拟通道并打开 TUN 虚拟网卡设备..."),
        "do_ifconfig": ("网卡配置", "正在为虚拟网卡配置 IP 地址及相关网络属性..."),
    }
    for key, (short_status, detailed_desc) in status_map.items():
        if key in line_lower:
            set_state(active_node_latency=short_status, last_check_message=detailed_desc)
            break

def run_openvpn_until_ready(config_file: str, keep_alive: bool, route_nopull: bool, timeout: int | None = None, dev: str = "tun0") -> tuple[bool, str, subprocess.Popen[str] | None]:
    limit = timeout if timeout is not None else OPENVPN_TEST_TIMEOUT_SECONDS
    report_progress = keep_alive and dev == "tun0"
    try:
        process = subprocess.Popen(
            openvpn_command(config_file, route_nopull, dev),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(ROOT_DIR),
        )
    except FileNotFoundError:
        return False, "openvpn command not found", None
    except OSError as exc:
        return False, f"openvpn start failed: {exc}", None

    lines: queue.Queue[str | None] = queue.Queue()
    startup_done = [False]

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            if not startup_done[0]:
                lines.put(line.rstrip())
            else:
                if report_progress:
                    print(f"[OpenVPN] {line.rstrip()}", flush=True)
        if not startup_done[0]:
            lines.put(None)

    threading.Thread(target=reader, daemon=True).start()
    started = time.time()
    tail: list[str] = []
    ok = False
    message = "OpenVPN did not complete initialization."
    while time.time() - started < limit:
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if line is None:
            break
        if line:
            tail.append(line)
            tail = tail[-8:]
            if report_progress:
                print(f"[OpenVPN] {line}", flush=True)
        lower = line.lower()
        if report_progress:
            update_handshake_status(lower)
        if "initialization sequence completed" in lower:
            ok = True
            message = f"OpenVPN connected in {int((time.time() - started) * 1000)} ms."
            break
        if "auth_failed" in lower or "authentication failed" in lower:
            message = "AUTH_FAILED"
            break
        if "cannot ioctl" in lower or "fatal error" in lower:
            message = line[-220:]
            break
    else:
        message = f"OpenVPN timeout after {limit}s."

    if not ok and tail:
        message = tail[-1][-220:]
    startup_done[0] = True
    if not keep_alive or not ok:
        stop_process(process)
        process = None
    return ok, message, process


def setup_policy_routing(interface: str = "tun0") -> None:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    try:
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    
    success = False
    for attempt in range(1, 4):
        try:
            subprocess.run(["ip", "route", "add", "default", "dev", interface, "table", "100"], check=True, timeout=2)
            subprocess.run(["ip", "rule", "add", "oif", interface, "table", "100"], check=True, timeout=2)
            print(f"[policy_routing] Enabled policy routing for interface {interface} (attempt {attempt} success)", flush=True)
            success = True
            break
        except Exception as e:
            print(f"[policy_routing] Attempt {attempt} failed to enable policy routing: {e}", flush=True)
            time.sleep(1)
            
    if not success:
        print("[policy_routing] Failed to enable policy routing after 3 attempts", flush=True)

def cleanup_policy_routing() -> None:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
        print("[policy_routing] Cleared policy routing table 100", flush=True)
    except Exception:
        pass

def stop_active_openvpn() -> None:
    global active_openvpn_process, active_openvpn_node_id, active_node_transport
    with lock:
        if active_openvpn_node_id in pending_health_samples:
            nodes = cached_nodes()
            for node in nodes:
                if node["id"] == active_openvpn_node_id:
                    include_pending_health(node, consume=True)
                    write_json(NODES_FILE, nodes)
                    break
            pending_health_samples.pop(active_openvpn_node_id, None)
    proxy_server.set_active_upstream(None)
    cleanup_policy_routing()
    stop_process(active_openvpn_process)
    active_openvpn_process = None
    active_openvpn_node_id = ""
    active_node_transport = ""

def active_openvpn_running() -> bool:
    return active_openvpn_process is not None and active_openvpn_process.poll() is None

def active_node_running() -> bool:
    if active_node_transport == "proxy":
        return bool(active_openvpn_node_id and proxy_server.get_active_upstream() is not None)
    return active_openvpn_running()

def node_rank_key(n: dict[str, Any]) -> tuple:
    reach_rank = 0 if n.get("reachability_ok") is True else 1 if n.get("reachability_ok") is None else 2
    native_rank = 0 if n.get("ippure_is_broadcast") is False else 1 if n.get("ippure_is_broadcast") is None else 2
    stability_tier = min(5, max(0, parse_int(n.get("probe_successes"))))
    recent = node_stability.summary(n, time.time())
    stability = coverage_metrics.stability_rank(recent)
    eff_latency = (recent["median_ms"] or parse_int(n.get("reachability_ms"))
                   or parse_int(n.get("latency_ms")) or 999999)
    return (
        reach_rank,
        -parse_int(n.get("purity_score")),
        native_rank,
        *stability,
        -stability_tier,
        source_priority(n),
        parse_int(n.get("sessions")),
        eff_latency,
        -parse_int(n.get("speed")),
        -parse_int(n.get("score")),
    )


def sort_all_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    available_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "available" or n.get("active")],
        key=lambda n: (
            0 if n.get("active") else 1,
            0 if node_quality_allowed(n) else 1,
            node_rank_key(n),
        )
    )
    untested_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "not_checked" and not n.get("active")],
        key=lambda n: (source_priority(n), clean_node_sort_key(n))
    )
    unavailable_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "unavailable" and not n.get("active")],
        key=lambda n: (-parse_int(n.get("score")), -float(n.get("probed_at", 0)))
    )
    return available_nodes + untested_nodes + unavailable_nodes

active_test_indexes = set()
test_indexes_lock = threading.Lock()

def get_free_test_index() -> int:
    with test_indexes_lock:
        for idx in range(1, 100):
            if idx not in active_test_indexes and not Path(f"/sys/class/net/tun{idx}").exists():
                active_test_indexes.add(idx)
                return idx
        raise RuntimeError("No free temporary TUN interface is available")

def release_test_index(idx: int) -> None:
    with test_indexes_lock:
        active_test_indexes.discard(idx)

@contextmanager
def probe_route(idx: int):
    """Install only a per-device lookup, never change the main table or tun0."""
    dev = f"tun{idx}"
    table = str(20000 + idx)
    route = ["default", "dev", dev, "table", table]
    rule = ["oif", dev, "table", table]

    def change(kind: str, action: str, args: list[str]) -> None:
        subprocess.run(["ip", "-4", kind, action, *args], capture_output=True,
                       check=action == "add", timeout=3)

    change("route", "add", route)
    try:
        change("rule", "add", rule)
        try:
            yield dev
        finally:
            change("rule", "del", rule)
    finally:
        change("route", "del", route)


def measure_exit_ip(dev: str | None = None) -> tuple[str, int]:
    # Force curl to use the test interface or the local SOCKS gateway, even if
    # the service inherits proxy settings. An unbound request is never valid.
    transport = (
        ["--noproxy", "*", "--interface", f"if!{dev}"] if dev else
        ["--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{LOCAL_PROXY_PORT}"]
    )
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            started = time.monotonic()
            res = subprocess.run(
                ["curl", "-q", "-4", "-fsS", "--max-time", "6", "--max-filesize", "128", *transport, url],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7,
            )
            if res.returncode != 0:
                continue
            ip = ipaddress.IPv4Address(res.stdout.strip())
            if ip.is_global and not ip.is_multicast:
                return str(ip), max(1, int((time.monotonic() - started) * 1000))
        except (ValueError, OSError, subprocess.TimeoutExpired):
            continue
    raise RuntimeError("无法通过 VPN 隧道确认公网出口 IP")


def fetch_ippure_info(expected_ip: str, transport_args: list[str], *, refresh: bool = False) -> dict[str, Any]:
    """Query IPPure's self-check via the measured route. Never fall back to the host."""
    if not IPPURE_ENABLED or not IPPURE_URL:
        return {"ippure_status": "disabled"}
    if not is_public_ipv4(expected_ip) or not IPPURE_URL.lower().startswith("https://"):
        return {"ippure_status": "invalid"}
    evidence = {"ippure_ip": expected_ip, "ippure_status": "verified",
                "ippure_source_id": vpn_utils.ippure_source_id(IPPURE_URL)}
    if not refresh:
        cached = vpn_utils.get_cached_ippure(expected_ip, source=IPPURE_URL)
        if cached is not None:
            return {**cached, **evidence}
    bound = (len(transport_args) == 4 and (
        (transport_args[:3] == ["--noproxy", "*", "--interface"] and re.fullmatch(r"if!tun[0-9]+", transport_args[3]))
        or (transport_args[:3] == ["--noproxy", "", "--proxy"]
            and transport_args[3].startswith(("socks5h://", "http://")))
    ))
    if not bound:
        return {"ippure_status": "unavailable"}
    timeout = max(3, IPPURE_TIMEOUT_SECONDS)
    try:
        res = subprocess.run(
            [
                "curl", "-q", "-4", "-fsS", "--proto", "=https",
                "--max-time", str(timeout),
                "--max-filesize", "4096",
                "--write-out", "\n%{http_code}",
                *transport_args,
                IPPURE_URL,
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout + 2,
        )
        body, _, code = res.stdout.rpartition("\n")
        if res.returncode == 28:
            return {"ippure_status": "timeout"}
        if code == "429":
            return {"ippure_status": "rate_limited"}
        if res.returncode != 0 or code != "200":
            return {"ippure_status": "unavailable"}
        payload = json.loads(body)
    except subprocess.TimeoutExpired:
        return {"ippure_status": "timeout"}
    except OSError:
        return {"ippure_status": "unavailable"}
    except (ValueError, RecursionError):
        return {"ippure_status": "invalid"}
    if not isinstance(payload, dict) or not isinstance(payload.get("ip"), str) or not payload["ip"]:
        return {"ippure_status": "invalid"}
    if payload["ip"] != expected_ip:
        return {"ippure_status": "mismatch"}
    checked = time.time()
    parsed = {
        **evidence,
        "ippure_checked_at": checked,
        "ippure_fraud_score": payload.get("fraudScore"),
        "ippure_is_residential": payload.get("isResidential"),
        "ippure_is_broadcast": payload.get("isBroadcast"),
    }
    if not vpn_utils.valid_ippure_fields(parsed, checked):
        return {"ippure_status": "invalid"}
    vpn_utils.save_cached_ippure(expected_ip, parsed, source=IPPURE_URL)
    return parsed


def measure_reachability(transport_args: list[str]) -> tuple[bool, int] | None:
    if not CONNECTIVITY_CHECK_ENABLED or not CONNECTIVITY_CHECK_URL:
        return None
    timeout = max(2, CONNECTIVITY_CHECK_TIMEOUT_SECONDS)
    try:
        started = time.monotonic()
        res = subprocess.run(
            [
                "curl", "-q", "-4", "-sS",
                "-o", os.devnull,
                "-w", "%{http_code}",
                "--max-time", str(timeout),
                *transport_args,
                CONNECTIVITY_CHECK_URL,
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout + 2,
        )
        elapsed = max(1, int((time.monotonic() - started) * 1000))
        code = res.stdout.strip()
        if res.returncode == 0 and code in ("204", "200"):
            return True, elapsed
        return False, 0
    except (OSError, subprocess.TimeoutExpired):
        return False, 0


def probe_transport_extras(expected_ip: str, transport_args: list[str], *, refresh_ippure: bool = False) -> dict[str, Any]:
    need_ippure = bool(IPPURE_ENABLED and IPPURE_URL and expected_ip)
    extras: dict[str, Any] = {"ippure_status": "unavailable" if need_ippure else "disabled"}
    need_reach = bool(CONNECTIVITY_CHECK_ENABLED and CONNECTIVITY_CHECK_URL)
    if not need_ippure and not need_reach:
        return extras

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_ip = pool.submit(fetch_ippure_info, expected_ip, transport_args, refresh=refresh_ippure) if need_ippure else None
        f_rc = pool.submit(measure_reachability, transport_args) if need_reach else None
        if f_ip is not None:
            try:
                extras.update(f_ip.result())
            except Exception:
                pass
        if f_rc is not None:
            try:
                reach = f_rc.result()
                if reach is not None:
                    extras["reachability_ok"] = bool(reach[0])
                    if reach[1] > 0:
                        extras["reachability_ms"] = int(reach[1])
            except Exception:
                pass
    return extras


def lookup_iplark(ip: str, route: dict, *, manual: bool = False, sample: bool = False) -> dict:
    """A busy or failed browser must never fail the underlying VPN check."""
    global iplark_cooldown_until, iplark_pending_ip, iplark_next_sample
    if not IPLARK_ENABLED:
        return {"iplark_status": "disabled"}
    if not is_public_ipv4(ip):
        return {"iplark_status": "invalid"}
    if not iplark_slot.acquire(blocking=False):
        return {"iplark_status": "busy"}
    try:
        now = time.monotonic()
        if not manual:
            if not IPLARK_AUTO_INTERVAL_SECONDS or (sample and now < iplark_next_sample):
                return {"iplark_status": "unchecked"}
            cached = iplark.get_cached(ip)
            if cached:
                return cached
        if now < iplark_cooldown_until:
            return {"iplark_status": "rate_limited"}
        if sample and not manual:
            iplark_next_sample = now + IPLARK_AUTO_INTERVAL_SECONDS
        iplark_pending_ip = ip
        data = iplark_bridge.query(ip, route, IPLARK_TIMEOUT_SECONDS)
        status = iplark.status(data, ip, time.time())
        if status == "verified":
            iplark.save_cached(data)
            return data
        if status == "rate_limited":
            iplark_cooldown_until = time.monotonic() + max(900, IPLARK_AUTO_INTERVAL_SECONDS)
        return {"iplark_status": status}
    except Exception as exc:
        print(f"[IPLark] {type(exc).__name__}", flush=True)
        return {"iplark_status": "unavailable"}
    finally:
        iplark_pending_ip = ""
        iplark_slot.release()


def add_probe_iplark(node: dict, ip: str, route: dict, extras: dict) -> None:
    manual = bool(node.get("_manual_iplark"))
    if not IPLARK_ENABLED or (not manual and (
            not IPLARK_AUTO_INTERVAL_SECONDS or time.monotonic() < iplark_next_sample
            or (CONNECTIVITY_CHECK_ENABLED and extras.get("reachability_ok") is not True)
            or (ip == node.get("exit_ip") and iplark.status(node, ip, time.time()) == "verified"))):
        return
    info = lookup_iplark(ip, route, manual=manual, sample=True)
    if info["iplark_status"] not in ("busy", "unchecked"):
        extras.update(info)


def check_active_iplark(*, manual: bool = True) -> dict:
    if not IPLARK_ENABLED:
        return {"ok": False, "iplark_status": "disabled"}
    checked_id = active_openvpn_node_id
    current = read_json(STATE_FILE, {})
    ip = current.get("proxy_ip")
    if (not checked_id or is_connecting or not current.get("proxy_ok")
            or checked_id != current.get("active_openvpn_node_id") or not is_public_ipv4(ip)):
        return {"ok": False, "iplark_status": "unavailable", "error": "没有已确认的活动出口"}
    # The read-only IP field on /check independently confirms this exit.
    data = lookup_iplark(ip, {"scheme": "socks5", "host": "127.0.0.1", "port": LOCAL_PROXY_PORT},
                         manual=manual)
    status = data["iplark_status"]
    if status in ("busy", "unchecked"):
        return {"ok": False, "iplark_status": status}
    with lock:
        latest = read_json(STATE_FILE, {})
        if (checked_id != active_openvpn_node_id or is_connecting or ip != latest.get("proxy_ip")
                or not latest.get("proxy_ok") or checked_id != latest.get("active_openvpn_node_id")):
            return {"ok": False, "iplark_status": "mismatch", "error": "查询期间出口已变化"}
        nodes = cached_nodes()
        node = next((n for n in nodes if n["id"] == checked_id and n.get("exit_ip") == ip), None)
        if node is None:
            return {"ok": False, "iplark_status": "mismatch"}
        # Return this attempt's status to the caller even if the dashboard
        # retains a still-valid measurement from an earlier successful check.
        node.update(iplark.node_fields(node, data, ip, time.time()))
        write_json(NODES_FILE, nodes)
        set_state()
    return {"ok": status == "verified", **{k: v for k, v in data.items() if k != "iplark_ip"}}


def active_iplark_loop() -> None:
    """Keep browser work out of the 30-second health loop and connection path."""
    last = None
    retry = 0.0
    while IPLARK_ENABLED and IPLARK_AUTO_INTERVAL_SECONDS:
        time.sleep(10)
        try:
            state = read_json(STATE_FILE, {})
            identity = (active_openvpn_node_id, state.get("proxy_ip"))
            if not identity[0] or is_connecting or not state.get("proxy_ok"):
                continue
            if identity == last and time.monotonic() < retry:
                continue
            if (state.get("proxy_iplark_status") == "verified" and state.get("proxy_iplark_checked_at")
                    and 0 <= time.time() - state["proxy_iplark_checked_at"] < iplark.TTL_SECONDS):
                continue
            info = check_active_iplark(manual=False)
            if info["iplark_status"] != "busy":
                last = identity
                delay = 6 * 3600 if info["iplark_status"] == "blocked" else IPLARK_AUTO_INTERVAL_SECONDS
                retry = time.monotonic() + max(delay, IPLARK_AUTO_INTERVAL_SECONDS)
        except Exception as exc:
            print(f"[IPLark] {type(exc).__name__}", flush=True)


def get_host_public_ip() -> str:
    global _host_public_ip
    if _host_public_ip is not None:
        return _host_public_ip
    detected = ""
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            res = subprocess.run(
                ["curl", "-q", "-4", "-fsS", "--max-time", "3", "--max-filesize", "128", "--noproxy", "*", url],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4,
            )
            if res.returncode == 0:
                ip = ipaddress.IPv4Address(res.stdout.strip())
                if ip.is_global and not ip.is_multicast:
                    detected = str(ip)
                    break
        except (ValueError, OSError, subprocess.TimeoutExpired):
            continue
    _host_public_ip = detected
    return detected


def probe_proxy(node: dict[str, Any]) -> tuple[str, int]:
    host = str(node.get("ip") or node.get("remote_host") or "").strip()
    port = parse_int(node.get("remote_port"))
    scheme = str(node.get("proxy_scheme") or node.get("proto") or "socks5").strip().lower()
    if scheme == "https":
        scheme = "http"
    if scheme not in ("socks5", "http") or not is_public_ipv4(host) or not (1 <= port <= 65535):
        raise RuntimeError(f"无效的上游代理地址: {scheme}://{host}:{port}")

    proxy_url = f"socks5h://{host}:{port}" if scheme == "socks5" else f"http://{host}:{port}"
    timeout = max(3, PROXY_TEST_TIMEOUT_SECONDS)
    host_ip = get_host_public_ip()
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            started = time.monotonic()
            res = subprocess.run(
                [
                    "curl", "-q", "-4", "-fsS",
                    "--max-time", str(timeout),
                    "--max-filesize", "128",
                    "--noproxy", "",
                    "--proxy", proxy_url,
                    url,
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout + 2,
            )
            if res.returncode != 0:
                continue
            ip = ipaddress.IPv4Address(res.stdout.strip())
            if ip.is_global and not ip.is_multicast:
                if host_ip and str(ip) == host_ip:
                    raise RuntimeError("代理出口与本机公网 IP 相同，已拒绝")
                elapsed = max(1, int((time.monotonic() - started) * 1000))
                extras = probe_transport_extras(str(ip), ["--noproxy", "", "--proxy", proxy_url])
                add_probe_iplark(node, str(ip), {"scheme": scheme, "host": host, "port": port}, extras)
                if extras:
                    node["_probe_extras"] = extras
                return str(ip), parse_int(extras.get("reachability_ms")) or elapsed
        except RuntimeError:
            raise
        except (ValueError, OSError, subprocess.TimeoutExpired):
            continue
    raise RuntimeError(f"无法通过上游代理 {scheme}://{host}:{port} 确认公网出口 IP")


def probe_node(node: dict[str, Any]) -> tuple[str, int]:
    if node_transport(node) == "proxy":
        return probe_proxy(node)
    return probe_tunnel(node)


def probe_tunnel(node: dict[str, Any]) -> tuple[str, int]:
    config_text = ensure_node_config(node)
    temp_path = CONFIG_DIR / f".probe_{uuid.uuid4().hex}.ovpn"
    idx = get_free_test_index()
    process = None
    try:
        write_private_config(temp_path, config_text)
        ok, message, process = run_openvpn_until_ready(
            str(temp_path), keep_alive=True, route_nopull=True, dev=f"tun{idx}",
        )
        if not ok or process is None:
            raise RuntimeError(message)
        with probe_route(idx) as dev:
            ip, latency = measure_exit_ip(dev)
            extras = probe_transport_extras(ip, ["--noproxy", "*", "--interface", f"if!{dev}"])
            add_probe_iplark(node, ip, {"dev": dev}, extras)
            if extras:
                node["_probe_extras"] = extras
            return ip, parse_int(extras.get("reachability_ms")) or latency
    finally:
        try:
            stop_process(process)
        finally:
            release_test_index(idx)
            temp_path.unlink(missing_ok=True)


def test_node_by_id(node_id: str) -> dict[str, Any]:
    results = test_multiple_nodes([node_id], manual_iplark=True)
    if results:
        return results[0]
    raise ValueError(f"Node not found or changed: {node_id}")


def test_multiple_nodes(node_ids: list[str], *, manual_iplark: bool = False) -> list[dict[str, Any]]:
    # Respect the scheduler's order even when nodes.json is sorted for display.
    by_id = {node["id"]: node for node in cached_nodes()}
    to_test = [by_id[nid] for nid in dict.fromkeys(node_ids) if nid in by_id]
    if MAX_TEST_NODES > 0:
        to_test = to_test[:MAX_TEST_NODES]
    if not to_test:
        return []

    updates = {}
    measurements = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(to_test), max(1, MAX_TEST_WORKERS))) as executor:
        futures = {}
        for n in to_test:
            if n["id"] != active_openvpn_node_id:
                probe_copy = dict(n)
                probe_copy["_manual_iplark"] = manual_iplark
                futures[executor.submit(probe_node, probe_copy)] = (n, probe_copy)
        for future in concurrent.futures.as_completed(futures):
            node, probe_copy = futures[future]
            resolved_meta: dict[str, Any] = {}
            if not parse_int(node.get("remote_port")) and parse_int(probe_copy.get("remote_port")) > 0:
                resolved_meta["remote_port"] = parse_int(probe_copy["remote_port"])
            if (not node.get("proto") or node.get("proto") == "unknown") and probe_copy.get("proto") not in ("", "unknown", None):
                resolved_meta["proto"] = probe_copy["proto"]
            if probe_copy.get("remote_host") and not node.get("remote_host"):
                resolved_meta["remote_host"] = probe_copy["remote_host"]
            try:
                ip, latency = future.result()
                info_item: dict[str, Any] = {"ip": ip}
                extras = probe_copy.pop("_probe_extras", None)
                if isinstance(extras, dict):
                    info_item.update(extras)
                measurements[node["id"]] = (info_item, latency, resolved_meta)
            except Exception as exc:
                updates[node["id"]] = (str(exc), 0, None, resolved_meta)

    # A single batch per wave avoids hitting the IP provider's request limit.
    if measurements:
        vpn_utils.enrich_ip_info([info for info, _, _ in measurements.values()])
        # One snapshot per wave. Reuse a verified score even when another
        # profile with the same exit occupied the browser or sampling slot.
        cache = vpn_utils.load_ip_cache() if IPLARK_ENABLED else {}
        for nid, (info, latency, resolved_meta) in measurements.items():
            if cache and "iplark_status" not in info:
                info.update(iplark.get_cached(info["ip"], cache=cache) or {})
            updates[nid] = ("已验证隧道出口", latency, info, resolved_meta)

    with lock:
        current = cached_nodes()
        results = []
        for node in current:
            nid = node["id"]
            if nid not in updates or nid == active_openvpn_node_id:
                continue
            if (by_id[nid].get("config_hash") != node.get("config_hash")
                    or node_endpoint_key(by_id[nid]) != node_endpoint_key(node)):
                continue
            message, latency, info, resolved_meta = updates[nid]
            node.update(finalize_probe_result(node, info is not None, message, latency, info))
            node.update(resolved_meta)
            results.append(public_node(node, time.time()))
        if results:
            write_json(NODES_FILE, sort_all_nodes(current))
    return results


def automatic_candidate(node: dict[str, Any], now: float) -> bool:
    if node.get("active") or not node_ready(node, now):
        return False
    if CONNECTIVITY_CHECK_ENABLED and node.get("reachability_ok") is not True:
        return False
    stats = node_stability.summary(node, now)
    return stats["checks"] < 4 or stats["successes"] * 2 >= stats["checks"]


def auto_switch_node(attempt: int = 0) -> None:
    if attempt >= 3:
        print("[auto_switch] Switch failed 3 times; stopping this round to avoid recursion loop.", flush=True)
        log_to_json("WARNING", "VPN", "Auto-switch stopped after 3 failed attempts.")
        return

    # Find the next best available node
    with lock:
        nodes = cached_nodes()
        blacklist = load_blacklist()
        now = time.time()
        candidates = [n for n in nodes if automatic_candidate(n, now)
                      and not is_blacklisted(n, blacklist)]
        candidates.sort(key=node_rank_key)
        
    if candidates:
        next_node = candidates[0]
        msg = f"当前连接已失效或代理连通性检测失败，正在自动切换至最佳备用节点: {next_node['id']}"
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("INFO", "VPN", msg)
        try:
            connect_node(next_node["id"])
        except Exception as e:
            err_msg = f"切换到备用节点 {next_node['id']} 失败: {e}，将尝试下一个..."
            print(f"[自动切换] {err_msg}", flush=True)
            log_to_json("WARNING", "VPN", err_msg)
            auto_switch_node(attempt + 1)
    else:
        msg = "没有可用的备选节点，将自动断开并清理当前连接状态，同时在后台异步获取新节点..."
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("WARNING", "VPN", msg)
        stop_active_openvpn()
        with lock:
            nodes = read_json(NODES_FILE, [])
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, nodes)
        set_state(active_openvpn_node_id="", last_check_message="没有可用的备选节点，已断开")
        
        if not maintenance_lock.locked():
            collector_wakeup.set()


def record_connection_result(
    node_id: str,
    message: str,
    info: dict[str, Any] | None = None,
    resolved_meta: dict[str, Any] | None = None,
    *,
    dropped: bool = False,
) -> None:
    # A connection can take tens of seconds. Merge into the latest catalog so
    # it cannot overwrite probe results or a concurrent country refresh.
    with lock:
        nodes = cached_nodes()
        for node in nodes:
            node["active"] = node["id"] == active_openvpn_node_id
            if node["id"] == node_id:
                include_pending_health(node, consume=True)
                latency = parse_int((info or {}).get("latency_ms"))
                ok = info is not None and info.get("ok", True)
                node.update(finalize_probe_result(node, ok, message, latency, info, dropped=dropped))
                if resolved_meta:
                    node.update(resolved_meta)
        write_json(NODES_FILE, sort_all_nodes(nodes))

def connect_node(node_id: str) -> str:
    global active_openvpn_process, active_openvpn_node_id, active_node_transport, is_connecting
    with lock:
        if is_connecting:
            print("[连接] 正在建立其他连接中，跳过此请求", flush=True)
            return "Already connecting"
        is_connecting = True
        set_state(active_openvpn_node_id=node_id, is_connecting=True, active_node_latency="正在连接", last_check_message="正在初始化连接配置...")
        
    try:
        log_to_json("INFO", "VPN", f"开始连接节点: {node_id}")
        nodes = read_json(NODES_FILE, [])
        stored_node = next((item for item in nodes if item.get("id") == node_id), None)
        if not stored_node:
            raise ValueError(f"Node not found: {node_id}")
        node = dict(stored_node)
        transport = node_transport(node)
        resolved_meta: dict[str, Any] = {}

        if transport == "proxy":
            host = str(node.get("ip") or node.get("remote_host") or "").strip()
            port = parse_int(node.get("remote_port"))
            scheme = str(node.get("proxy_scheme") or node.get("proto") or "socks5").strip().lower()
            if scheme == "https":
                scheme = "http"
            if scheme not in ("socks5", "http") or not is_public_ipv4(host) or not (1 <= port <= 65535):
                err = f"Invalid upstream proxy node: {scheme}://{host}:{port}"
                record_connection_result(node_id, err)
                raise RuntimeError(err)

            set_state(active_node_latency="清理连接", last_check_message="正在关闭旧连接并切换至上游代理链...")
            stop_active_openvpn()
            proxy_server.set_active_upstream({
                "scheme": scheme,
                "host": host,
                "port": port,
                "username": str(node.get("proxy_user") or ""),
                "password": str(node.get("proxy_pass") or ""),
            })
            active_openvpn_node_id = node_id
            active_node_transport = "proxy"
        else:
            set_state(active_node_latency="获取配置", last_check_message="正在准备并校验 OpenVPN 节点配置...")
            try:
                config_text = ensure_node_config(node)
            except Exception as exc:
                record_connection_result(node_id, str(exc))
                raise
            if not parse_int(stored_node.get("remote_port")) and parse_int(node.get("remote_port")) > 0:
                resolved_meta["remote_port"] = parse_int(node["remote_port"])
            if (not stored_node.get("proto") or stored_node.get("proto") == "unknown") and node.get("proto") not in ("", "unknown", None):
                resolved_meta["proto"] = node["proto"]

            set_state(active_node_latency="清理连接", last_check_message="正在关闭与清理旧的 VPN 连接及网卡...")
            stop_active_openvpn()

            set_state(active_node_latency="写入配置", last_check_message="正在写入 OpenVPN 节点配置文件...")
            config_path = Path(node["config_file"])
            try:
                CONFIG_DIR.mkdir(exist_ok=True, parents=True)
                write_private_config(config_path, config_text)
            except Exception as e:
                raise RuntimeError(f"Failed to write configuration: {e}")

            set_state(active_node_latency="启动核心", last_check_message="正在启动 OpenVPN Core 核心服务并建立连接...")
            ok, message, process = run_openvpn_until_ready(str(node["config_file"]), keep_alive=True, route_nopull=True)
            if not ok or process is None:
                record_connection_result(node_id, message)
                log_to_json("ERROR", "VPN", f"连接节点 {node_id} 失败: {message}")
                set_state(active_openvpn_node_id="", is_connecting=False, active_node_latency="无活动连接", last_check_message=f"连接失败: {message}")
                raise RuntimeError(message)
                
            active_openvpn_process = process
            active_openvpn_node_id = node_id
            active_node_transport = "openvpn"
            proxy_server.reset_dial_stats()
            
            set_state(active_node_latency="配置路由", last_check_message="正在配置策略路由规则与流量转发...")
            setup_policy_routing("tun0")
        
        global last_active_ping_time, last_active_latency
        last_active_ping_time = time.time()
        last_active_latency = 0
        
        set_state(active_node_latency="测试延迟", last_check_message="正在直连测试代理出口延迟与可用性...")
        try:
            ip = node.get("ip") or node.get("remote_host")
            port = parse_int(node.get("remote_port"))
            fallback = parse_int(node.get("ping"))
            latency = vpn_utils.ping_latency_ms(ip, port, fallback)
            if latency > 0:
                last_active_latency = latency
        except Exception:
            pass
            
        set_state(last_check_message="Testing proxy egress IP and policy...")
        proxy_res = check_proxy_health()
        if proxy_res["ok"]:
            record_connection_result(node_id, "已验证代理出口", proxy_res, resolved_meta=resolved_meta)
            set_state(
                proxy_ok=True,
                proxy_ip=proxy_res["ip"],
                proxy_latency_ms=proxy_res["latency_ms"],
                proxy_ip_type=proxy_res.get("ip_type", "normal"),
                proxy_purity_score=proxy_res.get("purity_score", 0),
                proxy_purity_status=proxy_res.get("purity_status", "unknown"),
                proxy_location=proxy_res.get("location", ""),
                proxy_owner=proxy_res.get("owner", ""),
                proxy_error="",
            )
        else:
            error_msg = proxy_res.get("error", "Proxy health check failed")
            mark_blacklisted(node, f"Post-connect proxy check failed: {error_msg}")
            stop_active_openvpn()
            record_connection_result(node_id, error_msg, proxy_res if proxy_res.get("ip") else None)
            set_state(
                proxy_ok=False,
                proxy_ip=proxy_res.get("ip", "-"),
                proxy_latency_ms=0,
                proxy_ip_type=proxy_res.get("ip_type", ""),
                proxy_purity_score=proxy_res.get("purity_score", 0),
                proxy_purity_status=proxy_res.get("purity_status", "unknown"),
                proxy_location=proxy_res.get("location", ""),
                proxy_owner=proxy_res.get("owner", ""),
                proxy_error=error_msg,
                active_openvpn_node_id="",
                is_connecting=False,
            )
            raise RuntimeError(error_msg)
        latency_str = f"{last_active_latency} ms" if last_active_latency > 0 else f"{proxy_res['latency_ms']} ms"
        set_state(active_openvpn_node_id=node_id, is_connecting=False, last_check_message=f"Connected {node_id}", active_node_latency=latency_str)
        if transport == "proxy":
            log_to_json("INFO", "VPN", f"上游代理节点 {node_id} 已启用，本地代理链式转发中")
        else:
            log_to_json("INFO", "VPN", f"节点 {node_id} 连接成功，出口网卡 tun0 已启用")
        return f"Connected {node_id}"
    finally:
        with lock:
            is_connecting = False

def probe_schedule_key(node: dict[str, Any], now: float | None = None) -> tuple:
    current_time = time.time() if now is None else now
    status = node.get("probe_status") or "not_checked"
    try:
        last_probe = float(node.get("last_probe_at") or node.get("probed_at") or 0)
    except (TypeError, ValueError):
        last_probe = 0
    # Old builds rejected even the legitimate TLS trailer. Give those records
    # a fresh attempt. Current failures have a different message and back off.
    if status == "unavailable" and "profile hash mismatch: expected " in str(node.get("probe_message")):
        last_probe = 0
    age = current_time - last_probe
    if status == "available":
        # Pre-upgrade successes measured just the server IP. Verify them once.
        verified = float(node.get("exit_verified_at") or 0)
        rank = 0 if verified else 1
        if verified and (PROBE_RECHECK_INTERVAL_SECONDS <= 0 or current_time - verified < PROBE_RECHECK_INTERVAL_SECONDS):
            rank = 3
            # A qualifying IP can still fail the browsing check. Give it a
            # bounded retry in missing regions, with a longer wait after repeats.
            if (PROBE_RECHECK_INTERVAL_SECONDS > 0 and CONNECTIVITY_CHECK_ENABLED
                    and node.get("reachability_ok") is False and node_ready(node, current_time)):
                rows = node_stability.current_samples(node, current_time)
                misses = 0
                for row in reversed(rows):
                    if row[2]:
                        break
                    misses += row[1]
                base_delay = max(INVALID_BACKOFF_SECONDS, PROBE_RECHECK_INTERVAL_SECONDS / 6)
                delay = base_delay * (2 ** min(3, max(0, misses - 1)))
                if current_time - verified >= delay:
                    rank = 0
    elif status == "unavailable" and last_probe:
        failures = max(1, parse_int(node.get("consecutive_failures")))
        delay = INVALID_BACKOFF_SECONDS * (2 ** min(3, failures - 1))
        rank = 2 if age >= delay else 3
        # A previously reachable, qualifying exit gets a limited chance to
        # recover before unknown hosts, but only after the normal backoff.
        verified = float(node.get("exit_verified_at") or 0)
        if (rank == 2 and failures <= 2 and verified and 0 <= current_time - verified < node_stability.WINDOW_SECONDS
                and node.get("exit_ip") and node_quality_allowed(node)
                and (not CONNECTIVITY_CHECK_ENABLED or node.get("reachability_ok") is True)):
            rank = 0
    else:
        rank = 1
    return (rank, last_probe, not node.get("upstream_fresh"), -parse_int(node.get("upstream_successes_7d")),
            clean_node_sort_key(node))


def node_country(node: dict[str, Any]) -> str:
    raw = node.get("exit_country") or node.get("country") or node.get("country_short") or ""
    return country_display_name(raw) or raw


def balanced_slice(nodes: list[dict[str, Any]], limit: int, coverage: Counter,
                   now: float, pure_coverage: Counter | None = None) -> list[dict[str, Any]]:
    # Select a country with the fewest exits first, then rotate its sources.
    # Keep one sorted queue per pair so a large catalog need not be re-sorted.
    buckets = defaultdict(list)
    for node in nodes:
        pair = (node_country(node), node_source_name(node).casefold())
        buckets[pair].append(node)
    for bucket in buckets.values():
        bucket.sort(key=lambda n: probe_schedule_key(n, now), reverse=True)
    source_counts = Counter()
    counts = coverage.copy()
    selected = []

    def priority(pair: tuple[str, str]) -> tuple:
        country, source = pair
        node = buckets[pair][-1]
        key = probe_schedule_key(node, now)
        return (counts[country], not country, key[0], pure_coverage[country] if pure_coverage else 0,
                source_counts[source],
                key[1], key[2], source_priority(node), key[3:])

    while buckets and (limit <= 0 or len(selected) < limit):
        pair = min(buckets, key=priority)
        country, source = pair
        node = buckets[pair].pop()
        if not buckets[pair]:
            del buckets[pair]
        selected.append(node)
        counts[country] += 1
        source_counts[source] += 1
    return selected


def limit_proxy_candidates(nodes: list[dict], limit: int, history: dict[str, dict], now: float) -> list[dict]:
    """Spend a directory cap on distinct, due hosts before backup ports.

    Only use historical measurements for ordering. The normal merge is still
    responsible for applying any of those measurements to the fresh records.
    """
    if limit <= 0 or len(nodes) <= limit:
        return nodes
    def rank(node: dict) -> tuple:
        previous = history.get(node_endpoint_key(node))
        return probe_schedule_key(previous or node, now)

    hosts = set()
    due, waiting, backups = [], [], []
    for node in sorted(nodes, key=rank):
        if node["ip"] in hosts:
            backups.append(node)
            continue
        hosts.add(node["ip"])
        if rank(node)[0] == 3:
            waiting.append(node)
        else:
            due.append(node)

    selected = []
    counts = Counter()
    for group in (due, waiting, backups):
        slots = limit - len(selected)
        if slots <= 0:
            break
        batch = balanced_slice(group, slots, counts, now) if len(group) > slots else group
        selected.extend(batch)
        counts.update(node_country(n) for n in batch)
    return selected


def select_nodes_for_probe(nodes: list[dict[str, Any]], limit: int,
                           country_filter: str | None = None) -> list[dict[str, Any]]:
    now = time.time()
    pure = Counter(verified_exits(nodes, now).values())
    reached = [n for n in nodes if node_ready(n, now)
               and (not CONNECTIVITY_CHECK_ENABLED or n.get("reachability_ok") is True)]
    reached_exits = verified_exits(reached, now)
    coverage = Counter(reached_exits.values())

    def host_key(node: dict[str, Any]) -> str:
        return node.get("ip") or node.get("remote_host") or node["id"]

    reserved_hosts = {host_key(n) for n in nodes if n.get("active")
                      or (active_openvpn_node_id and n.get("id") == active_openvpn_node_id)}
    # Several endpoints can share one exit. Renew only if the newest
    # measurement for the region is also close to expiring.
    renewals = []
    ttl = PROBE_RECHECK_INTERVAL_SECONDS
    lead = min(ttl / 6, CHECK_INTERVAL_SECONDS * 2)
    if lead > 0:
        newest = {}
        for node in reached:
            country = node.get("exit_country")
            if not country or coverage[country] != 1 or not country_matches(country_filter, country):
                continue
            if country not in newest or node["exit_verified_at"] > newest[country]["exit_verified_at"]:
                newest[country] = node
        for node in sorted(newest.values(), key=lambda n: n["exit_verified_at"]):
            if limit > 0 and len(renewals) >= limit // 4:
                break
            if now - node["exit_verified_at"] < ttl - lead:
                break
            if host_key(node) not in reserved_hosts:
                renewals.append(node)
                reserved_hosts.add(host_key(node))
    # Use the remaining renewal slots to refresh expired or pre-upgrade
    # assessments. A failed query gets a specific status and is not retried
    # in every cycle. Count each reachable exit only once, including active ones.
    if IPPURE_ENABLED and IPPURE_URL and limit >= 4 and len(renewals) < limit // 4:
        covered = {n["exit_ip"] for n in reached
                   if host_key(n) in reserved_hosts or n.get("ippure_status") == "verified"}
        expired = [n for n in reached if n.get("ippure_status") == "expired"
                   and country_matches(country_filter, node_country(n))]
        for node in sorted(expired, key=lambda n: n["exit_verified_at"]):
            if host_key(node) in reserved_hosts or node["exit_ip"] in covered:
                continue
            renewals.append(node)
            reserved_hosts.add(host_key(node))
            covered.add(node["exit_ip"])
            if len(renewals) >= limit // 4:
                break
    # Another protocol for a proven host or a known identical exit does not
    # give the region an independent backup. Keep the renewal selected above.
    reserved_hosts.update(host_key(n) for n in reached)
    pool = {}
    for node in nodes:
        host = host_key(node)
        if (host in reserved_hosts or host in reached_exits or node.get("exit_ip") in reached_exits
                or hard_candidate_reject_reason(node)):
            continue
        if country_filter and not country_matches(country_filter, node_country(node)):
            continue
        key = probe_schedule_key(node, now)
        if key[0] == 3:
            continue
        if (node.get("reachability_ok") is False and node_ready(node, now)
                and coverage[node_country(node)]):
            continue
        # Don't spend a batch on multiple ports/protocols for the same host.
        if host not in pool or key < probe_schedule_key(pool[host], now):
            pool[host] = node
    counts = coverage.copy()
    pure_counts = pure if CONNECTIVITY_CHECK_ENABLED else None
    picked = list(renewals)

    def take(group: list[dict], slots: int) -> None:
        if slots <= 0:
            return
        batch = balanced_slice(group, slots, counts, now, pure_counts)
        for item in batch:
            del pool[host_key(item)]
            counts[node_country(item)] += 1
        picked.extend(batch)

    # Preserve the existing behavior for small, unlimited and regional runs.
    if not country_filter and limit >= 20 and CONNECTIVITY_CHECK_ENABLED:
        priority = {country_display_name(code) for code in PRIORITY_COUNTRIES}
        take([n for n in pool.values() if node_country(n) in priority
              and coverage[node_country(n)] < 2], limit // 8)
        # Dedicate room to finding an independent second exit. One pass per
        # country precedes additional attempts for the same country.
        if sum(v > 1 for v in coverage.values()) < TARGET_REDUNDANT_COUNTRIES:
            backups = [n for n in pool.values() if coverage[node_country(n)] == 1]
            take(backups, 3 * limit // 8)
        # Keep healthy regions productive too. These are claims from the
        # upstream VPN directory, never local evidence of a working exit.
        if len(reached_exits) < TARGET_REACHABLE_NODES:
            volunteers = [n for n in pool.values() if n.get("source") == "vpngate_pool"
                          and n.get("upstream_fresh") and parse_int(n.get("upstream_successes_7d")) >= 2
                          and not n.get("last_probe_at")]
            missing = {node_country(n) for n in pool.values() if node_country(n) and not counts[node_country(n)]}
            take(volunteers, min(limit // 5, limit - len(picked) - len(missing)))
    if limit <= 0 or len(picked) < limit:
        picked.extend(balanced_slice(list(pool.values()), limit - len(picked), counts, now, pure_counts))
    return picked


def merge_node_history(candidate: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
    now = time.time()
    merged = dict(candidate)
    if not previous:
        merged.setdefault("first_seen_at", now)
        merged["last_seen_at"] = now
        return merged

    previous_hash = str(previous.get("config_hash") or "").strip()
    candidate_hash = str(candidate.get("config_hash") or "").strip()
    profile_changed = bool(previous_hash and candidate_hash and previous_hash != candidate_hash)
    if (node_transport(candidate) != node_transport(previous)
            or (candidate.get("ip") and previous.get("ip") and candidate["ip"] != previous["ip"])
            or (parse_int(candidate.get("remote_port")) and parse_int(previous.get("remote_port"))
                and node_endpoint_key(candidate) != node_endpoint_key(previous))):
        profile_changed = True
    if not profile_changed:
        for key in (
            "probe_status", "probe_message", "latency_ms", "probed_at", "last_probe_at",
            "probe_successes", "probe_failures", "consecutive_failures", "stability_samples",
            "last_success_at", "last_failure_at", "owner", "asn", "as_name",
            "location", "ip_type", "quality", "is_proxy", "is_hosting", "is_mobile",
            *IPPURE_NODE_FIELDS,
            *iplark.FIELDS,
            "reachability_ok", "reachability_ms",
            "purity_score", "purity_status", "exit_ip",
            "purity_reasons", "exit_country", "exit_verified_at",
        ):
            if key in previous:
                merged[key] = previous.get(key)
        if not merged.get("config_text") and previous.get("config_text"):
            merged["config_text"] = previous["config_text"]
        if not parse_int(merged.get("remote_port")) and parse_int(previous.get("remote_port")) > 0:
            merged["remote_port"] = parse_int(previous["remote_port"])
            if previous.get("proto"):
                merged["proto"] = previous["proto"]
    merged["first_seen_at"] = previous.get("first_seen_at") or now
    merged["last_seen_at"] = now
    return merged

def retain_stability_history(current: list[dict], merged: list[dict], now: float) -> None:
    """Keep only numeric samples for temporarily absent or blacklisted profiles."""
    def key(node: dict) -> str:
        identity = (node_transport(node), node_endpoint_key(node), node.get("config_hash") or "")
        return hashlib.sha256(json.dumps(identity).encode()).hexdigest()

    path = NODES_FILE.with_name("stability_history.json")
    stored = read_json(path, {})
    missing = {}
    if isinstance(stored, dict):
        for identity, samples in stored.items():
            rows = node_stability.current_samples({"stability_samples": samples}, now)
            if rows:
                missing[identity] = rows
    for node in current:
        if node.get("stability_samples"):
            rows = node_stability.current_samples(node, now)
            if rows:
                missing[key(node)] = rows
    for node in merged:
        rows = missing.pop(key(node), None) if missing else None
        if node.get("stability_samples"):
            rows = node_stability.current_samples(node, now)
        if rows:
            node["stability_samples"] = rows
        else:
            node.pop("stability_samples", None)
    if missing != stored:
        write_json(path, missing)


def merge_catalog(candidates: list[dict[str, Any]], current: list[dict[str, Any]],
                  country_filter: str | None = None) -> list[dict[str, Any]]:
    now = time.time()
    blacklist = load_blacklist()
    history_by_endpoint = {node_endpoint_key(n): n for n in current}
    history_by_id = {n["id"]: n for n in current if n.get("id")}
    history_by_hash = {
        (str(n.get("ip") or ""), str(n.get("config_hash") or "").strip().lower()): n
        for n in current
        if n.get("ip") and n.get("config_hash")
    }
    merged = []
    seen_ids = set()
    seen_endpoints = set()

    def add(node: dict[str, Any]) -> None:
        endpoint = node_endpoint_key(node)
        if node["id"] in seen_ids or not endpoint or endpoint in seen_endpoints:
            return
        if not node.get("active") and (is_blacklisted(node, blacklist) or hard_candidate_reject_reason(node)):
            return
        seen_ids.add(node["id"])
        seen_endpoints.add(endpoint)
        merged.append(node)

    for node in current:
        node["active"] = node["id"] == active_openvpn_node_id
        if node["active"]:
            add(node)
    for candidate in candidates:
        previous = (
            history_by_endpoint.get(node_endpoint_key(candidate))
            or history_by_id.get(candidate.get("id", ""))
            or history_by_hash.get(
                (str(candidate.get("ip") or ""), str(candidate.get("config_hash") or "").strip().lower())
            )
        )
        add(merge_node_history(candidate, previous))
    for node in current:
        # A partial fetch says nothing about other countries. Also give verified
        # servers a grace period when they briefly disappear from a source.
        last_seen = float(node.get("last_seen_at") or node.get("fetched_at") or 0)
        if (country_filter or not candidates or
                (node.get("exit_verified_at") and now - last_seen < NODE_RETENTION_SECONDS)):
            add(node)

    if 0 < MAX_NODE_LIST < len(merged):
        active = [n for n in merged if n.get("active")]
        ready = [n for n in merged if not n.get("active") and node_ready(n, now)]
        other = [n for n in merged if not n.get("active") and not node_ready(n, now)]
        merged = active
        for group in (ready, other):
            slots = MAX_NODE_LIST - len(merged)
            if slots <= 0:
                break
            counts = Counter(node_country(n) for n in merged)
            merged.extend(balanced_slice(group, slots, counts, now))

    retain_stability_history(current, merged, now)
    for node in merged:
        content = node.pop("config_text", "")
        if content:
            path = Path(node["config_file"])
            try:
                if not path.exists() or path.read_bytes() != content.encode("utf-8"):
                    write_private_config(path, content)
            except OSError as exc:
                node.update(finalize_probe_result(node, False, f"配置写入失败 {exc}", 0))
    return merged


def _maintain_valid_nodes(force: bool = False, country_filter: str | None = None,
                          refresh: bool = True) -> str:
    ensure_dirs()
    if active_openvpn_node_id and not active_node_running() and not is_connecting:
        failed_id = active_openvpn_node_id
        stop_active_openvpn()
        record_connection_result(failed_id, "活动连接已退出", dropped=True)

    candidates = []
    if refresh or country_filter or not cached_nodes():
        try:
            candidates = fetch_candidates(country_filter)
            if not country_filter and candidates:
                set_state(last_full_fetch_at=time.time())
        except Exception as exc:
            set_state(last_fetch_at=time.time(), last_fetch_status="error", last_fetch_message=str(exc))

    with lock:
        current = merge_catalog(candidates, cached_nodes(), country_filter)
        write_json(NODES_FILE, sort_all_nodes(current))

    def connect_if_needed(nodes: list[dict[str, Any]]) -> None:
        now = time.time()
        if not active_node_running() and not is_connecting and any(automatic_candidate(n, now) for n in nodes):
            auto_switch_node()

    connect_if_needed(current)
    current = cached_nodes()
    selected = select_nodes_for_probe(current, MAINTENANCE_PROBE_NODES, country_filter)
    batch_size = MAX_TEST_NODES if MAX_TEST_NODES > 0 else max(1, len(selected))
    tested = 0
    for offset in range(0, len(selected), batch_size):
        batch = selected[offset:offset + batch_size]
        set_state(last_check_message=f"正在检测{country_filter or ''}节点，已完成 {tested} / {len(selected)}")
        results = test_multiple_nodes([n["id"] for n in batch])
        tested += len(results)
        current = cached_nodes()
        connect_if_needed(current)
        # A fresh directory can spend the remaining normal budget on missing
        # reachable exits. A failed connectivity check alone must not trigger
        # the fast refill loop or raise the per-round cap.
        if not country_filter and not force and not needs_refill(current, check_reachability=refresh):
            break

    stats = pool_stats(cached_nodes())
    save_coverage_snapshot(stats)
    message = (f"{country_filter or '全部地区'}本轮检测 {tested} 个节点，"
               f"全池 {stats['valid_nodes']} 个独立纯净出口，覆盖 {stats['valid_countries']} 个地区")
    if CONNECTIVITY_CHECK_ENABLED:
        message += f"，其中 {stats['reachable_nodes']} 个通过连通性检查，覆盖 {stats['reachable_countries']} 个地区"
    set_state(last_check_at=time.time(), last_check_message=message)
    log_to_json("INFO", "Main", message)
    return message


def maintain_valid_nodes(force: bool = False, country_filter: str | None = None,
                         refresh: bool = True) -> str:
    if is_connecting:
        return "节点连接正在进行，跳过本轮维护"
    if not maintenance_lock.acquire(blocking=False):
        return "节点维护任务已在运行"
    try:
        return _maintain_valid_nodes(force=force, country_filter=country_filter, refresh=refresh)
    finally:
        maintenance_lock.release()


def start_maintenance_async(
    *,
    force: bool = False,
    country_filter: str | None = None,
    refresh: bool | None = None,
) -> tuple[bool, str]:
    if is_connecting:
        return False, "节点连接正在进行，请稍后再试"
    if not maintenance_lock.acquire(blocking=False):
        return False, "后台已有维护任务正在运行，请等待本轮完成"

    if refresh is None:
        last_full = float(read_json(STATE_FILE, {}).get("last_full_fetch_at") or 0)
        catalog_stale = (time.time() - last_full >= FETCH_INTERVAL_SECONDS)
        effective_refresh = bool(country_filter or not cached_nodes() or catalog_stale)
    else:
        effective_refresh = bool(refresh or country_filter or not cached_nodes())
    if country_filter:
        start_msg = f"已在后台启动「{country_filter}」地区节点拉取与检测"
        status_msg = f"正在拉取「{country_filter}」地区候选节点..."
    elif effective_refresh:
        start_msg = "已在后台启动全量目录拉取与节点检测"
        status_msg = "正在从多源拉取最新候选目录..."
    else:
        start_msg = "目录仍在有效期内，已跳过重拉并在后台继续探测补齐"
        status_msg = "正在挑选缺口地区候选节点开始探测..."

    set_state(last_check_message=status_msg)

    def _runner() -> None:
        try:
            _maintain_valid_nodes(
                force=force,
                country_filter=country_filter,
                refresh=effective_refresh,
            )
        except Exception as exc:
            set_state(last_check_at=time.time(), last_check_message=f"维护任务异常: {exc}")
            log_to_json("ERROR", "Main", f"后台维护任务异常: {exc}")
        finally:
            maintenance_lock.release()

    threading.Thread(target=_runner, daemon=True).start()
    return True, start_msg


def restore_cached_exit() -> None:
    """Verify a recent candidate before the first potentially slow directory refresh."""
    if active_node_running() or is_connecting:
        return
    now = time.time()
    if any(automatic_candidate(node, now) for node in cached_nodes()):
        auto_switch_node()


def collector_loop() -> None:
    try:
        restore_cached_exit()
    except Exception as exc:
        print(f"[启动] 缓存出口复测失败，继续刷新目录：{type(exc).__name__}", flush=True)
    while True:
        delay = CHECK_INTERVAL_SECONDS
        try:
            last_fetch = read_json(STATE_FILE, {}).get("last_full_fetch_at", 0)
            refresh = time.time() - last_fetch >= FETCH_INTERVAL_SECONDS or not cached_nodes()
            maintain_valid_nodes(refresh=refresh)
            if needs_fast_refill(cached_nodes()):
                delay = min(delay, REFILL_INTERVAL_SECONDS)
        except Exception as exc:
            set_state(last_check_at=time.time(), last_check_message=f"check error: {exc}")
        collector_wakeup.wait(max(1, delay))
        collector_wakeup.clear()


LOGIN_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AimiliVPN - 安全登录</title>
  <style>
    :root {
      --bg-canvas: #080c14;
      --bg-card: rgba(15, 23, 42, 0.78);
      --border: rgba(148, 163, 184, 0.14);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --accent: #6366f1;
      --accent-hover: #4f46e5;
      --emerald: #10b981;
      --rose: #f43f5e;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, sans-serif;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: var(--font-sans);
      color: var(--text-primary);
      background-color: var(--bg-canvas);
      background-image:
        radial-gradient(640px 420px at 15% 10%, rgba(99, 102, 241, 0.18), transparent 65%),
        radial-gradient(560px 380px at 85% 90%, rgba(16, 185, 129, 0.12), transparent 65%);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      -webkit-font-smoothing: antialiased;
    }

    .login-card {
      width: 100%;
      max-width: 400px;
      background: var(--bg-card);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 36px 30px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }

    .brand-head {
      text-align: center;
      margin-bottom: 28px;
    }

    .brand-badge {
      width: 56px;
      height: 56px;
      margin: 0 auto 16px;
      border-radius: 16px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: linear-gradient(135deg, rgba(99, 102, 241, 0.22), rgba(16, 185, 129, 0.14));
      border: 1px solid rgba(99, 102, 241, 0.35);
      color: #a5b4fc;
    }

    .login-title {
      margin: 0 0 6px;
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.3px;
    }

    .login-subtitle {
      margin: 0;
      font-size: 13px;
      color: var(--text-secondary);
    }

    .form-group {
      margin-bottom: 16px;
    }

    .form-label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: var(--text-secondary);
      margin-bottom: 7px;
    }

    .input-wrap {
      position: relative;
    }

    .input-field {
      width: 100%;
      height: 44px;
      padding: 0 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: rgba(2, 6, 23, 0.55);
      color: var(--text-primary);
      font-family: inherit;
      font-size: 14px;
      outline: none;
      transition: border-color 0.18s, box-shadow 0.18s;
    }

    .input-field:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.22);
    }

    .pwd-toggle {
      position: absolute;
      right: 10px;
      top: 50%;
      transform: translateY(-50%);
      background: none;
      border: none;
      color: var(--text-secondary);
      cursor: pointer;
      padding: 4px 6px;
      font-size: 12px;
      border-radius: 6px;
    }

    .pwd-toggle:hover {
      color: var(--text-primary);
      background: rgba(255, 255, 255, 0.06);
    }

    .error-banner {
      display: none;
      margin: 12px 0 0;
      padding: 10px 12px;
      border-radius: 10px;
      font-size: 13px;
      color: #fda4af;
      background: rgba(244, 63, 94, 0.12);
      border: 1px solid rgba(244, 63, 94, 0.28);
    }

    .login-btn {
      width: 100%;
      height: 44px;
      margin-top: 20px;
      border: none;
      border-radius: 10px;
      background: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      color: #fff;
      font-family: inherit;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      transition: transform 0.15s, box-shadow 0.15s, opacity 0.15s;
      box-shadow: 0 8px 20px rgba(99, 102, 241, 0.3);
    }

    .login-btn:hover:not(:disabled) {
      transform: translateY(-1px);
      box-shadow: 0 10px 24px rgba(99, 102, 241, 0.42);
    }

    .login-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
  </style>
</head>
<body>
  <div class="login-card">
    <div class="brand-head">
      <div class="brand-badge">
        <svg xmlns="http://www.w3.org/2000/svg" width="26" height="26" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
        </svg>
      </div>
      <h1 class="login-title">AimiliVPN 控制台</h1>
      <p class="login-subtitle">双模纯净代理池与防泄露网关管理</p>
    </div>

    <form id="login_form" onsubmit="handleLogin(event)">
      <div class="form-group">
        <label class="form-label" for="username">管理账号</label>
        <input type="text" id="username" class="input-field" placeholder="请输入管理账号" required autofocus autocomplete="username" />
      </div>
      <div class="form-group">
        <label class="form-label" for="password">安全密码</label>
        <div class="input-wrap">
          <input type="password" id="password" class="input-field" style="padding-right: 54px;" placeholder="请输入安全密码" required autocomplete="current-password" />
          <button type="button" class="pwd-toggle" onclick="togglePwd()">显示</button>
        </div>
        <div id="error_text" class="error-banner"></div>
      </div>
      <button type="submit" id="submit_btn" class="login-btn">登录控制台</button>
    </form>
  </div>

  <script>
    function togglePwd() {
      const input = document.getElementById("password");
      const btn = document.querySelector(".pwd-toggle");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "隐藏" : "显示";
    }

    async function handleLogin(e) {
      e.preventDefault();
      const uname = document.getElementById("username").value;
      const pwd = document.getElementById("password").value;
      const errorText = document.getElementById("error_text");
      const submitBtn = document.getElementById("submit_btn");

      errorText.style.display = "none";
      submitBtn.disabled = true;
      submitBtn.textContent = "正在验证...";

      try {
        const response = await fetch("./api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: uname, password: pwd })
        });
        const data = await response.json();
        if (response.ok && data.ok) {
          window.location.reload();
        } else {
          errorText.textContent = data.error || "账号或密码不正确，请重新输入";
          errorText.style.display = "block";
          submitBtn.disabled = false;
          submitBtn.textContent = "登录控制台";
        }
      } catch (err) {
        errorText.textContent = "连接服务器失败，请稍后重试";
        errorText.style.display = "block";
        submitBtn.disabled = false;
        submitBtn.textContent = "登录控制台";
      }
    }
  </script>
</body>
</html>
"""

INDEX_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AimiliVPN 节点池控制台</title>
  <style>
    :root {
      --bg-canvas: #080c14;
      --bg-surface: rgba(15, 23, 42, 0.72);
      --bg-elevated: rgba(20, 30, 52, 0.88);
      --bg-input: rgba(2, 6, 23, 0.55);
      --border: rgba(148, 163, 184, 0.13);
      --border-strong: rgba(148, 163, 184, 0.24);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --text-muted: #64748b;
      --accent: #6366f1;
      --accent-soft: rgba(99, 102, 241, 0.15);
      --accent-grad: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --emerald: #10b981;
      --emerald-soft: rgba(16, 185, 129, 0.14);
      --emerald-grad: linear-gradient(135deg, #10b981 0%, #059669 100%);
      --cyan: #38bdf8;
      --cyan-soft: rgba(56, 189, 248, 0.14);
      --amber: #f59e0b;
      --amber-soft: rgba(245, 158, 11, 0.14);
      --rose: #f43f5e;
      --rose-soft: rgba(244, 63, 94, 0.14);
      --rose-grad: linear-gradient(135deg, #f43f5e 0%, #e11d48 100%);
      --radius-lg: 16px;
      --radius-md: 12px;
      --radius-sm: 8px;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: var(--font-sans);
      color: var(--text-primary);
      background-color: var(--bg-canvas);
      background-image:
        radial-gradient(900px 460px at 0% -10%, rgba(99, 102, 241, 0.15), transparent 65%),
        radial-gradient(720px 420px at 100% 0%, rgba(16, 185, 129, 0.09), transparent 60%);
      background-attachment: fixed;
      -webkit-font-smoothing: antialiased;
    }

    /* Top Bar */
    .topbar {
      position: sticky;
      top: 0;
      z-index: 90;
      background: rgba(8, 12, 20, 0.82);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      border-bottom: 1px solid var(--border);
    }

    .topbar-inner {
      max-width: 1520px;
      margin: 0 auto;
      padding: 14px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }

    .brand-icon {
      width: 38px;
      height: 38px;
      border-radius: 11px;
      background: linear-gradient(135deg, rgba(99, 102, 241, 0.24), rgba(16, 185, 129, 0.16));
      border: 1px solid rgba(99, 102, 241, 0.36);
      color: #a5b4fc;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .brand-text h1 {
      margin: 0;
      font-size: 17px;
      font-weight: 700;
      letter-spacing: -0.2px;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-sub {
      margin-top: 2px;
      font-size: 12px;
      color: var(--text-secondary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      max-width: 520px;
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    /* Buttons */
    button {
      height: 36px;
      padding: 0 14px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: rgba(255, 255, 255, 0.04);
      color: var(--text-primary);
      font-family: inherit;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background 0.16s, border-color 0.16s, transform 0.14s, opacity 0.16s;
      white-space: nowrap;
    }

    button:hover:not(:disabled) {
      background: rgba(255, 255, 255, 0.08);
      border-color: var(--border-strong);
      transform: translateY(-1px);
    }

    button:disabled {
      opacity: 0.45;
      cursor: not-allowed;
      transform: none;
    }

    .btn-emerald {
      background: var(--emerald-grad);
      border-color: transparent;
      color: #fff;
      box-shadow: 0 6px 16px rgba(16, 185, 129, 0.22);
    }
    .btn-emerald:hover:not(:disabled) {
      background: linear-gradient(135deg, #059669 0%, #047857 100%);
      border-color: transparent;
    }

    .btn-primary {
      background: var(--accent-grad);
      border-color: transparent;
      color: #fff;
      box-shadow: 0 6px 16px rgba(99, 102, 241, 0.24);
    }
    .btn-primary:hover:not(:disabled) {
      background: linear-gradient(135deg, #4f46e5 0%, #4338ca 100%);
      border-color: transparent;
    }

    .btn-danger {
      background: var(--rose-grad);
      border-color: transparent;
      color: #fff;
      box-shadow: 0 6px 16px rgba(244, 63, 94, 0.22);
    }
    .btn-danger:hover:not(:disabled) {
      background: linear-gradient(135deg, #e11d48 0%, #be123c 100%);
      border-color: transparent;
    }

    .btn-ghost {
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid var(--border);
      color: var(--text-primary);
    }

    .btn-sm {
      height: 30px;
      padding: 0 11px;
      font-size: 12px;
      border-radius: 7px;
    }

    /* Main Layout */
    main {
      max-width: 1520px;
      margin: 0 auto;
      padding: 22px 28px 40px;
    }

    /* KPI Strip */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 18px;
    }

    .kpi-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 16px 18px;
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      display: flex;
      flex-direction: column;
      gap: 8px;
      min-width: 0;
    }

    .kpi-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 12px;
      font-weight: 600;
      color: var(--text-secondary);
    }

    .kpi-value-row {
      display: flex;
      align-items: baseline;
      gap: 8px;
      min-width: 0;
    }

    .kpi-num {
      font-size: 26px;
      font-weight: 700;
      letter-spacing: -0.6px;
      line-height: 1.1;
      color: var(--text-primary);
    }

    .kpi-target {
      font-size: 13px;
      color: var(--text-muted);
      font-weight: 500;
    }

    .progress-track {
      width: 100%;
      height: 5px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.14);
      overflow: hidden;
    }

    .progress-fill {
      height: 100%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }

    .kpi-sub {
      font-size: 12px;
      color: var(--text-secondary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .copy-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 600;
      color: #e2e8f0;
      background: rgba(2, 6, 23, 0.55);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 4px 10px;
      cursor: pointer;
      transition: border-color 0.15s, background 0.15s;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .copy-pill:hover {
      border-color: rgba(99, 102, 241, 0.55);
      background: rgba(99, 102, 241, 0.12);
    }

    /* Active Connection Hero */
    .active-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 22px;
      margin-bottom: 18px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
    }

    .active-card.state-connected {
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.10) 0%, rgba(15, 23, 42, 0.84) 55%);
      border-color: rgba(16, 185, 129, 0.34);
    }

    .active-card.state-connecting {
      background: linear-gradient(135deg, rgba(245, 158, 11, 0.12) 0%, rgba(15, 23, 42, 0.86) 60%);
      border-color: rgba(245, 158, 11, 0.38);
    }

    .active-left {
      display: flex;
      align-items: center;
      gap: 16px;
      min-width: 0;
      flex: 1;
    }

    .active-icon {
      width: 46px;
      height: 46px;
      border-radius: 13px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      border: 1px solid var(--border);
      background: rgba(255, 255, 255, 0.04);
    }

    .active-body {
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .active-title-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .active-exit-row {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .active-meta {
      display: flex;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
      font-size: 12.5px;
      color: var(--text-secondary);
    }

    .active-meta strong {
      color: var(--text-primary);
      font-weight: 600;
    }

    .active-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }

    /* Badges & Tags */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      border: 1px solid transparent;
      line-height: 1.4;
      white-space: nowrap;
    }

    .badge-ok { background: var(--emerald-soft); color: #34d399; border-color: rgba(16, 185, 129, 0.28); }
    .badge-warn { background: var(--amber-soft); color: #fbbf24; border-color: rgba(245, 158, 11, 0.28); }
    .badge-err { background: var(--rose-soft); color: #fda4af; border-color: rgba(244, 63, 94, 0.28); }
    .badge-info { background: var(--accent-soft); color: #a5b4fc; border-color: rgba(99, 102, 241, 0.28); }
    .badge-cyan { background: var(--cyan-soft); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.28); }
    .badge-muted { background: rgba(148, 163, 184, 0.1); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.18); }

    .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
      display: inline-block;
    }
    .dot-pulse { animation: pulse 1.6s infinite; }

    @keyframes pulse {
      0%, 100% { transform: scale(1); opacity: 1; }
      50% { transform: scale(1.65); opacity: 0.35; }
    }
    @keyframes spin {
      from { transform: rotate(0deg); }
      to { transform: rotate(360deg); }
    }
    .spin { animation: spin 1s linear infinite; }

    /* Source Chips */
    .coverage {
      margin: 0 0 14px;
      padding: 10px 14px;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: var(--bg-surface);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }
    .coverage [hidden] { display: none; }
    .coverage-bar, .coverage-risks, .coverage-legend {
      display: flex; align-items: center; gap: 10px;
    }
    .coverage-bar > * { flex-shrink: 0; }
    .coverage-risks {
      flex: 1 1 auto; min-width: 0; gap: 5px; overflow-x: auto; scrollbar-width: thin;
    }
    .coverage-bar button { min-height: 32px; font-size: 12px; padding: 0 10px; }
    .coverage button.region-link {
      padding: 0 7px; height: 27px; min-height: 27px; color: #cbd5e1;
      border-color: transparent; border-radius: 6px;
    }
    .coverage .single { color: #fbbf24; }
    .coverage .backed { color: #34d399; }
    #single_filter[aria-pressed="true"] { background: var(--amber-soft); border-color: #e5a321; }
    #coverage_toggle { margin-left: auto; }
    #coverage_toggle::after { content: "⌄"; font-size: 15px; margin-top: -4px; }
    #coverage_toggle[aria-expanded="true"]::after { transform: rotate(180deg); margin-top: 3px; }
    .coverage-grid {
      display: grid; grid-template-columns: 1.05fr 1fr 1.2fr;
      margin-top: 10px; padding: 14px 0 4px; border-top: 1px solid var(--border);
    }
    .coverage-grid > section { min-width: 0; padding: 0 16px; }
    .coverage-grid > section:first-child { padding-left: 0; }
    .coverage-grid > section:last-child { padding-right: 0; }
    .coverage-grid > section + section { border-left: 1px solid var(--border); }
    .coverage h3 { font-size: 13px; margin: 0 0 10px; }
    .coverage-note, .coverage-legend { color: var(--text-secondary); font-size: 11.5px; line-height: 1.5; }
    .coverage-legend { flex-wrap: wrap; gap: 4px 10px; }
    .coverage-map { width: 100%; height: 144px; display: block; }
    .trend-row, .rank-row {
      display: grid; align-items: center; gap: 8px; white-space: nowrap; min-width: 0;
    }
    .trend-row { grid-template-columns: 66px 1fr 38px 40px; min-height: 42px; text-align: right; }
    .trend-row svg { width: 100%; height: 32px; }
    .rank-row { grid-template-columns: minmax(65px,1fr) 46px 50px 65px 40px; height: 28px; text-align: right; }
    .rank-row > :first-child, .trend-row > :first-child { text-align: left; }
    .rank-row button {
      display: block; width: 100%; overflow: hidden; text-overflow: ellipsis; color: #c7d2fe;
      border: none; background: none; padding: 0; height: 100%; font-size: inherit;
    }
    .rank-row + .rank-row { border-top: 1px solid var(--border); }

    .source-bar {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 14px;
    }

    .source-chip {
      height: 30px;
      padding: 0 11px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--bg-surface);
      color: var(--text-secondary);
      font-size: 12px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
      transition: all 0.15s;
    }

    .source-chip:hover {
      border-color: var(--border-strong);
      color: var(--text-primary);
      transform: none;
    }

    .source-chip.active {
      background: rgba(99, 102, 241, 0.18);
      border-color: rgba(99, 102, 241, 0.55);
      color: #e0e7ff;
    }

    .chip-count {
      font-family: var(--font-mono);
      font-size: 11px;
      padding: 1px 6px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.06);
      color: var(--text-secondary);
    }

    .source-chip.active .chip-count {
      background: rgba(99, 102, 241, 0.35);
      color: #fff;
    }

    /* Toolbar */
    .toolbar {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 12px 14px;
      margin-bottom: 14px;
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      backdrop-filter: blur(12px);
    }

    .toolbar select,
    .toolbar input {
      height: 38px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--bg-input);
      color: var(--text-primary);
      font-family: inherit;
      font-size: 13px;
      padding: 0 12px;
      outline: none;
      transition: border-color 0.16s, box-shadow 0.16s;
    }

    .toolbar select {
      cursor: pointer;
    }

    .toolbar select option {
      background: #0f172a;
      color: var(--text-primary);
    }

    .toolbar select:focus,
    .toolbar input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
    }

    #pool_filter { width: 190px; }
    #transport_filter { width: 155px; }
    #country_filter { width: 190px; }
    #page_size { width: 92px; }
    #search { flex: 1; min-width: 220px; }
    .score-toggle, .local-score { display: flex; align-items: center; gap: 6px; white-space: nowrap; }
    .score-toggle { font-size: 13px; cursor: pointer; min-height: 38px; }
    .score-toggle input { width: 16px; height: 16px; padding: 0; margin: 0; accent-color: var(--accent); cursor: pointer; }
    .score-toggle input:disabled + span { color: var(--text-muted); }
    #kpi_ippure { color: #c7d2fe; }
    #kpi_iplark { color: #7dd3fc; }
    .score-hint { display: block; color: var(--text-secondary); font-weight: 400; letter-spacing: 0; }

    /* Table */
    .table-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      overflow: hidden;
      box-shadow: 0 12px 36px rgba(0, 0, 0, 0.26);
    }

    .table-scroll {
      overflow-x: auto;
    }

    table {
      width: 100%;
      min-width: 1240px;
      border-collapse: collapse;
      text-align: left;
    }

    th {
      padding: 12px 14px;
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.4px;
      color: var(--text-secondary);
      background: rgba(2, 6, 23, 0.45);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    td {
      padding: 12px 14px;
      font-size: 13px;
      border-bottom: 1px solid rgba(148, 163, 184, 0.08);
      vertical-align: middle;
    }

    tbody tr {
      transition: background 0.14s;
    }

    tbody tr:hover {
      background: rgba(255, 255, 255, 0.025);
    }

    tbody tr.active-row {
      background: rgba(16, 185, 129, 0.08);
    }

    tbody tr.active-row td:first-child {
      box-shadow: inset 3px 0 0 var(--emerald);
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 12.5px;
      color: #e2e8f0;
    }

    .cell-stack {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 3px;
      min-width: 0;
    }

    .cell-sub {
      font-size: 11.5px;
      color: var(--text-secondary);
      max-width: 240px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .stability-cell {
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }

    .cell-sub.reachable { color: #34d399; }
    .cell-sub.unreachable { color: #fda4af; }

    .exit-tag {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      font-family: var(--font-mono);
      font-size: 11.5px;
      color: #34d399;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.25);
      border-radius: 6px;
      padding: 1px 6px;
      cursor: pointer;
      width: fit-content;
    }
    .exit-tag:hover {
      background: rgba(16, 185, 129, 0.22);
    }

    .row-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      white-space: nowrap;
    }

    .btn-test {
      background: rgba(16, 185, 129, 0.08);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.32);
    }
    .btn-test:hover:not(:disabled) {
      background: var(--emerald-grad);
      color: #fff;
      border-color: transparent;
    }

    .btn-connect {
      background: rgba(99, 102, 241, 0.10);
      color: #a5b4fc;
      border: 1px solid rgba(99, 102, 241, 0.36);
    }
    .btn-connect:hover:not(:disabled) {
      background: var(--accent-grad);
      color: #fff;
      border-color: transparent;
    }

    .btn-connected {
      background: var(--emerald-grad);
      color: #fff;
      border-color: transparent;
      opacity: 1 !important;
      cursor: default !important;
    }

    /* Pagination */
    .pagination {
      padding: 14px 18px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      background: rgba(2, 6, 23, 0.32);
      font-size: 12.5px;
      color: var(--text-secondary);
    }

    .pagination strong { color: var(--text-primary); }
    .page-btns { display: flex; align-items: center; gap: 6px; }

    /* Dropdown */
    .dropdown { position: relative; }
    .dropdown-menu {
      display: none;
      position: absolute;
      right: 0;
      top: calc(100% + 6px);
      min-width: 150px;
      background: #0f172a;
      border: 1px solid var(--border-strong);
      border-radius: 10px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
      overflow: hidden;
      z-index: 150;
    }
    .dropdown-menu.open { display: block; }
    .dropdown-item {
      width: 100%;
      height: auto;
      padding: 10px 14px;
      border: none;
      border-radius: 0;
      background: transparent;
      justify-content: flex-start;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-primary);
    }
    .dropdown-item:hover { background: rgba(255, 255, 255, 0.06); transform: none; }
    .dropdown-item.danger { color: #fda4af; border-top: 1px solid var(--border); }

    /* Modal */
    .modal {
      display: none;
      position: fixed;
      inset: 0;
      z-index: 300;
      background: rgba(2, 6, 23, 0.72);
      backdrop-filter: blur(8px);
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .modal.open { display: flex; }
    .modal-panel {
      width: 100%;
      max-width: 460px;
      background: #0f172a;
      border: 1px solid var(--border-strong);
      border-radius: 18px;
      padding: 26px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.6);
    }
    .modal-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 20px;
    }
    .modal-head h3 {
      margin: 0;
      font-size: 17px;
      font-weight: 700;
    }
    .modal-section {
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.4px;
      color: var(--text-muted);
      text-transform: uppercase;
      margin: 14px 0 10px;
    }
    .form-group { margin-bottom: 12px; }
    .form-label { display: block; font-size: 12.5px; color: var(--text-secondary); margin-bottom: 6px; }
    .input-field {
      width: 100%;
      height: 40px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: rgba(2, 6, 23, 0.6);
      color: var(--text-primary);
      padding: 0 12px;
      font-family: inherit;
      font-size: 13.5px;
      outline: none;
    }
    .input-field:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
    }
    .alert-box {
      display: none;
      padding: 10px 12px;
      border-radius: 9px;
      font-size: 13px;
      margin-bottom: 14px;
    }
    .alert-err { background: var(--rose-soft); color: #fda4af; border: 1px solid rgba(244, 63, 94, 0.3); }
    .alert-ok { background: var(--emerald-soft); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.3); }
    .modal-foot { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }

    /* Toast */
    .toast-stack {
      position: fixed;
      right: 22px;
      bottom: 22px;
      z-index: 400;
      display: flex;
      flex-direction: column;
      gap: 8px;
      max-width: min(360px, calc(100vw - 44px));
      pointer-events: none;
    }
    .toast {
      overflow-wrap: anywhere;
      pointer-events: auto;
      padding: 11px 15px;
      border-radius: 11px;
      font-size: 13px;
      font-weight: 500;
      background: rgba(15, 23, 42, 0.96);
      border: 1px solid var(--border-strong);
      color: var(--text-primary);
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
      animation: toastIn 0.2s ease;
    }
    .toast.success { border-color: rgba(16, 185, 129, 0.45); color: #a7f3d0; }
    .toast.error { border-color: rgba(244, 63, 94, 0.45); color: #fecdd3; }
    @keyframes toastIn {
      from { transform: translateY(8px); opacity: 0; }
      to { transform: translateY(0); opacity: 1; }
    }

    @media (max-width: 1100px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .coverage-grid { grid-template-columns: 1fr 1fr; row-gap: 16px; }
      .coverage-grid > section:nth-child(2) { padding-right: 0; }
      .coverage-grid > section:last-child { grid-column: 1 / -1; border-left: none; padding-left: 0; }
      .coverage-bar { flex-wrap: wrap; }
      .coverage-risks { order: 1; flex-basis: 100%; }
      .coverage-risks:empty { display: none; }
    }
    @media (max-width: 680px) {
      .topbar-inner, main { padding-left: 16px; padding-right: 16px; }
      .kpi-grid { grid-template-columns: 1fr; }
      .header-actions { width: 100%; }
      .header-actions > button { flex: 1; }
      #pool_filter, #transport_filter, #country_filter, #search, #page_size { width: 100%; flex: none; }
      .active-actions { width: 100%; flex-wrap: wrap; gap: 6px; }
      .active-actions button { flex: 1 0 auto; padding: 0 6px; font-size: 12px; }
      .score-toggle { flex: 1 0 auto; font-size: 12px; }
      .brand-text { min-width: 0; }
      .coverage { padding: 10px; }
      .coverage-grid { grid-template-columns: minmax(0, 1fr); }
      .coverage-grid > section, .coverage-grid > section + section { padding: 0; border-left: none; }
      .coverage-bar { gap: 8px; }
      .coverage-bar > strong { width: 100%; }
      #coverage_toggle { order: 2; width: 100%; }
      .rank-row { grid-template-columns: minmax(46px,1fr) 42px 43px 60px 32px; gap: 5px; }
      .trend-row { gap: 5px; }
      .source-bar { overflow-x: auto; flex-wrap: nowrap; scrollbar-width: thin; }
    }
  </style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <div class="brand-icon">
        <svg xmlns="http://www.w3.org/2000/svg" width="21" height="21" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
        </svg>
      </div>
      <div class="brand-text">
        <h1>
          <span>AimiliVPN 控制台</span>
          <span id="header_task_pill" class="badge badge-muted"><span class="dot"></span>加载中</span>
        </h1>
        <div id="status" class="brand-sub">正在连接控制台接口...</div>
      </div>
    </div>

    <div class="header-actions">
      <button id="btn_refill" class="btn-primary" title="智能补齐：目录过期或为空时自动先拉取最新上游，否则直接后台探测下一批未测节点">
        <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
        </svg>
        <span>立即补齐</span>
      </button>
      <div class="dropdown">
        <button id="admin_btn" class="btn-ghost" type="button">
          <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
          </svg>
          <span>管理员</span>
        </button>
        <div id="admin_dropdown" class="dropdown-menu">
          <button type="button" id="btn_force_refresh" class="dropdown-item">强制重拉上游目录</button>
          <button type="button" class="dropdown-item" onclick="openSettingsModal()">账号与端口设置</button>
          <button type="button" class="dropdown-item danger" onclick="logoutAdmin()">退出登录</button>
        </div>
      </div>
    </div>
  </div>
</header>

<main>
  <!-- 4-Card KPI Strip -->
  <section class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-head">
        <span>独立纯净出口池</span>
        <span id="kpi_purity_mode" class="badge badge-muted">严格住宅</span>
      </div>
      <div class="kpi-value-row">
        <span id="kpi_valid_nodes" class="kpi-num">0</span>
        <span id="kpi_target_nodes" class="kpi-target">/ 100</span>
      </div>
      <div class="progress-track">
        <div id="kpi_nodes_bar" class="progress-fill" style="width: 0%; background: var(--emerald-grad);"></div>
      </div>
      <div id="kpi_nodes_sub" class="kpi-sub">候选目录统计中...</div>
      <div id="kpi_ippure" class="kpi-sub">IPPure 评分统计中...</div>
      <div id="kpi_iplark" class="kpi-sub">IPLark 评分统计中...</div>
    </div>

    <div class="kpi-card">
      <div class="kpi-head">
        <span>实测覆盖地区</span>
        <span class="badge badge-info">已验证去重</span>
      </div>
      <div class="kpi-value-row">
        <span id="kpi_valid_countries" class="kpi-num">0</span>
        <span id="kpi_target_countries" class="kpi-target">/ 50</span>
      </div>
      <div class="progress-track">
        <div id="kpi_countries_bar" class="progress-fill" style="width: 0%; background: var(--accent-grad);"></div>
      </div>
      <div id="kpi_countries_sub" class="kpi-sub">目录地区统计中...</div>
    </div>

    <div class="kpi-card">
      <div class="kpi-head">
        <span>本地双模代理网关</span>
        <span id="kpi_proxy_badge" class="badge badge-muted">未检测</span>
      </div>
      <div class="kpi-value-row">
        <span id="kpi_local_proxy" class="copy-pill" data-copy="http://127.0.0.1:8317" title="点击复制本地代理地址">http://127.0.0.1:8317</span>
      </div>
      <div id="kpi_proxy_sub" class="kpi-sub">实测出口：-</div>
    </div>

    <div class="kpi-card">
      <div class="kpi-head">
        <span>后台任务与刷新</span>
        <span id="kpi_last_time" style="font-weight: 500; color: var(--text-muted);">-</span>
      </div>
      <div id="kpi_task_msg" style="font-size: 13px; font-weight: 600; color: var(--text-primary); line-height: 1.45; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;">
        等待状态同步...
      </div>
      <div id="kpi_fetch_sub" class="kpi-sub">目录更新时间：-</div>
    </div>
  </section>

  <!-- Active Node Hero -->
  <section id="active_node_card"></section>

  <section class="coverage" aria-label="全池连通地区覆盖">
    <div class="coverage-bar">
      <strong>连通地区</strong>
      <span class="coverage-note" id="coverage_off" hidden>连通检测已关闭</span>
      <button type="button" id="single_filter" class="single" aria-pressed="false" title="筛选只有一个连通出口的地区">
        单出口 <b id="single_count">—</b> 个地区
      </button>
      <span class="backed" id="backup_metric" title="至少两个独立连通出口">有备用 <b id="backup_count">—</b> 个地区</span>
      <div id="single_regions" class="coverage-risks" aria-label="仅一个连通出口的地区"></div>
      <button id="coverage_toggle" type="button" aria-expanded="false" aria-controls="coverage_details">地区地图 · 24 小时趋势 · 稳定排行</button>
    </div>
    <div class="coverage-grid" id="coverage_details" hidden>
      <section><h3>地区分布 <span class="coverage-note">近似位置</span></h3><div id="coverage_map"></div></section>
      <section><h3>近 24 小时变化</h3><div id="coverage_trend"></div></section>
      <section><h3>稳定节点排行 <span class="coverage-note">近 24 小时至少检测 3 次</span></h3>
        <div id="coverage_leaders"></div></section>
    </div>
  </section>

  <!-- Source Filter Chips -->
  <section id="source_chips" class="source-bar" aria-label="按上游来源筛选"></section>

  <!-- Filter & Action Toolbar -->
  <section class="toolbar">
    <select id="pool_filter" aria-label="节点范围">
      <option value="">全部节点</option>
      <option value="reachable">仅看连通出口（去重）</option>
      <option value="single" id="single_option">仅看单出口地区（去重）</option>
      <option value="verified">仅看纯净出口（去重）</option>
      <option value="available">仅看可用节点</option>
      <option value="not_checked">仅看待检测</option>
      <option value="unavailable">仅看不可用</option>
    </select>
    <select id="transport_filter" aria-label="传输协议">
      <option value="">全部协议</option>
      <option value="openvpn">OpenVPN 隧道</option>
      <option value="proxy">SOCKS5 / HTTP 代理</option>
    </select>
    <select id="country_filter" aria-label="地区筛选">
      <option value="">全部地区</option>
    </select>
    <label class="score-toggle" title="只显示有有效 IPPure 风险分的节点，可与其他筛选条件叠加">
      <input type="checkbox" id="ippure_filter"><span>仅有 IPPure 评分</span>
    </label>
    <label class="score-toggle" title="仅显示已取得有效 IPLark 评分的节点，可与 IPPure 同时筛选">
      <input type="checkbox" id="iplark_filter"><span>仅有 IPLark 评分</span>
    </label>
    <input id="search" placeholder="搜索国家、出口 IP、入口 IP、ASN、运营商或来源..." />
    <select id="page_size" aria-label="每页数量">
      <option value="15" selected>15 条/页</option>
      <option value="30">30 条/页</option>
      <option value="50">50 条/页</option>
    </select>
    <button id="btn_batch_test" class="btn-primary" type="button">
      <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
      </svg>
      <span>批量测本页</span>
    </button>
  </section>

  <!-- Nodes Table -->
  <section class="table-card">
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th style="width: 108px;">状态</th>
            <th style="width: 88px;">延迟</th>
            <th style="width: 182px;">本地纯度 ↑ / IPPure 风险 ↓<span class="score-hint">纯度越高越好，风险越低越好</span></th>
            <th style="width: 180px;" title="成功次数 / 检测次数。中位数取最近 101 次有延迟记录的成功检测。">近 24 小时检测成功率</th>
            <th style="width: 148px;">来源 / 协议</th>
            <th style="width: 210px;">入口 &amp; 实测出口</th>
            <th style="width: 170px;">地区 / 位置</th>
            <th>运营商 / ASN</th>
            <th style="width: 144px;">操作</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="pagination">
      <div>
        显示第 <strong id="page_start">0</strong> - <strong id="page_end">0</strong> 条，共 <strong id="filtered_count">0</strong> 条匹配节点
      </div>
      <div class="page-btns">
        <button id="btn_first_page" class="btn-ghost btn-sm" type="button">首页</button>
        <button id="btn_prev_page" class="btn-ghost btn-sm" type="button">上一页</button>
        <span style="margin: 0 6px;">第 <strong id="current_page_val">1</strong> / <strong id="total_pages_val">1</strong> 页</span>
        <button id="btn_next_page" class="btn-ghost btn-sm" type="button">下一页</button>
        <button id="btn_last_page" class="btn-ghost btn-sm" type="button">尾页</button>
      </div>
    </div>
  </section>
</main>

<!-- Settings Modal -->
<div id="settings_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="settings_title">
  <div class="modal-panel">
    <div class="modal-head">
      <h3 id="settings_title">管理员与面板设置</h3>
      <button type="button" class="btn-ghost btn-sm" onclick="closeSettingsModal()">关闭</button>
    </div>
    <div id="settings_error" class="alert-box alert-err"></div>
    <div id="settings_success" class="alert-box alert-ok"></div>
    <form id="settings_form" onsubmit="saveSettings(event)">
      <div class="modal-section">面板访问配置</div>
      <div class="form-group">
        <label class="form-label" for="settings_port">Web 管理端口</label>
        <input type="number" id="settings_port" class="input-field" required min="1" max="65535" placeholder="17002" />
      </div>
      <div class="form-group">
        <label class="form-label" for="settings_new_username">新管理账号（留空则不修改）</label>
        <input type="text" id="settings_new_username" class="input-field" placeholder="留空保持当前账号" />
      </div>
      <div class="form-group">
        <label class="form-label" for="settings_new_password">新安全密码（留空则不修改）</label>
        <input type="password" id="settings_new_password" class="input-field" placeholder="留空保持当前密码" />
      </div>
      <div class="modal-section">身份确认（必填）</div>
      <div class="form-group">
        <label class="form-label" for="settings_curr_username">当前管理账号</label>
        <input type="text" id="settings_curr_username" class="input-field" required placeholder="请输入当前管理账号" />
      </div>
      <div class="form-group">
        <label class="form-label" for="settings_curr_password">当前安全密码</label>
        <input type="password" id="settings_curr_password" class="input-field" required placeholder="请输入当前安全密码" />
      </div>
      <div class="modal-foot">
        <button type="button" class="btn-ghost" onclick="closeSettingsModal()">取消</button>
        <button type="submit" id="settings_submit_btn" class="btn-primary">保存修改</button>
      </div>
    </form>
  </div>
</div>

<div id="toast_stack" class="toast-stack" aria-live="polite"></div>

<script>
let nodes = [];
let state = {};
let testingNodeIds = new Set();
let iplarkInFlight = false;
let currentPage = 1;
let pageSize = 15;
let currentPageNodes = [];
let selectedSource = "";
let nodesRefreshInFlight = null;
let countryRefreshTimer = null;
let countryRefreshAttempts = 0;
let pollInterval = null;
let idleTicks = 0;
let sourceCountryOptions = [];

const $ = id => document.getElementById(id);
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
}[c]));

function fmtTime(ts) {
  if (!ts) return "从未";
  const d = new Date(Number(ts) * 1000);
  if (Number.isNaN(d.getTime())) return "-";
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}

function showToast(message, type = "info") {
  const stack = $("toast_stack");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s";
    setTimeout(() => el.remove(), 260);
  }, 3200);
}

async function copyText(text, label = "内容") {
  if (!text) return;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    showToast(`已复制${label}：${text}`, "success");
  } catch (e) {
    showToast("复制失败，请手动复制", "error");
  }
}

function translateSource(s) {
  const k = String(s || "").toLowerCase();
  if (k === "publicvpnlist") return "PublicVPNList";
  if (k === "vpngate_pool") return "VPNGatePool";
  if (k === "autoovpn") return "AutoOVPN";
  if (k === "monosans") return "Monosans";
  if (k === "proxyscrape") return "ProxyScrape";
  if (k === "proxifly") return "Proxifly";
  if (k === "vpngate") return "VPNGate";
  return s || "VPNGate";
}

function sourceKey(n) {
  const upstream = String(n && n.upstream_source || "").trim();
  if (upstream) return upstream;
  return translateSource(n && n.source);
}

function displayProtocolTag(n) {
  if (n && n.transport === "proxy") {
    const scheme = String(n.proxy_scheme || n.proto || "proxy").toUpperCase();
    return { text: scheme, cls: "badge-cyan" };
  }
  const proto = String(n && n.proto || "").toUpperCase();
  const suffix = proto && proto !== "UNKNOWN" ? ` · ${proto}` : "";
  return { text: `OpenVPN${suffix}`, cls: "badge-info" };
}

function translateIpType(t) {
  const dict = { residential: "住宅 IP", hosting: "机房 IP", mobile: "移动网", proxy: "代理 IP" };
  return dict[String(t || "").toLowerCase()] || "-";
}

function translateStatus(s) {
  const dict = { available: "可用", unavailable: "不可用", not_checked: "待检测" };
  return dict[s] || "待检测";
}

function nodeCountry(n) {
  return n.exit_country || n.country || n.country_short || "";
}

function displayProxyAddress() {
  const raw = String(state.local_proxy || "http://127.0.0.1:8317");
  return raw.replace("://0.0.0.0:", "://127.0.0.1:");
}

function latencyBadgeHtml(ms) {
  const val = Number(ms || 0);
  if (!val) return `<span style="color: var(--text-muted);">-</span>`;
  const cls = val < 150 ? "badge-ok" : val < 500 ? "badge-warn" : "badge-err";
  return `<span class="badge ${cls} mono">${val} ms</span>`;
}

function purityBadgeHtml(n) {
  const score = n.purity_score;
  // Unchecked catalog rows carry a placeholder zero. A measured zero is real.
  if (!Number.isFinite(score) || (score === 0 && !n.exit_ip &&
      (n.purity_status === "unknown" || n.probe_status === "not_checked"))) {
    return '<span class="badge badge-muted">本地纯度 未测</span>';
  }
  const minimum = Number.isFinite(state.min_purity_score) ? state.min_purity_score : 70;
  const cls = score >= minimum ? "badge-ok" : score >= 45 ? "badge-warn" : "badge-err";
  return `<span class="badge ${cls}" title="本地纯度越高越好，最低要求 ${minimum} 分">本地纯度 ${score}</span>`;
}

const ippureLabels = {
  unavailable: "无数据", mismatch: "出口不匹配", invalid: "数据无效", disabled: "已停用",
  expired: "已过期", unchecked: "未查", timeout: "查询超时", rate_limited: "查询限流"
};

const iplarkLabels = {...ippureLabels, blocked: "查询受阻", busy: "服务繁忙", pending: "查询中"};

function scoreStatus(status, score, labels) {
  if (status !== "verified") return Object.prototype.hasOwnProperty.call(labels, status) ? status : "unchecked";
  if (score == null || score === "") return "unavailable";
  return Number.isFinite(score) && score >= 0 && score <= 100 ? "verified" : "invalid";
}

function ippureStatus(n) {
  return state.ippure_enabled === false ? "disabled" : scoreStatus(n.ippure_status, n.ippure_fraud_score, ippureLabels);
}

function iplarkStatus(n) {
  return state.iplark_enabled === false ? "disabled" : scoreStatus(n.iplark_status, n.iplark_score, iplarkLabels);
}

function iplarkBadgeHtml(n) {
  const status = iplarkStatus(n);
  const label = status === "verified" ? `评分 ${n.iplark_score}` : iplarkLabels[status];
  const parts = ["IPLark 评分 0–100 分，越高越好", "IPPure 风险分越低越好", "IPLark 评分不参与自动切换"];
  if (status !== "disabled" && status !== "unchecked" && Number.isFinite(n.iplark_checked_at) && n.iplark_checked_at > 0) {
    parts.push("查询于 " + new Date(n.iplark_checked_at * 1000).toLocaleString("zh-CN", {hour12: false}));
  }
  return `<span class="badge ${status === "verified" ? "badge-cyan" : "badge-muted"}"
                title="${esc(parts.join(" · "))}">IPLark ${label}</span>`;
}

function ippureTagsHtml(n) {
  const status = ippureStatus(n);
  const score = n.ippure_fraud_score;
  const limit = state.ippure_max_fraud_score;
  const verified = status === "verified";
  const exceeded = verified && Number.isFinite(limit) && score > limit;
  const parts = ["IPPure 风险分越低越好"];
  if (Number.isFinite(limit)) parts.push(`超过 ${limit} 分会降低本地纯度`);
  if (verified) {
    if (typeof n.ippure_is_residential === "boolean") parts.push(n.ippure_is_residential ? "住宅" : "非住宅");
    if (typeof n.ippure_is_broadcast === "boolean") parts.push(n.ippure_is_broadcast ? "广播" : "非广播");
  }
  if (status !== "unchecked" && status !== "disabled" && Number.isFinite(n.ippure_checked_at) && n.ippure_checked_at > 0) {
    parts.push("查询于 " + new Date(n.ippure_checked_at * 1000).toLocaleString("zh-CN", {hour12: false}));
  }
  const cls = verified ? (exceeded ? "badge-err" : "badge-info")
    : ["unchecked", "disabled", "unavailable"].includes(status) ? "badge-muted" : "badge-warn";
  const label = verified ? `风险 ${score}${exceeded ? " · 超限" : ""}` : ippureLabels[status];
  return `<span class="badge ${cls}" title="${esc(parts.join(" · "))}">IPPure ${label}</span>`;
}

function availableNode(n) {
  return n.probe_status === "available" && (!state.connectivity_check_enabled || n.reachable === true);
}

function connectivityLabel(n) {
  if (n.reachable === true) return "出口已连通";
  if (state.connectivity_check_enabled === false) return "连通检测已关闭";
  if (n.probe_status !== "not_checked" && n.reachability_ok === false) return "连通检测失败";
  return "连通未验证";
}

function connectivityHtml(n) {
  const cls = n.reachable === true ? "reachable"
    : n.probe_status !== "not_checked" && n.reachability_ok === false && state.connectivity_check_enabled !== false ? "unreachable" : "";
  return `<span class="cell-sub ${cls}">${connectivityLabel(n)}</span>`;
}

function stabilityHtml(n) {
  const s = n.stability;
  if (!s || !Number.isSafeInteger(s.checks) || s.checks <= 0) {
    return '<span class="cell-sub">暂无样本</span>';
  }
  const pct = Number.isFinite(s.success_pct) ? `${s.success_pct}%` : "—";
  const delay = Number.isFinite(s.median_ms) && s.median_ms > 0 ? `${s.median_ms} ms` : "—";
  return `<div class="cell-stack stability-cell">
    <span>成功 ${esc(s.successes)} / ${s.checks} 次 · <strong>${pct}</strong></span>
    <span class="cell-sub">成功延迟中位数 ${delay}</span>
    <span class="cell-sub">意外掉线 ${esc(s.drops)} 次</span>
  </div>`;
}

// Approximate regional reference points [longitude, latitude]. Never infer
// a point from the advertised server location or geolocate an individual IP.
const regionPoints = {
  日本:[138,36], 韩国:[128,36], 台湾:[121,23.7], 香港:[114.2,22.3], 澳门:[113.55,22.2], 中国:[104,35],
  越南:[107,16], 泰国:[101,15], 老挝:[103,19], 柬埔寨:[105,12.5], 缅甸:[96,21],
  马来西亚:[102,4], 新加坡:[103.8,1.35], 印度尼西亚:[115,-3], 菲律宾:[122,13], 文莱:[114.6,4.5],
  印度:[79,22], 斯里兰卡:[81,7.5], 巴基斯坦:[69,30], 孟加拉国:[90,24], 尼泊尔:[84,28],
  蒙古:[103,46], 俄罗斯:[99,61], 哈萨克斯坦:[67,48], 吉尔吉斯斯坦:[75,41], 乌兹别克斯坦:[64,41],
  塔吉克斯坦:[71,39], 阿富汗:[66,34], 伊朗:[54,32], 伊拉克:[44,33], 土耳其:[35,39],
  格鲁吉亚:[43.5,42], 亚美尼亚:[45,40], 阿塞拜疆:[47.5,40.5], 以色列:[34.9,31.5],
  阿联酋:[54,24], 科威特:[47.5,29.4], 沙特阿拉伯:[45,24], 卡塔尔:[51,25.4], 约旦:[36.5,31],
  巴林:[50.6,26], 阿曼:[57,21], 黎巴嫩:[35.8,33.9], 塞浦路斯:[33,35],
  也门:[47.5,15.5], 叙利亚:[38,35], 巴勒斯坦:[35.2,31.9], 尼日尔:[9.4,17.6],
  冰岛:[-19,65], 爱尔兰:[-8,53], 英国:[-2,54], 法国:[2,46.5], 西班牙:[-4,40],
  葡萄牙:[-8,39.6], 意大利:[12.5,42.5], 德国:[10,51], 奥地利:[14,47.5], 瑞士:[8.2,46.8],
  荷兰:[5.4,52.2], 比利时:[4.6,50.5], 卢森堡:[6.1,49.8], 丹麦:[10,56], 波兰:[19,52],
  挪威:[10,62], 芬兰:[26,64], 瑞典:[16,62], 爱沙尼亚:[25,58.6], 立陶宛:[24,55.3],
  拉脱维亚:[25,57], 乌克兰:[31,49], 白俄罗斯:[28,53.5], 摩尔多瓦:[28.5,47], 捷克:[15.5,49.8],
  希腊:[22,39], 斯洛伐克:[19.5,48.7], 匈牙利:[19.4,47.2], 罗马尼亚:[25,46], 保加利亚:[25,43],
  塞尔维亚:[21,44], 克罗地亚:[15.7,45.4], 斯洛文尼亚:[14.9,46], 北马其顿:[21.7,41.6],
  波黑:[17.8,44], 阿尔巴尼亚:[20,41], 黑山:[19.3,42.8], 马耳他:[14.4,35.9],
  加拿大:[-106,56], 美国:[-98,39], 墨西哥:[-102,23], 巴拿马:[-80,8.5], 哥斯达黎加:[-84,10],
  危地马拉:[-90.3,15.5], 洪都拉斯:[-86.5,15], 尼加拉瓜:[-85,13], 萨尔瓦多:[-89,13.8],
  古巴:[-79,22], 多米尼加:[-70.2,19], 牙买加:[-77.3,18], 波多黎各:[-66.5,18.2],
  委内瑞拉:[-66,8], 哥伦比亚:[-73,4], 厄瓜多尔:[-78.5,-1.5], 秘鲁:[-75,-10],
  玻利维亚:[-65,-17], 巴西:[-53,-10], 巴拉圭:[-58,-23], 阿根廷:[-64,-35],
  乌拉圭:[-56,-33], 智利:[-71,-32], 澳大利亚:[134,-25], 新西兰:[172,-42],
  巴布亚新几内亚:[145,-6.5], 斐济:[178,-18], 关岛:[144.8,13.5],
  摩洛哥:[-6,32], 埃及:[30,27], 阿尔及利亚:[3,28], 突尼斯:[9,34], 利比亚:[17,27],
  塞内加尔:[-14,14.5], 马里:[-4,17], 科特迪瓦:[-5.5,7.5], 加纳:[-1,8], 尼日利亚:[8,9.5],
  喀麦隆:[12,6], 埃塞俄比亚:[40,9], 肯尼亚:[38,0], 乌干达:[32,1], 坦桑尼亚:[35,-6],
  卢旺达:[29.9,-2], "刚果(金)":[24,-3], "刚果(布)":[15,-1], 安哥拉:[18,-12],
  赞比亚:[28,-14], 津巴布韦:[30,-19], 莫桑比克:[35,-18], 南非:[24,-29],
  博茨瓦纳:[24,-22], 纳米比亚:[17,-22], 马达加斯加:[47,-19], 毛里求斯:[57.5,-20.3]
};

function coverageMap(entries) {
  const point = ([lon, lat]) => `cx="${180 + lon}" cy="${80 - lat}"`;
  const dots = entries.filter(([name]) => Array.isArray(regionPoints[name])).map(([name, count]) =>
    `<circle ${point(regionPoints[name])} r="2.8" stroke="#0f172a" stroke-width=".7"
       fill="${count === 1 ? "#fbbf24" : "#34d399"}"><title>${esc(name)} · ${count} 个连通出口</title></circle>`);
  const reference = Object.values(regionPoints).map(p => `<circle ${point(p)} r="1.2"/>`).join("");
  return `<svg class="coverage-map" viewBox="0 0 360 146" role="img" aria-label="连通地区近似位置图">
    <rect width="360" height="146" rx="8" fill="#0b1427"/>
    <path d="M0 20H360M0 50H360M0 80H360M0 110H360M0 140H360M60 0V146M120 0V146M180 0V146M240 0V146M300 0V146"
          fill="none" stroke="#22304a" stroke-width=".7"/>
    <g fill="#52627b">${reference}</g>${dots.join("")}
    <g fill="#94a3b8" font-size="9"><text x="12" y="40">北美</text><text x="65" y="106">南美</text>
      <text x="145" y="26">欧洲</text><text x="155" y="91">非洲</text><text x="258" y="14">亚洲</text>
      <text x="300" y="137">大洋洲</text></g>
    </svg><div class="coverage-legend"><span class="single">● 单出口</span><span class="backed">● 有备用</span>
      <span>灰点为参考位置 · 已标注 ${dots.length}/${entries.length} 地区</span></div>`;
}

function coverageTrend(history, enabled) {
  const fields = enabled
    ? [["reachable_nodes", "连通出口"], ["reachable_countries", "连通地区"], ["redundant_countries", "有备用地区"]]
    : [["valid_nodes", "纯净出口"], ["valid_countries", "纯净地区"]];
  const now = Date.now() / 1000;
  const rows = (Array.isArray(history) ? history : []).filter(r => r && Number.isFinite(r.at)
    && now - 86400 < r.at && r.at <= now && fields.every(([key]) => Number.isFinite(r[key]) && r[key] >= 0))
    .sort((a, b) => a.at - b.at);
  const first = rows[0], last = rows[rows.length - 1];
  if (rows.length < 2 || first.at === last.at) {
    return '<span class="coverage-note">等待至少两个时点的覆盖记录</span>';
  }
  const stamp = ts => {
    const d = new Date(ts * 1000);
    return `${d.getMonth() + 1}/${d.getDate()} ${fmtTime(ts).slice(0, 5)}`;
  };
  return fields.map(([key, label], index) => {
    const high = Math.max(1, ...rows.map(r => r[key]));
    const delta = last[key] - first[key];
    const points = rows.map(r => {
      const x = 2 + 196 * (r.at - first.at) / (last.at - first.at);
      return `${x.toFixed(1)},${(29 - 26 * r[key] / high).toFixed(1)}`;
    });
    return `<div class="trend-row"><span>${label}</span>
      <svg viewBox="0 0 200 32" preserveAspectRatio="none" role="img" aria-label="${label}从 ${first[key]} 到 ${last[key]}">
        <path d="M0 30H200" stroke="#334155"/>
        <polyline fill="none" stroke="${["#7dd3fc","#a5b4fc","#34d399"][index]}" stroke-width="2"
          vector-effect="non-scaling-stroke" points="${points.join(" ")}"/>
      </svg><b>${last[key]}</b><span class="${delta < 0 ? "single" : delta > 0 ? "backed" : "coverage-note"}">${delta > 0 ? "+" : ""}${delta}</span></div>`;
  }).join("") + `<div class="coverage-note">${stamp(first.at)} → ${stamp(last.at)} · 末值与净变化</div>`;
}

function stableLeaders(leaders) {
  const top = (Array.isArray(leaders) ? leaders : []).filter(n => n && n.id && n.checks >= 3).slice(0, 5);
  if (!top.length) return '<span class="coverage-note">暂无满足检测次数的连通节点</span>';
  return '<div class="rank-row coverage-note"><span>地区 / 节点</span><span>成功率</span><span>检测</span><span>中位延迟</span><span>掉线</span></div>'
    + top.map((n, i) => `<div class="rank-row">
      <button type="button" data-leader="${esc(n.id)}" title="查看节点 ${esc(n.id)}">${i + 1}. ${esc(n.country || "未知")} · ${esc(n.id)}</button>
      <span>${Number.isFinite(n.success_pct) ? n.success_pct + "%" : "—"}</span><span>${esc(n.checks)}</span>
      <span>${Number.isFinite(n.median_ms) && n.median_ms > 0 ? n.median_ms + " ms" : "—"}</span>
      <span>${esc(n.drops)}</span></div>`).join("");
}

function renderCoverage() {
  const enabled = state.connectivity_check_enabled !== false;
  const entries = Object.entries(state.reachable_by_country || {}).filter(([name, count]) => name && Number.isInteger(count) && count > 0);
  const single = entries.filter(([, count]) => count === 1).map(([c]) => c).sort((a, b) => a.localeCompare(b, "zh-CN"));
  const selected = $("pool_filter").value === "single";
  $("single_option").disabled = !enabled;
  $("coverage_off").hidden = enabled;
  $("single_filter").hidden = $("backup_metric").hidden = !enabled;
  $("single_filter").setAttribute("aria-pressed", String(selected));
  $("single_count").textContent = Number.isInteger(state.single_exit_countries) ? state.single_exit_countries : single.length;
  $("backup_count").textContent = Number.isInteger(state.redundant_countries) ? state.redundant_countries : entries.length - single.length;
  const links = enabled ? single.map(c => `<button type="button" class="region-link" data-region="${esc(c)}">${esc(c)}</button>`).join("") : "";
  if ($("single_regions").innerHTML !== links) $("single_regions").innerHTML = links;
  if ($("coverage_details").hidden) return;
  const disabled = '<span class="coverage-note">连通检测已关闭</span>';
  $("coverage_map").innerHTML = enabled ? coverageMap(entries) : disabled;
  $("coverage_trend").innerHTML = coverageTrend(state.coverage_history, enabled);
  $("coverage_leaders").innerHTML = enabled ? stableLeaders(state.stable_leaders) : disabled;
}

function updateCountryFilter() {
  const select = $("country_filter");
  const prev = select.value;
  const counts = state.valid_by_country || {};
  const reached = state.reachable_by_country || {};
  const countries = [...new Set([...sourceCountryOptions, ...nodes.map(nodeCountry), ...Object.keys(reached)].filter(Boolean))];
  const single = c => state.connectivity_check_enabled && reached[c] === 1 ? 1 : 0;
  countries.sort((a, b) => single(b) - single(a) || (state.connectivity_check_enabled && (reached[b] || 0) - (reached[a] || 0))
    || (counts[b] || 0) - (counts[a] || 0) || a.localeCompare(b, "zh-CN"));
  select.innerHTML = `<option value="">全部地区（${countries.length}）</option>` + countries.map(c => {
    const cnt = single(c) ? " · 单出口" : counts[c] ? ` · ${Number(counts[c])} 纯净` +
      (state.connectivity_check_enabled ? ` · ${Number(reached[c] || 0)} 连通` : "") : "";
    return `<option value="${esc(c)}">${esc(c)}${cnt}</option>`;
  }).join("");
  select.value = countries.includes(prev) ? prev : "";
}

function renderSourceChips() {
  const container = $("source_chips");
  const stats = state.source_stats || {};
  const entries = Object.entries(stats).sort((a, b) => (b[1].available || 0) - (a[1].available || 0) || (b[1].total || 0) - (a[1].total || 0));
  if (selectedSource && !stats[selectedSource]) {
    selectedSource = "";
  }
  const allActive = selectedSource === "" ? "active" : "";
  const chips = [
    `<button type="button" class="source-chip ${allActive}" data-source="">
      <span>全部来源</span>
      <span class="chip-count">${nodes.length}</span>
    </button>`
  ];
  for (const [name, item] of entries) {
    const active = selectedSource === name ? "active" : "";
    const avail = Number(item.available || 0);
    const total = Number(item.total || 0);
    chips.push(
      `<button type="button" class="source-chip ${active}" data-source="${esc(name)}" title="${esc(name)}：${avail} 个纯净可用 / ${total} 条候选">
        <span>${esc(name)}</span>
        <span class="chip-count">${avail}/${total}</span>
      </button>`
    );
  }
  container.innerHTML = chips.join("");
}

function getFilteredNodes() {
  const q = $("search").value.trim().toLowerCase();
  const country = $("country_filter").value;
  const poolMode = $("pool_filter").value;
  const transport = $("transport_filter").value;
  const pureOnly = $("ippure_filter").checked;
  const larkOnly = $("iplark_filter").checked;
  const seenExit = new Set();

  return nodes.filter(n => {
    if (pureOnly || larkOnly) {
      const scores = rowScoreInfo(n);
      if (pureOnly && ippureStatus(scores) !== "verified") return false;
      if (larkOnly && iplarkStatus(scores) !== "verified") return false;
    }
    if (selectedSource && sourceKey(n) !== selectedSource) return false;
    if (country && nodeCountry(n) !== country) return false;
    if (transport) {
      const nt = n.transport === "proxy" ? "proxy" : "openvpn";
      if (nt !== transport) return false;
    }
    if (poolMode === "single" || poolMode === "reachable" || poolMode === "verified") {
      if (poolMode === "single" && (state.connectivity_check_enabled === false
          || !n.exit_country || (state.reachable_by_country || {})[n.exit_country] !== 1)) return false;
      const eligible = poolMode === "verified" ? n.ready : n.reachable === true;
      if (!eligible || !n.exit_ip || seenExit.has(n.exit_ip)) return false;
    } else if (poolMode === "available") {
      if (!availableNode(n)) return false;
    } else if (poolMode === "not_checked") {
      if (n.probe_status !== "not_checked") return false;
    } else if (poolMode === "unavailable") {
      if (n.probe_status !== "unavailable") return false;
    }
    if (q) {
      const hay = [
        n.id, n.country, n.country_short, n.exit_country, n.exit_ip,
        n.ip, n.remote_host, n.proto, n.proxy_scheme, n.transport,
        sourceKey(n), translateIpType(n.ip_type), n.location, n.owner, n.as_name, n.asn
      ].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (n.exit_ip) seenExit.add(n.exit_ip);
    return true;
  });
}

function stableSortNodes() {
  // Preserve the server's stability ranking within each group.
  const rank = n => n.active ? 0 : n.reachable === true ? 1 : n.ready ? 2 : 3;
  nodes.sort((a, b) => rank(a) - rank(b));
}

function renderKPIs(activeNode) {
  const validNodes = Number(state.valid_nodes || 0);
  const targetNodes = Math.max(1, Number(state.target_valid_nodes || 250));
  const validCountries = Number(state.valid_countries || 0);
  const targetCountries = Math.max(1, Number(state.target_valid_countries || 65));
  const catalogCountries = new Set(nodes.map(nodeCountry).filter(Boolean)).size;

  $("kpi_valid_nodes").textContent = validNodes;
  $("kpi_target_nodes").textContent = `/ ${targetNodes}`;
  $("kpi_nodes_bar").style.width = `${Math.min(100, Math.round((validNodes / targetNodes) * 100))}%`;
  $("kpi_nodes_sub").textContent = (state.connectivity_check_enabled ? `连通 ${Number(state.reachable_nodes || 0)} 个 · ` : "")
    + `候选 ${nodes.length} 条 · 黑名单 ${Number(state.blacklisted_nodes || 0)} 条`;
  for (const [key, name] of [["ippure", "IPPure"], ["iplark", "IPLark"]]) {
    const count = state[key + "_scored_exits"];
    const disabled = state[key + "_enabled"] === false;
    const kpi = $("kpi_" + key);
    const filter = $(key + "_filter");
    kpi.textContent = disabled ? `${name} 已停用` : `${name} 已评分 ${Number.isInteger(count) ? count : "—"} / ${validNodes} 个出口`;
    kpi.title = "仅统计通过本地纯度策略的独立出口 IP";
    filter.disabled = disabled;
    if (disabled) filter.checked = false;
  }

  const modeEl = $("kpi_purity_mode");
  if (state.allow_openvpn_proxy_flag) {
    modeEl.className = "badge badge-warn";
    modeEl.textContent = "OpenVPN 放宽代理";
  } else {
    modeEl.className = "badge badge-ok";
    modeEl.textContent = "严格住宅纯度";
  }

  $("kpi_valid_countries").textContent = validCountries;
  $("kpi_target_countries").textContent = `/ ${targetCountries}`;
  $("kpi_countries_bar").style.width = `${Math.min(100, Math.round((validCountries / targetCountries) * 100))}%`;
  $("kpi_countries_sub").textContent = (state.connectivity_check_enabled ? `连通 ${Number(state.reachable_countries || 0)} 个地区 · ` : "")
    + `目录覆盖 ${catalogCountries} 个地区`;

  const proxyAddr = displayProxyAddress();
  const proxyEl = $("kpi_local_proxy");
  proxyEl.textContent = proxyAddr;
  proxyEl.dataset.copy = proxyAddr;

  const proxyBadge = $("kpi_proxy_badge");
  const dial = state.proxy_dial_stats || {};
  const dialHint = dial.total > 0
    ? ` · 近${Math.round((dial.window_seconds || 300) / 60)}分拨号 ${Math.round((dial.success_rate || 0) * 100)}% (${dial.ok}/${dial.total})`
    : "";
  if (state.proxy_ok) {
    proxyBadge.className = dial.degraded ? "badge badge-warn" : "badge badge-ok";
    proxyBadge.innerHTML = `<span class="dot dot-pulse"></span>${dial.degraded ? "出口波动" : "出口正常"}`;
    const lat = state.proxy_latency_ms ? ` · ${state.proxy_latency_ms} ms` : "";
    $("kpi_proxy_sub").textContent = `出口：${state.proxy_ip || "-"}${lat}${dialHint}`;
  } else if (activeNode) {
    proxyBadge.className = "badge badge-err";
    proxyBadge.textContent = "出口异常";
    $("kpi_proxy_sub").textContent = (state.proxy_error || "代理出口连通性检测未通过") + dialHint;
  } else {
    proxyBadge.className = "badge badge-muted";
    proxyBadge.textContent = "未连接";
    $("kpi_proxy_sub").textContent = "无活动出口时严格阻断（502）不泄露本机 IP";
  }

  const msg = state.last_check_message || "后台调度待命中";
  $("kpi_task_msg").textContent = msg;
  $("kpi_task_msg").title = msg;
  $("kpi_last_time").textContent = fmtTime(state.last_check_at);
  $("kpi_fetch_sub").textContent = `目录拉取：${fmtTime(state.last_full_fetch_at || state.last_fetch_at)}`;
}

function activeExitInfo(node) {
  const ip = state.proxy_ip && state.proxy_ip !== "-" ? state.proxy_ip : "";
  const same = ip && ip === node.exit_ip;
  const info = same ? {...node} : {exit_ip: ip};
  if (ip) {
    for (const key of ["purity_score", "purity_status", "ip_type", "location", "owner", "exit_country", "latency_ms"]) {
      if (state["proxy_" + key] !== undefined) info[key] = state["proxy_" + key];
    }
  }
  // Never combine a live status with another measurement's risk score.
  if (state.proxy_ippure_status !== undefined && (ip || state.proxy_ippure_status !== "verified")) {
    for (const key of ["status", "fraud_score", "checked_at", "is_residential", "is_broadcast"]) {
      info["ippure_" + key] = state["proxy_ippure_" + key];
    }
  }
  if (state.proxy_iplark_status !== undefined && (ip || state.proxy_iplark_status !== "verified")) {
    for (const key of ["status", "score", "checked_at"]) {
      info["iplark_" + key] = state["proxy_iplark_" + key];
    }
  }
  if (state.proxy_ok === false) {
    info.reachable = false;
    info.reachability_ok = null;
  }
  return info;
}

function rowScoreInfo(node) {
  // Use live scores only for a row showing the same exit as the gateway.
  return node.active && node.exit_ip && node.exit_ip === state.proxy_ip ? activeExitInfo(node) : node;
}

function renderActiveCard(activeNode) {
  const container = $("active_node_card");
  if (state.is_connecting) {
    container.innerHTML = `
      <div class="active-card state-connecting">
        <div class="active-left">
          <div class="active-icon" style="background: var(--amber-soft); border-color: rgba(245, 158, 11, 0.35); color: #fbbf24;">
            <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="22" height="22" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.4">
              <path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 1121.21 8H18.5" />
            </svg>
          </div>
          <div class="active-body">
            <div class="active-title-row">
              <span class="badge badge-warn"><span class="dot dot-pulse"></span>正在建立连接</span>
              <strong style="font-size: 15px;">${esc(state.active_node_latency || "初始化中...")}</strong>
            </div>
            <div class="active-meta">${esc(state.last_check_message || "正在初始化隧道或代理链并验证真实公网出口...")}</div>
          </div>
        </div>
      </div>`;
    return;
  }

  if (activeNode) {
    const ptag = displayProtocolTag(activeNode);
    const transportDesc = activeNode.transport === "proxy" ? `代理链 · ${ptag.text}` : `${ptag.text} · tun0`;
    const current = activeExitInfo(activeNode);
    const exitIp = current.exit_ip;
    const larkStatus = iplarkStatus(current);
    const canCheck = exitIp && !iplarkInFlight && larkStatus !== "disabled";
    const endpoint = `${activeNode.ip || activeNode.remote_host}:${activeNode.remote_port || ""}`;
    const loc = current.location || nodeCountry(current) || "-";
    const owner = current.owner || current.as_name || "-";

    container.innerHTML = `
      <div class="active-card state-connected">
        <div class="active-left">
          <div class="active-icon" style="background: var(--emerald-soft); border-color: rgba(16, 185, 129, 0.35); color: #34d399;">
            <svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
            </svg>
          </div>
          <div class="active-body">
            <div class="active-title-row">
              <span class="badge badge-ok"><span class="dot dot-pulse"></span>当前活动出口</span>
              <span class="badge ${ptag.cls}">${esc(transportDesc)}</span>
              <strong style="font-size: 15px;">${esc(nodeCountry(current) || "未知地区")}</strong>
            </div>
            <div class="active-exit-row">
              ${exitIp ? `<span class="copy-pill" data-copy="${esc(exitIp)}" title="点击复制实测出口 IP">出口 ${esc(exitIp)}</span>` : ""}
              <span class="mono" style="color: var(--text-secondary);">入口 ${esc(endpoint)}</span>
              ${latencyBadgeHtml(current.latency_ms)}
              ${purityBadgeHtml(current)}
              ${ippureTagsHtml(current)}
              ${iplarkBadgeHtml(current)}
              ${connectivityHtml(current)}
            </div>
            <div class="active-meta">
              <span>位置：<strong>${esc(loc)}</strong></span>
              <span>运营商：<strong>${esc(owner)}</strong></span>
              <span>类型：<strong>${esc(translateIpType(current.ip_type))}</strong></span>
              <span>来源：<strong>${esc(sourceKey(activeNode))}</strong></span>
            </div>
            ${["blocked", "timeout", "unavailable"].includes(larkStatus) ? `
              <div class="active-meta">
                <span>可用已连接此代理的浏览器
                  <a href="https://iplark.com/check" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">打开 IPLark 官网</a>，请先核对出口 IP。
                </span>
              </div>` : ""}
          </div>
        </div>
        <div class="active-actions">
          <button type="button" id="btn_iplark" class="btn-ghost" onclick="checkActiveIPLark()"
            aria-busy="${iplarkInFlight}" ${canCheck ? "" : "disabled"}>${iplarkInFlight ? "查询中..." : "查 IPLark"}</button>
          <button type="button" id="btn_retest_proxy" class="btn-ghost" onclick="retestActiveProxy()">复测出口</button>
          <button type="button" class="btn-danger" onclick="disconnectNode()">断开连接</button>
        </div>
      </div>`;
    return;
  }

  container.innerHTML = `
    <div class="active-card">
      <div class="active-left">
        <div class="active-icon" style="background: var(--rose-soft); border-color: rgba(244, 63, 94, 0.25); color: #fda4af;">
          <svg xmlns="http://www.w3.org/2000/svg" width="21" height="21" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
          </svg>
        </div>
        <div class="active-body">
          <div class="active-title-row">
            <span class="badge badge-err">未连接出口</span>
            <strong style="font-size: 14px; color: var(--text-secondary);">当前本地代理处于阻断保护状态</strong>
          </div>
          <div class="active-meta">在下方列表点击任意可用节点的「切换」立即启用，或点击右上角「立即补齐」加速探测新出口。</div>
        </div>
      </div>
    </div>`;
}

function renderHeaderState(activeNode) {
  const pill = $("header_task_pill");
  const busy = Boolean(state.is_maintaining || state.is_connecting);
  if (state.is_connecting) {
    pill.className = "badge badge-warn";
    pill.innerHTML = `<span class="dot dot-pulse"></span>切换节点中`;
  } else if (state.is_maintaining) {
    pill.className = "badge badge-warn";
    pill.innerHTML = `<span class="dot dot-pulse"></span>后台探测中`;
  } else if (activeNode && state.proxy_ok) {
    pill.className = "badge badge-ok";
    pill.innerHTML = `<span class="dot dot-pulse"></span>运行正常`;
  } else {
    pill.className = "badge badge-muted";
    pill.innerHTML = `<span class="dot"></span>空闲待命`;
  }

  $("btn_refill").disabled = busy;
  $("btn_force_refresh").disabled = busy;

  const activeText = activeNode ? `${nodeCountry(activeNode)} (${sourceKey(activeNode)})` : "无活动连接";
  const statusMsg = state.last_check_message || "服务运行中";
  $("status").textContent = `活动：${activeText} · ${statusMsg}`;
  $("status").title = $("status").textContent;
}

function render() {
  const activeId = state.active_openvpn_node_id;
  const activeNode = nodes.find(n => n.active || (activeId && n.id === activeId));

  renderHeaderState(activeNode);
  renderKPIs(activeNode);
  renderActiveCard(activeNode);
  renderCoverage();
  renderSourceChips();

  const shown = getFilteredNodes();
  const totalPages = Math.max(1, Math.ceil(shown.length / pageSize));
  if (currentPage > totalPages) currentPage = totalPages;
  if (currentPage < 1) currentPage = 1;

  const startIdx = (currentPage - 1) * pageSize;
  const endIdx = Math.min(startIdx + pageSize, shown.length);
  currentPageNodes = shown.slice(startIdx, endIdx);

  if (currentPageNodes.length === 0) {
    let empty = "没有符合当前筛选条件的节点，可清空筛选或点击右上角「立即补齐」。";
    if (["single", "reachable"].includes($("pool_filter").value) && state.connectivity_check_enabled === false) {
      empty = "连通检测已关闭，当前筛选条件下没有已验证连通的出口。";
    } else if ($("iplark_filter").checked) {
      empty = $("ippure_filter").checked
        ? "当前条件下暂无同时具备 IPPure 与 IPLark 评分的节点。可取消其中一项筛选。"
        : "当前条件下暂无有效 IPLark 评分。可取消筛选，或连接节点后点击「查 IPLark」。";
    }
    $("rows").innerHTML = `<tr><td colspan="9" style="text-align: center; color: var(--text-secondary); padding: 44px 16px;">${empty}</td></tr>`;
  } else {
    $("rows").innerHTML = currentPageNodes.map(n => {
      const isAct = Boolean(activeNode && n.id === activeNode.id);
      const isTesting = testingNodeIds.has(n.id);
      const scores = rowScoreInfo(n);
      const ptag = displayProtocolTag(n);
      const endpoint = `${n.ip || n.remote_host || "-"}:${n.remote_port || ""}`;
      const locCountry = nodeCountry(n) || "-";
      const locDetail = n.location && n.location !== locCountry ? n.location : "";
      const owner = n.owner || n.as_name || "-";
      const asn = n.asn || "";
      const probeTip = n.probe_message ? `title="${esc(n.probe_message)}"` : "";

      let statusHtml = "";
      if (isAct) {
        statusHtml = `<span class="badge badge-ok"><span class="dot dot-pulse"></span>已连接</span>`;
      } else if (n.probe_status === "available") {
        statusHtml = availableNode(n)
          ? `<span class="badge badge-ok" ${probeTip}>可用</span>`
          : `<span class="badge badge-info" ${probeTip}>纯度通过</span>`;
      } else if (n.probe_status === "unavailable") {
        statusHtml = `<span class="badge badge-err" ${probeTip}>不可用</span>`;
      } else {
        statusHtml = `<span class="badge badge-warn">待检测</span>`;
      }

      const failHint = (!isAct && n.probe_status === "unavailable" && n.probe_message)
        ? `<span class="cell-sub" title="${esc(n.probe_message)}" style="max-width: 100px;">${esc(n.probe_message)}</span>`
        : "";

      const exitPill = n.exit_ip
        ? `<span class="exit-tag" data-copy="${esc(n.exit_ip)}" title="点击复制实测出口 IP">出口 ${esc(n.exit_ip)}</span>`
        : "";

      const testTitle = isAct ? "复测活动出口" : state.iplark_enabled === false
        ? "单独检测该节点" : "单独检测该节点时也会尝试获取 IPLark 评分";
      const testBtnHtml = `<button type="button" class="btn-sm btn-test" data-action="${isAct ? "retest" : "test"}" data-id="${esc(n.id)}"
        title="${testTitle}" ${isTesting || (isAct && state.is_connecting) ? "disabled" : ""}>${isTesting ? "检测中..." : isAct ? "复测" : "检测"}</button>`;
      const disableConnect = n.probe_status === "unavailable" || state.is_connecting;
      const connectBtnHtml = isAct
        ? `<button type="button" class="btn-sm btn-connected" disabled>已连接</button>`
        : `<button type="button" class="btn-sm btn-connect" data-action="connect" data-id="${esc(n.id)}" ${disableConnect ? "disabled" : ""}>切换</button>`;

      return `<tr class="${isAct ? "active-row" : ""}">
        <td><div class="cell-stack">${statusHtml}${connectivityHtml(n)}${failHint}</div></td>
        <td>${latencyBadgeHtml(n.latency_ms)}</td>
        <td>
          <div class="cell-stack">
            <div class="local-score">${purityBadgeHtml(scores)}<span class="cell-sub">${esc(translateIpType(scores.ip_type))}</span></div>
            ${ippureTagsHtml(scores)}
            ${iplarkBadgeHtml(scores)}
          </div>
        </td>
        <td>${stabilityHtml(n)}</td>
        <td>
          <div class="cell-stack">
            <strong style="font-size: 12.5px;">${esc(sourceKey(n))}</strong>
            <span class="badge ${ptag.cls}" style="width: fit-content; padding: 1px 7px; font-size: 11px;">${esc(ptag.text)}</span>
          </div>
        </td>
        <td>
          <div class="cell-stack">
            <span class="mono" style="cursor: pointer;" data-copy="${esc(endpoint)}" title="点击复制入口地址">${esc(endpoint)}</span>
            ${exitPill}
          </div>
        </td>
        <td>
          <div class="cell-stack">
            <strong>${esc(locCountry)}</strong>
            ${locDetail ? `<span class="cell-sub" title="${esc(locDetail)}">${esc(locDetail)}</span>` : ""}
          </div>
        </td>
        <td>
          <div class="cell-stack">
            <span class="cell-sub" style="color: var(--text-primary); max-width: 260px;" title="${esc(owner)}">${esc(owner)}</span>
            ${asn ? `<span class="cell-sub mono">${esc(asn)}</span>` : ""}
          </div>
        </td>
        <td><div class="row-actions">${testBtnHtml}${connectBtnHtml}</div></td>
      </tr>`;
    }).join("");
  }

  $("page_start").textContent = shown.length > 0 ? startIdx + 1 : 0;
  $("page_end").textContent = endIdx;
  $("filtered_count").textContent = shown.length;
  $("current_page_val").textContent = currentPage;
  $("total_pages_val").textContent = totalPages;
  $("btn_first_page").disabled = currentPage === 1;
  $("btn_prev_page").disabled = currentPage === 1;
  $("btn_next_page").disabled = currentPage === totalPages;
  $("btn_last_page").disabled = currentPage === totalPages;
}

async function loadCountryOptions() {
  if (sourceCountryOptions.length) return;
  try {
    const r = await fetch("./api/countries");
    if (!r.ok) return;
    const d = await r.json();
    sourceCountryOptions = d.countries || [];
  } catch (e) {}
}

async function load() {
  if (nodesRefreshInFlight) return nodesRefreshInFlight;
  nodesRefreshInFlight = (async () => {
    await loadCountryOptions();
    const r = await fetch("./api/nodes");
    if (r.status === 401) {
      window.location.reload();
      return;
    }
    const d = await r.json();
    nodes = d.nodes || [];
    state = d.state || {};
    stableSortNodes();
    updateCountryFilter();
    render();
    if (state.is_connecting) startConnectionPolling();
  })();
  return nodesRefreshInFlight.finally(() => { nodesRefreshInFlight = null; });
}

async function testSingleNode(id) {
  if (!id || testingNodeIds.has(id)) return;
  testingNodeIds.add(id);
  render();
  try {
    const res = await fetch("./api/test_node", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    });
    const data = await res.json();
    if (data.ok && data.node) {
      await load();
      const n = data.node;
      if (n.probe_status === "available") {
        showToast(`出口 ${n.exit_ip || "-"} · 纯度通过（${n.purity_score || 0} 分） · ${connectivityLabel(n)}`,
                  availableNode(n) ? "success" : "info");
      } else {
        showToast(`检测未通过 · ${n.probe_message || "不可用"}`, "error");
      }
    } else {
      showToast(data.error || "单节点检测失败", "error");
    }
  } catch (e) {
    showToast("单节点检测请求失败", "error");
  } finally {
    testingNodeIds.delete(id);
    render();
  }
}

function startConnectionPolling() {
  if (pollInterval) clearInterval(pollInterval);
  pollInterval = setInterval(async () => {
    try {
      const resp = await fetch("./api/nodes");
      const data = await resp.json();
      nodes = data.nodes || [];
      state = data.state || {};
      stableSortNodes();
      render();
      if (!state.is_connecting) {
        clearInterval(pollInterval);
        pollInterval = null;
        try {
          await fetch("./api/test_proxy", { method: "POST" });
        } catch (e) {}
        await load();
      }
    } catch (e) {
      clearInterval(pollInterval);
      pollInterval = null;
    }
  }, 1000);
}

async function connectNode(id) {
  if (!id) return;
  state.is_connecting = true;
  state.active_openvpn_node_id = id;
  state.active_node_latency = "正在初始化...";
  state.last_check_message = "正在发送连接请求...";
  render();
  startConnectionPolling();
  try {
    const r = await fetch("./api/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    });
    const result = await r.json();
    if (!result.ok) {
      if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
      state.is_connecting = false;
      await load();
      showToast(`连接失败：${result.error || "未知错误"}`, "error");
    } else {
      showToast("节点切换成功，已验证出口连通", "success");
    }
  } catch (e) {
    if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
    state.is_connecting = false;
    render();
    showToast("连接请求异常", "error");
  }
}

async function disconnectNode() {
  if (!confirm("确定要断开当前出口连接吗？断开后本地代理将阻断流量防止泄露。")) return;
  try {
    const res = await fetch("./api/disconnect", { method: "POST" });
    const data = await res.json();
    if (data.ok) {
      try { await fetch("./api/test_proxy", { method: "POST" }); } catch (e) {}
      await load();
      showToast("已断开当前节点连接", "info");
    } else {
      showToast(data.error || "断开连接失败", "error");
    }
  } catch (e) {
    showToast("断开连接请求失败", "error");
  }
}

async function checkActiveIPLark() {
  const active = nodes.find(n => n.active || n.id === state.active_openvpn_node_id);
  if (!active || state.is_connecting || iplarkInFlight) return;
  const current = activeExitInfo(active);
  if (!current.exit_ip || iplarkStatus(current) === "disabled") return;
  // This lookup is independent of connectivity probes and normal polling.
  iplarkInFlight = true;
  renderActiveCard(active);
  let data;
  try {
    const response = await fetch("./api/test_iplark", {method: "POST"});
    data = await response.json();
    if (!data || typeof data !== "object") data = {ok: false, iplark_status: "invalid"};
  } catch (e) {
    data = {ok: false, error: "IPLark 查询请求失败"};
  }
  try {
    await load();
  } catch (e) {
    showToast("面板刷新失败，请稍后重试", "error");
  } finally {
    iplarkInFlight = false;
    render();
  }
  const status = iplarkStatus(data);
  if (state.proxy_ip !== current.exit_ip || state.is_connecting) {
    showToast("活动出口已变化，请查看当前出口的 IPLark 评分", "info");
  } else if (data.ok && status === "verified") {
    showToast(`IPLark 评分 ${data.iplark_score} · 出口 ${current.exit_ip}`, "success");
  } else if (status === "pending" || status === "busy") {
    showToast(`IPLark ${iplarkLabels[status]}，请稍后查看`, "info");
  } else {
    const reason = iplarkLabels[status] || "查询失败";
    showToast(data.error || `IPLark ${reason}`, "error");
  }
}

async function retestActiveProxy() {
  const active = nodes.find(n => n.active || n.id === state.active_openvpn_node_id);
  if (!active || state.is_connecting || testingNodeIds.has(active.id)) return;
  testingNodeIds.add(active.id);
  render();
  const btn = $("btn_retest_proxy");
  if (btn) { btn.disabled = true; btn.textContent = "复测中..."; }
  try {
    const res = await fetch("./api/test_proxy", { method: "POST" });
    const data = await res.json();
    await load();
    if (data.ok) {
      const result = {probe_status: "available", reachable: data.reachability_ok === true,
                      reachability_ok: data.reachability_ok};
      showToast(`出口 ${data.ip} · 纯度通过（${data.purity_score || 0} 分） · ${connectivityLabel(result)} · ${data.latency_ms} ms`,
                availableNode(result) ? "success" : "info");
    } else {
      showToast(`出口检测异常：${data.error || "不可用"}`, "error");
    }
  } catch (e) {
    showToast("复测出口请求失败", "error");
  } finally {
    testingNodeIds.delete(active.id);
    render();
  }
}

async function triggerMaintenance(endpoint) {
  try {
    const res = await fetch(endpoint, { method: "POST" });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data.error || "触发后台任务失败", "error");
      return;
    }
    showToast(data.message || "已提交后台任务", data.started ? "success" : "info");
    await load();
  } catch (e) {
    showToast("请求后台任务失败，请检查网络连接", "error");
  }
}

function stopCountryRefreshPolling() {
  if (countryRefreshTimer) {
    clearInterval(countryRefreshTimer);
    countryRefreshTimer = null;
  }
}

function startCountryRefreshPolling(country) {
  stopCountryRefreshPolling();
  countryRefreshAttempts = 0;
  countryRefreshTimer = setInterval(async () => {
    countryRefreshAttempts += 1;
    await load();
    const hasCountry = nodes.some(n => nodeCountry(n) === country);
    if ($("country_filter").value !== country || hasCountry || countryRefreshAttempts >= 24) {
      stopCountryRefreshPolling();
    }
  }, 5000);
}

/* Event Bindings */
$("btn_refill").onclick = () => triggerMaintenance("./api/check");
$("btn_force_refresh").onclick = () => {
  $("admin_dropdown").classList.remove("open");
  triggerMaintenance("./api/refresh_nodes");
};

$("search").oninput = () => { currentPage = 1; render(); };
$("coverage_toggle").onclick = () => {
  const panel = $("coverage_details");
  panel.hidden = !panel.hidden;
  $("coverage_toggle").setAttribute("aria-expanded", String(!panel.hidden));
  renderCoverage();
};
$("single_filter").onclick = () => {
  if (state.connectivity_check_enabled === false) return;
  $("pool_filter").value = $("pool_filter").value === "single" ? "" : "single";
  currentPage = 1;
  render();
};
$("single_regions").addEventListener("click", e => {
  const button = e.target.closest("[data-region]");
  if (!button) return;
  $("country_filter").value = button.dataset.region;
  $("pool_filter").value = "single";
  currentPage = 1;
  render();
});
$("coverage_leaders").addEventListener("click", e => {
  const button = e.target.closest("[data-leader]");
  if (!button) return;
  selectedSource = "";
  $("pool_filter").value = $("country_filter").value = $("transport_filter").value = "";
  $("ippure_filter").checked = false;
  $("iplark_filter").checked = false;
  $("search").value = button.dataset.leader;
  currentPage = 1;
  render();
  $("search").focus();
});
$("pool_filter").onchange = () => { currentPage = 1; render(); };
$("ippure_filter").onchange = () => { currentPage = 1; render(); };
$("iplark_filter").onchange = () => { currentPage = 1; render(); };
$("transport_filter").onchange = () => { currentPage = 1; render(); };
$("page_size").onchange = () => { pageSize = Number($("page_size").value) || 15; currentPage = 1; render(); };

$("country_filter").onchange = async () => {
  currentPage = 1;
  const country = $("country_filter").value;
  stopCountryRefreshPolling();
  render();
  const covered = state.connectivity_check_enabled ? state.reachable_by_country : state.valid_by_country;
  if (!country || (covered || {})[country]) return;
  try {
    const res = await fetch("./api/refresh_country_nodes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ country })
    });
    const data = await res.json();
    if (data.message) showToast(data.message, data.started ? "success" : "info");
    await load();
    if (!nodes.some(n => nodeCountry(n) === country)) {
      startCountryRefreshPolling(country);
    }
  } catch (e) {}
};

$("source_chips").addEventListener("click", e => {
  const chip = e.target.closest(".source-chip");
  if (!chip) return;
  selectedSource = chip.dataset.source || "";
  currentPage = 1;
  render();
});

document.addEventListener("click", e => {
  const copyEl = e.target.closest("[data-copy]");
  if (copyEl) {
    copyText(copyEl.dataset.copy, "地址");
    return;
  }
  const actionBtn = e.target.closest("button[data-action]");
  if (actionBtn) {
    const action = actionBtn.dataset.action;
    const id = actionBtn.dataset.id;
    if (action === "retest") retestActiveProxy();
    else if (action === "test") testSingleNode(id);
    else if (action === "connect") connectNode(id);
  }
});

$("btn_batch_test").onclick = async () => {
  const pageNodes = currentPageNodes.filter(n => !n.active && n.id !== state.active_openvpn_node_id && !testingNodeIds.has(n.id));
  if (!pageNodes.length) {
    showToast("当前页没有可测试节点", "info");
    return;
  }
  const btn = $("btn_batch_test");
  btn.disabled = true;
  btn.querySelector("span").textContent = "本页测试中...";
  pageNodes.forEach(n => testingNodeIds.add(n.id));
  render();
  try {
    const res = await fetch("./api/test_nodes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids: pageNodes.map(n => n.id) })
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "批量检测失败");
    await load();
    const tested = (data.nodes || []).filter(n => !n.active);
    const pure = tested.filter(n => n.probe_status === "available");
    const connected = pure.filter(n => n.reachable === true).length;
    const reach = state.connectivity_check_enabled ? `${connected} 个已连通` : "连通检测已关闭";
    showToast(`本页检测 ${tested.length} 个 · ${pure.length} 个纯度通过 · ${reach}`,
              tested.some(availableNode) ? "success" : "info");
  } catch (err) {
    showToast(err.message || "批量测试失败", "error");
  } finally {
    pageNodes.forEach(n => testingNodeIds.delete(n.id));
    render();
    btn.disabled = false;
    btn.querySelector("span").textContent = "批量测本页";
  }
};

$("btn_first_page").onclick = () => { currentPage = 1; render(); };
$("btn_prev_page").onclick = () => { if (currentPage > 1) { currentPage--; render(); } };
$("btn_next_page").onclick = () => {
  const totalPages = Math.max(1, Math.ceil(getFilteredNodes().length / pageSize));
  if (currentPage < totalPages) { currentPage++; render(); }
};
$("btn_last_page").onclick = () => {
  currentPage = Math.max(1, Math.ceil(getFilteredNodes().length / pageSize));
  render();
};

/* Admin Dropdown & Settings Modal */
$("admin_btn").onclick = e => {
  e.stopPropagation();
  $("admin_dropdown").classList.toggle("open");
};
document.addEventListener("click", () => $("admin_dropdown").classList.remove("open"));

function openSettingsModal() {
  $("settings_error").style.display = "none";
  $("settings_success").style.display = "none";
  $("settings_form").reset();
  $("settings_port").value = (state && state.port) || 17002;
  $("settings_modal").classList.add("open");
  $("admin_dropdown").classList.remove("open");
}

function closeSettingsModal() {
  $("settings_modal").classList.remove("open");
}

$("settings_modal").addEventListener("click", e => {
  if (e.target === $("settings_modal")) closeSettingsModal();
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape") closeSettingsModal();
});

async function saveSettings(e) {
  e.preventDefault();
  const errEl = $("settings_error");
  const okEl = $("settings_success");
  const btn = $("settings_submit_btn");
  errEl.style.display = "none";
  okEl.style.display = "none";

  const port = parseInt($("settings_port").value, 10);
  if (Number.isNaN(port) || port < 1 || port > 65535) {
    errEl.textContent = "端口范围必须在 1 至 65535 之间";
    errEl.style.display = "block";
    return;
  }

  btn.disabled = true;
  btn.textContent = "正在保存...";
  try {
    const res = await fetch("./api/update_settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        port,
        new_username: $("settings_new_username").value.trim(),
        new_password: $("settings_new_password").value.trim(),
        curr_username: $("settings_curr_username").value.trim(),
        curr_password: $("settings_curr_password").value.trim()
      })
    });
    const data = await res.json();
    if (res.ok && data.ok) {
      okEl.textContent = "保存成功！服务重启后将于 4 秒内自动跳转至新地址...";
      okEl.style.display = "block";
      $("settings_form").querySelectorAll("input, button").forEach(el => { el.disabled = true; });
      setTimeout(() => {
        window.location.href = `${window.location.protocol}//${window.location.hostname}:${port}/`;
      }, 4000);
    } else {
      errEl.textContent = data.error || "保存失败，请检查输入";
      errEl.style.display = "block";
      btn.disabled = false;
      btn.textContent = "保存修改";
    }
  } catch (err) {
    errEl.textContent = "连接服务器失败，请稍后重试";
    errEl.style.display = "block";
    btn.disabled = false;
    btn.textContent = "保存修改";
  }
}

async function logoutAdmin() {
  try {
    await fetch("./api/logout", { method: "POST" });
  } finally {
    window.location.reload();
  }
}

/* Initial Load + Adaptive Live Polling (4s when maintaining, 32s when idle) */
load();
setInterval(async () => {
  if (document.visibilityState !== "visible" || nodesRefreshInFlight || state.is_connecting || testingNodeIds.size) {
    return;
  }
  idleTicks += 1;
  if (state.is_maintaining || idleTicks >= 8) {
    idleTicks = 0;
    try { await load(); } catch (e) {}
  }
}, 4000);
</script>
</body>
</html>
"""

def check_proxy_health(*, refresh_ippure: bool = False) -> dict[str, Any]:
    if active_node_transport == "proxy":
        if proxy_server.get_active_upstream() is None:
            return {"ok": False, "error": "Upstream proxy is not configured."}
    elif sys.platform.startswith("linux") and not Path("/sys/class/net/tun0").exists():
        return {"ok": False, "error": "VPN interface tun0 is not active."}
    try:
        ip, latency = measure_exit_ip()
        if active_node_transport == "proxy":
            host_ip = get_host_public_ip()
            if host_ip and ip == host_ip:
                return {"ok": False, "ip": ip, "error": "Proxy egress matched host IP."}
        extras = probe_transport_extras(
            ip,
            ["--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{LOCAL_PROXY_PORT}"],
            refresh_ippure=refresh_ippure,
        )
        allow_proxy = bool(ALLOW_OPENVPN_PROXY_FLAG and active_node_transport != "proxy")
        info = enrich_exit_ip(ip, allow_proxy_flag=allow_proxy, extra_info=extras)
        if extras.get("reachability_ms"):
            latency = parse_int(extras["reachability_ms"])
    except Exception as exc:
        return {"ok": False, "error": f"Proxy egress test failed: {exc}"}
    info["latency_ms"] = latency
    effective = {**info, "transport": active_node_transport or "openvpn"}
    info["ok"] = node_quality_allowed(effective)
    if not info["ok"]:
        reasons = ", ".join(info.get("purity_reasons") or []) or "quality_policy"
        info["error"] = f"Exit IP quality rejected: {reasons}. Minimum purity score: {MIN_PURITY_SCORE}"
    elif CONNECTIVITY_CHECK_ENABLED and info.get("reachability_ok") is not True:
        info.update(ok=False, error="出口未通过连通性检查")
    return info


def retest_active_proxy() -> dict[str, Any]:
    checked_id = active_openvpn_node_id
    if is_connecting or not checked_id:
        return {"ok": False, "error": "没有可复测的活动连接"}
    result = check_proxy_health(refresh_ippure=True)
    with lock:
        if checked_id != active_openvpn_node_id or is_connecting:
            return {"ok": False, "error": "复测期间活动连接已变化"}
        record_connection_result(checked_id, result.get("error") or "已验证代理出口",
                                 result if result.get("ip") else None)
    return result


def on_proxy_degraded(reason: str, stats: dict[str, Any]) -> None:
    if not active_openvpn_node_id or is_connecting:
        return
    msg = (
        f"网关真实流量监测到出口劣化 ({reason}, "
        f"近{stats.get('window_seconds', 300)}s 成功 {stats.get('ok', 0)}/{stats.get('total', 0)})，"
        "立即唤醒健康复测与自愈切换"
    )
    print(f"[自愈] {msg}", flush=True)
    log_to_json("WARNING", "Proxy", msg)
    proxy_check_wakeup.set()


def background_proxy_checker() -> None:
    time.sleep(2)
    last_record = None
    last_record_at = 0.0
    while True:
        try:
            if is_connecting:
                time.sleep(5)
                continue

            checked_id = active_openvpn_node_id
            res = check_proxy_health()
            if checked_id != active_openvpn_node_id or is_connecting:
                continue
            if res["ok"]:
                if proxy_server.get_dial_stats().get("degraded"):
                    proxy_server.reset_dial_stats()
                identity = (checked_id, res["ip"], res.get("exit_country"), res.get("purity_score"),
                            res.get("ippure_status"), res.get("ippure_checked_at"))
                with lock:
                    if checked_id != active_openvpn_node_id or is_connecting:
                        continue
                    if checked_id and (identity != last_record or time.time() - last_record_at >= min(300, PROBE_RECHECK_INTERVAL_SECONDS / 2)):
                        record_connection_result(checked_id, "已验证代理出口", res)
                        last_record, last_record_at = identity, time.time()
                    elif checked_id:
                        # Preserve every check without rewriting the full catalog every 30 seconds.
                        pending_health_samples.setdefault(checked_id, []).append(
                            [int(time.time()), 1, 1, 0, parse_int(res.get("latency_ms"))]
                        )
                set_state(
                    proxy_ok=True,
                    proxy_ip=res["ip"],
                    proxy_latency_ms=res["latency_ms"],
                    proxy_ip_type=res.get("ip_type", "normal"),
                    proxy_purity_score=res.get("purity_score", 0),
                    proxy_purity_status=res.get("purity_status", "unknown"),
                    proxy_location=res.get("location", ""),
                    proxy_owner=res.get("owner", ""),
                    proxy_error=""
                )
                log_to_json("INFO", "Proxy", f"代理可用，IP: {res['ip']}, 延迟: {res['latency_ms']} ms")
            else:
                error_msg = res.get("error", "未知错误")
                if active_openvpn_node_id:
                    print(f"[警告] 8317 端口本地代理当前不可用！原因: {error_msg}", flush=True)
                    log_to_json("WARNING", "Proxy", f"代理不可用: {error_msg}")
                set_state(
                    proxy_ok=False,
                    proxy_ip=res.get("ip", "-"),
                    proxy_latency_ms=0,
                    proxy_ip_type=res.get("ip_type", ""),
                    proxy_purity_score=res.get("purity_score", 0),
                    proxy_purity_status=res.get("purity_status", "unknown"),
                    proxy_location=res.get("location", ""),
                    proxy_owner=res.get("owner", ""),
                    proxy_error=error_msg
                )

                # If we intended to have an active VPN node but proxy failed, trigger auto-switch
                if active_openvpn_node_id:
                    with lock:
                        if checked_id != active_openvpn_node_id or is_connecting:
                            continue
                        nodes = read_json(NODES_FILE, [])
                        active_node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                        if active_node:
                            include_pending_health(active_node, consume=True)
                            mark_blacklisted(active_node, f"代理连通性检测失败: {error_msg}")
                            active_node.update(finalize_probe_result(
                                active_node, False, error_msg, 0, res if res.get("ip") else None, dropped=True))
                            write_json(NODES_FILE, nodes)
                    
                    auto_switch_node()
        except Exception as e:
            print(f"[错误] 代理后台检测发生异常: {e}", flush=True)
            log_to_json("ERROR", "Proxy", f"检测守护线程发生异常: {e}")
        proxy_check_wakeup.wait(30)
        proxy_check_wakeup.clear()

def active_node_pinger() -> None:
    global active_openvpn_node_id, is_connecting
    while True:
        try:
            if active_node_running() and active_openvpn_node_id:
                nodes = read_json(NODES_FILE, [])
                node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                if node:
                    ip = node.get("ip") or node.get("remote_host")
                    port = parse_int(node.get("remote_port"))
                    fallback = parse_int(node.get("ping"))
                    if ip:
                        latency = vpn_utils.ping_latency_ms(ip, port, fallback)
                        if latency > 0:
                            set_state(active_node_latency=f"{latency} ms")
                        else:
                            set_state(active_node_latency="检测超时")
                    else:
                        set_state(active_node_latency="检测超时")
                else:
                    set_state(active_node_latency="检测超时")
            elif is_connecting:
                set_state(active_node_latency="测试中...")
            else:
                set_state(active_node_latency="无活动连接")
        except Exception as e:
            print(f"[ERROR] active_node_pinger error: {e}", flush=True)
        time.sleep(10)


class Handler(BaseHTTPRequestHandler):
    def is_authorized(self) -> bool:
        ui_cfg = load_ui_config()
        pwd = ui_cfg.get("password")
        uname = ui_cfg.get("username", "")
        if not pwd:
            return True
        
        cookie_header = self.headers.get("Cookie", "")
        cookies = {}
        if cookie_header:
            for item in cookie_header.split(";"):
                item = item.strip()
                if "=" in item:
                    k, v = item.split("=", 1)
                    cookies[k.strip()] = v.strip()
        
        return session_token_valid(cookies.get("session", ""))

    def validate_path(self) -> str:
        return self.path

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[{self.log_date_time_string()}] {format % args}", flush=True)

    def send_bytes(self, body: bytes, content_type: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

    def do_GET(self) -> None:
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if not self.is_authorized():
            if effective_path in ("/", "/index.html"):
                self.send_bytes(LOGIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            else:
                self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
                
        if effective_path in ("/", "/index.html"):
            self.send_bytes(INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif effective_path == "/api/nodes":
            try:
                global last_active_ping_time, last_active_latency, active_openvpn_node_id
                nodes = read_json(NODES_FILE, [])
                active_node = next((n for n in nodes if active_openvpn_node_id and n.get("id") == active_openvpn_node_id), None)
                if active_node:
                    ip = active_node.get("ip") or active_node.get("remote_host")
                    if ip:
                        now = time.time()
                        if now - last_active_ping_time > 15.0:
                            last_active_ping_time = now
                            def bg_ping(ip_addr: str, port: int, fallback: int) -> None:
                                global last_active_latency
                                try:
                                    latency = vpn_utils.ping_latency_ms(ip_addr, port, fallback)
                                    if latency > 0:
                                        last_active_latency = latency
                                except Exception:
                                    pass
                            threading.Thread(
                                target=bg_ping,
                                args=(ip, parse_int(active_node.get("remote_port")), parse_int(active_node.get("ping"))),
                                daemon=True
                            ).start()
                now = time.time()
                stripped_nodes = [public_node(n, now) for n in nodes if isinstance(n, dict)]
                self.send_json({"nodes": stripped_nodes, "state": get_state()})
            except Exception as exc:
                print(f"[api/nodes] error: {exc}", flush=True)
                log_to_json("ERROR", "UI", f"/api/nodes failed: {exc}")
                try:
                    state = get_state()
                except Exception:
                    state = {"last_check_message": "/api/nodes failed"}
                self.send_json({"nodes": [], "state": state, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/countries":
            self.send_json({"countries": known_country_options()})
        elif effective_path.startswith("/configs/"):
            filename = urllib.parse.unquote(effective_path.removeprefix("/configs/"))
            with lock:
                nodes = read_json(NODES_FILE, [])
                node = next((n for n in nodes if Path(n.get("config_file", "")).name == filename), None)
            if node and node.get("config_text"):
                self.send_bytes(node["config_text"].encode("utf-8"), "application/x-openvpn-profile")
            else:
                self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if effective_path == "/api/login":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                input_pwd = str(payload.get("password") or "")
                input_uname = str(payload.get("username") or "")
                
                ui_cfg = load_ui_config()
                expected_pwd = ui_cfg.get("password", "")
                expected_uname = ui_cfg.get("username", "")
                
                if expected_pwd and input_pwd == expected_pwd and input_uname == expected_uname:
                    token = create_session_token()
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Set-Cookie", f"session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))
                else:
                    self.send_json({"ok": False, "error": "用户名或密码不正确，请重新输入"}, HTTPStatus.FORBIDDEN)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/logout":
            try:
                cookie_header = self.headers.get("Cookie", "")
                cookies = {}
                if cookie_header:
                    for item in cookie_header.split(";"):
                        item = item.strip()
                        if "=" in item:
                            k, v = item.split("=", 1)
                            cookies[k.strip()] = v.strip()
                revoke_session_token(cookies.get("session", ""))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Set-Cookie", f"session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if not self.is_authorized():
            self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        if effective_path == "/api/update_settings":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                
                curr_username = str(payload.get("curr_username") or "")
                curr_password = str(payload.get("curr_password") or "")
                
                new_port = payload.get("port")
                new_username = str(payload.get("new_username") or "").strip()
                new_password = str(payload.get("new_password") or "").strip()
                
                if not curr_username or not curr_password:
                    self.send_json({"ok": False, "error": "请输入当前账号和密码进行安全验证"}, HTTPStatus.FORBIDDEN)
                    return
                
                ui_cfg = load_ui_config()
                expected_uname = ui_cfg.get("username", "")
                expected_pwd = ui_cfg.get("password", "")
                
                if curr_username != expected_uname or curr_password != expected_pwd:
                    self.send_json({"ok": False, "error": "当前账号或密码不正确"}, HTTPStatus.FORBIDDEN)
                    return
                
                try:
                    new_port_int = int(new_port)
                    if not (1 <= new_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "端口范围必须是 1 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg["port"] = new_port_int
                if new_username:
                    ui_cfg["username"] = new_username
                if new_password:
                    ui_cfg["password"] = new_password
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    auth_file.write_text(json.dumps(ui_cfg, ensure_ascii=False, indent=2), encoding="utf-8")
                    auth_file.chmod(0o600)
                
                self.send_json({"ok": True, "message": "配置更新成功，系统将在 2 秒内重启..."})
                
                def restart_server():
                    time.sleep(2)
                    print("[系统] 管理后台配置更新，进程即将退出以触发自动重启...", flush=True)
                    os._exit(0)
                
                threading.Thread(target=restart_server, daemon=True).start()
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/check":
            try:
                started, msg = start_maintenance_async(force=False, refresh=None)
                self.send_json({"ok": True, "started": started, "message": msg})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_nodes":
            try:
                started, msg = start_maintenance_async(force=False, refresh=True)
                self.send_json({"ok": True, "started": started, "message": msg})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_country_nodes":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                country_filter = str(payload.get("country") or "").strip()
                if not country_filter:
                    self.send_json({"ok": False, "error": "country is required"}, HTTPStatus.BAD_REQUEST)
                    return
                started, msg = start_maintenance_async(force=False, country_filter=country_filter, refresh=True)
                self.send_json({"ok": True, "started": started, "message": msg})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_nodes":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                node_ids = payload.get("ids", [])
                tested_nodes = test_multiple_nodes(node_ids)
                self.send_json({"ok": True, "nodes": tested_nodes})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/disconnect":
            try:
                stop_active_openvpn()
                with lock:
                    nodes = read_json(NODES_FILE, [])
                    for item in nodes:
                        item["active"] = False
                    write_json(NODES_FILE, nodes)
                global last_active_ping_time, last_active_latency
                last_active_ping_time = 0.0
                last_active_latency = 0
                set_state(active_openvpn_node_id="", last_check_message="手动断开连接", active_node_latency="无活动连接")
                self.send_json({"ok": True})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/connect":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                self.send_json({"ok": True, "message": connect_node(str(payload.get("id") or ""))})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_node":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                node_id = str(payload.get("id") or "")
                updated_node = test_node_by_id(node_id)
                self.send_json({"ok": True, "node": updated_node})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_iplark":
            try:
                self.send_json(check_active_iplark())
            except Exception:
                self.send_json({"ok": False, "iplark_status": "unavailable"})
        elif effective_path == "/api/test_proxy":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                if length > 0:
                    self.rfile.read(length)
                result = retest_active_proxy()
                if result["ok"]:
                    set_state(
                        proxy_ok=True,
                        proxy_ip=result["ip"],
                        proxy_latency_ms=result["latency_ms"],
                        proxy_ip_type=result.get("ip_type", "normal"),
                        proxy_purity_score=result.get("purity_score", 0),
                        proxy_purity_status=result.get("purity_status", "unknown"),
                        proxy_location=result.get("location", ""),
                        proxy_owner=result.get("owner", ""),
                        proxy_error=""
                    )
                else:
                    set_state(
                        proxy_ok=False,
                        proxy_ip=result.get("ip", "-"),
                        proxy_latency_ms=0,
                        proxy_ip_type=result.get("ip_type", ""),
                        proxy_purity_score=result.get("purity_score", 0),
                        proxy_purity_status=result.get("purity_status", "unknown"),
                        proxy_location=result.get("location", ""),
                        proxy_owner=result.get("owner", ""),
                        proxy_error=result.get("error", "Unknown error")
                    )
                self.send_json({k: v for k, v in result.items() if k not in ("ippure_ip", "ippure_source_id")})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

class Tee:
    def __init__(self, file_path: str):
        Path(file_path).parent.mkdir(exist_ok=True, parents=True)
        self.file = open(file_path, "a", encoding="utf-8")
        self.stdout = sys.stdout

    def write(self, data: str) -> None:
        self.stdout.write(data)
        self.file.write(data)
        self.file.flush()

    def flush(self) -> None:
        self.stdout.flush()
        self.file.flush()

def main() -> None:
    ensure_dirs()
    kill_existing_openvpn_processes()
    
    log_file = DATA_DIR / "vpngate.log"
    tee = Tee(str(log_file))
    sys.stdout = tee
    sys.stderr = tee

    write_json(
        STATE_FILE,
        {
            "api_url": API_URL,
            "publicvpnlist_url": PUBLICVPNLIST_URL,
            "publicvpnlist_data_url": PUBLICVPNLIST_DATA_URL,
            "publicvpnlist_limit": PUBLICVPNLIST_LIMIT,
            "publicvpnlist_filter_candidates": PUBLICVPNLIST_FILTER_CANDIDATES,
            "publicvpnlist_max_config_bytes": PUBLICVPNLIST_MAX_CONFIG_BYTES,
            "publicvpnlist_max_country_pages": PUBLICVPNLIST_MAX_COUNTRY_PAGES,
            "vpngate_mirrors_enabled": VPNGATE_MIRRORS_ENABLED,
            "vpngate_mirrors_url": VPNGATE_MIRRORS_URL,
            "vpngate_mirror_limit": VPNGATE_MIRROR_LIMIT,
            "vpngate_pool_enabled": VPNGATE_POOL_ENABLED,
            "vpngate_pool_index_url": VPNGATE_POOL_INDEX_URL,
            "vpngate_pool_cdn_base": VPNGATE_POOL_CDN_BASE,
            "vpngate_pool_raw_base": VPNGATE_POOL_RAW_BASE,
            "vpngate_pool_limit": VPNGATE_POOL_LIMIT,
            "vpngate_pool_only_verified": VPNGATE_POOL_ONLY_VERIFIED,
            "autoovpn_enabled": AUTOOVPN_ENABLED,
            "autoovpn_url": AUTOOVPN_URL,
            "autoovpn_fallback_url": AUTOOVPN_FALLBACK_URL,
            "proxy_pool_enabled": PROXY_POOL_ENABLED,
            "proxy_test_timeout_seconds": PROXY_TEST_TIMEOUT_SECONDS,
            "monosans_enabled": MONOSANS_ENABLED,
            "monosans_url": MONOSANS_URL,
            "monosans_limit": MONOSANS_LIMIT,
            "proxyscrape_enabled": PROXYSCRAPE_ENABLED,
            "proxyscrape_url": PROXYSCRAPE_URL,
            "proxyscrape_limit": PROXYSCRAPE_LIMIT,
            "proxifly_enabled": PROXIFLY_ENABLED,
            "proxifly_socks5_url": PROXIFLY_SOCKS5_URL,
            "proxifly_https_url": PROXIFLY_HTTPS_URL,
            "proxifly_limit": PROXIFLY_LIMIT,
            "allow_openvpn_proxy_flag": ALLOW_OPENVPN_PROXY_FLAG,
            "ippure_enabled": IPPURE_ENABLED,
            "ippure_timeout_seconds": IPPURE_TIMEOUT_SECONDS,
            "ippure_max_fraud_score": IPPURE_MAX_FRAUD_SCORE,
            "connectivity_check_enabled": CONNECTIVITY_CHECK_ENABLED,
            "connectivity_check_url": CONNECTIVITY_CHECK_URL,
            "connectivity_check_timeout_seconds": CONNECTIVITY_CHECK_TIMEOUT_SECONDS,
            "proxy_degrade_fail_threshold": proxy_server.PROXY_DEGRADE_FAIL_THRESHOLD,
            "proxy_degrade_window_seconds": proxy_server.PROXY_DEGRADE_WINDOW_SECONDS,
            "proxy_degrade_min_dials": proxy_server.PROXY_DEGRADE_MIN_DIALS,
            "proxy_degrade_max_success_rate": proxy_server.PROXY_DEGRADE_MAX_SUCCESS_RATE,
            "ip_info_fallback_url": vpn_utils.IP_INFO_FALLBACK_URL,
            "ip_info_fallback_workers": vpn_utils.IP_INFO_FALLBACK_WORKERS,
            "max_node_list": MAX_NODE_LIST,
            "max_test_nodes": MAX_TEST_NODES,
            "max_test_workers": MAX_TEST_WORKERS,
            "maintenance_probe_nodes": MAINTENANCE_PROBE_NODES,
            "target_valid_nodes": TARGET_VALID_NODES,
            "fetch_interval_seconds": FETCH_INTERVAL_SECONDS,
            "check_interval_seconds": CHECK_INTERVAL_SECONDS,
            "probe_recheck_interval_seconds": PROBE_RECHECK_INTERVAL_SECONDS,
            "local_proxy": f"http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
            "accepted_exit_ip_types": sorted(ACCEPTED_EXIT_IP_TYPES),
            "min_purity_score": MIN_PURITY_SCORE,
            "source_probe_order": list(SOURCE_PROBE_ORDER),
            "max_node_sessions": MAX_NODE_SESSIONS,
            "max_node_ping": MAX_NODE_PING,
            "min_node_speed": MIN_NODE_SPEED,
            "deny_node_ip_prefixes": list(DENY_NODE_IP_PREFIXES),
            "active_openvpn_node_id": "",
            "last_fetch_status": "starting",
            "last_check_message": "service starting",
            "blacklisted_nodes": 0,
            "valid_nodes": 0,
            "available_nodes": 0,
        },
    )
    proxy_server.set_degrade_callback(on_proxy_degraded)
    threading.Thread(target=proxy_server.start_proxy_server, args=(LOCAL_PROXY_HOST, LOCAL_PROXY_PORT), daemon=True).start()
    
    # Wait for the gateway to officially start
    print("[网关] 正在启动代理网关...", flush=True)
    gateway_ready = False
    for _ in range(30):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(0.5)
            s.connect((LOCAL_PROXY_HOST, LOCAL_PROXY_PORT))
            gateway_ready = True
            break
        except Exception:
            time.sleep(0.5)
        finally:
            try:
                s.close()
            except Exception:
                pass
            
    if gateway_ready:
        print("[网关] 代理网关已成功启动监听，启动同步与检测脚本...", flush=True)
    else:
        print("[警告] 代理网关启动超时，继续执行脚本...", flush=True)

    threading.Thread(target=collector_loop, daemon=True).start()
    threading.Thread(target=coverage_loop, daemon=True).start()
    threading.Thread(target=background_proxy_checker, daemon=True).start()
    threading.Thread(target=active_iplark_loop, daemon=True).start()
    threading.Thread(target=active_node_pinger, daemon=True).start()
    
    ui_cfg = load_ui_config()
    ui_host = ui_cfg.get("host", UI_HOST)
    ui_port = int(ui_cfg.get("port", UI_PORT))
    
    print(f"UI: http://{ui_host}:{ui_port}/", flush=True)
    print(f"Proxy: http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", flush=True)
    ThreadingHTTPServer((ui_host, ui_port), Handler).serve_forever()

if __name__ == "__main__":
    main()
