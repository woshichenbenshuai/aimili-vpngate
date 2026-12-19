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
PROXYSCRAPE_LIMIT = int(os.environ.get("PROXYSCRAPE_LIMIT", "400"))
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
TARGET_VALID_NODES = int(os.environ.get("TARGET_VALID_NODES", "100"))
TARGET_VALID_COUNTRIES = int(os.environ.get("TARGET_VALID_COUNTRIES", "50"))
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
SOURCE_PROBE_ORDER = tuple(
    item.strip().casefold()
    for item in os.environ.get(
        "SOURCE_PROBE_ORDER",
        "Monosans,ProxyScrape,AutoOVPN,VPNGate,VPNGatePool,IPSpeed,RiseupVPN,CoopVPN,CynegeirusOVPN,ZoultOVPN,publicvpnlist,Proxifly",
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
active_sessions: dict[str, float] = {}
active_openvpn_process: subprocess.Popen[str] | None = None
active_openvpn_node_id = ""
active_node_transport = ""
is_connecting = False
last_active_ping_time = 0.0
last_active_latency = 0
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
        state = get_state()
        state.update(updates)
        write_json(STATE_FILE, state)

def get_state() -> dict[str, Any]:
    global active_openvpn_node_id, is_connecting
    state = read_json(STATE_FILE, {})
    state["active_openvpn_node_id"] = active_openvpn_node_id
    state["active_node_transport"] = active_node_transport
    state["is_connecting"] = is_connecting
    state.setdefault("api_url", API_URL)
    state["target_valid_nodes"] = TARGET_VALID_NODES
    state["target_valid_countries"] = TARGET_VALID_COUNTRIES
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
    state.setdefault("proxifly_enabled", PROXIFLY_ENABLED)
    state.setdefault("proxifly_socks5_url", PROXIFLY_SOCKS5_URL)
    state.setdefault("proxifly_https_url", PROXIFLY_HTTPS_URL)
    state.setdefault("proxifly_limit", PROXIFLY_LIMIT)
    state.setdefault("allow_openvpn_proxy_flag", ALLOW_OPENVPN_PROXY_FLAG)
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
    state.setdefault("min_purity_score", MIN_PURITY_SCORE)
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
    nodes = cached_nodes()
    state["source_stats"] = source_stats(nodes)
    state.update(pool_stats(nodes))
    state["available_nodes"] = state["high_purity_nodes"]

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


def vpngate_pool_urls(commit: str, rel_path: str) -> list[str]:
    commit_clean = str(commit or "").strip().lower()
    rel_clean = str(rel_path or "").strip().lstrip("/")
    if not _HEX40_RE.fullmatch(commit_clean):
        raise RuntimeError(f"Invalid VPNGatePool commit SHA: {commit!r}")
    if not rel_clean or ".." in rel_clean.split("/"):
        raise RuntimeError(f"Invalid VPNGatePool path: {rel_path!r}")
    urls: list[str] = []
    for template in (VPNGATE_POOL_CDN_BASE, VPNGATE_POOL_RAW_BASE):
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
) -> bytes:
    sha_clean = str(expected_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(sha_clean):
        raise RuntimeError(f"Invalid VPNGatePool SHA-256 for {rel_path}")
    if expected_bytes <= 0 or (max_bytes > 0 and expected_bytes > max_bytes):
        raise RuntimeError(f"VPNGatePool file size out of range for {rel_path}: {expected_bytes}")
    last_error: Exception | None = None
    for url in vpngate_pool_urls(commit, rel_path):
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


def fetch_vpngate_pool_dataset() -> tuple[str, list[dict[str, Any]]]:
    index = fetch_json_url(VPNGATE_POOL_INDEX_URL, timeout=20, max_bytes=65536)
    if not isinstance(index, dict):
        raise RuntimeError("VPNGatePool index response was not a JSON object")
    if index.get("kind") != "vpngate-pool" or index.get("schema_version") != 1:
        raise RuntimeError(
            f"Unsupported VPNGatePool index schema: kind={index.get('kind')!r}, version={index.get('schema_version')!r}"
        )
    commit = str(index.get("data_commit") or "").strip().lower()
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
    return validate_openvpn_profile(profile_bytes, expected_ovpn_hash)


def fetch_vpngate_pool_candidates(
    blacklist: dict[str, dict[str, Any]],
    seen_endpoints: set[str],
    country_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rejected: dict[str, int] = {}
    if not VPNGATE_POOL_ENABLED:
        return [], rejected

    commit, entries = fetch_vpngate_pool_dataset()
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
    prefix = "MS" if source == "monosans" else "PS" if source == "proxyscrape" else "PF" if source == "proxifly" else "PRX"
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
        nodes = balanced_slice(nodes, PROXYSCRAPE_LIMIT, Counter(), time.time())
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

def pool_stats(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    now = time.time()
    exits = verified_exits(nodes, now)
    countries = Counter(country for country in exits.values() if country)
    return {
        "high_purity_nodes": sum(node_ready(n, now) for n in nodes),
        "valid_nodes": len(exits),
        "valid_countries": len(countries),
        "valid_by_country": dict(countries),
    }

def needs_refill(nodes: list[dict[str, Any]]) -> bool:
    stats = pool_stats(nodes)
    return stats["valid_nodes"] < TARGET_VALID_NODES or stats["valid_countries"] < TARGET_VALID_COUNTRIES

def finalize_probe_result(
    base: dict[str, Any],
    ok: bool,
    message: str,
    latency_ms: int,
    enrichment: dict[str, Any] | None = None,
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
        for key in (
            "owner", "asn", "as_name", "location", "ip_type", "quality",
            "exit_country", "is_proxy", "is_hosting", "is_mobile",
        ):
            if key in enrichment:
                result[key] = enrichment.get(key, "")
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
    return result

def enrich_exit_ip(ip: str, allow_proxy_flag: bool = False) -> dict[str, Any]:
    info = {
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
    config_text = str(node.get("config_text") or "")
    if config_text.strip():
        return validate_openvpn_profile(
            config_text.encode("utf-8"),
            str(node.get("config_hash") or "").strip().lower(),
        )

    config_file = str(node.get("config_file") or "").strip()
    if config_file:
        config_path = Path(config_file)
        try:
            with config_path.open("rb") as stream:
                cached_bytes = stream.read(PUBLICVPNLIST_MAX_CONFIG_BYTES + 1)
            expected_hash = str(node.get("config_hash") or "").strip().lower()
            if cached_bytes.strip() and profile_hash_matches(cached_bytes, expected_hash):
                cached_config = validate_openvpn_profile(cached_bytes, expected_hash)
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

def fetch_candidates(country_filter: str | None = None) -> list[dict[str, Any]]:
    blacklist = load_blacklist()
    candidates: list[dict[str, Any]] = []
    seen_endpoints: set[str] = set()
    rejected: dict[str, int] = {}
    has_cache = len(cached_nodes()) > 0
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
            if country_filter and not country_matches(country_filter, row.get("CountryLong"), row.get("CountryShort")):
                continue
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
        log_to_json("INFO", "Main", "Fetching VPNGatePool rolling catalog...")
        try:
            pool_nodes, pool_rejected = fetch_vpngate_pool_candidates(blacklist, seen_endpoints, country_filter)
            candidates.extend(pool_nodes)
            for key, value in pool_rejected.items():
                rejected[f"vpngate_pool_{key}"] = rejected.get(f"vpngate_pool_{key}", 0) + value
            log_to_json("INFO", "Main", f"VPNGatePool returned {len(pool_nodes)} candidates.")
        except Exception as exc:
            rejected["vpngate_pool_error"] = rejected.get("vpngate_pool_error", 0) + 1
            print(f"[vpngate_pool] source failed: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"VPNGatePool source failed: {exc}")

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
            ps_nodes, ps_rejected = fetch_proxyscrape_candidates(blacklist, seen_endpoints, country_filter)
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
    return read_json(NODES_FILE, [])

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

def sort_all_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    available_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "available" or n.get("active")],
        key=lambda n: (
            0 if n.get("active") else 1,
            0 if node_quality_allowed(n) else 1,
            -parse_int(n.get("purity_score")),
            source_priority(n),
            parse_int(n.get("sessions")),
            parse_int(n.get("latency_ms")) or 999999,
            -parse_int(n.get("speed")),
            -parse_int(n.get("score")),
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
                return str(ip), max(1, int((time.monotonic() - started) * 1000))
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
            return measure_exit_ip(dev)
    finally:
        try:
            stop_process(process)
        finally:
            release_test_index(idx)
            temp_path.unlink(missing_ok=True)


def test_node_by_id(node_id: str) -> dict[str, Any]:
    results = test_multiple_nodes([node_id])
    if results:
        return results[0]
    raise ValueError(f"Node not found or changed: {node_id}")


def test_multiple_nodes(node_ids: list[str]) -> list[dict[str, Any]]:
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
                measurements[node["id"]] = ({"ip": ip}, latency, resolved_meta)
            except Exception as exc:
                res = finalize_probe_result(node, False, str(exc), 0)
                res.update(resolved_meta)
                updates[node["id"]] = res

    # A single batch per wave avoids hitting the IP provider's request limit.
    if measurements:
        vpn_utils.enrich_ip_info([info for info, _, _ in measurements.values()])
        for nid, (info, latency, resolved_meta) in measurements.items():
            res = finalize_probe_result(by_id[nid], True, "已验证隧道出口", latency, info)
            res.update(resolved_meta)
            updates[nid] = res

    with lock:
        current = cached_nodes()
        results = []
        for node in current:
            nid = node["id"]
            if nid not in node_ids or nid not in by_id:
                continue
            if nid in updates and nid != active_openvpn_node_id:
                if by_id[nid].get("config_hash") != node.get("config_hash"):
                    continue
                node.update(updates[nid])
            elif nid != active_openvpn_node_id:
                continue
            results.append({k: v for k, v in node.items() if k != "config_text"})
        if updates:
            write_json(NODES_FILE, sort_all_nodes(current))
    return results


def auto_switch_node(attempt: int = 0) -> None:
    if attempt >= 3:
        print("[auto_switch] Switch failed 3 times; stopping this round to avoid recursion loop.", flush=True)
        log_to_json("WARNING", "VPN", "Auto-switch stopped after 3 failed attempts.")
        return

    # Find the next best available node
    with lock:
        nodes = read_json(NODES_FILE, [])
        blacklist = load_blacklist()
        candidates = [n for n in nodes if node_ready(n) and not n.get("active")
                      and not is_blacklisted(n, blacklist)]
        candidates.sort(
            key=lambda n: (
                -parse_int(n.get("purity_score")),
                source_priority(n),
                parse_int(n.get("sessions")),
                parse_int(n.get("latency_ms")) or 999999,
                -parse_int(n.get("speed")),
                -parse_int(n.get("score")),
            )
        )
        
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
) -> None:
    # A connection can take tens of seconds. Merge into the latest catalog so
    # it cannot overwrite probe results or a concurrent country refresh.
    with lock:
        nodes = cached_nodes()
        for node in nodes:
            node["active"] = node["id"] == active_openvpn_node_id
            if node["id"] == node_id:
                latency = parse_int((info or {}).get("latency_ms"))
                node.update(finalize_probe_result(node, info is not None, message, latency, info))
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
            record_connection_result(node_id, error_msg)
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
        if verified and current_time - verified < PROBE_RECHECK_INTERVAL_SECONDS:
            rank = 3
    elif status == "unavailable" and last_probe:
        failures = max(1, parse_int(node.get("consecutive_failures")))
        delay = INVALID_BACKOFF_SECONDS * (2 ** min(3, failures - 1))
        rank = 2 if age >= delay else 3
    else:
        rank = 1
    return (rank, last_probe, not node.get("upstream_fresh"), -parse_int(node.get("upstream_successes_7d")),
            clean_node_sort_key(node))


def node_country(node: dict[str, Any]) -> str:
    raw = node.get("exit_country") or node.get("country") or node.get("country_short") or ""
    return country_display_name(raw) or raw


def balanced_slice(nodes: list[dict[str, Any]], limit: int, coverage: Counter,
                   now: float) -> list[dict[str, Any]]:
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
        return (counts[country], not country, key[0], source_counts[source],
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


def select_nodes_for_probe(nodes: list[dict[str, Any]], limit: int,
                           country_filter: str | None = None) -> list[dict[str, Any]]:
    now = time.time()
    exits = verified_exits(nodes, now)
    coverage = Counter(exits.values())
    pool = {}
    for node in nodes:
        if node.get("active") or hard_candidate_reject_reason(node):
            continue
        if country_filter and not country_matches(country_filter, node_country(node)):
            continue
        key = probe_schedule_key(node, now)
        if key[0] == 3:
            continue
        # Don't spend a batch on multiple ports/protocols for the same host.
        host = node.get("ip") or node.get("remote_host") or node["id"]
        if host not in pool or key < probe_schedule_key(pool[host], now):
            pool[host] = node
    return balanced_slice(list(pool.values()), limit, coverage, now)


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
    if not profile_changed:
        for key in (
            "probe_status", "probe_message", "latency_ms", "probed_at", "last_probe_at",
            "probe_successes", "probe_failures", "consecutive_failures",
            "last_success_at", "last_failure_at", "owner", "asn", "as_name",
            "location", "ip_type", "quality", "is_proxy", "is_hosting", "is_mobile",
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
        record_connection_result(failed_id, "活动连接已退出")

    candidates = []
    if refresh or force or country_filter:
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
        if not active_node_running() and not is_connecting and any(node_ready(n) for n in nodes):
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
        if not country_filter and not needs_refill(cached_nodes()):
            break

    stats = pool_stats(cached_nodes())
    message = (f"{country_filter or '全部地区'}本轮检测 {tested} 个节点，"
               f"全池 {stats['valid_nodes']} 个独立纯净出口，覆盖 {stats['valid_countries']} 个地区")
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


def collector_loop() -> None:
    while True:
        delay = CHECK_INTERVAL_SECONDS
        try:
            last_fetch = read_json(STATE_FILE, {}).get("last_full_fetch_at", 0)
            refresh = time.time() - last_fetch >= FETCH_INTERVAL_SECONDS or not cached_nodes()
            maintain_valid_nodes(refresh=refresh)
            if needs_refill(cached_nodes()):
                delay = min(delay, REFILL_INTERVAL_SECONDS)
        except Exception as exc:
            set_state(last_check_at=time.time(), last_check_message=f"check error: {exc}")
        collector_wakeup.wait(max(1, delay))
        collector_wakeup.clear()


LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AimiliVPN - 安全登录</title>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-dark: #090d16;
      --bg-surface: rgba(15, 23, 42, 0.45);
      --border-color: rgba(255, 255, 255, 0.08);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --primary: #6366f1;
      --primary-gradient: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --primary-hover: linear-gradient(135deg, #4f46e5 0%, #3730a3 100%);
      --success: #10b981;
      --danger: #f43f5e;
    }

    body {
      margin: 0;
      padding: 0;
      font-family: 'Outfit', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background-color: var(--bg-dark);
      background-image: 
        radial-gradient(at 0% 0%, rgba(99, 102, 241, 0.15) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(16, 185, 129, 0.08) 0px, transparent 50%);
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
    }

    .login-container {
      width: 100%;
      max-width: 400px;
      padding: 24px;
      box-sizing: border-box;
    }

    .login-card {
      background: var(--bg-surface);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid var(--border-color);
      border-radius: 20px;
      padding: 40px 32px;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
      text-align: center;
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }

    .brand-logo {
      width: 64px;
      height: 64px;
      background: rgba(99, 102, 241, 0.1);
      border: 1px solid rgba(99, 102, 241, 0.25);
      border-radius: 16px;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 24px auto;
      color: var(--primary);
      position: relative;
    }

    .brand-logo::after {
      content: '';
      position: absolute;
      width: 100%;
      height: 100%;
      border-radius: 16px;
      border: 1px solid var(--success);
      opacity: 0.5;
      animation: ripple 2s infinite ease-out;
    }

    @keyframes ripple {
      0% { transform: scale(1); opacity: 0.5; }
      100% { transform: scale(1.3); opacity: 0; }
    }

    .login-title {
      font-size: 24px;
      font-weight: 700;
      color: var(--text-primary);
      margin: 0 0 8px 0;
      letter-spacing: 0.5px;
    }

    .login-subtitle {
      font-size: 14px;
      color: var(--text-secondary);
      margin: 0 0 32px 0;
    }

    .form-group {
      margin-bottom: 20px;
      text-align: left;
    }

    .form-label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 8px;
      margin-left: 4px;
    }

    .input-wrapper {
      position: relative;
    }

    .input-field {
      width: 100%;
      height: 48px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 0 16px;
      box-sizing: border-box;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 15px;
      outline: none;
      transition: all 0.2s ease;
    }

    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.6);
    }

    .error-message {
      color: var(--danger);
      font-size: 13px;
      margin-top: 8px;
      min-height: 18px;
      text-align: left;
      margin-left: 4px;
      display: none;
    }

    .login-btn {
      width: 100%;
      height: 48px;
      background: var(--primary-gradient);
      border: none;
      border-radius: 10px;
      color: white;
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.2s ease;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      box-shadow: 0 4px 12px rgba(99, 102, 241, 0.25);
    }

    .login-btn:hover {
      background: var(--primary-hover);
      transform: translateY(-1px);
      box-shadow: 0 6px 16px rgba(99, 102, 241, 0.35);
    }

    .login-btn:active {
      transform: translateY(1px);
    }

    .login-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
      transform: none !important;
    }
  </style>
</head>
<body>
  <div class="login-container">
    <div class="login-card">
      <div class="brand-logo">
        <svg xmlns="http://www.w3.org/2000/svg" width="28" height="28" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      </div>
      <h2 class="login-title">AimiliVPN</h2>
      <p class="login-subtitle">请输入您的管理账号和安全密码以继续</p>
      
      <form id="login_form" onsubmit="handleLogin(event)">
        <div class="form-group">
          <label class="form-label" for="username">管理账号</label>
          <div class="input-wrapper">
            <input type="text" id="username" class="input-field" placeholder="请输入管理账号" required autocomplete="username">
          </div>
        </div>
        <div class="form-group" style="margin-top: 16px;">
          <label class="form-label" for="password">安全密码</label>
          <div class="input-wrapper">
            <input type="password" id="password" class="input-field" placeholder="请输入安全密码" required autocomplete="current-password">
          </div>
          <div id="error_text" class="error-message"></div>
        </div>
        
        <button type="submit" id="submit_btn" class="login-btn">
          <span>登录</span>
        </button>
      </form>
    </div>
  </div>

  <script>
    async function handleLogin(e) {
      e.preventDefault();
      const uname = document.getElementById("username").value;
      const pwd = document.getElementById("password").value;
      const errorText = document.getElementById("error_text");
      const submitBtn = document.getElementById("submit_btn");
      
      errorText.style.display = "none";
      submitBtn.disabled = true;
      submitBtn.querySelector("span").textContent = "正在验证...";
      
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
          submitBtn.querySelector("span").textContent = "登录";
        }
      } catch (err) {
        errorText.textContent = "连接服务器失败，请稍后重试";
        errorText.style.display = "block";
        submitBtn.disabled = false;
        submitBtn.querySelector("span").textContent = "登录";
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
  <title>AimiliVPN 节点池管理系统</title>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
    
    :root {
      --bg-dark: #0b0f19;
      --bg-surface: rgba(22, 30, 49, 0.6);
      --bg-surface-hover: rgba(30, 41, 67, 0.85);
      --border-color: rgba(255, 255, 255, 0.08);
      --border-color-hover: rgba(99, 102, 241, 0.35);
      --text-primary: #f3f4f6;
      --text-secondary: #9ca3af;
      --primary: #6366f1;
      --primary-gradient: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --primary-hover: linear-gradient(135deg, #4f46e5 0%, #3730a3 100%);
      --success: #10b981;
      --success-gradient: linear-gradient(135deg, #34d399 0%, #059669 100%);
      --danger: #f43f5e;
      --danger-gradient: linear-gradient(135deg, #fb7185 0%, #e11d48 100%);
      --warning: #f59e0b;
      --warning-gradient: linear-gradient(135deg, #fbbf24 0%, #d97706 100%);
      --active-row-bg: rgba(16, 185, 129, 0.06);
      --active-row-border: rgba(16, 185, 129, 0.25);
    }

    body {
      margin: 0;
      font-family: 'Outfit', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background-color: var(--bg-dark);
      background-image: 
        radial-gradient(at 0% 0%, rgba(99, 102, 241, 0.15) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(16, 185, 129, 0.08) 0px, transparent 50%),
        radial-gradient(at 50% 100%, rgba(79, 70, 229, 0.05) 0px, transparent 50%);
      background-attachment: fixed;
      color: var(--text-primary);
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }

    header {
      padding: 16px 32px;
      background: rgba(11, 15, 25, 0.7);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
      border-bottom: 1px solid var(--border-color);
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: center;
      position: sticky;
      top: 0;
      z-index: 100;
    }

    .brand {
      display: flex;
      flex-direction: column;
    }

    h1 {
      font-size: 20px;
      font-weight: 700;
      margin: 0;
      background: linear-gradient(135deg, #a5b4fc 0%, #6366f1 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      letter-spacing: -0.5px;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .status {
      font-size: 13px;
      color: var(--text-secondary);
      margin-top: 4px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--success);
      box-shadow: 0 0 10px var(--success);
      display: inline-block;
    }

    .btn-group {
      display: flex;
      gap: 12px;
    }

    button {
      height: 38px;
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0 16px;
      font-weight: 600;
      font-size: 13px;
      cursor: pointer;
      transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      background: rgba(255, 255, 255, 0.04);
      color: var(--text-primary);
    }

    button:hover {
      background: rgba(255, 255, 255, 0.08);
      border-color: rgba(255, 255, 255, 0.15);
      transform: translateY(-1px);
    }

    .btn-primary {
      background: var(--primary-gradient);
      color: white;
      border: none;
      box-shadow: 0 4px 12px rgba(99, 102, 241, 0.2);
    }

    .btn-primary:hover {
      background: var(--primary-hover);
      box-shadow: 0 6px 16px rgba(99, 102, 241, 0.35);
    }

    .btn-danger {
      background: var(--danger-gradient);
      color: white;
      border: none;
      box-shadow: 0 4px 12px rgba(244, 63, 94, 0.2);
    }

    .btn-danger:hover {
      opacity: 0.95;
      box-shadow: 0 6px 16px rgba(244, 63, 94, 0.35);
    }

    button:disabled {
      opacity: 0.4;
      cursor: not-allowed;
      transform: none !important;
      box-shadow: none !important;
    }

    main {
      padding: 24px 32px;
      max-width: 1800px;
      width: calc(100vw - 64px);
      margin: 0 auto;
    }

    .active-card {
      background: linear-gradient(135deg, rgba(99, 102, 241, 0.12) 0%, rgba(79, 70, 229, 0.04) 100%);
      backdrop-filter: blur(20px);
      -webkit-backdrop-filter: blur(20px);
      border: 1px solid rgba(99, 102, 241, 0.25);
      border-radius: 16px;
      padding: 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 24px;
      box-shadow: 0 8px 32px rgba(99, 102, 241, 0.12);
      transition: all 0.3s ease;
      width: 100%;
      box-sizing: border-box;
    }
    
    .active-card-info {
      display: flex;
      align-items: center;
      gap: 20px;
      flex-wrap: wrap;
    }
    
    .active-card-details {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    
    .active-card-title {
      font-size: 14px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 1px;
      color: #a5b4fc;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    
    .active-card-value {
      font-size: 24px;
      font-weight: 700;
      color: var(--text-primary);
    }
    
    .active-card-meta {
      display: flex;
      gap: 16px;
      font-size: 13px;
      color: var(--text-secondary);
      flex-wrap: wrap;
    }

    .active-card-meta span strong {
      color: var(--text-primary);
    }

    .stat-icon-wrapper {
      width: 44px;
      height: 44px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.04);
      display: flex;
      align-items: center;
      justify-content: center;
      border: 1px solid rgba(255, 255, 255, 0.06);
    }

    .stat-icon {
      width: 22px;
      height: 22px;
      color: var(--primary);
    }

    .toolbar {
      background: var(--bg-surface);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 24px;
      display: flex;
      gap: 16px;
      flex-wrap: wrap;
      align-items: center;
    }

    .toolbar select {
      width: 180px;
      height: 42px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0 12px;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 14px;
      outline: none;
      transition: all 0.2s ease;
      cursor: pointer;
    }

    .toolbar select:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.2);
      background: #0f172a;
    }

    .toolbar input {
      flex: 1;
      min-width: 250px;
      height: 42px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0 16px;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 14px;
      transition: all 0.2s ease;
    }

    .toolbar input:focus {
      outline: none;
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.8);
    }

    .table-wrapper {
      background: var(--bg-surface);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid var(--border-color);
      border-radius: 16px;
      overflow: hidden;
      box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
    }

    .table-container {
      overflow-x: visible;
    }

    table {
      width: 100%;
      min-width: 0;
      border-collapse: collapse;
      text-align: left;
      table-layout: fixed;
    }

    th, td {
      padding: 14px 16px;
      border-bottom: 1px solid var(--border-color);
      font-size: 14px;
      vertical-align: middle;
      white-space: normal;
      word-break: normal;
      overflow-wrap: anywhere;
    }

    th {
      background: rgba(17, 24, 39, 0.4);
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--text-secondary);
      white-space: nowrap;
    }

    th:nth-child(1), td:nth-child(1) { width: 7%; }
    th:nth-child(2), td:nth-child(2) { width: 6%; }
    th:nth-child(3), td:nth-child(3) { width: 9%; }
    th:nth-child(4), td:nth-child(4) { width: 16%; white-space: nowrap; }
    th:nth-child(5), td:nth-child(5) { width: 16%; overflow-wrap: normal; }
    th:nth-child(6), td:nth-child(6) { width: 10%; }
    th:nth-child(7), td:nth-child(7) { width: 16%; }
    th:nth-child(8), td:nth-child(8) { width: 7%; }
    th:nth-child(9), td:nth-child(9) { width: 7%; }
    th:nth-child(10), td:nth-child(10) { width: 6%; }

    tr {
      transition: background 0.2s ease;
    }

    tr:hover {
      background: rgba(255, 255, 255, 0.015);
    }

    .active-row {
      background: var(--active-row-bg) !important;
      outline: 2px solid var(--success) !important;
      outline-offset: -2px;
      position: relative;
      z-index: 5;
    }

    .active-row td {
      border-bottom: 1px solid var(--active-row-border);
      border-top: 1px solid var(--active-row-border);
    }

    .badge {
      padding: 4px 10px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid transparent;
    }

    .badge-pulse {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
      animation: pulse 1.5s infinite;
      display: inline-block;
    }

    @keyframes pulse {
      0% { transform: scale(0.9); opacity: 1; }
      50% { transform: scale(1.6); opacity: 0.4; }
      100% { transform: scale(0.9); opacity: 1; }
    }

    @keyframes spin {
      from { transform: rotate(0deg); }
      to { transform: rotate(360deg); }
    }

    .available {
      background: rgba(16, 185, 129, 0.1);
      color: #34d399;
      border-color: rgba(16, 185, 129, 0.2);
    }

    .unavailable {
      background: rgba(244, 63, 94, 0.1);
      color: #fb7185;
      border-color: rgba(244, 63, 94, 0.2);
    }

    .not_checked {
      background: rgba(245, 158, 11, 0.1);
      color: #fbbf24;
      border-color: rgba(245, 158, 11, 0.2);
    }

    .current-badge {
      background: rgba(99, 102, 241, 0.15);
      color: #818cf8;
      border-color: rgba(99, 102, 241, 0.3);
    }

    .table-actions {
      display: flex;
      gap: 8px;
    }

    .connect-btn {
      background: transparent;
      color: #818cf8;
      border: 1px solid rgba(99, 102, 241, 0.4);
      border-radius: 6px;
      padding: 0 12px;
      height: 30px;
      font-size: 12px;
      font-weight: 600;
      transition: all 0.2s ease;
      cursor: pointer;
    }

    .connect-btn:hover:not(:disabled) {
      background: var(--primary-gradient);
      color: white;
      border-color: transparent;
      box-shadow: 0 4px 10px rgba(99, 102, 241, 0.3);
    }

    .connect-btn:disabled {
      opacity: 0.3;
      cursor: not-allowed;
    }

    .test-btn {
      background: transparent;
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.4);
      border-radius: 6px;
      padding: 0 12px;
      height: 30px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.2s ease;
    }

    .test-btn:hover:not(:disabled) {
      background: var(--success-gradient);
      color: white;
      border-color: transparent;
      box-shadow: 0 4px 10px rgba(16, 185, 129, 0.3);
    }

    .test-btn:disabled {
      opacity: 0.4;
      cursor: not-allowed;
    }

    .mono {
      font-family: 'JetBrains Mono', Consolas, monospace;
      font-size: 13px;
      color: #e2e8f0;
    }

    .latency-val {
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 12px;
    }

    .latency-good {
      background: rgba(16, 185, 129, 0.1);
      color: #34d399;
    }
    
    .latency-medium {
      background: rgba(245, 158, 11, 0.1);
      color: #fbbf24;
    }
    
    .latency-poor {
      background: rgba(244, 63, 94, 0.1);
      color: #fb7185;
    }

    @media (max-width: 768px) {
      header {
        flex-direction: column;
        align-items: flex-start;
        padding: 16px 20px;
      }
      .btn-group {
        width: 100%;
        margin-top: 12px;
      }
      .btn-group button {
        flex: 1;
      }
      main {
        padding: 16px 20px;
        width: calc(100vw - 40px);
      }
      .table-container {
        overflow-x: auto;
      }
      table {
        min-width: 1180px;
      }
      .active-card {
        flex-direction: column;
        align-items: flex-start;
        gap: 16px;
      }
      .active-card button {
        width: 100%;
      }
    }
    
    /* Admin dropdown styles */
    .dropdown {
      position: relative;
      display: inline-block;
    }
    .dropdown-content {
      display: none;
      position: absolute;
      right: 0;
      margin-top: 6px;
      min-width: 140px;
      background: rgba(22, 30, 49, 0.95);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      box-shadow: 0 10px 25px rgba(0,0,0,0.5);
      z-index: 1000;
      overflow: hidden;
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
    }
    .dropdown-content a {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 10px 16px;
      color: var(--text-primary);
      text-decoration: none;
      font-size: 13px;
      font-weight: 500;
      transition: background 0.2s;
    }
    .dropdown-content a:hover {
      background: rgba(255,255,255,0.08);
    }
    
    /* Modal styles */
    .modal {
      display: none;
      position: fixed;
      z-index: 10000;
      left: 0;
      top: 0;
      width: 100%;
      height: 100%;
      overflow: auto;
      background-color: rgba(9, 13, 22, 0.7);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      align-items: center;
      justify-content: center;
    }
    .modal-content {
      background: rgba(22, 30, 49, 0.9);
      border: 1px solid var(--border-color);
      border-radius: 20px;
      width: 90%;
      max-width: 480px;
      padding: 32px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
      position: relative;
      box-sizing: border-box;
      animation: modalFadeIn 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }
    @keyframes modalFadeIn {
      from { transform: scale(0.95); opacity: 0; }
      to { transform: scale(1); opacity: 1; }
    }
    
    /* Inputs in settings */
    .form-group {
      margin-bottom: 20px;
      text-align: left;
    }
    .form-label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 8px;
      margin-left: 4px;
    }
    .input-field {
      width: 100%;
      height: 40px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0 12px;
      box-sizing: border-box;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 14px;
      outline: none;
      transition: all 0.2s ease;
    }
    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.6);
    }
  </style>
</head>
<body>
<header>
  <div class="brand">
    <h1>
      <svg xmlns="http://www.w3.org/2000/svg" style="width:24px; height:24px; color:#818cf8;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
      AimiliVPN 节点管理系统
    </h1>
    <div id="status" class="status"><span class="status-dot"></span>服务加载中...</div>
  </div>
  <div class="btn-group">
    <button id="refresh" class="btn-primary" style="background: var(--success-gradient);">
      <svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 1121.21 8H18.5" /></svg>
      更新节点
    </button>
    <button id="check" class="btn-primary">
      <svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 1121.21 8H18.5" /></svg>
      立即检测补齐
    </button>
    <div class="dropdown">
      <button id="admin_btn" class="btn-primary" style="background: rgba(255, 255, 255, 0.08); border: 1px solid var(--border-color); color: var(--text-primary);">
        <svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" /></svg>
        管理员
        <svg xmlns="http://www.w3.org/2000/svg" style="width:12px; height:12px; margin-left: 2px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="3"><path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7" /></svg>
      </button>
      <div id="admin_dropdown" class="dropdown-content">
        <a href="javascript:void(0)" onclick="openSettingsModal()">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:14px; height:14px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" /><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" /></svg>
          设置
        </a>
        <a href="javascript:void(0)" onclick="logoutAdmin()" style="color: var(--danger); border-top: 1px solid rgba(255,255,255,0.05);">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:14px; height:14px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" /></svg>
          退出
        </a>
      </div>
    </div>
  </div>
</header>
<main>
  <section class="active-node-section" id="active_node_card" style="margin-bottom: 24px;">
    <!-- Rendered dynamically by render() -->
  </section>

  <section class="toolbar">
    <strong id="pool_summary" aria-live="polite">正在统计纯净出口…</strong>
    <select id="pool_filter" aria-label="节点范围">
      <option value="">全部节点</option>
      <option value="verified">仅看纯净出口（去重）</option>
    </select>
    <select id="country_filter" aria-label="地区">
      <option value="">全部地区</option>
    </select>
    <input id="search" placeholder="输入国家、位置、IP、ASN、运营主体等过滤节点..." />
    <button id="btn_batch_test" class="btn-primary" style="height: 42px; padding: 0 20px; font-weight: 600; background: var(--primary-gradient);">
      <svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
      批量测试本页
    </button>
  </section>
  <div class="table-wrapper">
    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th style="width: 110px;">状态</th>
            <th style="width: 100px;">延迟</th>
            <th style="width: 130px;">来源</th>
            <th style="width: 220px;">IP 地址 : 端口</th>
            <th>物理位置</th>
            <th style="width: 100px;">ASN</th>
            <th>运营主体 / ISP</th>
            <th style="width: 150px;">网络质量 / IP 纯度</th>
            <th style="width: 110px;">IP 类型</th>
            <th style="width: 160px;">操作</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    
    <!-- 分页控制栏 -->
    <div class="pagination-container" style="padding: 16px; display: flex; justify-content: space-between; align-items: center; border-top: 1px solid var(--border-color); flex-wrap: wrap; gap: 12px;">
      <div style="font-size: 13px; color: var(--text-secondary);">
        显示第 <span id="page_start" style="color: var(--text-primary); font-weight:600;">0</span> - <span id="page_end" style="color: var(--text-primary); font-weight:600;">0</span> 条，共 <span id="filtered_count" style="color: var(--text-primary); font-weight:600;">0</span> 条备选节点
      </div>
      <div style="display: flex; gap: 8px; align-items: center;">
        <button id="btn_first_page" class="connect-btn" style="height: 32px; padding: 0 10px;">首页</button>
        <button id="btn_prev_page" class="connect-btn" style="height: 32px; padding: 0 10px;">上一页</button>
        <span style="font-size: 13px; color: var(--text-secondary); margin: 0 8px;">
          页码 <strong id="current_page_val" style="color: var(--primary);">1</strong> / <strong id="total_pages_val">1</strong>
        </span>
        <button id="btn_next_page" class="connect-btn" style="height: 32px; padding: 0 10px;">下一页</button>
        <button id="btn_last_page" class="connect-btn" style="height: 32px; padding: 0 10px;">尾页</button>
      </div>
    </div>
  </div>

  <!-- Settings Modal -->
  <div id="settings_modal" class="modal">
    <div class="modal-content">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px;">
        <h3 style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" /><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" /></svg>
          管理员设置
        </h3>
        <button type="button" onclick="closeSettingsModal()" style="background: transparent; border: none; padding: 4px; cursor: pointer; color: var(--text-secondary); width: 28px; height: 28px; display: flex; align-items: center; justify-content: center; border-radius: 50%;" onmouseover="this.style.background='rgba(255,255,255,0.05)'" onmouseout="this.style.background='transparent'">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      
      <div id="settings_error" style="color: var(--danger); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(244,63,94,0.1); border: 1px solid rgba(244,63,94,0.2); border-radius: 6px; display: none;"></div>
      <div id="settings_success" style="color: var(--success); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.2); border-radius: 6px; display: none;"></div>

      <form id="settings_form" onsubmit="saveSettings(event)">
        <div style="border-bottom: 1px solid rgba(255,255,255,0.05); padding-bottom: 16px; margin-bottom: 16px;">
          <div style="font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-secondary); font-weight: 600; margin-bottom: 12px;">修改网页访问配置</div>
          
          <div class="form-group" style="margin-bottom: 12px;">
            <label class="form-label" for="settings_port">网页端口</label>
            <input type="number" id="settings_port" class="input-field" required min="1" max="65535" placeholder="17002">
          </div>
          
          <div class="form-group" style="margin-bottom: 12px;">
            <label class="form-label" for="settings_new_username">新管理账号 (留空则不修改)</label>
            <input type="text" id="settings_new_username" class="input-field" placeholder="留空则不修改">
          </div>
          
          <div class="form-group">
            <label class="form-label" for="settings_new_password">新安全密码 (留空则不修改)</label>
            <input type="password" id="settings_new_password" class="input-field" placeholder="留空则不修改">
          </div>
        </div>
        
        <div style="margin-bottom: 24px;">
          <div style="font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-secondary); font-weight: 600; margin-bottom: 12px;">安全验证 (必须输入当前账号密码)</div>
          
          <div class="form-group" style="margin-bottom: 12px;">
            <label class="form-label" for="settings_curr_username">当前管理账号</label>
            <input type="text" id="settings_curr_username" class="input-field" required placeholder="请输入当前管理账号">
          </div>
          
          <div class="form-group">
            <label class="form-label" for="settings_curr_password">当前安全密码</label>
            <input type="password" id="settings_curr_password" class="input-field" required placeholder="请输入当前安全密码">
          </div>
        </div>
        
        <div style="display: flex; gap: 12px; justify-content: flex-end;">
          <button type="button" onclick="closeSettingsModal()" style="height: 40px; padding: 0 16px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;">取消</button>
          <button type="submit" id="settings_submit_btn" class="btn-primary" style="height: 40px; padding: 0 20px; font-weight: 600; border-radius: 8px;">保存修改</button>
        </div>
      </form>
    </div>
  </div>
</main>
<script>
let nodes=[], state={}, testingNodeIds = new Set();
let currentPage = 1;
const pageSize = 11;
let currentPageNodes = [];
let nodesRefreshInFlight = null;
let countryRefreshTimer = null;
let countryRefreshAttempts = 0;

const $=id=>document.getElementById(id);
const esc=s=>String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
const base=p=>(p||"").split(/[\\/]/).pop();
function time(ts){return ts?new Date(ts*1000).toLocaleString():"从未"}
function speed(v){return v?`${(v*8/1000/1000).toFixed(1)} Mbps`:"-"}

const translateQuality = q => {
  const dict = {"normal": "普通", "proxy": "代理", "datacenter": "数据中心", "mobile": "移动端"};
  return dict[q] || q || "-";
};

const displayQuality = n => {
  const score = Number(n && n.purity_score || 0);
  const purity = score > 0 ? `纯度 ${score}` : "纯度未知";
  return `${translateQuality(n && n.quality)} / ${purity}`;
};

const translateIpType = t => {
  const dict = {"residential": "住宅 IP", "hosting": "机房 IP", "mobile": "移动网", "proxy": "代理 IP"};
  return dict[t] || t || "-";
};

const translateSource = s => {
  const normalized = String(s || "").toLowerCase();
  if (normalized === "publicvpnlist") return "PublicVPNList";
  if (normalized === "vpngate_pool") return "VPNGatePool";
  if (normalized === "autoovpn") return "AutoOVPN";
  if (normalized === "monosans") return "Monosans";
  if (normalized === "proxyscrape") return "ProxyScrape";
  if (normalized === "proxifly") return "Proxifly";
  if (normalized === "vpngate") return "VPNGate";
  return s || "VPNGate";
};

const displaySource = n => {
  const source = translateSource(n && n.source);
  const upstream = String(n && n.upstream_source || "").trim();
  const baseLabel = source === "PublicVPNList" && upstream ? `${source} / ${upstream}` : source;
  if (n && n.transport === "proxy") {
    const scheme = String(n.proxy_scheme || n.proto || "proxy").toUpperCase();
    return `${baseLabel} (${scheme})`;
  }
  return baseLabel;
};

const nodeCountry = n => n.exit_country || n.country || n.country_short || "";
let sourceCountryOptions = [];

const translateStatus = s => {
  const dict = {"available": "可用", "unavailable": "不可用", "not_checked": "待检测"};
  return dict[s] || s || "待检测";
};

function getLatencyClass(ms) {
  if (!ms) return '';
  if (ms < 50) return 'latency-good';
  if (ms < 150) return 'latency-medium';
  return 'latency-poor';
}

function updateCountryFilter() {
  const select = $("country_filter");
  const selectedValue = select.value;
  const counts = state.valid_by_country || {};
  const countries = [...new Set([...sourceCountryOptions, ...nodes.map(nodeCountry)].filter(Boolean))];
  countries.sort((a, b) => (counts[b] || 0) - (counts[a] || 0) || a.localeCompare(b, "zh-CN"));
  select.innerHTML = '<option value="">全部地区</option>' + countries.map(c => {
    const count = counts[c] ? ` · ${Number(counts[c])} 个纯净出口` : "";
    return `<option value="${esc(c)}">${esc(c)}${count}</option>`;
  }).join("");
  select.value = countries.includes(selectedValue) ? selectedValue : "";
  $("pool_summary").textContent = `${state.valid_nodes || 0} 个独立纯净出口 · ${state.valid_countries || 0} 个地区`;
}

function getFilteredNodes() {
  const q = $("search").value.toLowerCase();
  const selectedCountry = $("country_filter").value;
  const pureOnly = $("pool_filter").value === "verified";
  const seen = new Set();
  return nodes.filter(n => {
    if (selectedCountry && nodeCountry(n) !== selectedCountry) return false;
    if (pureOnly && (!n.ready || seen.has(n.exit_ip))) return false;
    const searchStr = [
      n.country, n.country_short, n.exit_country, n.exit_ip, n.ip, n.remote_host, n.proto,
      displaySource(n), displayQuality(n), translateIpType(n.ip_type), n.purity_status, n.location, n.owner, n.as_name
    ].join(" ").toLowerCase();
    if (!searchStr.includes(q)) return false;
    seen.add(n.exit_ip);
    return true;
  });
}

function countNodesForCountry(country) {
  return nodes.filter(n => nodeCountry(n) === country).length;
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
    if ($("country_filter").value !== country || countNodesForCountry(country) > 0 || countryRefreshAttempts >= 24) {
      stopCountryRefreshPolling();
    }
  }, 5000);
}

function stableSortNodes() {
  nodes.sort((a, b) => {
    const statusRank = n => n.active ? 0 : n.ready ? 1 : n.probe_status === "unavailable" ? 3 : 2;
    if (statusRank(a) !== statusRank(b)) return statusRank(a) - statusRank(b);
    const typeRank = n => ["residential", "mobile"].includes((n.ip_type || "").toLowerCase()) ? 0 : 1;
    const sessionRank = n => Number.isFinite(Number(n.sessions)) ? Number(n.sessions) : 999999;
    const latencyRank = n => Number(n.latency_ms || n.ping || 999999);
    if (typeRank(a) !== typeRank(b)) {
      return typeRank(a) - typeRank(b);
    }
    if (sessionRank(a) !== sessionRank(b)) {
      return sessionRank(a) - sessionRank(b);
    }
    if (latencyRank(a) !== latencyRank(b)) {
      return latencyRank(a) - latencyRank(b);
    }
    if ((b.speed || 0) !== (a.speed || 0)) {
      return (b.speed || 0) - (a.speed || 0);
    }
    return a.id.localeCompare(b.id);
  });
}

function render(){
  const activeNodeId = state.active_openvpn_node_id;
  const activeNode = nodes.find(n => n.active || n.id === activeNodeId);
  
  // Render separated Active Node Card
  const activeCardContainer = $("active_node_card");
  if (state.is_connecting) {
    activeCardContainer.innerHTML = `
      <div class="active-card" style="background: var(--bg-surface); border-color: var(--warning); box-shadow: 0 0 15px rgba(245, 158, 11, 0.15);">
        <div class="active-card-info">
          <div class="stat-icon-wrapper" style="background: rgba(245, 158, 11, 0.15); border-color: rgba(245, 158, 11, 0.3); width: 48px; height: 48px; border-radius: 12px;">
            <svg xmlns="http://www.w3.org/2000/svg" class="stat-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5" style="color: #f59e0b; width: 24px; height: 24px; animation: spin 2s linear infinite;"><path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 1121.21 8H18" /></svg>
          </div>
          <div class="active-card-details">
            <div class="active-card-title" style="color: var(--text-primary);">
              <span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #f59e0b; border-color: rgba(245, 158, 11, 0.3);"><span class="badge-pulse" style="background: #f59e0b;"></span>正在连接</span>
              <strong>${esc(state.active_node_latency || '正在连接...')}</strong>
            </div>
            <div class="active-card-meta" style="margin-top: 4px;">
              ${esc(state.last_check_message || '正在与 VPN 节点建立加密隧道，请稍候...')}
            </div>
          </div>
        </div>
      </div>
    `;
  } else if (activeNode) {
    const latencyClass = getLatencyClass(activeNode.latency_ms);
    const latencyText = activeNode.latency_ms ? `<span class="latency-val ${latencyClass}">${activeNode.latency_ms} ms</span>` : "-";
    const displayLocation = activeNode.location || nodeCountry(activeNode) || "-";
    activeCardContainer.innerHTML = `
      <div class="active-card">
        <div class="active-card-info">
          <div class="stat-icon-wrapper" style="background: rgba(16, 185, 129, 0.15); border-color: rgba(16, 185, 129, 0.3); width: 48px; height: 48px; border-radius: 12px;">
            <svg xmlns="http://www.w3.org/2000/svg" class="stat-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5" style="color: #34d399; width: 24px; height: 24px;"><path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" /></svg>
          </div>
          <div class="active-card-details">
            <div class="active-card-title">
              <span class="badge available"><span class="badge-pulse"></span>已连接</span>
              <strong>${esc(nodeCountry(activeNode))} 节点</strong>
            </div>
            <div class="active-card-value mono" style="font-size: 20px; margin-top: 2px;">
              ${esc(activeNode.ip || activeNode.remote_host)}:${activeNode.remote_port || ""}
            </div>
            <div class="active-card-meta" style="margin-top: 4px;">
              <span>物理位置: <strong>${esc(displayLocation)}</strong></span>
              <span style="margin-left: 12px;">延时: <strong>${latencyText}</strong></span>
              <span style="margin-left: 12px;">运营主体: <strong>${esc(activeNode.owner || activeNode.as_name || "-")}</strong></span>
              <span style="margin-left: 12px;">IP 类型: <strong>${esc(translateIpType(activeNode.ip_type))}</strong></span>
              <span style="margin-left: 12px;">来源: <strong>${esc(displaySource(activeNode))}</strong></span>
            </div>
          </div>
        </div>
        <button class="btn-danger" style="height: 38px; padding: 0 16px; border-radius: 8px;" onclick="disconnectNode()">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
          断开连接
        </button>
      </div>
    `;
  } else {
    activeCardContainer.innerHTML = `
      <div class="active-card" style="background: var(--bg-surface); border-color: var(--border-color); box-shadow: none;">
        <div class="active-card-info">
          <div class="stat-icon-wrapper" style="background: rgba(244, 63, 94, 0.1); border-color: rgba(244, 63, 94, 0.2); width: 48px; height: 48px; border-radius: 12px;">
            <svg xmlns="http://www.w3.org/2000/svg" class="stat-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5" style="color: var(--danger); width: 24px; height: 24px;"><path stroke-linecap="round" stroke-linejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" /></svg>
          </div>
          <div class="active-card-details">
            <div class="active-card-title" style="color: var(--text-secondary);">
              <span class="badge unavailable" style="padding: 2px 8px;">未连接</span> 当前未连接 VPN 节点
            </div>
            <div class="active-card-meta" style="margin-top: 4px;">
              在下方列表中选择一个可用备用节点并点击 “切换” 按钮开始连接。
            </div>
          </div>
        </div>
      </div>
    `;
  }

  const shown = getFilteredNodes();
  
  const statusMessage = state.last_check_message || "";
  const activeNodeInfo = activeNode ? `<span class="badge available" style="margin-left:8px; padding:2px 8px;">${esc(nodeCountry(activeNode))} (${esc(activeNode.id)})</span>` : `<span class="badge unavailable" style="margin-left:8px; padding:2px 8px;">无</span>`;
  const proxyInfo = state.proxy_ok ? ` | 出口：${esc(state.proxy_ip || "-")} ${state.proxy_latency_ms ? `(${state.proxy_latency_ms} ms)` : ""}` : "";
  $("status").innerHTML=`<span class="status-dot"></span>本地代理：http://127.0.0.1:8317 | 活动节点：${activeNodeInfo}${proxyInfo} | 状态：${esc(statusMessage)}`;

  // Pagination calculation
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  if (currentPage > totalPages) currentPage = totalPages;
  if (currentPage < 1) currentPage = 1;
  
  const startIndex = (currentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, shown.length);
  currentPageNodes = shown.slice(startIndex, endIndex);

  // Render table rows
  if (currentPageNodes.length === 0) {
    $("rows").innerHTML = `<tr><td colspan="9" style="text-align: center; color: var(--text-secondary); padding: 40px 0;">未找到符合过滤条件的备选节点。</td></tr>`;
  } else {
    $("rows").innerHTML=currentPageNodes.map(n=>{
      const isCurrentlyActive = activeNode && n.id === activeNode.id;
      const rowClass = isCurrentlyActive ? 'class="active-row"' : '';
      
      const badgeClass = isCurrentlyActive ? 'available' : (n.probe_status || 'not_checked');
      const badgeText = isCurrentlyActive ? '<span class="badge-pulse"></span>已连接' : translateStatus(n.probe_status);
      const latencyClass = getLatencyClass(n.latency_ms);
      const latencyText = n.latency_ms ? `<span class="latency-val ${latencyClass}">${n.latency_ms} ms</span>` : "-";
      const displayLocation = n.location || nodeCountry(n) || "-";
      
      const isTesting = testingNodeIds.has(n.id);
      const testSpinner = `<svg style="animation: spin 1s linear infinite; width: 12px; height: 12px; display: inline-block; margin-right: 4px; vertical-align: middle;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><circle cx="12" cy="12" r="10" stroke="currentColor" stroke-opacity="0.2" fill="none"></circle><path d="M4 12a8 8 0 018-8" stroke="currentColor" fill="none"></path></svg>`;
      const testBtnText = isTesting ? `${testSpinner}检测中` : '检测';
      const testBtn = `<button class="test-btn" data-node-id="${esc(n.id)}" ${isTesting ? 'disabled' : ''} onclick="testNode(this, '${esc(n.id)}', event)">${testBtnText}</button>`;
      
      // Connect button is disabled if probe status is "unavailable" and not already active, or if we are already connecting
      const isUnavailable = n.probe_status === "unavailable";
      const connectBtn = isCurrentlyActive 
        ? `<button class="connect-btn" disabled style="background: var(--success-gradient); color: white; cursor: default; opacity: 1;">已连接</button>`
        : `<button class="connect-btn" ${(isUnavailable || state.is_connecting) ? 'disabled style="opacity:0.3; cursor:not-allowed;"' : ''} onclick="connectNode('${esc(n.id)}')">切换</button>`;
      
      return `<tr ${rowClass}>
        <td><span class="badge ${badgeClass}">${badgeText}</span></td>
        <td>${latencyText}</td>
        <td><span class="badge not_checked">${esc(displaySource(n))}</span></td>
        <td class="mono">${esc(n.ip||n.remote_host)}:${n.remote_port||""}${n.ready ? `<br><small>出口 ${esc(n.exit_ip)}</small>` : ""}</td>
        <td>${esc(displayLocation)}</td>
        <td class="mono" style="font-size:12px; color:var(--text-secondary);">${esc(n.asn||"-")}</td>
        <td>${esc(n.owner||n.as_name||"-")}</td>
        <td>${esc(displayQuality(n))}</td>
        <td>${esc(translateIpType(n.ip_type))}</td>
        <td>
          <div class="table-actions">
            ${testBtn}
            ${connectBtn}
          </div>
        </td>
      </tr>`;
    }).join("");
  }

  // Render pagination controls
  $("page_start").textContent = shown.length > 0 ? startIndex + 1 : 0;
  $("page_end").textContent = endIndex;
  $("filtered_count").textContent = shown.length;
  $("current_page_val").textContent = currentPage;
  $("total_pages_val").textContent = totalPages;
  
  $("btn_first_page").disabled = currentPage === 1;
  $("btn_prev_page").disabled = currentPage === 1;
  $("btn_next_page").disabled = currentPage === totalPages;
  $("btn_last_page").disabled = currentPage === totalPages;
}

// Hook up page buttons events
$("btn_first_page").onclick = () => { currentPage = 1; render(); };
$("btn_prev_page").onclick = () => { if (currentPage > 1) { currentPage--; render(); } };
$("btn_next_page").onclick = () => {
  const shown = getFilteredNodes();
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  if (currentPage < totalPages) { currentPage++; render(); }
};
$("btn_last_page").onclick = () => {
  const shown = getFilteredNodes();
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  currentPage = totalPages;
  render();
};

async function testNode(btn, id, event){
  if (event) event.stopPropagation();
  testingNodeIds.add(id);
  render();
  
  try {
    const response = await fetch("./api/test_node", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    });
    const result = await response.json();
    if (result.ok && result.node) {
      await load();
    }
  } catch (e) {
  } finally {
    testingNodeIds.delete(id);
    render();
  }
}

let pollInterval = null;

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
        } catch(pe){}
        location.reload();
      }
    } catch(pe) {
      clearInterval(pollInterval);
      pollInterval = null;
      location.reload();
    }
  }, 1000);
}

async function connectNode(id){
  state.is_connecting = true;
  state.active_openvpn_node_id = id;
  state.active_node_latency = "正在连接";
  state.last_check_message = "正在发送连接请求...";
  render();
  
  startConnectionPolling();
  
  try {
    const r = await fetch("./api/connect",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({id})
    });
    const result = await r.json();
    if (!result.ok) {
      alert("连接失败: " + (result.error || "未知错误"));
      if (pollInterval) {
        clearInterval(pollInterval);
        pollInterval = null;
      }
      state.is_connecting = false;
      render();
      return;
    }
  } catch(e) {
    alert("连接请求错误");
    if (pollInterval) {
      clearInterval(pollInterval);
      pollInterval = null;
    }
    state.is_connecting = false;
    render();
  }
}

async function disconnectNode(){
  if (!confirm("确定要断开当前的 VPN 连接吗？")) return;
  try {
    const response = await fetch("./api/disconnect", { method: "POST" });
    const result = await response.json();
    if (result.ok) {
      try {
        await fetch("./api/test_proxy", { method: "POST" });
      } catch(pe){}
      location.reload();
    } else {
      alert("断开连接失败: " + (result.error || "未知错误"));
    }
  } catch (e) {
    alert("请求断开连接失败");
  }
}

// Batch test button implementation
$("btn_batch_test").onclick = async () => {
  const pageNodes = currentPageNodes || [];
  if (pageNodes.length === 0) {
    alert("当前页面没有可供测试的备选节点");
    return;
  }
  
  const btn = $("btn_batch_test");
  btn.disabled = true;
  btn.innerHTML = `<svg style="animation: spin 1s linear infinite; width: 14px; height: 14px; display: inline-block; margin-right: 6px; vertical-align: middle;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><circle cx="12" cy="12" r="10" stroke="currentColor" stroke-opacity="0.2" fill="none"></circle><path d="M4 12a8 8 0 018-8" stroke="currentColor" fill="none"></path></svg>测试中...`;
  
  pageNodes.forEach(n => testingNodeIds.add(n.id));
  render();
  
  try {
    const response = await fetch("./api/test_nodes", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ids: pageNodes.map(n => n.id)})
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.error || "检测失败");
    await load();
  } catch (err) {
    alert(err.message);
  } finally {
    pageNodes.forEach(n => testingNodeIds.delete(n.id));
    render();
    btn.disabled = false;
    btn.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg> 批量测试本页`;
  }
};

async function load(){
  if (nodesRefreshInFlight) return nodesRefreshInFlight;
  nodesRefreshInFlight = (async () => {
    await loadCountryOptions();
    const r=await fetch("./api/nodes");
    const d=await r.json();
    nodes=d.nodes||[];
    state=d.state||{};

    stableSortNodes();
    updateCountryFilter();
    render();

    if (state.is_connecting) {
      startConnectionPolling();
    }
  })();
  return nodesRefreshInFlight.finally(() => { nodesRefreshInFlight = null; });
}

async function loadCountryOptions(){
  if (sourceCountryOptions.length) return;
  try {
    const r = await fetch("./api/countries");
    const d = await r.json();
    sourceCountryOptions = d.countries || [];
  } catch(e) {}
}

$("search").oninput=()=>{ currentPage = 1; render(); };
$("pool_filter").onchange=()=>{ currentPage = 1; render(); };
$("country_filter").onchange=async()=>{
  currentPage = 1;
  const country = $("country_filter").value;
  stopCountryRefreshPolling();
  render();
  if (!country || (state.valid_by_country || {})[country]) return;
  state.last_check_message = `Fetching nodes for ${country}...`;
  render();
  try {
    await fetch("./api/refresh_country_nodes", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({country})
    });
    await load();
    if (countNodesForCountry(country) === 0) {
      startCountryRefreshPolling(country);
    }
  } catch(e) {}
};

$("refresh").onclick=async()=>{ 
  $("refresh").disabled=true; 
  $("refresh").textContent="正在后台更新..."; 
  try{await fetch("./api/refresh_nodes",{method:"POST"}); await load();} 
  catch(e){}
  setTimeout(()=>{
    $("refresh").disabled=false; 
    $("refresh").textContent="更新节点";
  }, 3000);
};
$("check").onclick=async()=>{ 
  $("check").disabled=true; 
  $("check").textContent="检测中..."; 
  try{await fetch("./api/check",{method:"POST"}); await load();} 
  finally{$("check").disabled=false; $("check").textContent="立即检测补齐";}
};
// Admin dropdown toggle
const adminBtn = $("admin_btn");
const adminDropdown = $("admin_dropdown");
if (adminBtn && adminDropdown) {
  adminBtn.onclick = (e) => {
    e.stopPropagation();
    const isShow = adminDropdown.style.display === "block";
    adminDropdown.style.display = isShow ? "none" : "block";
  };
  document.addEventListener("click", () => {
    adminDropdown.style.display = "none";
  });
}

function openSettingsModal() {
  $("settings_error").style.display = "none";
  $("settings_success").style.display = "none";
  $("settings_form").reset();
  
  if (state) {
    $("settings_port").value = state.port || 17002;
  }
  
  $("settings_modal").style.display = "flex";
  $("admin_dropdown").style.display = "none";
}

function closeSettingsModal() {
  $("settings_modal").style.display = "none";
}

async function saveSettings(e) {
  e.preventDefault();
  const errorDivEl = $("settings_error");
  const successDiv = $("settings_success");
  const submitBtn = $("settings_submit_btn");
  
  errorDivEl.style.display = "none";
  successDiv.style.display = "none";
  
  const port = parseInt($("settings_port").value);
  const newUsername = $("settings_new_username").value.trim();
  const newPassword = $("settings_new_password").value.trim();
  const currUsername = $("settings_curr_username").value.trim();
  const currPassword = $("settings_curr_password").value.trim();
  
  if (isNaN(port) || port < 1 || port > 65535) {
    errorDivEl.textContent = "端口范围必须在 1 至 65535 之间";
    errorDivEl.style.display = "block";
    return;
  }
  
  submitBtn.disabled = true;
  submitBtn.textContent = "正在保存...";
  
  try {
    const res = await fetch("./api/update_settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        port: port,
        new_username: newUsername,
        new_password: newPassword,
        curr_username: currUsername,
        curr_password: currPassword
      })
    });
    
    const data = await res.json();
    if (res.ok && data.ok) {
      successDiv.textContent = "保存成功！页面将在 4 秒内自动跳转至新地址...";
      successDiv.style.display = "block";
      
      const inputs = $("settings_form").querySelectorAll("input, button");
      inputs.forEach(el => el.disabled = true);
      
      setTimeout(() => {
        const protocol = window.location.protocol;
        const host = window.location.hostname;
        window.location.href = `${protocol}//${host}:${port}/`;
      }, 4000);
    } else {
      errorDivEl.textContent = data.error || "保存失败，请检查输入";
      errorDivEl.style.display = "block";
      submitBtn.disabled = false;
      submitBtn.textContent = "保存修改";
    }
  } catch (err) {
    errorDivEl.textContent = "连接服务器失败，请稍后重试";
    errorDivEl.style.display = "block";
    submitBtn.disabled = false;
    submitBtn.textContent = "保存修改";
  }
}

async function logoutAdmin() {
  try {
    const res = await fetch("./api/logout", { method: "POST" });
    if (res.ok) {
      window.location.reload();
    }
  } catch (err) {
    console.error("退出登录失败", err);
    window.location.reload();
  }
}

// 页面加载时自动初始化数据
load();

// 每 60 秒在前台空闲时自动更新节点与状态，避免频繁请求 /api/nodes
setInterval(async () => {
  if (typeof state !== "undefined" && !state.is_connecting && (!testingNodeIds || !testingNodeIds.size) && document.visibilityState === "visible" && !nodesRefreshInFlight) {
    try {
      await load();
    } catch(e) {}
  }
}, 60000);
</script>
</body></html>"""

def check_proxy_health() -> dict[str, Any]:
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
        allow_proxy = bool(ALLOW_OPENVPN_PROXY_FLAG and active_node_transport != "proxy")
        info = enrich_exit_ip(ip, allow_proxy_flag=allow_proxy)
    except Exception as exc:
        return {"ok": False, "error": f"Proxy egress test failed: {exc}"}
    info["latency_ms"] = latency
    effective = {**info, "transport": active_node_transport or "openvpn"}
    info["ok"] = node_quality_allowed(effective)
    if not info["ok"]:
        reasons = ", ".join(info.get("purity_reasons") or []) or "quality_policy"
        info["error"] = f"Exit IP quality rejected: {reasons}. Minimum purity score: {MIN_PURITY_SCORE}"
    return info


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
                identity = (checked_id, res["ip"], res.get("exit_country"), res.get("purity_score"))
                if checked_id and (identity != last_record or time.time() - last_record_at >= min(300, PROBE_RECHECK_INTERVAL_SECONDS / 2)):
                    record_connection_result(checked_id, "已验证代理出口", res)
                    last_record, last_record_at = identity, time.time()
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
                        nodes = read_json(NODES_FILE, [])
                        active_node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                        if active_node:
                            mark_blacklisted(active_node, f"代理连通性检测失败: {error_msg}")
                            active_node.update(finalize_probe_result(active_node, False, error_msg, 0))
                            write_json(NODES_FILE, nodes)
                    
                    auto_switch_node()
        except Exception as e:
            print(f"[错误] 代理后台检测发生异常: {e}", flush=True)
            log_to_json("ERROR", "Proxy", f"检测守护线程发生异常: {e}")
        time.sleep(30)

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
                stripped_nodes = []
                for n in nodes:
                    stripped = n.copy() if isinstance(n, dict) else {"id": str(n)}
                    stripped.pop("config_text", None)
                    stripped["ready"] = node_ready(stripped)
                    if stripped.get("probe_status") == "available" and not stripped["ready"]:
                        stripped["probe_status"] = "not_checked"
                    stripped["active"] = bool(active_openvpn_node_id and stripped.get("id") == active_openvpn_node_id)
                    if stripped["active"] and last_active_latency > 0:
                        stripped["latency_ms"] = last_active_latency
                    stripped_nodes.append(stripped)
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
                self.send_json({"ok": True, "message": maintain_valid_nodes(force=True)})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_nodes":
            try:
                threading.Thread(target=maintain_valid_nodes, args=(False,), daemon=True).start()
                self.send_json({"ok": True, "message": "已在后台启动节点更新流程"})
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
                set_state(last_check_at=time.time(), last_check_message=f"Fetching nodes for {country_filter}...")
                threading.Thread(target=maintain_valid_nodes, args=(False, country_filter), daemon=True).start()
                self.send_json({"ok": True, "message": f"Started country refresh for {country_filter}"})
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
        elif effective_path == "/api/test_proxy":
            try:
                length = parse_int(self.headers.get("Content-Length"))
                if length > 0:
                    self.rfile.read(length)
                result = check_proxy_health()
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
                self.send_json(result)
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
    threading.Thread(target=background_proxy_checker, daemon=True).start()
    threading.Thread(target=active_node_pinger, daemon=True).start()
    
    ui_cfg = load_ui_config()
    ui_host = ui_cfg.get("host", UI_HOST)
    ui_port = int(ui_cfg.get("port", UI_PORT))
    
    print(f"UI: http://{ui_host}:{ui_port}/", flush=True)
    print(f"Proxy: http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", flush=True)
    ThreadingHTTPServer((ui_host, ui_port), Handler).serve_forever()

if __name__ == "__main__":
    main()
