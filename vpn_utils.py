#!/usr/bin/env python3
from __future__ import annotations
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
import threading
import concurrent.futures
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = (
    Path(os.environ["VPNGATE_DATA_DIR"]).resolve()
    if os.environ.get("VPNGATE_DATA_DIR")
    else ROOT_DIR / "vpngate_data"
)
IP_CACHE_FILE = DATA_DIR / "ip_cache.json"
IPPURE_DEFAULT_URL = "https://my.ippure.com/v1/info"
IPPURE_TTL_SECONDS = 7 * 24 * 3600
IP_INFO_TTL_SECONDS = 7 * 24 * 3600
IPPURE_FIELDS = ("ippure_fraud_score", "ippure_is_residential", "ippure_is_broadcast", "ippure_checked_at")
_IP_INFO_FIELDS = ("owner", "asn", "as_name", "location", "exit_country", "ip_type", "quality",
                   "is_proxy", "is_hosting", "is_mobile", "ip_info_source")
IP_INFO_FALLBACK_URL = os.environ.get("IP_INFO_FALLBACK_URL", "https://ipwho.is/{ip}")
IP_INFO_FALLBACK_WORKERS = max(1, int(os.environ.get("IP_INFO_FALLBACK_WORKERS", "4")))

ip_cache_lock = threading.RLock()

# Use the ISO code when available. Directory names and localized IP data can
# disagree even on the spelling of the same country.
COUNTRY_CODES = {
    "AD": "安道尔", "AE": "阿联酋", "AF": "阿富汗", "AG": "安提瓜和巴布达", "AL": "阿尔巴尼亚",
    "AM": "亚美尼亚", "AO": "安哥拉", "AR": "阿根廷", "AT": "奥地利", "AU": "澳大利亚",
    "AZ": "阿塞拜疆", "BA": "波黑", "BB": "巴巴多斯", "BD": "孟加拉国", "BE": "比利时",
    "BF": "布基纳法索", "BG": "保加利亚", "BH": "巴林", "BJ": "贝宁", "BM": "百慕大",
    "BN": "文莱", "BO": "玻利维亚", "BR": "巴西", "BS": "巴哈马", "BT": "不丹",
    "BW": "博茨瓦纳", "BY": "白俄罗斯", "BZ": "伯利兹", "CA": "加拿大", "CD": "刚果(金)",
    "CG": "刚果(布)", "CH": "瑞士", "CI": "科特迪瓦", "CL": "智利", "CM": "喀麦隆",
    "CN": "中国", "CO": "哥伦比亚", "CR": "哥斯达黎加", "CU": "古巴", "CV": "佛得角",
    "CY": "塞浦路斯", "CZ": "捷克", "DE": "德国", "DJ": "吉布提", "DK": "丹麦",
    "DM": "多米尼克", "DO": "多米尼加", "DZ": "阿尔及利亚", "EC": "厄瓜多尔", "EE": "爱沙尼亚",
    "EG": "埃及", "ES": "西班牙", "ET": "埃塞俄比亚", "FI": "芬兰", "FJ": "斐济",
    "FO": "法罗群岛", "FR": "法国", "GA": "加蓬", "GB": "英国", "GD": "格林纳达",
    "GE": "格鲁吉亚", "GG": "根西岛", "GH": "加纳", "GI": "直布罗陀", "GL": "格陵兰",
    "GM": "冈比亚", "GN": "几内亚", "GR": "希腊", "GT": "危地马拉", "GU": "关岛",
    "GY": "圭亚那", "HK": "香港", "HN": "洪都拉斯", "HR": "克罗地亚", "HT": "海地",
    "HU": "匈牙利", "ID": "印度尼西亚", "IE": "爱尔兰", "IL": "以色列", "IM": "马恩岛",
    "IN": "印度", "IQ": "伊拉克", "IR": "伊朗", "IS": "冰岛", "IT": "意大利",
    "JE": "泽西岛", "JM": "牙买加", "JO": "约旦", "JP": "日本", "KE": "肯尼亚",
    "KG": "吉尔吉斯斯坦", "KH": "柬埔寨", "KN": "圣基茨和尼维斯", "KR": "韩国", "KW": "科威特",
    "KY": "开曼群岛", "KZ": "哈萨克斯坦", "LA": "老挝", "LB": "黎巴嫩", "LC": "圣卢西亚",
    "LI": "列支敦士登", "LK": "斯里兰卡", "LR": "利比里亚", "LS": "莱索托", "LT": "立陶宛",
    "LU": "卢森堡", "LV": "拉脱维亚", "LY": "利比亚", "MA": "摩洛哥", "MC": "摩纳哥",
    "MD": "摩尔多瓦", "ME": "黑山", "MG": "马达加斯加", "MK": "北马其顿", "ML": "马里",
    "MM": "缅甸", "MN": "蒙古", "MO": "澳门", "MR": "毛里塔尼亚", "MT": "马耳他",
    "MU": "毛里求斯", "MV": "马尔代夫", "MW": "马拉维", "MX": "墨西哥", "MY": "马来西亚",
    "MZ": "莫桑比克", "NA": "纳米比亚", "NC": "新喀里多尼亚", "NE": "尼日尔", "NG": "尼日利亚",
    "NI": "尼加拉瓜", "NL": "荷兰", "NO": "挪威", "NP": "尼泊尔", "NZ": "新西兰",
    "OM": "阿曼", "PA": "巴拿马", "PE": "秘鲁", "PF": "法属波利尼西亚", "PG": "巴布亚新几内亚",
    "PH": "菲律宾", "PK": "巴基斯坦", "PL": "波兰", "PR": "波多黎各", "PS": "巴勒斯坦",
    "PT": "葡萄牙", "PY": "巴拉圭", "QA": "卡塔尔", "RE": "留尼汪", "RO": "罗马尼亚",
    "RS": "塞尔维亚", "RU": "俄罗斯", "RW": "卢旺达", "SA": "沙特阿拉伯", "SC": "塞舌尔",
    "SD": "苏丹", "SE": "瑞典", "SG": "新加坡", "SI": "斯洛文尼亚", "SK": "斯洛伐克",
    "SL": "塞拉利昂", "SM": "圣马力诺", "SN": "塞内加尔", "SO": "索马里", "SR": "苏里南",
    "SV": "萨尔瓦多", "SY": "叙利亚", "SZ": "斯威士兰", "TG": "多哥", "TH": "泰国",
    "TJ": "塔吉克斯坦", "TL": "东帝汶", "TM": "土库曼斯坦", "TN": "突尼斯", "TR": "土耳其",
    "TT": "特立尼达和多巴哥", "TW": "台湾", "TZ": "坦桑尼亚", "UA": "乌克兰", "UG": "乌干达",
    "US": "美国", "UY": "乌拉圭", "UZ": "乌兹别克斯坦", "VC": "圣文森特和格林纳丁斯",
    "VE": "委内瑞拉", "VG": "英属维尔京群岛", "VI": "美属维尔京群岛", "VN": "越南",
    "WS": "萨摩亚", "XK": "科索沃", "YE": "也门", "ZA": "南非", "ZM": "赞比亚",
    "ZW": "津巴布韦", "AW": "阿鲁巴", "BI": "布隆迪", "CF": "中非", "CW": "库拉索",
    "ER": "厄立特里亚", "GF": "法属圭亚那", "GP": "瓜德罗普", "GQ": "赤道几内亚",
    "GW": "几内亚比绍", "KM": "科摩罗", "KP": "朝鲜", "MQ": "马提尼克",
    "SB": "所罗门群岛", "ST": "圣多美和普林西比", "SX": "荷属圣马丁",
    "TC": "特克斯和凯科斯群岛", "TD": "乍得", "TO": "汤加", "VU": "瓦努阿图",
}

COUNTRY_TRANSLATIONS = {
    "Japan": "日本",
    "Korea Republic of": "韩国",
    "Korea, Republic of": "韩国",
    "Korea": "韩国",
    "Republic of Korea": "韩国",
    "South Korea": "韩国",
    "Thailand": "泰国",
    "United States": "美国",
    "United States of America": "美国",
    "United Kingdom": "英国",
    "Russian Federation": "俄罗斯",
    "Russia": "俄罗斯",
    "Russian": "俄罗斯",
    "Viet Nam": "越南",
    "Vietnam": "越南",
    "China": "中国",
    "Taiwan": "台湾",
    "Taiwan Province of China": "台湾",
    "Hong Kong": "香港",
    "Hong Kong SAR China": "香港",
    "Singapore": "新加坡",
    "Malaysia": "马来西亚",
    "Indonesia": "印度尼西亚",
    "India": "印度",
    "Philippines": "菲律宾",
    "Australia": "澳大利亚",
    "New Zealand": "新西兰",
    "Canada": "加拿大",
    "Ukraine": "乌克兰",
    "France": "法国",
    "Germany": "德国",
    "Netherlands": "荷兰",
    "Sweden": "瑞典",
    "Norway": "挪威",
    "Spain": "西班牙",
    "Turkey": "土耳其",
    "Turkiye": "土耳其",
    "South Africa": "南非",
    "Brazil": "巴西",
    "Argentina": "阿根廷",
    "Chile": "智利",
    "Mexico": "墨西哥",
    "Egypt": "埃及",
    "Romania": "罗马尼亚",
    "Poland": "波兰",
    "Kazakhstan": "哈萨克斯坦",
    "Georgia": "格鲁吉亚",
    "Mongolia": "蒙古",
    "Saudi Arabia": "沙特阿拉伯",
    "Iran": "伊朗",
    "Iran (Islamic Republic of)": "伊朗",
    "Iran, Islamic Republic of": "伊朗",
    "Iraq": "伊拉克",
    "Colombia": "哥伦比亚",
    "Cambodia": "柬埔寨",
    "Ireland": "爱尔兰",
    "Italy": "意大利",
    "Switzerland": "瑞士",
    "Belgium": "比利时",
    "Austria": "奥地利",
    "Denmark": "丹麦",
    "Finland": "芬兰",
    "Portugal": "葡萄牙",
    "Greece": "希腊",
    "Czech Republic": "捷克",
    "Czechia": "捷克",
    "Hungary": "匈牙利",
    "Israel": "以色列",
    "United Arab Emirates": "阿联酋",
    "UAE": "阿联酋",
    "Macao": "澳门",
    "Macau": "澳门",
    "Iceland": "冰岛",
    "Luxembourg": "卢森堡",
    "Cyprus": "塞浦路斯",
    "Ecuador": "厄瓜多尔",
    "Jordan": "约旦",
    "Kyrgyzstan": "吉尔吉斯斯坦",
    "Laos": "老挝",
    "Lao People's Democratic Republic": "老挝",
    "Morocco": "摩洛哥",
    "Panama": "巴拿马",
    "Paraguay": "巴拉圭",
    "Tunisia": "突尼斯",
    "Turkmenistan": "土库曼斯坦",
    "Uruguay": "乌拉圭",
    "Uzbekistan": "乌兹别克斯坦",
    "Venezuela": "委内瑞拉",
    "Venezuela (Bolivarian Republic of)": "委内瑞拉",
    "Venezuela, Bolivarian Republic of": "委内瑞拉",
    "Bolivia": "玻利维亚",
    "Bolivia (Plurinational State of)": "玻利维亚",
    "Pakistan": "巴基斯坦",
    "Sri Lanka": "斯里兰卡",
    "Nepal": "尼泊尔",
    "Kuwait": "科威特",
    "Qatar": "卡塔尔",
    "Oman": "阿曼",
    "Bahrain": "巴林",
    "Lebanon": "黎巴嫩",
    "Algeria": "阿尔及利亚",
    "Kenya": "肯尼亚",
    "Nigeria": "尼日利亚",
    "Azerbaijan": "阿塞拜疆",
    "Armenia": "亚美尼亚",
    "Albania": "阿尔巴尼亚",
    "Bosnia and Herzegovina": "波黑",
    "North Macedonia": "北马其顿",
    "Macedonia": "北马其顿",
    "Montenegro": "黑山",
    "Malta": "马耳他",
    "Moldova": "摩尔多瓦",
    "Moldova, Republic of": "摩尔多瓦",
    "Republic of Moldova": "摩尔多瓦",
    "Brunei": "文莱",
    "Brunei Darussalam": "文莱",
    "Guatemala": "危地马拉",
    "Honduras": "洪都拉斯",
    "El Salvador": "萨尔瓦多",
    "Nicaragua": "尼加拉瓜",
    "Dominican Republic": "多米尼加",
    "Jamaica": "牙买加",
    "Puerto Rico": "波多黎各",
    "Syria": "叙利亚",
    "Syrian Arab Republic": "叙利亚",
    "Tanzania": "坦桑尼亚",
    "Tanzania, United Republic of": "坦桑尼亚",
    "Palestine": "巴勒斯坦",
    "Palestine, State of": "巴勒斯坦",
    "Tajikistan": "塔吉克斯坦",
    "Yemen": "也门",
    "Ghana": "加纳",
    "Ethiopia": "埃塞俄比亚",
    "Mauritius": "毛里求斯",
    "Senegal": "塞内加尔",
    "Uganda": "乌干达",
    "Zimbabwe": "津巴布韦",
    "Cuba": "古巴",
    "Trinidad and Tobago": "特立尼达和多巴哥",
    "Bahamas": "巴哈马",
    "Barbados": "巴巴多斯",
    "Belize": "伯利兹",
    "Guyana": "圭亚那",
    "Suriname": "苏里南",
    "Andorra": "安道尔",
    "Liechtenstein": "列支敦士登",
    "Monaco": "摩纳哥",
    "San Marino": "圣马力诺",
    "Kosovo": "科索沃",
    "Comoros": "科摩罗",
    "Equatorial Guinea": "赤道几内亚",
    "Solomon Islands": "所罗门群岛",
    "Curacao": "库拉索",
    "Curaçao": "库拉索",
    "Guadeloupe": "瓜德罗普",
    "Martinique": "马提尼克",
    "Reunion": "留尼汪",
    "Réunion": "留尼汪",
    "French Guiana": "法属圭亚那",
    "French Polynesia": "法属波利尼西亚",
    "New Caledonia": "新喀里多尼亚",
    "Aruba": "阿鲁巴",
    "Peru": "秘鲁",
    "Costa Rica": "哥斯达黎加",
    "Bangladesh": "孟加拉国",
    "Belarus": "白俄罗斯",
    "Bulgaria": "保加利亚",
    "Croatia": "克罗地亚",
    "Estonia": "爱沙尼亚",
    "Latvia": "拉脱维亚",
    "Lithuania": "立陶宛",
    "Serbia": "塞尔维亚",
    "Slovakia": "斯洛伐克",
    "Slovenia": "斯洛文尼亚",
    "Madagascar": "马达加斯加",
    "Cameroon": "喀麦隆",
    "Ivory Coast": "科特迪瓦",
    "Côte d'Ivoire": "科特迪瓦",
    "Cote d'Ivoire": "科特迪瓦",
    "Myanmar": "缅甸",
    "Afghanistan": "阿富汗",
    "Libya": "利比亚",
    "Angola": "安哥拉",
    "Mozambique": "莫桑比克",
    "Namibia": "纳米比亚",
    "Botswana": "博茨瓦纳",
    "Zambia": "赞比亚",
    "Rwanda": "卢旺达",
    "Malawi": "马拉维",
    "Burundi": "布隆迪",
    "Benin": "贝宁",
    "Togo": "多哥",
    "Burkina Faso": "布基纳法索",
    "Mali": "马里",
    "Niger": "尼日尔",
    "Chad": "乍得",
    "Gabon": "加蓬",
    "Guinea": "几内亚",
    "Sierra Leone": "塞拉利昂",
    "Liberia": "利比里亚",
    "Gambia": "冈比亚",
    "Mauritania": "毛里塔尼亚",
    "Sudan": "苏丹",
    "Somalia": "索马里",
    "Djibouti": "吉布提",
    "Seychelles": "塞舌尔",
    "Maldives": "马尔代夫",
    "Bhutan": "不丹",
    "Fiji": "斐济",
    "Papua New Guinea": "巴布亚新几内亚",
    "Haiti": "海地",
}

def get_upstream_proxy() -> tuple[str | None, str | None, int | None]:
    """
    Returns (proxy_type, host, port) from environment variables.
    proxy_type is 'socks' or 'http'.
    """
    socks_env = os.environ.get("OPENVPN_UPSTREAM_SOCKS")
    if socks_env:
        if "://" in socks_env:
            parsed = urllib.parse.urlsplit(socks_env)
            if parsed.hostname and parsed.port:
                return "socks", parsed.hostname, parsed.port
        else:
            parts = socks_env.split(":")
            if len(parts) == 2:
                return "socks", parts[0], int(parts[1])
            elif len(parts) == 1:
                return "socks", parts[0], 10808

    http_env = os.environ.get("OPENVPN_UPSTREAM_HTTP")
    if http_env:
        if "://" in http_env:
            parsed = urllib.parse.urlsplit(http_env)
            if parsed.hostname and parsed.port:
                return "http", parsed.hostname, parsed.port
        else:
            parts = http_env.split(":")
            if len(parts) == 2:
                return "http", parts[0], int(parts[1])
            elif len(parts) == 1:
                return "http", parts[0], 10808

    for env_name in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"]:
        val = os.environ.get(env_name)
        if not val:
            continue
        if "://" in val:
            parsed = urllib.parse.urlsplit(val)
            ptype = "socks" if parsed.scheme.startswith("socks") else "http"
            if parsed.hostname and parsed.port:
                return ptype, parsed.hostname, parsed.port
        else:
            parts = val.split(":")
            if len(parts) == 2:
                return "http", parts[0], int(parts[1])
    return None, None, None

def is_config_tcp(config_text: str) -> bool:
    try:
        for line in config_text.splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            parts = line.split()
            if parts[0].lower() == "proto" and len(parts) >= 2:
                if "tcp" in parts[1].lower():
                    return True
            elif parts[0].lower() == "remote" and len(parts) >= 4:
                if "tcp" in parts[3].lower():
                    return True
    except Exception:
        pass
    return False

def normalize_proto(value: str) -> str:
    proto = str(value).strip().lower()
    if proto in ("tcp-client", "tcp4-client", "tcp4"):
        return "tcp"
    return "udp" if proto == "udp4" else proto

def parse_remote(config_text: str, fallback_ip: str = "") -> tuple[str, int, str]:
    remote_host = fallback_ip
    remote_port = 0
    proto = "unknown"
    remote_proto = ""
    for raw_line in config_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        parts = line.split()
        if parts[0].lower() == "proto" and len(parts) >= 2:
            proto = parts[1].lower()
        elif parts[0].lower() == "remote" and len(parts) >= 3:
            remote_host = parts[1]
            remote_port = int(parts[2]) if parts[2].isdigit() else 0
            remote_proto = parts[3] if len(parts) >= 4 and not parts[3].startswith(("#", ";")) else ""
    return remote_host, remote_port, normalize_proto(remote_proto or proto)

def get_physical_interface() -> str | None:
    try:
        res = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            routes = []
            for line in res.stdout.splitlines():
                if line.startswith("default via"):
                    parts = line.split()
                    try:
                        gw = parts[2]
                        dev = parts[parts.index("dev") + 1]
                        metric = 0
                        if "metric" in parts:
                            metric = int(parts[parts.index("metric") + 1])
                        routes.append((gw, dev, metric))
                    except (ValueError, IndexError):
                        continue
            if routes:
                routes.sort(key=lambda x: x[2], reverse=True)
                for gw, dev, metric in routes:
                    if not dev.startswith(("tun", "tap", "wg", "ppp")):
                        return dev
                return routes[0][1]
    except Exception:
        pass
    return None

def tcp_latency_ms(host: str, port: int, dev: str | None = None) -> int:
    started = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(5)
        if dev:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode("utf-8"))
            except OSError:
                pass
        s.connect((host, port))
        return max(1, int((time.time() - started) * 1000))
    except OSError:
        return 0
    finally:
        try:
            s.close()
        except Exception:
            pass

def ping_latency_ms(host: str, port: int, fallback_ping: int = 0) -> int:
    dev = get_physical_interface()
    # 1. Try ping with interface binding
    if dev:
        try:
            cmd = ["ping", "-c", "1", "-W", "2", "-I", dev, host]
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=2
            )
            if res.returncode == 0:
                match = re.search(r"time=([\d.]+)\s*ms", res.stdout)
                if match:
                    val = int(float(match.group(1)))
                    if val > 0:
                        return val
        except Exception:
            pass

    # 2. Try ping without interface binding
    try:
        cmd = ["ping", "-c", "1", "-W", "2", host]
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=2
        )
        if res.returncode == 0:
            match = re.search(r"time=([\d.]+)\s*ms", res.stdout)
            if match:
                val = int(float(match.group(1)))
                if val > 0:
                    return val
    except Exception:
        pass

    # 3. Try TCP latency check
    tcp_val = tcp_latency_ms(host, port, dev)
    if tcp_val > 0:
        return tcp_val

    # 4. Fallback
    if fallback_ping > 0:
        return fallback_ping
    return 0

def check_and_fix_dns() -> None:
    """
    Checks if DNS resolution is broken in WSL.
    If names fail but direct IP connections work, appends public DNS nameservers to /etc/resolv.conf.
    """
    try:
        socket.gethostbyname("www.vpngate.net")
        return
    except socket.gaierror:
        pass

    network_ok = False
    for ip in ["8.8.8.8", "1.1.1.1"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(2)
            s.connect((ip, 53))
            network_ok = True
            break
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass

    if not network_ok:
        return

    resolv_file = Path("/etc/resolv.conf")
    if resolv_file.exists():
        try:
            content = resolv_file.read_text(encoding="utf-8", errors="replace")
            if "nameserver 1.1.1.1" not in content and "nameserver 8.8.8.8" not in content:
                print("[dns_heal] Resolving names failed, but IP network is OK. Appending public DNS to /etc/resolv.conf...", flush=True)
                with open("/etc/resolv.conf", "a", encoding="utf-8") as f:
                    f.write("\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n")
        except Exception as e:
            print(f"[dns_heal] Failed to write DNS fallback: {e}", flush=True)

def load_ip_cache() -> dict[str, dict[str, Any]]:
    with ip_cache_lock:
        try:
            if IP_CACHE_FILE.exists():
                data = json.loads(IP_CACHE_FILE.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
        except Exception:
            pass
        return {}

def save_ip_cache(cache: dict[str, dict[str, Any]]) -> None:
    with ip_cache_lock:
        try:
            DATA_DIR.mkdir(exist_ok=True, parents=True)
            tmp_path = IP_CACHE_FILE.with_suffix(IP_CACHE_FILE.suffix + ".tmp")
            tmp_path.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp_path.replace(IP_CACHE_FILE)
            try:
                IP_CACHE_FILE.chmod(0o600)
            except OSError:
                pass
        except Exception:
            pass


def fetch_ipwhois_info(ip: str) -> dict[str, Any] | None:
    """Use a second IP intelligence channel only when the batch lookup misses."""
    try:
        url = IP_INFO_FALLBACK_URL.format(ip=urllib.parse.quote(ip, safe=""))
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "vpngate-manager/2.2"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            item = json.loads(response.read().decode("utf-8", errors="replace"))
        security = item.get("security")
        connection = item.get("connection") or {}
        if item.get("success") is not True or not isinstance(security, dict):
            return None
        if not all(isinstance(security.get(key), bool) for key in ("proxy", "vpn", "tor", "hosting")):
            return None

        proxy = bool(security.get("proxy") or security.get("vpn") or security.get("tor"))
        hosting = bool(security.get("hosting"))
        ip_type = "proxy" if proxy else "hosting" if hosting else "residential"
        quality = "proxy" if proxy else "datacenter" if hosting else "normal"
        country_code = str(item.get("country_code") or "").upper()
        country = COUNTRY_CODES.get(country_code) or str(item.get("country") or "")
        location = " ".join(
            part for part in (country, item.get("region"), item.get("city")) if part
        )
        return {
            "owner": connection.get("org") or connection.get("isp") or "",
            "asn": connection.get("asn") or "",
            "as_name": connection.get("org") or "",
            "location": location,
            "exit_country": country,
            "ip_type": ip_type,
            "quality": quality,
            "is_proxy": proxy,
            "is_hosting": hosting,
            "is_mobile": False,
            "ip_info_source": "ipwho.is",
        }
    except Exception as exc:
        print(f"[enrich_ip_info] fallback lookup failed for {ip}: {exc}", flush=True)
        return None

def valid_ippure_score(value: Any) -> bool:
    """Keep fractional risk values. The bounds exclude NaN and infinities."""
    return type(value) in (int, float) and 0 <= value <= 100


def ippure_source_id(source: str) -> str:
    """Identify an exact endpoint without storing URL parameters in the cache."""
    if not isinstance(source, str) or not source.strip():
        return ""
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _valid_ip(ip: str) -> bool:
    if not isinstance(ip, str):
        return False
    try:
        return str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


def _fresh_at(stamp: Any, now: float, ttl: int) -> bool:
    return (type(stamp) in (int, float) and 0 < stamp <= now
            and type(ttl) is int and now - stamp < ttl)


def valid_ippure_fields(entry: dict[str, Any], now: float, ttl: int = IPPURE_TTL_SECONDS) -> bool:
    return (valid_ippure_score(entry.get("ippure_fraud_score"))
            and type(entry.get("ippure_is_residential")) is bool
            and type(entry.get("ippure_is_broadcast")) is bool
            and _fresh_at(entry.get("ippure_checked_at"), now, ttl))


def get_cached_ippure(ip: str, ttl_seconds: int = IPPURE_TTL_SECONDS, *,
                      source: str = IPPURE_DEFAULT_URL) -> dict[str, Any] | None:
    fingerprint = ippure_source_id(source)
    if not fingerprint or not _valid_ip(ip):
        return None
    entry = load_ip_cache().get(ip)
    if (not isinstance(entry, dict) or entry.get("ippure_ip") != ip
            or entry.get("ippure_source_id") != fingerprint
            or not valid_ippure_fields(entry, time.time(), ttl_seconds)):
        return None
    return {k: entry[k] for k in IPPURE_FIELDS}


def save_cached_ippure(ip: str, ippure: dict[str, Any], *, source: str = IPPURE_DEFAULT_URL) -> None:
    fingerprint = ippure_source_id(source)
    if (not fingerprint or not _valid_ip(ip) or not isinstance(ippure, dict)
            or ippure.get("ip", ip) != ip or ippure.get("ippure_ip", ip) != ip
            or ippure.get("ippure_source_id", fingerprint) != fingerprint
            or not valid_ippure_fields(ippure, time.time())):
        return
    with ip_cache_lock:
        cache = load_ip_cache()
        existing = dict(cache.get(ip) or {}) if isinstance(cache.get(ip), dict) else {}
        existing.pop("ippure_cached_at", None)
        existing.update({k: ippure[k] for k in IPPURE_FIELDS})
        existing.update(ippure_ip=ip, ippure_source_id=fingerprint)
        cache[ip] = existing
        save_ip_cache(cache)


def _ip_info_fields(entry: dict[str, Any]) -> dict[str, Any]:
    # Lookup metadata and IPPure share a file but have independent lifetimes.
    return {key: entry[key] for key in _IP_INFO_FIELDS if key in entry}


def enrich_ip_info(nodes: list[dict[str, Any]]) -> None:
    # 1. Read cache thread-safely
    with ip_cache_lock:
        cache = load_ip_cache()

    ips_to_query = []
    now = time.time()

    for node in nodes:
        ip = node.get("ip") or node.get("remote_host")
        if not ip:
            continue
        entry = cache.get(ip)
        if (isinstance(entry, dict) and isinstance(entry.get("exit_country"), str)
                and type(entry.get("is_hosting")) is bool
                and _fresh_at(entry.get("cached_at"), now, IP_INFO_TTL_SECONDS)):
            node.update(_ip_info_fields(entry))
        else:
            if ip not in ips_to_query:
                ips_to_query.append(ip)

    if not ips_to_query:
        return

    # 2. Perform HTTP query outside lock
    new_entries = {}
    chunk_size = 100
    for i in range(0, len(ips_to_query), chunk_size):
        chunk = ips_to_query[i : i + chunk_size]
        payload = json.dumps(chunk).encode("utf-8")
        request = urllib.request.Request(
            "http://ip-api.com/batch?lang=zh-CN&fields=status,message,query,country,countryCode,regionName,city,isp,org,as,asname,proxy,hosting,mobile",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "vpngate-manager/2.2"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                data = json.loads(response.read().decode("utf-8", errors="replace"))
                for item in data:
                    if item.get("status") != "success":
                        continue
                    query_ip = item.get("query")
                    if query_ip not in chunk:
                        continue
                    if not all(isinstance(item.get(key), bool) for key in ("mobile", "proxy", "hosting")):
                        continue

                    ip_type = "residential"
                    if item.get("proxy"):
                        ip_type = "proxy"
                    elif item.get("hosting"):
                        ip_type = "hosting"
                    elif item.get("mobile"):
                        ip_type = "mobile"

                    quality = "normal"
                    if item.get("proxy"):
                        quality = "proxy"
                    elif item.get("hosting"):
                        quality = "datacenter"
                    elif item.get("mobile"):
                        quality = "mobile"

                    country = COUNTRY_CODES.get(item.get("countryCode")) or item.get("country") or ""
                    loc = " ".join(part for part in [country, item.get("regionName"), item.get("city")] if part)

                    new_entries[query_ip] = {
                        "owner": item.get("org") or item.get("isp") or "",
                        "asn": item.get("as") or "",
                        "as_name": item.get("asname") or "",
                        "location": loc,
                        "exit_country": country,
                        "ip_type": ip_type,
                        "quality": quality,
                        "is_proxy": bool(item.get("proxy")),
                        "is_hosting": bool(item.get("hosting")),
                        "is_mobile": bool(item.get("mobile")),
                        "cached_at": now,
                    }
        except Exception as e:
            print(f"[enrich_ip_info] Query failed: {e}", flush=True)

    missing_ips = [ip for ip in ips_to_query if ip not in new_entries]
    if missing_ips:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(IP_INFO_FALLBACK_WORKERS, len(missing_ips))
        ) as executor:
            futures = {executor.submit(fetch_ipwhois_info, ip): ip for ip in missing_ips}
            for future in concurrent.futures.as_completed(futures):
                ip = futures[future]
                try:
                    info = future.result()
                except Exception:
                    info = None
                if isinstance(info, dict) and info:
                    new_entries[ip] = {**_ip_info_fields(info), "cached_at": now}

    if not new_entries:
        return

    # 3. Save cache thread-safely (reload & update to avoid overwrite of concurrent queries)
    with ip_cache_lock:
        cache = load_ip_cache()
        for ip, entry in new_entries.items():
            existing = cache.get(ip)
            if isinstance(existing, dict):
                merged = {k: v for k, v in existing.items() if k not in _IP_INFO_FIELDS}
                merged.update(entry)
                cache[ip] = merged
            else:
                cache[ip] = entry
        save_ip_cache(cache)

    # 4. Enrich nodes with newly queried info
    for node in nodes:
        ip = node.get("ip") or node.get("remote_host")
        if ip in new_entries:
            node.update(_ip_info_fields(new_entries[ip]))
