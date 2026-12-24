FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    VPNGATE_DATA_DIR=/data \
    LOCAL_PROXY_HOST=0.0.0.0 \
    LOCAL_PROXY_PORT=8317 \
    UI_HOST=0.0.0.0 \
    UI_PORT=17002 \
    PUBLICVPNLIST_URL=https://publicvpnlist.com/ \
    PUBLICVPNLIST_LIMIT=0 \
    PUBLICVPNLIST_FILTER_CANDIDATES=0 \
    PUBLICVPNLIST_MAX_CONFIG_BYTES=262144 \
    PUBLICVPNLIST_MAX_COUNTRY_PAGES=80 \
    VPNGATE_MIRRORS_ENABLED=1 \
    VPNGATE_MIRRORS_URL=https://www.vpngate.net/en/sites.aspx \
    VPNGATE_MIRROR_LIMIT=4 \
    VPNGATE_POOL_ENABLED=1 \
    SKYKOV_POOL_ENABLED=1 \
    VPNGATE_POOL_INDEX_URL=https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/latest.json \
    VPNGATE_POOL_CDN_BASE=https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@{commit}/{path} \
    VPNGATE_POOL_RAW_BASE=https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/{commit}/{path} \
    VPNGATE_POOL_LIMIT=0 \
    VPNGATE_POOL_ONLY_VERIFIED=1 \
    VPNGATE_POOL_MAX_CATALOG_BYTES=33554432 \
    AUTOOVPN_ENABLED=1 \
    AUTOOVPN_URL=https://raw.githubusercontent.com/9xN/auto-ovpn/main/json/data.json \
    AUTOOVPN_FALLBACK_URL=https://cdn.jsdelivr.net/gh/9xN/auto-ovpn@main/json/data.json \
    PROXY_POOL_ENABLED=1 \
    PROXY_TEST_TIMEOUT_SECONDS=8 \
    MONOSANS_ENABLED=1 \
    MONOSANS_URL=https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json \
    MONOSANS_FALLBACK_URL=https://cdn.jsdelivr.net/gh/monosans/proxy-list@main/proxies.json \
    MONOSANS_LIMIT=0 \
    PROXYSCRAPE_ENABLED=1 \
    PROXYSCRAPE_URL=https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json \
    PROXYSCRAPE_LIMIT=800 \
    VPNGATE_SNAPSHOTS_ENABLED=1 \
    EXTRA_PROXY_SOURCES=GeoNode,PVLProxy,FreshProxy,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix \
    EXTRA_PROXY_LIMIT=400 \
    PROXIFLY_ENABLED=0 \
    PROXIFLY_SOCKS5_URL=https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.json \
    PROXIFLY_HTTPS_URL=https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/https/data.json \
    PROXIFLY_LIMIT=800 \
    IP_INFO_FALLBACK_URL=https://ipwho.is/{ip} \
    IP_INFO_FALLBACK_WORKERS=4 \
    MAX_NODE_LIST=0 \
    MAX_TEST_NODES=20 \
    MAX_TEST_WORKERS=10 \
    MAINTENANCE_PROBE_NODES=160 \
    TARGET_VALID_NODES=250 \
    TARGET_VALID_COUNTRIES=65 \
    TARGET_REACHABLE_NODES=180 \
    TARGET_REDUNDANT_COUNTRIES=40 \
    PRIORITY_COUNTRIES=TW,SG,DE,FR,NL \
    REFILL_INTERVAL_SECONDS=90 \
    NODE_RETENTION_SECONDS=86400 \
    MAX_SCAN_ROWS=1000 \
    ACCEPTED_EXIT_IP_TYPES=residential,mobile \
    MIN_PURITY_SCORE=70 \
    ALLOW_OPENVPN_PROXY_FLAG=0 \
    IPPURE_ENABLED=1 \
    IPPURE_URL=https://my.ippure.com/v1/info \
    IPPURE_TIMEOUT_SECONDS=8 \
    IPPURE_MAX_FRAUD_SCORE=50 \
    IPLARK_ENABLED=1 \
    IPLARK_TIMEOUT_SECONDS=30 \
    IPLARK_AUTO_INTERVAL_SECONDS=300 \
    CONNECTIVITY_CHECK_ENABLED=1 \
    CONNECTIVITY_CHECK_URL=https://www.gstatic.com/generate_204 \
    CONNECTIVITY_CHECK_TIMEOUT_SECONDS=5 \
    PROXY_DEGRADE_FAIL_THRESHOLD=5 \
    PROXY_DEGRADE_WINDOW_SECONDS=300 \
    PROXY_DEGRADE_MIN_DIALS=10 \
    PROXY_DEGRADE_MAX_SUCCESS_RATE=0.25 \
    PROXY_DEGRADE_SLOW_MS=3500 \
    PROBE_RECHECK_INTERVAL_SECONDS=21600 \
    SOURCE_PROBE_ORDER=Monosans,ProxyScrape,GeoNode,PVLProxy,FreshProxy,AutoOVPN,VPNGate,VPNGatePool,VPNGate-AbolDev,VPNGate-Douyuyin,IPSpeed,RiseupVPN,CoopVPN,CynegeirusOVPN,ZoultOVPN,publicvpnlist,Proxifly,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix,VPNGate-LuckyLukam,VPNGate-Sinspired,VPNGate-Grank,VPNGate-Skykov,VPNGate-Zdev,VPNGate-Thiha,VPNGate-AJX,VPNGate-Ezedin63,VPNGate-Aura \
    MAX_NODE_SESSIONS=30 \
    MAX_NODE_PING=350 \
    MIN_NODE_SPEED=1000000 \
    DENY_NODE_IP_PREFIXES=219.100.37.,219.100.36. \
    BLACKLIST_TTL_SECONDS=21600

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        iproute2 \
        iputils-ping \
        openvpn \
        procps \
        psmisc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY proxy_server.py vpn_utils.py node_feeds.py node_stability.py coverage_metrics.py iplark.py iplark_bridge.py vpngate_manager.py ./

RUN mkdir -p /data

VOLUME ["/data"]

CMD ["python", "/app/vpngate_manager.py"]
