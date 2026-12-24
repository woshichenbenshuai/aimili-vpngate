# AimiliVPN 🌐

Bilingual: [中文](#中文) | [English](#english)

---

## 中文

[![Telegram](https://img.shields.io/badge/TG交流群-arestemple-2CA5E0?style=flat-square&logo=telegram&logoColor=white)](https://t.me/arestemple)
[![Forum](https://img.shields.io/badge/交流论坛-339936.xyz-orange?style=flat-square&logo=discourse&logoColor=white)](https://339936.xyz)
[![YouTube](https://img.shields.io/badge/视频教程-YouTube-red?style=flat-square&logo=youtube&logoColor=white)](https://www.youtube.com/watch?v=s-ATfXR8BpI)
[![Email](https://img.shields.io/badge/Bug反馈-yaohunse7@gmail.com-red?style=flat-square&logo=gmail&logoColor=white)](mailto:yaohunse7@gmail.com)

---

**AimiliVPN** 是一个专为 Linux VPS（如 Ubuntu）设计的智能 VPN 代理网关管理器。它能够自动采集 VPNGate 开放节点，进行多线程可用性测试与延迟过滤，利用 OpenVPN 隧道与策略路由（Policy Routing）实现出站网络，并在本地提供高性能的 HTTP/SOCKS5 代理网关服务，适合用作 Xray 的落地出站代理。

---

### 🚀 快速开始

在您的 **Ubuntu** VPS 机器上，复制并运行以下一行指令即可完成自动安装部署：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/baoweise-bot/aimili-vpngate/main/install.sh)
```

---

### 手机和电脑直连 SOCKS5

服务器本机可以直接使用 `socks5://127.0.0.1:8317`。这个端口免认证，请保持仅本机可访问。

远程入口默认关闭。先在云安全组和主机防火墙中将 TCP `8318` 限制为自己的客户端公网 IP。然后在运行 AimiliVPN 的 **Linux 宿主机** 上，进入本仓库目录执行以下命令。Docker 和 systemd 部署都适用，宿主机需要 systemd、Python 3.8+ 和 curl。

```bash
sudo python3 socks5_link.py enable
```

命令自动检测服务器公网 IPv4，生成独立账号密码，输出 `socks5://用户名:密码@服务器地址:8318`，并通过本机回环检测认证和代理出口。请核对链接中的地址与 VPS 公网地址一致。公网可达性需要在客户端上验证。如果客户端不支持粘贴链接，选择 SOCKS5，分别填写地址、端口、用户名和密码，开启代理端 DNS 解析。

入口只支持 TCP CONNECT。认证成功后流量转至本机网关，网关不可用时连接关闭。切换出口或重启服务器后链接仍有效。**SOCKS5 认证和传输本身不加密**，请妥善保管链接，在不可信网络上使用加密隧道。

| 操作 | 宿主机命令 |
| --- | --- |
| 查看链接并检查出口 | `sudo python3 socks5_link.py show` |
| 指定指向服务器的域名和端口 | `sudo python3 socks5_link.py enable --host vpn.example.org --port 8318` |
| 更换账号密码并断开已有连接 | `sudo python3 socks5_link.py rotate` |
| 关闭远程入口并撤销链接 | `sudo python3 socks5_link.py disable` |

若本机网关使用其他端口，在 `enable` 后加 `--gateway-port 端口号`。重复启用会更新并重启独立的 `aimilivpn-socks5.service`，保留现有账号密码。凭据保存在宿主机的 `/etc/aimilivpn-socks5.json`（权限 `0600`）。卸载主程序前请先关闭远程入口并撤销防火墙放行规则。

#### 与现有 HTTPS 网站共用 TCP 443

已配置 Nginx 分流的服务器直接用 `sudo python3 socks5_link.py show` 查看链接，或用 `rotate` 撤销旧凭据。首次部署使用 `sudo python3 socks5_link.py enable --shared-443 --host vpn.example.org`，将域名替换为指向 VPS 的 DNS 直连记录。这个选项仅设置认证服务和链接地址。后端固定监听 `127.0.0.1:18446`，链接显示公网端口 443，无需开放 8318 或其他后端端口。

部署模板在 [deploy/aimili-443.stream](deploy/aimili-443.stream) 和 [deploy/aimili-443.js](deploy/aimili-443.js)。已在 Nginx 1.30.7 和匹配的官方 njs 模块上验证。迁移前请备份所有相关虚拟主机配置，包含符号链接的实际目标，检查回环端口是否空闲。

1. 将这两个文件放入 `/etc/nginx/`。在主配置顶层加载 `load_module /usr/lib/nginx/modules/ngx_stream_js_module.so;`（已加载则跳过）。将 `include /etc/nginx/aimili-443.stream;` 放在 `http` 块外。如果已有 `stream` 块，需合并其内容。
2. 模板接管 IPv4 的 443。将现有 HTTPS 虚拟主机的 IPv4 `listen 443 ssl;` 改为 `listen 127.0.0.1:18443 ssl;`，保留各站点原有的监听选项。检查自动跳转，可设置 `port_in_redirect off;` 避免返回内部端口。模板保留原有 IPv6 HTTPS 行为，代理域名应仅使用 A 记录。
3. 运行 `nginx -t`，通过后平滑重载 Nginx，复核 HTTPS 站点、代理认证和真实出口。新增站点也使用内部 HTTPS 监听。回退时恢复原来的虚拟主机和主配置，验证并重载，再关闭认证服务。

分流器按首字节识别 SOCKS5，通过回环地址 18445 转到认证服务。其他连接经 Nginx 的 `pass` 交给原网站，保留客户端地址。SOCKS5 握手不携带域名，所有指向此 IPv4 的名称都能访问同一认证入口。复用 443 不会为 SOCKS5 增加 TLS 加密。

### 🛠️ 快捷命令行 (CLI)

安装成功后，系统会在全局注册 `ml` 快捷管理指令，直接运行 `ml` 可打开图形化交互终端，也可通过以下指令执行：
* **`ml status`** 或 **`ml`**：查看当前运行状态（代理端口、活动 VPN 节点、直连延迟、网页后台登录地址等）。
* **`ml start`**：启动 AimiliVPN 服务。
* **`ml stop`**：停止 AimiliVPN 服务（并自动清理策略路由与 OpenVPN 进程）。
* **`ml restart`**：重启服务。
* **`ml logs`**：查看实时的 Systemd 服务运行日志。
* **`ml web`**：切换网页绑定地址（127.0.0.1 仅本地，或 0.0.0.0 允许公网访问）。
* **`ml port`**：修改网页管理控制台监听端口。
* **`ml password`**：生成新的 12 位安全管理密码。
* **`ml uninstall`**：完全卸载服务并清理相关环境。

#### 💡 首次安装与常见报错解决（小白必看）

##### 1. 极简系统缺少依赖（Ubuntu 18-26 / Debian 首次安装）
如果系统是全新纯净版，可能会因为缺少 `curl` 或 `ca-certificates` 导致一键安装脚本下载失败。请在安装前执行以下命令补充依赖：
```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates
```

##### 2. Debian 系统兼容运行方法
本脚本一键包默认限制在 Ubuntu 系统运行。Debian 用户如需运行，可先下载并用 `sed` 临时将系统类型限制替换为 `"ubuntu"` 后再执行安装：
```bash
curl -Ls https://raw.githubusercontent.com/baoweise-bot/aimili-vpngate/main/install.sh -o install.sh
sed -i 's/"${ID:-}"/"ubuntu"/g' install.sh
sudo bash install.sh
```

##### 3. 包管理器被占用（Apt 锁冲突报错解决）
若一键安装提示 `Could not get lock /var/lib/dpkg/lock-frontend` 等“无法获得锁”的报错，可运行以下命令解除占用并重新安装：
```bash
# 1. 停止自动更新服务并终止相关进程
sudo systemctl stop unattended-upgrades 2>/dev/null
sudo killall apt apt-get dpkg 2>/dev/null

# 2. 清理残留锁文件
sudo rm -f /var/lib/dpkg/lock* /var/lib/apt/lists/lock /var/cache/apt/archives/lock

# 3. 修复受损包并重新更新源
sudo dpkg --configure -a
sudo apt-get update
```
执行完毕后，重新运行一键安装脚本即可。

---

### ⚙️ 系统架构

```
客户端 → 本机 HTTP/SOCKS5 网关（8317）→ 当前选中的出口
                                      ├─ OpenVPN → tun0（策略路由表 100）
                                      └─ 上游 SOCKS5 或 HTTP 代理
SSH 和管理页面使用主机原有路由。
```

### 🧪 节点持续化筛选

管理页按实际出口 IP 去重，分别显示**纯净**和**连通**的出口数及地区数。纯净表示通过筛选，连通表示还通过了指定网址的访问检查。默认检查 `generate_204`，收到 HTTP 200 或 204 视为成功。结果只反映检测时对该网址的可达性。地区菜单将只有一个连通出口的地区置顶，未检测的节点显示目录地区。按地区刷新会保留其他地区的节点。

探测通过临时 TUN 接口或上游代理查询公网出口，结合 IP-API、`ipwho.is` 和 IPPure 的归属及风险信息打分。默认要求近期探测成功、住宅或移动网络、本地综合纯度至少 70 分，并通过前缀和运营商检查。

自动全量刷新默认以 **250 个独立纯净出口、65 个地区**为目标。开启连通检测时，还要求其中至少 180 个出口可连通，覆盖 65 个地区，且至少 40 个地区各有两个或更多独立连通出口。达到目标后可提前结束。实际覆盖取决于目录供应和本机网络。

每轮仍最多检测 160 个候选。开启连通检测、全局预算至少 20 个时，最多用 1/8 补充连通出口不足两个的重点地区。备用地区数未达标时，最多用 3/8 为单出口地区寻找第二个出口。连通出口总数不足时，最多用 1/5 检测上游近期多次成功、本机尚未验证的 VPNGate 滚动池候选。剩余名额按地区均衡分配。

地区只剩一个独立出口时，默认会在最后一次验证到期前 32 分钟内安排复测，最多占每轮预算的四分之一。多个节点共用同一出口时，以最新的有效记录为准。缺少连通出口的地区会提前重试纯度合格但连通失败的节点，默认首次等待 1 小时，连续失败后延长。过去 24 小时内曾成功的出口如果临时失效，前两次失败经过正常退避后可优先复测。调度跳过当前活动主机。

点击「单出口」可筛选只有一个独立连通出口的地区。展开「地区地图 · 24 小时趋势 · 稳定排行」可查看全池覆盖。地图按地区近似位置标点。趋势显示连通出口、连通地区和有备用的地区数，`coverage_history.json` 每 5 分钟保留一条汇总，保留最近 24 小时。关闭连通检测后仅显示纯净出口和地区趋势。

稳定榜按出口 IP 去重，最多列出 5 个当前连通的节点。入榜要求近 24 小时至少检测 3 次且成功率 ≥ 50%，依次比较按样本数平滑的成功率、掉线次数和延迟中位数。

管理页选择「仅看连通出口（去重）」可按出口 IP 筛选。近 24 小时统计从升级后开始，按节点记录检测成功次数、检测总数、成功延迟中位数和意外掉线次数。开启连通检测时，成功要求同时通过纯度和连通检查。中位数取最近 101 次有正延迟记录的成功检测。检测成功率受采样频率影响，不能代表持续在线时长。活动连接的连续成功样本最多缓冲 5 分钟，进程异常退出时可能丢失尚未落盘的样本。节点暂时离池后，`stability_history.json` 用端点和配置的摘要保留窗口内的数值样本，重新入池仍需验证。

启用连通检查时，自动切换仅选近期已验证连通的纯净节点。近 24 小时至少检测 4 次且成功率低于 50% 的节点暂停参与自动切换，复测或旧样本过期后自动重新评估。相同纯度和原生 IP 条件下，优先选择掉线少且多次检测稳定的节点。

调度轮换来源，同一轮每台主机只测一个端口。额外代理目录与 ProxyScrape 超出上限时，结合探测历史优先选取不同主机，并平衡地区。OpenVPN 配置保存在 `vpngate_data/configs/`，PublicVPNList 与滚动池的配置按需下载并校验 SHA-256。

除 PublicVPNList 的 OpenVPN 目录、VPNGate 主站及官方镜像、VPNGatePool、AutoOVPN、Monosans 和 ProxyScrape 外，默认还读取以下目录。管理页可按来源筛选。目录数据经过过滤、规范化，再按地址、端口和协议跨来源去重。最终统计只计入本机实测的独立纯净出口 IP 和出口地区。

VPNGate 快照只接受单一公网 IPv4、地址匹配且符合已核验官方模板的配置。官方模板变更时需重新审核。除 IPLocate 外，下列目录均参与全局和指定地区刷新。

| 管理页来源 | 目录和接入条件 |
| --- | --- |
| VPNGate-AbolDev、VPNGate-Douyuyin | [AbolDev](https://github.com/AbolDev/vpngate-mirror) 和 [douyuyin123-bit](https://github.com/douyuyin123-bit/vpngate-us-mirror) 的 VPNGate CSV 快照 |
| VPNGate-LuckyLukam、VPNGate-Sinspired | [luckylukam](https://github.com/luckylukam/vpngate_servers) 和 [sinspired](https://github.com/sinspired/VpngateAPI) 的 VPNGate CSV 快照 |
| VPNGate-Grank | [grank473](https://github.com/grank473/vpngate-snapshots) 的 Linux、Windows、macOS 快照合为一个来源。每份首行的来源和行数必须匹配，`epoch` 必须在最近 24 小时内 |
| VPNGate-Zdev | [zdevpratik](https://github.com/zdevpratik/vpn-list) 的 `seen.json` 单文件上限 16 MiB，逐条校验时间和配置模板，仅接收最近 48 小时的记录 |
| VPNGate-Thiha | [thihabobo](https://github.com/thihabobo/vpngate-cache) 的 `metadata.json` 更新时间须在 24 小时内，记录总数须与 `servers.csv` 行数一致 |
| VPNGate-AJX | [atajanofficial](https://github.com/atajanofficial/ajx-vpn-server-list) 的 JSON 快照，校验官方上游、24 小时内的刷新时间、文件大小、SHA-256、记录数和配置中的协议及端口 |
| VPNGate-Ezedin63、VPNGate-Aura | [ezedin63](https://github.com/ezedin63/vpngate-mirror) 和 [aura-vpn](https://github.com/mazenosman968-maker/aura-vpn) 的 VPNGate CSV 快照 |
| VPNGate-Skykov | [skykov](https://github.com/skykov/gate-pool) 滚动池的目录和配置固定到同一 GitHub 提交，校验目录与配置摘要，并核对官方配置模板 |
| GeoNode | [GeoNode](https://geonode.com/free-proxy-list) 近 24 小时检查过、至少成功一次且在线率 ≥ 50% 的 SOCKS5 或 HTTPS 代理。全量先取两页，满页时继续，最多 6 页。另为独立连通出口不足两个的重点地区各取一页，最多加取 5 页。关闭连通检测时按纯净出口数判断。手动指定地区只取该地区一页 |
| PVLProxy | [PublicVPNList 代理导出](https://publicvpnlist.com/proxies/download/)每小时缓存一次，仅采纳最近 48 小时有 HTTPS 成功记录的候选。[来源及使用说明](https://publicvpnlist.com/proxies/sources/) |
| FreshProxy | [Fresh Proxy List](https://github.com/vakhov/fresh-proxy-list) 标记为支持 SOCKS5 或 HTTPS 且最近成功时间距目录更新不超过 3 小时的条目 |
| IPLocate | [IPLocate](https://github.com/iplocate/free-proxy-list) 仅在指定地区刷新时查询对应国家的 SOCKS5 和 HTTPS 条目，跳过无地区信息的全量列表 |
| Litport | [Litport](https://github.com/litportnet/free-proxy-list) 近 3 小时检查过的 HTTP 或 SOCKS5 代理，要求 `https=true`、24 小时在线率 ≥ 50%、至少 2 次检查、共享出口数 ≤ 2 |
| ProxyHealth | [ProxyHealth](https://github.com/xyzs996/free-proxy-health-list) 近 3 小时的直接检测记录，要求支持 HTTPS、住宅或无线网络、连续成功至少 2 次且 `threat=none` |
| HProxy | [HProxy](https://github.com/hproxy-com/free-proxy-list/blob/main/live.json) 目录近 24 小时须有状态变化记录。仅保留在线的 SOCKS5 或 HTTPS 代理，要求 24 小时在线率 ≥ 60%、至少 5 次检查 |
| Proxmint | [Proxmint](https://proxmint.com/free-proxies) 近 3 小时的快照，仅保留在线率 ≥ 50% 的 SOCKS5 代理。见下方[数据署名](#proxy-data-attribution) |
| ProxyMonster | [ProxyMonster](https://github.com/proxy-monster/free-proxy-list) 的 HTTPS 或 SOCKS5 代理。快照和检查均在最近 3 小时内，条目数须匹配，至少检查 2 次，在线率 ≥ 50%，排除标记为透明的代理 |
| Feix | [Feix](https://github.com/maximilianfeix/free-proxy-list) 的 HTTP 或 SOCKS5 代理。最近 3 小时检查过、连续成功至少 2 次，要求支持 HTTPS，`basic`、`confirm`、`content`、`https` 均通过，`hosting` 和 `blocklisted` 均为 `false` |

GeoNode 的全局和重点地区候选合并去重，共用默认 400 个名额。超过上限时，最多预留 1/5 给重点地区，未用名额回到全局分配。

**ProxyMonster 和 Feix 仅用于浏览普通公开网页。** 目录发布者不担保节点运营者的身份或连接安全。请遵守服务条款，保持 HTTPS 证书验证，避免传输敏感信息。

默认要求住宅或移动网络出口。设置 `ALLOW_OPENVPN_PROXY_FLAG=1` 可接受非机房、非云厂商 ISP 中仅被标为 `proxy` 的 OpenVPN 出口。机房与代理池节点仍按严格策略筛选。

| 环境变量 | 默认值 | 用途 |
| --- | ---: | --- |
| `TARGET_VALID_NODES` / `TARGET_VALID_COUNTRIES` | 250 / 65 | 独立纯净出口和地区目标。开启连通检测时，连通地区也以 65 为目标 |
| `TARGET_REACHABLE_NODES` / `TARGET_REDUNDANT_COUNTRIES` | 180 / 40 | 独立连通出口数和至少有两个独立连通出口的地区数目标，分别以纯净出口和地区目标为上限 |
| `PRIORITY_COUNTRIES` | TW,SG,DE,FR,NL | 默认优先补充台湾、新加坡、德国、法国和荷兰，按两位地区代码配置，逗号分隔 |
| `MAINTENANCE_PROBE_NODES` | 160 | 每轮最多检测的候选数 |
| `MAX_TEST_NODES` / `MAX_TEST_WORKERS` | 20 / 10 | 每批数量上限和每批并发上限 |
| `REFILL_INTERVAL_SECONDS` | 90 | 仅在纯净出口少于 100 个或纯净地区少于 50 个时快速补充，单位为秒。若对应目标更低，按该目标触发 |
| `PUBLICVPNLIST_MAX_COUNTRY_PAGES` | 80 | JSON 目录不可用时，HTML 回退最多并行抓取的地区页面数 |
| `VPNGATE_MIRRORS_ENABLED` / `VPNGATE_MIRROR_LIMIT` | 1 / 4 | 是否从 VPNGate 官方镜像列表并发补采及最多请求的镜像数 |
| `VPNGATE_POOL_ENABLED` / `VPNGATE_POOL_ONLY_VERIFIED` | 1 / 1 | VPNGate 滚动池总开关，默认仅保留上游已验证、可达或当前在线的候选 |
| `SKYKOV_POOL_ENABLED` | 1 | 依赖 `VPNGATE_POOL_ENABLED=1`，设为 0 可单独关闭 VPNGate-Skykov |
| `AUTOOVPN_ENABLED` | 1 | 是否启用 `9xN/auto-ovpn` 公开 OpenVPN 快照源 |
| `VPNGATE_SNAPSHOTS_ENABLED` | 1 | 启用 10 个 VPNGate 快照来源，其中 Grank 提供 3 份 CSV |
| `PROXY_POOL_ENABLED` / `PROXY_TEST_TIMEOUT_SECONDS` | 1 / 8 | 上游 SOCKS5/HTTP 代理池总开关及单节点 HTTPS 出口检测超时秒数 |
| `EXTRA_PROXY_SOURCES` | GeoNode,PVLProxy,FreshProxy,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix | 额外启用的代理目录，逗号分隔，留空关闭这些目录 |
| `EXTRA_PROXY_LIMIT` | 400 | 每个额外代理目录的候选上限，去重后按地区均衡选取，0 为不限 |
| `MONOSANS_LIMIT` / `PROXYSCRAPE_LIMIT` | 0 / 800 | Monosans 默认不限，ProxyScrape v4 预筛在线、支持 SSL 且未标记为机房或代理的候选。Proxifly 默认关闭 |
| `ALLOW_OPENVPN_PROXY_FLAG` | 0 | 设为 `1` 允许符合上述条件的 OpenVPN 出口忽略 `proxy=true` 标志 |
| `IPPURE_ENABLED` / `IPPURE_MAX_FRAUD_SCORE` | 1 / 50 | 启用 IPPure 复核。有效风险分超过阈值时，默认淘汰该出口 |
| `IPPURE_URL` | `https://my.ippure.com/v1/info` | 自查接口。只配置可信且返回格式兼容的 HTTPS 地址。更换接口后需重新查询 |
| `IPPURE_TIMEOUT_SECONDS` | 8 | 单次 IPPure 查询的超时时间，单位为秒 |
| `IPLARK_ENABLED` | 1 | 启用 IPLark 网页评分，设为 `0` 关闭 |
| `IPLARK_TIMEOUT_SECONDS` | 30 | 单次 IPLark 查询的超时时间，单位为秒 |
| `IPLARK_AUTO_INTERVAL_SECONDS` | 300 | IPLark 自动查询间隔，单位为秒 |
| `CONNECTIVITY_CHECK_ENABLED` / `CONNECTIVITY_CHECK_URL` | 1 / https://www.gstatic.com/generate_204 | 检查出口对指定网址的连通性和延迟 |
| `PROXY_DEGRADE_FAIL_THRESHOLD` / `PROXY_DEGRADE_MAX_SUCCESS_RATE` | 5 / 0.25 | 网关真实流量连续拨号失败阈值与 5 分钟滑动窗口成功率劣化阈值（触发秒级自愈复测） |
| `IP_INFO_FALLBACK_URL` / `IP_INFO_FALLBACK_WORKERS` | ipwho.is / 4 | ip-api 批量查询缺失时的备用出口归属渠道和并发数 |
| `FETCH_INTERVAL_SECONDS` / `CHECK_INTERVAL_SECONDS` | 960 / 960 | 自动刷新目录的最短间隔和常规维护间隔 |
| `PROBE_RECHECK_INTERVAL_SECONDS` | 21600 | 6 小时后成功记录到期，重新验证后才计入 |
| `INVALID_BACKOFF_SECONDS` | 1800 | 失败重试起始间隔，连续失败最多延长到 8 倍 |
| `NODE_RETENTION_SECONDS` | 86400 | 全量刷新时为上游暂时缺失的已验证节点保留历史的时间 |

#### 如何看 IPPure 风险分

程序通过待测隧道或上游代理直接请求 [IPPure 自查接口](https://my.ippure.com/v1/info)，无需浏览器。接口返回的 IP 必须与本次实测出口 IP 完全一致，才会采用评分。

**本地综合纯度越高越好，IPPure 风险分越低越好。** 风险分范围为 0–100，0 是有效分数。默认淘汰风险分超过 50 的出口。查询可能超时、受到限流或没有返回有效分数。缺分的出口仍可能通过其他检查，缺分不代表安全。评分也无法证明运营者可信或不记录流量。

管理页分别显示本地纯度和 IPPure 风险。将鼠标悬停在 IPPure 标签上可查看查询时间。未取得有效评分时，标签显示「无数据」「出口不匹配」等状态。顶部的已评分出口数只统计通过本地纯度策略的独立出口 IP。勾选「仅有 IPPure 评分」可与地区、来源等筛选条件叠加。

常规探测只复用出口 IP 和接口地址均匹配的完整有效结果，缓存期为 7 天。旧版记录缺少匹配信息时需重新检测。后台优先续测仅剩一个连通出口的地区，用剩余的续测名额分批刷新已过期的评分，两项合计最多占每轮预算的四分之一。启用 IPPure 后，在当前代理卡片点击「复测出口」会跳过缓存，发起新查询。

#### IPLark 网页评分

**IPLark 评分为 0–100 分，越高越好。IPPure 风险分越低越好。** IPLark 不影响本地综合纯度或自动切换。在当前代理卡片点击「查 IPLark」可查询活动出口。要查询其他节点，在该节点所在行单独点击「检测」。手动查 IPLark 不会改变 IPPure 评分。勾选「仅有 IPLark 评分」可筛选已有有效评分的节点。

系统自动查询活动出口，并从已连通的节点中抽样检测。同一时间只运行一次 IPLark 查询，服务繁忙时跳过当次自动查询。因此部分节点可能暂时没有评分。自动查询间隔设为 `0` 时仅接受手动查询。若显示「查询受阻」，请在已使用当前代理的浏览器打开官网并核对出口 IP。官网自行查看的分数不会写回节点。

查询时，隔离的 Chromium 浏览器通过待测出口打开 [IPLark 自查页面](https://iplark.com/check)，自动点击「开始检测」。只有检测完成且页面 IP 与实测出口一致时才采用评分。同一出口的节点共享 7 天有效的评分。刷新遇到超时、拦截、限流或服务不可用时，原评分在有效期内保留，查询时间不变。出口改变或不匹配时不沿用原评分。

在仓库目录运行 `docker compose up -d --build`，即可启动管理程序和独立的 `iplark` 浏览器服务。该服务使用 `network_mode: none`，仅通过 Unix 套接字连接管理程序。浏览器只可通过待测出口以 HTTPS 访问 `iplark.com`、其子域和官网验证页使用的 `cap.gatix.link`、`cap.gatix.si`。这些站点可以看到待测出口 IP。若只部署主程序（例如使用 `install.sh` 源码安装），缺少浏览器服务时无法发起新的 IPLark 查询，其他功能仍可使用。

#### 部署要求

Linux 部署需要 OpenVPN、curl、iproute2、可用的 TUN 设备和网络管理权限。临时探测使用 `tun1` 至 `tun99` 中的空闲编号及对应的路由表 20001 至 20099，结束时清理本次添加的规则和路由。Systemd 可在 `/etc/default/aimilivpn` 调整参数，Docker 可在 Compose 的 `environment` 中调整。

---

## English

[![Telegram](https://img.shields.io/badge/Telegram-arestemple-2CA5E0?style=flat-square&logo=telegram&logoColor=white)](https://t.me/arestemple)
[![Forum](https://img.shields.io/badge/Forum-339936.xyz-orange?style=flat-square&logo=discourse&logoColor=white)](https://339936.xyz)
[![Email](https://img.shields.io/badge/Bug%20Report-yaohunse7@gmail.com-red?style=flat-square&logo=gmail&logoColor=white)](mailto:yaohunse7@gmail.com)

---

**AimiliVPN** is an intelligent VPN proxy gateway manager designed specifically for Linux VPS (e.g. Ubuntu). It automatically collects open VPNGate nodes, conducts multi-threaded availability testing and latency filtering, establishes secure out-of-band routing via OpenVPN and policy routing to **prevent VPS lockouts**, and hosts a high-performance local SOCKS5/HTTP proxy gateway. It is highly optimized to serve as a residential/unlocked egress node for upstream proxies like 3x-ui / Xray.

### ✨ Key Features

1. ⚡ **Auto-Collection & Multi-Threaded Probing**:
   * Fetches PublicVPNList, VPNGate and AutoOVPN. Ten additional VPNGate sources (AbolDev, Douyuyin, LuckyLukam, Sinspired, Grank, Zdev, Thiha, AJX, Ezedin63 and Aura) require a known official profile template. Set `VPNGATE_SNAPSHOTS_ENABLED=0` to disable all ten. AJX checks the upstream URL, 24-hour timestamp, file size, SHA-256, record count and profile transport details.
   * Grank checks the source, row count and 24-hour timestamp in each Linux, Windows and macOS snapshot. Zdev limits `seen.json` to 16 MiB and accepts records seen within 48 hours. Thiha requires `metadata.json` from the last 24 hours with a row count matching `servers.csv`.
   * `VPNGATE_POOL_ENABLED=1` enables the rolling pools. VPNGate-Skykov pins the catalog and profiles to one GitHub commit, verifies their hashes and checks the official profile template. Set `SKYKOV_POOL_ENABLED=0` to turn off Skykov alone. PublicVPNList and rolling pool profiles are downloaded on demand.
   * Alongside Monosans and ProxyScrape, `EXTRA_PROXY_SOURCES` defaults to `GeoNode,PVLProxy,FreshProxy,IPLocate,Litport,ProxyHealth,HProxy,Proxmint,ProxyMonster,Feix`. Use a comma-separated subset or leave it empty to disable all ten. IPLocate runs only on country refreshes.
   * Each extra directory defaults to 400 candidates (`EXTRA_PROXY_LIMIT`). ProxyScrape defaults to 800 (`PROXYSCRAPE_LIMIT`). Above these limits, selection uses probe history, favors distinct hosts and balances regions.
   * GeoNode starts with two global pages and continues up to six while pages are full. It can add one page per priority region with fewer than two distinct reachable exits, up to five extra pages. When connectivity checks are off, it counts qualifying exits instead. All pages share the same cap after deduplication. Up to one fifth of the cap is reserved for priority regions when the feed exceeds the cap. A regional refresh requests just one page.
   * The full PublicVPNList catalog is retained by default. Set `PUBLICVPNLIST_FILTER_CANDIDATES=1` to enable additional filtering.
   * All sources exclude blocked IP prefixes. Downloaded profiles have size limits, restricted file permissions and hash checks when a digest is available.
   * Checks each exit through a temporary tunnel or upstream proxy. By default, residential or mobile exits must pass provider checks and reach a local purity score of at least 70. The [IPPure check](#ippure-risk-checks) supplies a separate risk score.
   * Scheduled full refreshes target 250 distinct qualifying exits in 65 regions. With connectivity checks enabled, at least 180 must reach the test URL (HTTP 200 or 204), with 65 reachable regions and at least 40 regions with two or more distinct reachable exits. Only a shortfall below 100 qualifying exits or 50 qualifying regions triggers the 90-second refill interval. If either configured target is lower, its threshold follows that target.
   * Each cycle tests up to 160 candidates in batches of 20 with 10 workers. Global cycles with connectivity checks and a budget of at least 20 can use up to one eighth for priority regions with fewer than two reachable exits (`PRIORITY_COUNTRIES=TW,SG,DE,FR,NL`). When the corresponding targets are unmet, up to three eighths go to finding second exits and up to one fifth to untested rolling VPNGate candidates with recent upstream successes. Remaining slots are balanced across regions.
   * Regions with one distinct exit can use up to one quarter of the probe budget for early renewal, by default in the last 32 minutes. Where reachability is missing, otherwise qualifying exits can retry after an hour by default, with longer waits after repeated failures.
   * Filter to unique reachable exits and compare recorded checks over the last 24 hours. The median uses up to 101 successful positive latency readings. Check success rates depend on sampling frequency. Active checks can be buffered for up to five minutes before being saved. With connectivity checks enabled, failover requires a recent confirmed connection. Nodes with four or more checks and less than 50% success temporarily leave automatic selection until their rolling results improve.
2. 🔒 **Anti-Lockout Routing (Policy Routing)**:
   * Directs traffic from the virtual adapter `tun0` to a customized routing table (Table 100) without altering the system's default gateway.
   * Keeps SSH sessions and server administration panels unaffected by the active VPN.
3. **Gateway routing**
   * The local gateway binds OpenVPN traffic to `tun0`. For SOCKS5 or HTTP exits it forwards connections directly to the selected upstream proxy. Failed upstream connections close without falling back to the VPS public address.
4. 🖥️ **Modern Web UI Panel**:
   * Sleek dark/light responsive console (default port `17002`).
   * Provides real-time geolocation, ISP, ASN, latency, and IP-type (residential/datacenter) detection.
   * Filter regions with a single reachable exit or expand the coverage panel. Its map uses approximate regional locations. The 24-hour trend shows reachable exits, reachable regions and regions with backups. `coverage_history.json` keeps one aggregate sample per five-minute interval. When connectivity checks are off, the trend shows qualifying exits and regions only.
   * The stability table lists up to five currently reachable nodes with distinct exit IPs, at least three checks in 24 hours and ≥ 50% success. Ranking uses the smoothed success rate, then fewer drops and lower median latency.
   * Enables manual node selection, blacklist resets, proxy speed-testing, and logs query.
   * Secured by password authentication.
5. 🛠️ **CLI Utility (ml)**:
   * Command-line helper tool `ml` with a menu-driven interface.
   * Provides quick statuses, starts/stops the daemon, resets passwords, and changes bind hosts.

---

### IPPure risk checks

With `IPPURE_ENABLED=1` (default), the service calls [IPPure](https://my.ippure.com/v1/info) through the tunnel or proxy under test. No browser is needed. The reported IP must match the measured exit IP exactly. `IPPURE_URL` defaults to `https://my.ippure.com/v1/info`. Only configure a trusted HTTPS endpoint with the same response format. `IPPURE_TIMEOUT_SECONDS` defaults to 8 seconds per request.

Higher local purity is better. Lower IPPure risk is better. Risk ranges from 0 to 100, including a valid score of zero. By default, scores above `IPPURE_MAX_FRAUD_SCORE=50` disqualify the exit. Some exits may qualify without a score. Missing scores do not imply safety, and scores cannot establish operator trust or logging practices.

The dashboard labels IPPure results separately. Hover over the IPPure badge for the query time. Missing scores show a status such as unavailable or exit mismatch. The scored exit count covers distinct IPs that passed local purity checks. Combine **仅有 IPPure 评分** (scored only) with the region or source filters.

Routine probes reuse complete, valid results for seven days only when both the exit IP and endpoint URL match. Older records without matching information require a fresh check. The scheduler prioritizes regions with only one reachable exit, then refreshes expired scores within the same quarter of the probe budget. Click **复测出口** on the active proxy card to request a new score without using the cache.

### IPLark website checks

**Higher IPLark scores (0–100) are better. Lower IPPure risk scores are better.** IPLark does not affect local purity or automatic failover. Click **查 IPLark** on the active proxy card to check the current exit. For an inactive node, click **检测** in its row. A manual IPLark check leaves the IPPure score unchanged. Select **仅有 IPLark 评分** to show nodes with a valid IPLark score.

Automatic checks cover the active exit and a sample of reachable nodes. Only one IPLark query runs at a time. If the service is busy, it skips that automatic check, so some nodes may have no score. Set the interval to `0` for manual checks only. If the site requires verification, open the official page in a browser connected to the same proxy and compare the displayed IP with the active exit. This manual comparison does not populate the dashboard score.

An isolated Chromium browser opens the [IPLark self-check page](https://iplark.com/check) through the exit under test and clicks **开始检测**. The manager accepts a completed score only when the IP shown on the page matches the measured exit IP. Nodes sharing that exit can reuse the result for seven days. Timeouts, blocked requests, rate limits and temporary service outages preserve the previous valid score without extending its lifetime. A changed or mismatched exit cannot inherit the old score.

Run `docker compose up -d --build` in the repository directory to start the manager and the separate `iplark` browser service. The browser service uses `network_mode: none` and communicates with the manager only through a Unix socket. HTTPS traffic is limited to `iplark.com`, its subdomains and two hosts used by the website's connection check, `cap.gatix.link` and `cap.gatix.si`. These sites see the exit IP under test. A manager-only installation, such as a source installation using `install.sh`, cannot run new IPLark queries without the browser service. Other features continue to work.

| Environment variable | Default | Purpose |
| --- | ---: | --- |
| `IPLARK_ENABLED` | 1 | Enable IPLark website checks. Set to `0` to disable them. |
| `IPLARK_TIMEOUT_SECONDS` | 30 | Timeout in seconds for one IPLark query |
| `IPLARK_AUTO_INTERVAL_SECONDS` | 300 | Interval in seconds between automatic IPLark queries |

### Additional proxy filters

These directories participate in both global and country refreshes. Use ProxyMonster and Feix only for browsing ordinary public web pages. Directory publishers cannot guarantee operator identity or connection security. Keep HTTPS certificate verification enabled and avoid sending sensitive data.

| Directory | Candidate requirements |
| --- | --- |
| Litport | HTTP or SOCKS5, `https=true`, checked within 3 hours, ≥ 50% uptime over 24 hours, ≥ 2 checks and a shared exit count ≤ 2 |
| ProxyHealth | Direct checks within 3 hours, HTTPS support, residential or wireless network, ≥ 2 consecutive successes and `threat=none` |
| HProxy | The feed must show a status change within 24 hours. Only online SOCKS5 or HTTPS entries with ≥ 60% uptime over 24 hours and ≥ 5 checks qualify |
| Proxmint | SOCKS5 entries with ≥ 50% uptime from a snapshot no older than 3 hours |
| [ProxyMonster](https://github.com/proxy-monster/free-proxy-list) | HTTPS or SOCKS5, matching row count, snapshot and checks within 3 hours, ≥ 2 checks and ≥ 50% uptime. Excludes entries marked transparent |
| [Feix](https://github.com/maximilianfeix/free-proxy-list) | HTTP or SOCKS5 checked within 3 hours, ≥ 2 consecutive successes, HTTPS support, `basic`, `confirm`, `content` and `https` checks passed, `hosting=false` and `blocklisted=false` |

### Proxy data attribution

Proxy data from [Proxmint's Free Proxy List](https://proxmint.com/free-proxies) ([source](https://github.com/proxmint/free-proxy-list)), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). AimiliVPN filters, normalizes and deduplicates the data.

### 🚀 Quick Start

To install and deploy AimiliVPN on your **Ubuntu** server, copy and paste the following command:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/baoweise-bot/aimili-vpngate/main/install.sh)
```

---

### Remote SOCKS5 access

Keep the unauthenticated local gateway `127.0.0.1:8317` private. For direct TCP access, restrict port `8318` to your client IP in the cloud and host firewalls. Run `sudo python3 socks5_link.py enable` from this checkout on the Linux host with systemd, Python 3.8+ and curl. This works with either Docker or a native installation. The command prints a private `socks5://user:password@host:8318` URL and checks authentication and egress over loopback. Use `--host vpn.example.org` to override the detected public address.

Use `show` to retrieve the URL, `rotate` to replace credentials or `disable` to remove the separate service before uninstalling. SOCKS5 credentials and traffic travel in cleartext at the proxy layer. Use an encrypted tunnel on untrusted networks.

For an IPv4 TCP multiplexer, `enable --shared-443 --host vpn.example.org` binds only to `127.0.0.1:18446` and advertises 443. Configure Nginx separately using the [stream](deploy/aimili-443.stream) and [njs](deploy/aimili-443.js) templates. Move the existing IPv4 HTTPS listeners to `127.0.0.1:18443` before reloading. No new public port is required.

### 🛠️ CLI Helper Commands

Once installed, use the global command `ml` to launch the interactive helper menu, or use the shortcuts below:
* **`ml status`** or **`ml`**: Check running system status (active nodes, proxy ports, latency, URLs).
* **`ml start`**: Start the gateway service.
* **`ml stop`**: Stop the gateway service (and clean routing tables).
* **`ml restart`**: Restart the service.
* **`ml logs`**: View real-time Systemd output logs.
* **`ml web`**: Toggle Web UI accessibility (127.0.0.1 or 0.0.0.0).
* **`ml port`**: Update the Web Console port.
* **`ml password`**: Regenerate a secure 12-character administration password.
* **`ml uninstall`**: Completely remove the service and repository files from your VPS.

#### 💡 Troubleshooting & First-Time Installation Tips

##### 1. Missing Dependencies on Minimal OS (Ubuntu / Debian)
If you are using a brand new minimal OS, the installation might fail due to missing `curl` or `ca-certificates`. Run the following command to pre-install dependencies:
```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates
```

##### 2. Bypass OS Restrictions for Debian
The script is restricted to Ubuntu by default. For Debian systems, run the following commands to download, patch, and install:
```bash
curl -Ls https://raw.githubusercontent.com/baoweise-bot/aimili-vpngate/main/install.sh -o install.sh
sed -i 's/"${ID:-}"/"ubuntu"/g' install.sh
sudo bash install.sh
```

##### 3. Package Manager Locked (`apt`/`dpkg` Lock Errors)
If you see `Could not get lock /var/lib/dpkg/lock-frontend` or similar busy errors, run these commands to unlock and retry:
```bash
# 1. Stop automatic upgrades & kill active processes
sudo systemctl stop unattended-upgrades 2>/dev/null
sudo killall apt apt-get dpkg 2>/dev/null

# 2. Remove lock files
sudo rm -f /var/lib/dpkg/lock* /var/lib/apt/lists/lock /var/cache/apt/archives/lock

# 3. Repair package states & update
sudo dpkg --configure -a
sudo apt-get update
```
Once done, re-run the installation script.
