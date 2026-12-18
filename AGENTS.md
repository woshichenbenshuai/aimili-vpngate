# AimiliVPN 验收依据

节点池的效果看通过纯度策略的独立公网出口 IP 数和实测出口地区数。比较调度效果时对同一份目录使用相同的探测预算，单独报告候选覆盖。

交付行为变更时补充对应回归测试，运行 `python -m unittest discover -v`。调整默认参数时核对 Python、Dockerfile 和 Compose 的配置。

实测隧道依赖 Linux、OpenVPN、TUN 和网络管理权限。验收时确认代理流量走 tun0，临时探测结束后清理路由与进程，主机默认路由保持不变。缺少实测环境时说明模拟验证的范围。
