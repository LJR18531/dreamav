# 网络连接、过滤和离线抓包

> 更新于 2026-12-19。代码入口：`dreamav/scan/netmon.py`、`dreamav/network/`、`net-analyze`。

## 当前连接

「主动防御」中的连接视图列出进程、PID、本地和远端地址、状态、协议族、TCP/UDP、用户可写路径提示及签名线索。默认过滤回环和 `TIME_WAIT`。签名信息只是线索，不证明进程安全或恶意。

用户可定位可执行文件，也可在二次确认后结束进程；关键系统进程、会话核心进程和 DreamAV 自身会被拒绝，操作写入本机审计。普通用户下 `psutil.net_connections()` 可能只能看到部分连接或返回 `AccessDenied`，界面会显示可见性限制。

API：`network_connections(limit=200, include_loopback=False)`，返回 JSON；失败时返回 `ok=false` 和错误信息。

## 网络规则后端

网络控制面板要求 DreamAVWfp 1.2.0 的默认拒绝能力；驱动不可用时会报告不可用，不会回退到 Windows 防火墙。ALE 规则按 IP/CIDR、端口、TCP/UDP、方向和应用路径匹配新连接授权，不检查包内容，也不会强制现有连接重新授权。

云镜 C2 IP 封禁和 Guard 单 IP 封禁是独立路径，仍可能依据各自状态使用 Windows 防火墙规则；它们不是网络控制面板的默认拒绝策略。驱动写入失败时不会把同一次调用转交另一后端。

后端负责管理自己的规则；网络控制面板不修改系统防火墙全局配置，也不依靠防火墙 profile 开关。WESP 事件观察和连接列表不能替代网络阻断。

## 离线应用层分析

运行 `python -m dreamav net-analyze <本地抓包文件> [--rules <JSON规则文件>]` 分析 PCAP 或 PCAPNG；不实时抓包，不改变防火墙或驱动状态。TCP 从 SYN 建立流并固定建流时的策略快照；UDP 按每个数据报处理时的策略快照。非法候选规则不会替换当前快照。

当前解析范围是明文 HTTP/1 Host 与 URL、DNS 查询/响应（UDP 和 TCP）以及 TLS ClientHello 的可见 SNI。支持分段与乱序 TCP 数据重组，并对不一致重传、流缓存和空闲时间设限。ECH 内层名称不可见时，不以外层 SNI 匹配内层域名规则；不解析 HTTPS 正文、HTTP/2 或 QUIC，也不重组 IP 分片。

`tests/test_netmon.py` 中包含离线合成协议和抓包夹具；本轮只静态审阅，未运行测试、CLI 或动态探针，不能据此宣称运行验收通过。

## ETW

ETW 卡通过 logman/tracerpt 捕获 provider。既有记录中 PowerShell provider 可解析；ETW-TI 是受保护 provider，即使管理员和 testsigning 环境也曾收到 `Access denied`。本轮未重做该运行验证。
