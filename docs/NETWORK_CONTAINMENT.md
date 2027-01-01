# 云镜网络遏制：C2 IP 封禁

> 目标：云镜动态沙箱确认样本执行并外联后，把报告中**明确列出的公网 IP**
> 变成可撤销的 Windows 防火墙封禁，而不是只显示一条报告。

## 1. 能力与触发条件

- 输入：`CloudMirrorResult.iocs` 中 `type` 为 `ip`/`ips`/`ipv4`/`ipv6`/
  `address`/`remote_ip` 等明确 IP 类型的值；也接受 `1.2.3.4:443`、`[IPv6]:443`
  和含 IP 的 URL。
- 输出：`New-NetFirewallRule` 创建的出站 Block 规则（Windows 防火墙/WFP 后端，
  不是自定义 WFP callout），DisplayName 以 `DreamAV-WFP-NET-` 开头。
- 自动触发必须同时满足：
  1. 云镜任务 `status=completed`；
  2. `mode=dynamic` 且 `capture.sampleExecuted=true`；
  3. 云镜结论在 `cloudmirror.auto_block_network_verdicts`（默认 `malicious`）；
  4. 配置 `cloudmirror.auto_block_network=true`。
- 静态报告、未实际执行的样本、`suspicious` 默认都**不会**自动封禁；避免把样本
  里的配置字符串当真实外联。
- 私网、回环、链路本地、保留/文档地址、组播和常见公共 DNS 地址一律不封禁。
- 只封 IP，不解析域名、不抓包、不做 DNS 劫持或 HTTPS 中间人。

## 2. 开关与配置

```json
"cloudmirror": {
  "auto_block_network": false,
  "auto_block_network_verdicts": ["malicious"]
}
```

默认关闭。GUI「云镜任务中心」有「恶意 C2 IP 封禁（仅动态沙箱）」复选框；
也可通过 API/CLI 手动操作。

## 3. 命令行

```powershell
# 查看当前由 DreamAV 记录的封禁
python -m dreamav cloudmirror blocks

# 手动封禁/解封一个公网 IP（需要管理员权限）
python -m dreamav cloudmirror block-ip 93.184.216.34 --reason "手工研判"
python -m dreamav cloudmirror unblock-ip 93.184.216.34

# 解封 DreamAV 记录的全部网络封禁
python -m dreamav cloudmirror clear-blocks
```

`block-ip` 对私网/DNS 地址会拒绝并返回原因；防火墙创建失败会返回真实错误。
`blocks` 只读本地记录，不代表系统防火墙当前一定存在该规则。

## 4. API

```text
cloudmirror_network_blocks()                 列出 DreamAV 记录的网络封禁
cloudmirror_block_network([...], reason)     手动封禁公网 IP
cloudmirror_unblock_network(address)         解封单个 IP
cloudmirror_clear_network_blocks()           解封全部记录
```

任务记录的 `actions[]` 会包含：

```json
{"action": "block-network", "ok": true,
 "added": ["93.184.216.34"], "skipped": [], "errors": []}
```

`counters.blocked_network` 统计自动/手动新增的 IP 数；安全日志的「结果」列
会显示「已封禁网络」，详情含封禁 IP。

## 5. 持久化与撤销

- 记录文件：`data/cloudmirror/network_blocks.json`（版本 1，原子写）。
- 记录用于去重、展示和撤销，不是防火墙状态的镜像；手动删规则、重装系统、
  防火墙服务异常后可能失配。
- `clear_network_blocks` 只删除记录中保存的 `DreamAV-WFP-NET-*` 规则；
  `wfp.unblock` 拒绝删除其他前缀的规则。
- 保存记录失败时，会尽力回滚刚创建的防火墙规则；回滚失败会返回错误，不谎报成功。
- 规则会持续存在，直到用户解封或手动删除；应用退出不会自动解封。

## 6. 限制

1. 需要管理员权限；非管理员时 `New-NetFirewallRule` 失败，任务记录会写明。
2. 只阻止出站 IP 连接，不覆盖域名、DNS、TLS SNI 或进程级白名单绕过。
3. 动态报告中的 IP 仍可能来自样本硬编码的合法服务；自动开关默认关闭，
   并额外要求样本确实执行，仍建议在重要环境先人工复核。
4. 若目标使用 CDN/共享出口，封 IP 可能影响同 IP 的其他正常服务。
5. 不是「云镜 100% 行为覆盖」：报告没采集到的外联不会凭空出现。

## 7. 测试

`tests/test_cloudmirror_netblock.py` 用注入的假防火墙验证：

- 公网 IP 解析，以及私网/文档地址/公共 DNS 拒绝；
- 只读取明确 IP 类型，不误把 domains/urls 当 IP；
- 封禁、去重、持久化重载、解封、全量清理；
- 部分失败与非法输入的真实错误路径。

`tests/test_cloudmirror_autopilot.py` 验证自动触发只在动态且实际执行时发生；
静态报告不触发。所有测试都不修改真实防火墙。
