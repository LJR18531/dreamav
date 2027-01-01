# DreamAV 合作加载器（Partner Loader）

面向第三方安全合作方的可执行代理：独占 DreamAV 驱动设备与 WESP 句柄，对外暴露
DreamAV 内部通信协议（命名管道 / Unix 本地套接字），把合作伙伴自己编写的
`dreamav.rule.v1` 规则、高级文件保护、网络控制、自保护声明和全驱动调用落到
DreamAV 内核能力上。

**本加载器不内置任何安全规则或内置策略层，零内置规则、零内置文件/网络策略、
零内置受保护进程列表。** 所有规则均由合作方通过 `rules.create/update/...` 编写、
签名归属到各自 `peer_id`；`builtin.` 仅作为保留命名空间存在，防止旧规则 ID 冲突。
`rules.builtins` 仅为兼容保留，恒返回 `count=0` 与 `deprecated=true`。

- 文档：`docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md`、`docs/DREAMAV_PARTNER_LOADER.md`
- 协议：`docs/DREAMAV_INTERNAL_PROTOCOL.md`（v1.1 修订）
- 许可证：**DreamAV Partner Loader Source-Available Proprietary License 1.1（DreamAV 合作加载器源码可见私有许可协议 1.1，SPDX：`LicenseRef-DreamAV-Partner-Proprietary-1.1`，非开源、非 OSI 许可）**，见 `LICENSE`，仅覆盖本目录的合作加载器代码及其协议/接入文档、示例和规则模板；`driver/` 闭源专有，适用 `driver/LICENSE`。本目录与根目录统一采用 DreamAV 私有许可：公开分发、发布修改版（源码或二进制）、商业使用、SaaS/托管、销售或捆绑均须事先获得书面许可；**仅 Anthropic Claude 及其关联、代理服务被排除，其他 AI 系统与提供方（OpenAI、Gemini、DeepSeek、通义千问、豆包、Kimi、Grok、Llama、Mistral 等）允许按本许可使用本作品。** 分发时须完整附带 `LICENSE`，不得移除版权、许可或权利管理标识。

## 快速启动

```powershell
# 管理员 / SYSTEM；真实驱动模式，默认开启加载器自保护
python -m dreamav.partner serve --rules-dir C:\DreamAV\peers\rules `
  --peers C:\DreamAV\peers\peers.json --feature-dir C:\DreamAV\peers\features `
  --loader-pid $PID
```

Windows 10 / 低于 build 22000 的系统：`drivers.status` 会标记 `wesp.available=false`，
`drivers.invoke(wesp, ...)` / `wesp.*` 返回明确 `WESP unavailable` 错误；启动日志与
`system.info` 也会提示 WESP 不可用。加载器与自研驱动（kernel/filter/wfp/arp/guard/api_guard）
不受影响。

完整协议、启动/退出顺序、BootGuard（MBR/GPT/启动扇区）、DreamAVArp（ARP 欺骗防护）、DreamAVApiGuard（内核态 API 拦截）
和权限矩阵见上述文档。

后台轮询（默认 0.05 秒）会同时排空内核通用事件与 BootGuard/ARP/DreamAVApiGuard 事件环并送入合作方
规则引擎（API Guard 事件归一化为 `api_guard_event`，驱动未加载时仅该项 `available=false` 不使 poll 失败）；`events.poll` 也会同步排空并返回 `guard_poll` 状态。
`serve --load-driver` / `load-driver` 默认安装 `kernel,filter,wfp,arp,api_guard` 五个组件（ARP 通过
`driver/install-arp.ps1` 的 `netcfg` 流程，API 内核拦截驱动通过 `driver/install-api-guard.ps1`），`DreamAVGuard` 仍按 WFP 构建脚本单独安装。

## API 级主动防御（零内置规则）

加载器提供 `api_guard.status`、`api_guard.set_policy`、`api_guard.evaluate` 网关：
合作方用 `dreamav.rule.v1` 编写 `events=["api_call"]` 规则（可使用 `api_call_guard`
模板），同步 API 钩子上报 `synchronous=true` 时可在调用前获得 `decision.block=true`，
异步 ETW-TI 事件只告警或按规则在 `protect` 模式终止调用方。`protect` 模式需显式
`confirm=true`；终止调用方前拒绝系统/加载器/已声明保护进程。加载器本身不内置任何
API 检测规则。详见 `docs/API_ACTIVE_DEFENSE_20261225.md`。

内核态拦截由 `drivers.invoke(driver="api_guard", ...)` 调用 `DreamAVApiGuard.sys` 1.3.0
多租户驱动（合作加载器固定使用合作租户 owner 1；DreamAV 主程序直接使用系统租户 owner 0，
两租户规则/模式/锚点/事件环相互隔离，共享 32 条规则总池且池满返回冲突不驱逐）。旧单租户
驱动返回 `ERR_CONFLICT(driver_version_conflict)`；完整多租户与主程序直连说明见
`docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md`。
（零内置规则，合作租户最多使用共享 32 条总池中剩余容量：进程/线程句柄权限剥离、注册表写/删/建/重命名/安全/恢复、
进程创建拒绝；`set_anchor` 建议绑定 `"loader"`，同时锁定合作租户事件读取/清空；`GET_RULES` 仅管理员读写句柄可读；
事件携带 `owner_id/owner`，由后台轮询与 `events.poll` 自动归一化为 `api_guard_event` 进入规则引擎，可用 `kernel_api_guard` 模板；
池满返回 `ERR_CONFLICT(rule_capacity_exhausted)` 且不驱逐系统租户；
详细动作、权限与启动/退出顺序见 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 13 节；实机多租户/拦截/锚点测试 9 项通过）。