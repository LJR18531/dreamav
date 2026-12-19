# WESP（Windows Endpoint Security Platform）接入

日期：2026-12-06（初版）；2026-12-19 更新：**官方 API 全面接入、主动防御规则与 R0 对齐已落地，真实运行边界见下文**。

> 2026-12-19 起，本文件只保留总览；逐项结构/规则/解码表和验证边界见：
> - [WESP 官方 API 接入与主动防御规则](WESP_API_INTEGRATION_20261219.md)
> - [DreamAVKernel（R0）与 WESP 能力对齐](R0_WESP_PARITY.md)
> - [DreamAV 内部协作通信协议 v1.0](DREAMAV_INTERNAL_PROTOCOL.md)

## 2026-12-19 更新摘要

- 依据微软官方三份文档（[API 参考](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-api-reference)、[API 概述](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-api-overview)、[调试进程标记](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-debug-process-tagging)）补齐 `dreamav/wesp/constants.py`：46 类事件表、能力位、规则动作/生命周期、过滤器与属性 ID、120 个官方 `Esp*` 导出清单。
- `api.py` 绑定全部 120 个导出并做覆盖自检（本机 `available=120`）；支持类型化过滤器、AND/OR/XOR/NOT、上下文键、集合、规则 `BLOCK` 动作、`ob_create_handle`/`ob_duplicate_handle`、线程远程标志、注册表值名与文件系统进程属性解码。修复了 OB 参数中 `PropertyQuery` 偏移错误（`ProcessInfo` 内 query 位于 `+8` 而非 `+16`），并由新增测试覆盖。
- 新增 `dreamav/wesp/defense.py`：34 条声明式主动防御规则（critical 4 / high 20 / medium 10），覆盖 46 类 WESP 事件中的 38 类（其余 8 类显式归为纯遥测/上下文事件，避免误报）；涵盖进程伪装、用户可写目录落地与启动、LOLBin/编码 PowerShell/恢复与 Defender 篡改命令、远程线程与用户目录线程启动、安全组件进程终止、双扩展名、敏感文件 ACL/属性/映像节/FSCTL/扩展属性、凭据存储文件与注册表访问、注册表持久化/IFEO/服务/安全篡改/配置单元导出、LSASS 与关键进程句柄、启动驱动、可疑管道/邮槽、危险卷 FSCTL；6 条原生 `BLOCK` 规则可在能力允许时由 worker 发布（`wesp.active_block`，默认关闭）。
- 高频无命中事件（线程启停、普通句柄/管道、普通文件系统操作）不再进入 IPC/日志，以降低噪声；Guard 按事件类别写入 `wesp_handle` / `wesp_thread` / `wesp_driver` / `wesp_pipe` / `wesp_registry_rule` / `wesp_file_rule` / `wesp_rule` 审计动作。
- `tagging.py` 新增只读调试进程标记诊断：`/INTEGRITYCHECK`、IFEO `WespPermissions`、令牌安全属性 `WESP://Permission`（class 39，`CLAIM_SECURITY_ATTRIBUTE_V1`）与测试签名状态；内存读取使用安全 `ReadProcessMemory`，避免非法指针异常。
- 自研驱动 `DreamAVKernel` 通过 `dreamav/r0/defense.py` 将驱动事件归一化为与 WESP 相同的 `process_create/process_load_image/thread_create/reg_set_value/reg_create_key` 语义并复用同一规则引擎；原生/部分/不支持能力在 `R0_WESP_PARITY.md` 中如实列出（线程缺 REMOTE 标志、命令行及文件/管道过滤需后续驱动扩展）。
- 新增 `dreamav/ipc/protocol.py` 与 `docs/DREAMAV_INTERNAL_PROTOCOL.md`：本地命名管道协作协议 v1.0（HMAC-SHA256 认证分帧、握手、订阅/发布、规则模拟、IOC、扫描与需本地确认的处置请求），供其他自制杀毒软件及 AI 按测试向量接入。

本机环境：Windows 11 Build `26200.9974`；`espclient.dll`/`wesp.sys` `0.1.0.158348131`；只读探针确认预览版本满足基线且 120 导出齐全。自动化测试 `tests/test_wesp.py`（27 项）与 `tests/test_wesp_defense.py`（57 项）、`tests/test_ipc_protocol.py`（8 项）通过；本轮未在管理员会话中真实注册 WESP 客户端、发布 BLOCK 规则或重建/重载驱动。

## 初版记录（2026-12-06）

## 本机事实

- 最近记录的主机为 Windows 11 25H2（Build 26200.9974）。
- 当时 `espclient.dll` 和 `wesp.sys` 均为 `0.1.0.158348131`。
- 既有管理员会话曾实测客户端注册和连接成功；普通用户注册曾返回 `0x80070005`。这些记录不证明本文列出的全部订阅和字段在当前系统可用。
- 本机 Windows SDK 未找到 WESP 头文件；绑定结构来自版本相关的 `WespConsumerPOC` 公开逆向资料。
- WESP 官方文档仍标为预览版：[API 概述](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-api-overview)、[要求、签名和注册](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-requirements)。

## 接入范围

- `dreamav/wesp/api.py` 提供 `espclient.dll` 绑定、能力查询、规则配置和通知字段解码；`probe.py` 只读探测环境。
- `worker.py` 在独立进程内处理通知；`monitor.py` 管理 worker、事件缓存和清理状态。管理员权限不足时不会启动 worker。
- 基础订阅请求包括进程创建、进程终止、映像加载和部分注册表键事件。`wesp.file_events` 控制 FO_* 文件通知（应用默认配置为开启，默认强度 `deep` 请求创建、写入和清理）；`wesp.all_events` 控制扩展订阅，包含文件系统路径、卷挂载/卸载/FSCTL、管道、mailslot、事务、对象句柄及启动驱动事件。
- 文件通知仅保留用户可写位置中符合扩展名策略的高信号文件；注册表通知仅保留 Run、RunOnce、Winlogon、IFEO、AppInit 等相关键。文件级和注册表级事件会经过这些筛选，不能据此推断其他事件没有发生。
- 进程创建通知可匹配命令行规则并写入 Guard 审计；文件通知交给 Guard 扫描入口，具体扫描和处置结果由 Guard 决定。WESP 接入本身只观察和告警，不提供内核阻断，也不自动结束进程。
- 3001 文件系统事件保留文件对象路径解码。4000 卷挂载和 4002 卷 FSCTL 请求 NT/DOS 路径属性；9000 请求映像路径、注册表路径、发布者和颁发者。4000/4002 属性探测失败保留为未知；只有规则发布成功才登记为可接收。规则发布后仍需收到通知，事件也可能只提供部分字段。
- GUI 按事件类型分开展示能力查询、属性支持、规则创建、规则发布、收件计数、字段状态和 HRESULT。规则已发布但尚未收到事件时，字段标为未验证；不能把事件类型表中的 46 个名称当作 46 类完整解码。
- worker 退出时逐项清理规则和事件队列，并等待清理确认。清理失败或 reader 尚未退出时，主进程保留错误状态并阻止重新启动；会话关闭也不等同于通知对象已显式释放。

## 运行证据与边界

- 既有运行记录确认过 ProcessCreate 收件和命令行规则审计；Volume 4000/4002、Boot 9000 的真实收件及字段完整性尚无新的运行证据。
- 本轮增加的合成通知、能力/属性失败、规则创建/发布失败、字段降级、零收件和清理失败夹具只做了源码审阅，**未运行测试或探针**。它们不证明当前 Windows/WESP 运行时行为。
- 未在隔离 VM 验证不同 Windows/WESP 版本、压力、通知释放、驱动签名或 Driver Verifier。WESP ABI/结构具有版本相关性，接入不代表微软认证。
- 正式部署的成员资格、签名类型和 EKU 要求应以微软当前计划为准；当前记录没有完成正式签名或发布验收。

## 选择后端

配置示例：

```json
{
  "security": { "backend": "wesp" },
  "wesp": { "enabled": true, "client_guid": "..." }
}
```

GUI 可切换 WESP 与自研 R0。R0 文件门控是独立功能，不会因切换后端而自动启停。
