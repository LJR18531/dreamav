# 高级文件保护（按路径 + 按程序授权）

> 对应驱动版本 `0.18.0.0`（`DreamAVFilter.sys`），协议版本 `11`，用户态管理器
> `dreamav/guard/file_access.py`。

## 能力概述

高级文件保护用于保护指定文件或文件夹：

- 受保护的**文件夹**覆盖其自身和全部子项；受保护的**文件**覆盖自身及备用数据流（ADS）。
- 只有被显式授权的可执行程序才能访问受保护路径，权限细分为四项可自由组合的权限位：
  - **读取 `READ=1`**：打开读取、列目录、执行、读取扩展属性。
  - **修改 `WRITE=2`**：写入、覆盖、创建新文件/子目录、修改属性/扩展属性、更改 ACL、写入目录句柄。
  - **删除 `DELETE=4`**：删除文件/目录、`FILE_DELETE_CHILD`（删除子项）。
  - **重命名 `RENAME=8`**：对文件或目录执行重命名/移动（`SetInformation` 的文件重命名信息，同时校验源与目标路径）。
  - 常用预设：只读（1）、完全控制（15）；界面可逐项勾选任意组合（如「读取+删除+重命名」而禁止写入）。
- **元数据探测不误伤**：仅请求 `FILE_READ_ATTRIBUTES` 等属性/存在性探测（`Need == 0`）时，只要该进程在规则中被授予任意非零权限即放行，未授权程序仍拒绝；内容读取/写入/删除/重命名分别按独立权限位校验。
- **目录句柄不要求修改权限**：打开受保护目录句柄时携带的 `FILE_WRITE_DATA`/`FILE_APPEND_DATA` 对应 `FILE_ADD_FILE`/`FILE_ADD_SUBDIRECTORY`，不直接修改内容，打开阶段不要求 `WRITE`；随后子项创建、写入、删除、重命名在各自内核回调中按实际权限位校验。这样仅授予「重命名」的程序也能在受保护目录内完成改名（系统会先以 `FILE_ADD_FILE` 打开父目录核对目标目录可写性）。
- **其他所有用户态程序**——资源管理器、cmd、PowerShell、任务管理器、脚本宿主，以及以管理员身份启动的未授权程序——都会被内核直接拒绝访问，**包括当前登录用户自己**。
- DreamAV 后端/管理进程保留管理通道；关闭或退出 DreamAV 时内核策略自动解除，下次启动且策略仍为启用状态时自动重新下发。

## 内核实现与防绕过

`driver/DreamAVFilter/FilterProtocol.h` 新增独立保护端口 `\DreamAVFilterProtectPort`（单连接）与命令 `5–10`：

| 命令 | 作用 |
| --- | --- |
| 5 `BEGIN` | 开始一次原子策略重下发，清空暂存区 |
| 6 `ADD_RULE` | 添加一条受保护路径规则（目录/文件） |
| 7 `ADD_PROCESS` | 为某条规则添加按进程完整路径匹配的授权及其权限 |
| 8 `COMMIT` | 原子切换生效策略并递增代际号 |
| 9 `STATUS` | 查询内核生效规则数、授权进程数、拦截/放行统计 |
| 10 `CLEAR` | 清空策略并关闭保护 |

协议结构：`DREAMAV_ACCESS_STATUS` 80 字节；单条规则路径最长 400 字符，单进程路径最长 300 字符；**规则条数与每条规则的授权程序数不设固定上限**，驱动使用动态规则池：规则指针数组和每条规则的授权程序数组均按需翻倍扩容（NonPagedPoolNx），仅受系统内存限制，内存不足时返回 `STATUS_INSUFFICIENT_RESOURCES`（界面显示“不限”）；清空或替换策略后完整释放。实机已提交 600 条规则 / 单规则 24 个授权程序（超过旧 512/16 固定上限）并正常清空。

内核侧关键点：

- **最具体路径规则优先**：目录规则覆盖子项；文件规则覆盖同路径及 ADS。
- **进程精确匹配**：授权按 `SeLocateProcessImageName` 取得的完整 NT 路径匹配，不按进程名、Publisher 或子进程继承。
- **四项权限位独立校验**：打开阶段按访问掩码区分 `READ`/`WRITE`/`DELETE`（`DELETE`、`FILE_DELETE_CHILD`、`FILE_DELETE_ON_CLOSE`），`SetInformation` 阶段对重命名请求校验 `RENAME`（并同时检查目标路径与嵌套规则），删除类 `SetInformation` 校验 `DELETE`，写/改属性/ACL 类回调校验 `WRITE`。
- **写前复核**：对已打开句柄的写操作通过 `FLT_STREAMHANDLE_CONTEXT` 再次校验权限，避免借已读句柄升级为写。
- **控制器免拦截**：DreamAV 控制器/broker 进程保留管理通道，避免把自己锁死。
- **驱动签名与实机验证**：Release 驱动使用项目证书 `dreamav.pfx` 签名（`Valid`，测试签名模式 `TESTSIGNING`，Secure Boot 关闭），通过 `tools/run_filter_real_test_elevated.ps1` 在真实机器安装、加载、验证后再卸载；`tools/verify_filter_access.py` 覆盖 6 条独立权限规则（只读/只改/只删/读+删/读+删+重命名/完全控制）以及 600 条规则 / 单规则 24 个授权程序的动态扩容与释放，共 30 项全部通过。

## 用户态管理

`dreamav/guard/file_access.py`：

- 路径/进程校验：仅允许本地固定/可移动盘符；拒绝根目录、网络路径、ADS、符号链接/目录联接/路径别名；拒绝 Windows、Program Files、ProgramData、用户目录根等系统关键目录及其祖先，避免系统不可用。
- `FilterAccessTransport`：通过独立保护端口以 `access_begin → add_rule/add_process → access_commit` 事务式下发；失败时重新 begin 清空暂存，连接失败会区分“端口被占用 / 驱动版本过旧 / 驱动未加载或权限不足”。
- `FileAccessManager`：
  - 策略原子持久化到 `data/guard/file_access.json`（含事务回滚）；
  - 支持状态、启用/停用、添加/移除路径、按权限位授权（读取/修改/删除/重命名任意组合）、撤销授权、重新下发、关闭；
  - 最近事件合并持久化日志与内存去重，审计写入 `data/logs/file_access.jsonl`；
  - 规则条数与每条规则的授权程序数不设固定上限（每条授权带 1–15 权限掩码），仅受系统内存限制。

## HTTP API 与安全

`dreamav/gui_web/server.py` 增加白名单：

- 读接口：`file_protect_status`、`file_protect_events`。
- 写接口：`file_protect_enable/disable/add/remove/grant/revoke/reapply` 及选择器 `file_protect_pick_file/folder/program`。
- 配置变更（enable/disable/add/remove/grant/revoke/reapply）纳入 `_ACCESS_PROTECTED`，需要 DreamAV 访问密码验证；写请求均要求本地会话与 Host/Origin 校验。
- `ApiServer.start()` 启动时自动重放已启用策略；`stop()` 停止并释放保护连接。

## 界面

WebUI 左侧导航新增「高级文件保护」面板：

- 状态 hero（生效中/未启用/降级、驱动连接提示）、启用/停用/重新下发/刷新；
- 拦截统计卡片（拦截总数、打开/列目录、读取、写入/改删、已放行）；
- 受保护路径列表：状态、路径、已授权程序及权限、逐程序勾选读取/修改/删除/重命名、撤销、移除保护；
- 添加文件…/添加文件夹…/手动粘贴路径（自动识别类型）；
- 保护状态与内核统计（端口连接、规则/程序数、代际号、最近同步、解析异常、PID）；
- 工作原理/自救提醒与最近操作记录；
- 全部重大操作走 `secureConfirm`（C# WebView 宿主为安全桌面确认，无桥时降级页内确认）。

## 测试与构建

- 单元测试：`tests/test_file_access.py`（路径/进程校验、权限模型、事务下发、持久化回滚、审计事件、失败分支、API 白名单与访问保护），全量 `pytest tests` 已在本地通过。
- 驱动构建：`driver/build-filter.ps1 -Configuration Release -Clean` 会构建并用 `dreamav.pfx` 签名（`Valid`）；`-SkipSign` 可生成未签名调试版。
- **注意**：当前为测试签名驱动（`TESTSIGNING`，Secure Boot 关闭）并已在真实机器完成加载与 31 项内核拦截验证；安全桌面相关弹窗为人工交互路径，自动化测试覆盖请求协议与失败拒绝，未自动点击真实安全桌面窗口。未加载驱动时界面会提示“内核保护端口未就绪/驱动未加载或权限不足”，策略管理与界面仍可使用只读状态与配置。