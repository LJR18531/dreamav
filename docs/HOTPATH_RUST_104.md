# 0.0.0.104：BIOS/引导区只读巡检（Rust 下沉）与 R0 引导保护控制面

## 目标

- 把 MBR / GPT / VBR 引导区结构分析下沉到 Rust（`dreamav-core`），旧 DLL 或 Rust 失败时回退到同语义 Python 实现。
- 新增 BIOS/UEFI 启动链只读巡检：固件配置、启动链文件验签/哈希、引导区异常、基线变更历史。
- 把已有内核态 BootGuard（MBR/GPT/启动扇区写拦截）的只读状态、开启/切换、关闭、事件读取能力接入 CLI / WebAPI / 扫描分类。

## Rust 侧改动

- 新增 `rust/dreamav-core/src/bootguard.rs`：
  - MBR：签名/截断/全零盘/引导代码空或高熵（≥7.2）/嵌入 PE/分区表畸形/越界/重叠/Hybrid 保护性分区（0xEE + 普通分区并存）/多活动分区。
  - GPT：主/备头部 CRC32、分区表项 CRC32、签名、头大小、LBA 范围、磁盘边界、主备一致性、备份有效性、保护性 MBR 缺失、分区重叠。备份缓冲区按磁盘尾部（分区表项 + 备份头）读取。
  - VBR：NTFS / FAT / exFAT / BitLocker / ReFS / unknown 识别，BPB 参数校验、跳转指令/签名、引导代码熵、嵌入 PE。
  - 风险权重 critical=60 / high=40 / medium=15 / low=5（封顶 100）；verdict：无异常 clean，有 critical 或分数≥60 malicious，否则 suspicious。
  - 输入限制：sector_size 仅 512/1024/2048/4096；单缓冲区 ≤4 MiB；VBR 最多 64 项；只读解析。
- `lib.rs`：注册 `bootguard` 模块，`system.info` 暴露 `boot` 能力描述，dispatch 新增 `boot.analyze`。
- `dreamav/rust_core.py`：新增 `boot_analyze(...)` 与 `boot_available()`（检查部署 DLL 是否支持 `boot.analyze`）。
- 部署 DLL：`rust/dreamav-core/dreamav_core.dll`（3,049,472 字节，SHA-256 `A1D8A5B9E110C5B3E5258A6EB99FBCFED65D621A5733AF02B87D8C28C9B2FADD`）。

## 新增 `dreamav/scan/boot_guard.py`

- `analyze_boot_buffers(...)`：优先调用 Rust `boot.analyze`，否则完整 Python 回退（`engine="python-fallback"`），单元测试覆盖两者输出逐字段一致。
- `enumerate_live_boot()`：只读打开 `\\.\PhysicalDriveN` 与固定卷；读取 MBR、主/备 GPT、VBR；非管理员/拒绝访问时写入提示而不抛异常。
- `collect_firmware_state()`：读取 BIOS/整机标识、`GetFirmwareType` / PEFirmwareType、Secure Boot、SystemStartOptions（TESTSIGNING / DEBUG / NOINTEGRITYCHECKS 等）、VBS / HVCI、RunAsPPL / RunAsPPLBoot。
- `collect_boot_files()`：覆盖 bootmgfw.efi、bootmgr、winload.efi/.exe、winresume.efi/.exe、ci.dll、bootvid.dll、ntoskrnl.exe、hal.dll、EFI/BIOS BCD；Rust `sha256_file_hex` 取哈希，Authenticode 验签走 `trust.catalog.cached_verify`（可注入 verifier）。
- `audit_boot(...)`：输出固件/启动链文件/磁盘/卷的 finding（`severity`、`issues/codes`、`reasons`、`advice`、`uri` 如 `boot://...`），并支持基线读写：
  - 基线文件默认 `data/security/boot_firmware_baseline.json`，历史 `boot_firmware_history.json`（最多 100 条）。
  - 变更检测：固件标识变化 high、Secure Boot 开启→关闭 critical、测试签名/完整性绕过 high、调试启动 medium、启动链文件哈希变化/缺失 high、MBR 哈希变化 critical、GPT 变化 high、VBR 变化 high。
- `boot_history(...)`：返回倒序基线历史与当前基线时间。

## 集成改动

- 扫描分类：`dreamav/scan/categories.py` 的 `boot` 分类改为可用且 `audit_only=True`（不展开为文件路径）；`category_meta()` 增加 `audit_only` 字段。
- 扫描流水线：`dreamav/gui_web/api.py` 支持 `audit_only` 分类；boot 分类扫描时调用 `audit_boot(record=True)`，将 finding 转为 `ScanResult`（`boot://...` 伪 URI），不进入隔离/自动处置 `_auto_submit_path`，并发送 `boot_audit` 事件。修复了巡检循环变量遮蔽 `index` 导致扫描 done 前崩溃的问题。
- WebAPI：`boot_audit`、`boot_history`；R0 BootGuard：`r0_boot_guard_status`、`r0_set_boot_guard`、`r0_clear_boot_guard`、`r0_boot_guard_events`、`r0_clear_boot_guard_events`，并加入 `server.py` allowlist / 写操作保护列表。
- CLI：
  - `dreamav boot-audit [--all] [--record] [--no-verify] [--json] [--limit N]`
  - `dreamav boot-history [--limit N] [--json]`
  - `dreamav r0 boot-guard-status`
  - `dreamav r0 boot-guard-set {monitor,block} [--protected-bytes N] [--allow-pid PID]...`
  - `dreamav r0 boot-guard-clear`
  - `dreamav r0 boot-guard-events [--limit N]`
  - `dreamav r0 boot-guard-clear-events`

## 验证记录（本机 Windows，2027-01-01）

- Rust：`cargo test --offline --lib` → **120 passed, 0 failed**（原 107 + bootguard 13）。
- Python 新增 `tests/test_boot_guard_104.py` → **10 passed**；`tests/test_scan_categories.py` 已同步更新。
- 实机只读 `audit_boot(record=False)`（非管理员）：
  - 引擎 `rust`，耗时约 1.19s（含首次启动链文件验签），共 18 项：high 2 / medium 1 / low 2 / none 13。
  - 如实检出本机 UEFI Secure Boot 关闭、启动选项含 TESTSIGNING 与 DEBUG、HVCI 未启用、RunAsPPL=0。
  - 非管理员无法打开物理磁盘/卷，`notes` 明确提示“需要管理员权限”；未伪造磁盘结果。
- WebApi 仅 `boot` 分类扫描冒烟（临时基线路径、禁止自动处置）：完成并收到 `boot_audit` / `result` / `done`，`boot://` 结果未触发 `_auto_submit_path`；同时发现并修复了扫描循环变量遮蔽 bug。
- 未在本轮加载内核驱动进行 BootGuard 拦截实测；内核写保护仍需管理员加载 `DreamAVKernel.sys` 后通过 `r0 boot-guard-set block` 启用并验证。

## 限制

- 用户态不直接读写 SPI Flash / 固件 NVRAM；BIOS 保护由固件安全启动配置审计、启动链文件验签/哈希基线，以及 R0 BootGuard 对磁盘头部写入拦截共同构成。
- 物理磁盘原始扇区读取需要管理员权限；普通权限只能巡检固件注册表配置、启动链文件与基线差异。
- 基线变化可能来自合法 BIOS/Windows 更新或分区调整，需要人工确认；确认可信后使用 `boot-audit --record` 重建基线。
