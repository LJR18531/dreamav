# Windows Catalog 签名校验与系统核心映像完整性

日期：2027-01-01
模块：`dreamav/trust/catalog.py`、`dreamav/guard/system_integrity.py`、`dreamav/guard/context.py`、`dreamav/guard/trust.py`

## 1. 背景

`WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` 的文件模式只校验 PE 内嵌证书表。Windows 系统目录大量核心文件只有 Catalog 签名（PE 内没有证书表），旧逻辑因此只能依赖“System32 + Microsoft 版本信息”降级判断，无法真正证明文件内容与 Microsoft 签名目录一致。

## 2. 新增 Catalog 校验

- `dreamav/trust/catalog.py`：
  - `CryptCATAdminAcquireContext2(..., "SHA256", ...)` 优先计算 SHA-256 文件哈希，失败回退传统 `CryptCATAdminAcquireContext` + `CryptCATAdminCalcHashFromFileHandle`（SHA-1）。
  - `CryptCATAdminEnumCatalogFromHash` 枚举全部匹配 catalog；`CryptCATCatalogInfoFromContext` 取 catalog 路径。
  - 以 `WINTRUST_CATALOG_INFO`（文件哈希、catalog 路径、成员 tag、hMemberFile、hCatAdmin）调用 `WinVerifyTrust`，离线缓存策略（`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`），不联网。
  - 返回 `{ok, verified, hr, catalog, member_tag, hash_algorithm, path, error}`。
  - `verify_file_trust()`：先内嵌签名、再 Catalog；`cached_verify()` 按路径/大小/mtime 缓存。
- `dreamav/guard/context.py`：
  - `assess()` 在嵌入式签名失败后继续 Catalog 校验；通过时 `signed="trusted"`、`signature_kind="catalog"`、`catalog_path=<.cat>`、`signature_rc=0`。
  - `TargetRisk` 新增 `signature_kind`、`catalog_path` 字段并进入 `to_dict()`。
  - 系统目录 + Microsoft 版本信息仅在 Catalog 校验未通过时作为降级证据，并明确标注“Catalog 校验未通过，降级信任”。
- `dreamav/guard/trust.py`：
  - `evaluate()` 的 `_signature_state()` 对所有文件尝试 Catalog 校验（不再只看系统目录），系统目录与第三方 catalog 签名文件都可得到真实签名类型；仍保留旧 `trusted_signers.catalog_trusted` 兜底。
- `dreamav/trust/__init__.py` 导出 `verify_catalog`、`verify_file_trust`、`cached_verify`。

## 3. 系统核心映像完整性基线

- 新增 `dreamav/guard/system_integrity.py`：
  - 默认覆盖 18 个核心文件：`lsass.exe`、`services.exe`、`svchost.exe`、`winlogon.exe`、`csrss.exe`、`smss.exe`、`wininit.exe`、`spoolsv.exe`、`kernel32.dll`、`ntdll.dll`、`kernelbase.dll`、`advapi32.dll`、`user32.dll`、`gdi32.dll`、`rpcrt4.dll`、`sechost.dll`、`bcrypt.dll`、`explorer.exe`。
  - `check_system_integrity(system_root=..., files=..., verifier=...)`：逐个做嵌入式 → Catalog 校验，按路径/大小/mtime 缓存；缺失 → `system_integrity.missing`（high，84），校验失败 → `system_integrity.tampered`（critical，96）。
  - 返回 `ok / checked / verified / failed / missing / tampered / missing_paths / results / findings / severity`。
  - `verifier` 参数可注入测试替身，不依赖真实系统目录。

## 4. 实测与测试

- 实测 `C:\Windows\System32\notepad.exe`：`verify_catalog` 返回 `verified=true`，命中 `Microsoft-Windows-Notepad-System-FoD-Package...cat`，`hash_algorithm=SHA256`，member tag 为文件 SHA-256 大写十六进制；实测采用大写 tag 时 `WinVerifyTrust` 返回 `0x0`。
- 实测无签名临时文件：`verified=false`，未匹配 catalog。
- `tests/test_catalog_trust.py`：真实系统文件 Catalog 校验、无签名负例、统一信任入口、Context 与 Trust 接入（monkeypatch）及活体系统文件校验。
- `tests/test_guard_context.py`、`tests/test_guard_trust.py`、`tests/test_trusted_signers.py` 与新增测试合计 **45 passed**。
- `tests/test_system_integrity.py`：篡改/缺失/通过/缓存/异常替身 + 活体 `ntdll.dll`、`kernel32.dll`、`cmd.exe` 全部 Catalog 验证通过，**4 passed**。
- 未修改驱动；不涉及管理员权限。Catalog 校验依赖 Windows 本机 CatRoot 数据库，非 Windows 平台直接返回不可用错误。
