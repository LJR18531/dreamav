# dreamav-vaultctl

DreamAV 用户保险库的 Rust 密码学后端。它是独立命令行进程，不加载内核驱动、不联网。

## 构建与测试

```powershell
$tc = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin"
$env:Path = "$tc;$env:Path"
$env:CARGO_HOME = "$env:USERPROFILE\.cargo"
cargo test --offline --manifest-path rust\dreamav-vaultctl\Cargo.toml
cargo build --release --offline --manifest-path rust\dreamav-vaultctl\Cargo.toml
```

发布二进制位于 `target/release/dreamav-vaultctl.exe`。当前实测 193,024 字节（构建工具 Rust 1.100.1，`opt-level=s` + fat LTO + strip）。`packaging/dreamav.spec` 在文件存在时把它放到包内 `rust/dreamav-vaultctl/`。

## 密码学格式

- 用户口令只用于解包随机 256-bit 库 DEK：PBKDF2-HMAC-SHA256（600,000 次，随机 128-bit 盐）→ AES-256-GCM 包裹 DEK；不保存独立口令哈希或自动解锁后门。
- 每个条目有 Python 层随机生成的 256-bit CEK，从 CEK 经 HMAC-SHA256 域分离派生内容密钥/元数据密钥；CEK 只存在内存中，随口令改密不需要重写文件。
- `seal-stdin` / `open-stdout` 采用 1 MiB 分块 AES-256-GCM，避免整文件读入内存和明文临时文件。每个记录有递增 nonce counter，AAD 绑定库 ID、条目 ID、用途、16 字节格式头和序号；最后有一个空明文认证尾标，截断、尾部拼接、重排/跨条目替换都会被拒绝。
- `unwrap` 输出 DEK 到父进程的标准输出管道；口令/密钥从 stdin 读取，不接受命令行 `--password`/`--key` 参数，状态与错误不包含密钥。

## 命令

- `init`：从 stdin 读一行新口令，输出口令包裹元数据 JSON（DEK 不回显）。
- `unwrap --iterations N --salt-hex … --nonce-hex … --wrapped-hex …`：从 stdin 读口令，成功输出 `dek_hex`。
- `rewrap --old-……`：从 stdin 读旧口令、再读新口令，只重包 DEK并生成新盐/nonce。
- `seal --in … --out … --aad-hex …` / `open --in … --out … --aad-hex …`：文件到文件流式加解密（密钥在 stdin 首行）。
- `seal-stdin --out … --aad-hex …` / `open-stdout --in … --aad-hex …`：stdin 首行密钥 hex；前者后续 stdin 为明文字节并输出密文文件，后者把明文写到 stdout。

## 边界

- 不是完整的 UI/调度器；由 `dreamav/user_vault.py` 管配额、原子清单、锁定状态与用户操作。
- 同账户解锁期间的恶意代码、管理员/SYSTEM、内核或引导级攻击不在防护范围内；Python/Rust 进程内存中的密钥不能保证在崩溃/换页时完全抹除。锁库可防止离线读取密文内容，但不能阻止同账户恶意软件删除密文或做离线口令猜测。
- 尚未在真实勒索样本下做端到端行为测试，也未声称“绝对不可破解”。密码学原语来自固定版本的 `aes-gcm`/`hmac`/`sha2`/`rand`/`zeroize`（版本见 Cargo.lock），上线前应做独立密码学审计。
