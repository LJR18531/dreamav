# DreamAV 测试驱动签名记录

日期：2026-12-05  
厂商：**DreamAV**  
核心架构：**LJR&YJH Center**  
测试证书签名组织：LJR（证书 O=LJR；这是自签测试证书的组织字段，不是厂商名）  
性质：**自签名测试证书**，不是生产/WHQL/EV 证书。

## 文件

| 文件 | 用途 |
|---|---|
| `dreamav.cer` | 公共证书（DER） |
| `dreamav.pfx` | 含私钥的 PFX，测试签名用 |
| `dreamav.pfx.password` | PFX 密码，已限制为当前用户读取；用完建议删除 |
| `bin/x64/Debug/DreamAVKernel.sys` | 控制驱动，已签名 |
| `bin/x64/Debug/DreamAVKernelPackage/dreamavkernel.cat` | 控制驱动目录，已签名 |
| `bin/x64/Debug/DreamAVFilter.sys` | 过滤驱动，已签名 |
| `bin/x64/Debug/DreamAVFilterPackage/dreamavfilter.cat` | 过滤驱动目录，已签名 |

证书主题：

```text
CN=dreamav, O=LJR, OU=DreamAV
```

指纹：

```text
312BB916573AEF42FDF1995CB96EDB8B13E3B8BD
```

有效期：2029-12-05。

## 签名验证

```powershell
Get-AuthenticodeSignature bin\x64\Debug\DreamAVKernel.sys
Get-AuthenticodeSignature bin\x64\Debug\DreamAVKernelPackage\dreamavkernel.cat
Get-AuthenticodeSignature bin\x64\Debug\DreamAVFilter.sys
Get-AuthenticodeSignature bin\x64\Debug\DreamAVFilterPackage\dreamavfilter.cat
```

四个文件当前状态：`Valid`。

签名算法：SHA256。未加时间戳；测试证书到期后签名会失效。

## 手动签名

```powershell
$pfx = "E:\le\0Safe\my2dream\dreamav.pfx"
$pwd = Get-Content "E:\le\0Safe\my2dream\dreamav.pfx.password" -Raw
$signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"

& $signtool sign /fd SHA256 /f $pfx /p $pwd /v bin\x64\Debug\DreamAVKernel.sys
& $signtool verify /pa /all bin\x64\Debug\DreamAVKernel.sys
```

## 重要限制

- 这是测试证书，不是生产签名；不能替代 EV/WHQL/微软驱动签名。
- 证书已导入本机 `LocalMachine\Root` 和 `LocalMachine\TrustedPublisher` 以便测试验证。
  如不打算测试，请移除：
  ```powershell
  certutil -delstore Root 312BB916573AEF42FDF1995CB96EDB8B13E3B8BD
  certutil -delstore TrustedPublisher 312BB916573AEF42FDF1995CB96EDB8B13E3B8BD
  ```
- 驱动只完成了编译和签名，**没有安装、没有加载、没有运行测试**。
- 加载测试驱动仍需要 `testsigning`/Secure Boot 策略和隔离测试机；不要在日常主机加载。
- PFX 私钥和密码文件不要提交到公开仓库。


## 自动签名

驱动构建脚本现在默认自动签名：

```powershell
.\driver\build.ps1 -Configuration Release
.\driver\build-filter.ps1 -Configuration Release
```

没有 PFX 时构建继续但打印警告；CI 可加 `-RequireSign`。显式跳过用 `-SkipSign`。

签名顺序：

```text
编译 .sys
  → 签名 .sys
  → 生成 catalog（基于已签名 .sys）
  → 签名 catalog
  → signtool verify /pa /all
```
