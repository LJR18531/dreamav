#requires -Version 5.1
<#
.SYNOPSIS
  Install and start the DreamAVArp NDIS lightweight filter (test-signed package).
.DESCRIPTION
  Development / test-only installer. Registers DreamAVArp.inf as an NDIS 6.30
  lightweight filter via netcfg (requires an elevated PowerShell, test signing
  enabled and a signed driver package under bin\x64\<Configuration>\DreamAVArpPackage).
  An already-installed running DreamAVArp is left untouched. No boot
  configuration is changed and no unrelated network component is removed.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [switch]$TrustTestCertificate,
    [switch]$ConfirmIsolatedTestVM
)

$ErrorActionPreference = 'Stop'
if (-not $ConfirmIsolatedTestVM) {
    throw '拒绝安装：DreamAVArp 是尚未完成隔离 VM 验收的内核 NDIS 过滤器，本脚本默认不执行任何安装或加载。只在一次性快照/可回滚隔离 VM 中，由操作者显式传入 -ConfirmIsolatedTestVM 后才允许继续。不要在正在使用的真实主机上运行。'
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限。请用“以管理员身份运行”的 PowerShell 执行。'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$output = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    $repoRoot
}
$package = Join-Path $output "bin\x64\$Configuration\DreamAVArpPackage"
$sys = Join-Path $package 'DreamAVArp.sys'
$inf = Join-Path $package 'DreamAVArp.inf'
$cat = Join-Path $package 'DreamAVArp.cat'
if (-not (Test-Path -LiteralPath $cat -PathType Leaf)) {
    $cat = Join-Path $package 'dreamavarp.cat'
}
foreach ($file in @($sys, $inf, $cat)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "找不到完整 DreamAVArp 驱动包文件：$file；请先运行 driver\build-arp.ps1 -Configuration $Configuration 并完成签名"
    }
}

# Never let an old, still-staged 1.0.0 package (the build that crashed the host)
# pass through this installer merely because it has a valid test signature.
$infText = Get-Content -LiteralPath $inf -Raw -Encoding UTF8
$driverVer = [regex]::Match($infText, 'DriverVer\s*=\s*[^,]+,\s*([0-9]+(?:\.[0-9]+){3})')
if (-not $driverVer.Success -or [version]$driverVer.Groups[1].Value -lt [version]'1.0.1.0') {
    throw '拒绝安装：DreamAVArp 包版本低于 1.0.1.0（包含 NDIS OID/RESOURCES 修复）。请重新构建并签名修复版，不要复用旧 oem199/1.0.0 包。'
}

$service = 'DreamAVArp'
$existing = Get-Service -Name $service -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -eq 'Running') {
    throw '拒绝操作：DreamAVArp 服务已在运行。请先在隔离 VM 中核对已加载镜像路径、版本与 SHA-256，并显式停止旧服务后再决定是否升级；本脚本不会把 Running 等同于已验证。'
}

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：测试签名的 DreamAVArp 可能无法加载，需使用正式签名驱动包。'
}
$testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
if ($testSigning -notmatch 'testsigning\s+Yes') {
    throw '当前未启用 testsigning；测试签名的 DreamAVArp 无法加载。请在隔离测试机显式启用 testsigning 并重启后再试。'
}

if ($TrustTestCertificate -and (Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
    $signer = Get-AuthenticodeSignature -LiteralPath $cat
    if (-not $signer.SignerCertificate) {
        throw 'DreamAVArp 驱动目录文件没有可识别的签名证书；请重新构建并签名。'
    }
    $thumbprint = $signer.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) {
        $cert = Get-ChildItem Cert:\CurrentUser\My |
            Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    }
    if (-not $cert) {
        throw 'DreamAVArp 驱动签名证书不在本机 My 证书存储；无法信任测试证书。'
    }
    $certFile = Join-Path $env:TEMP ("DreamAV-TestSigner-{0}.cer" -f [guid]::NewGuid().ToString('N'))
    try {
        Export-Certificate -Cert $cert -FilePath $certFile -Type CERT | Out-Null
        foreach ($store in @('Root', 'TrustedPublisher')) {
            $destination = "Cert:\LocalMachine\$store"
            if (-not (Get-ChildItem $destination | Where-Object { $_.Thumbprint -eq $thumbprint })) {
                Import-Certificate -FilePath $certFile -CertStoreLocation $destination | Out-Null
            }
        }
    } finally {
        if (Test-Path -LiteralPath $certFile) { Remove-Item -LiteralPath $certFile -Force }
    }
}

if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
    throw 'DreamAVArp 驱动目录签名无效；未安装。请使用带 -TrustTestCertificate 的测试安装或提供正式签名包。'
}

$netcfg = Join-Path $env:SystemRoot 'System32\netcfg.exe'
Write-Host '通过 netcfg 安装 DreamAVArp NDIS 轻量筛选器（组件 ID：DreamAVArp）'
& $netcfg -l $inf -c p -i DreamAVArp | Out-Host
$installCode = $LASTEXITCODE
if ($installCode -ne 0) {
    throw "netcfg 安装 DreamAVArp 轻量筛选器失败：退出码 $installCode"
}

$deadline = (Get-Date).AddSeconds(10)
do {
    $installed = Get-Service -Name $service -ErrorAction SilentlyContinue
    if ($installed -and $installed.Status -eq 'Running') { break }
    if ($installed -and $installed.Status -eq 'Stopped') {
        try { Start-Service -Name $service -ErrorAction SilentlyContinue } catch { }
    }
    Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $deadline)
$installed = Get-Service -Name $service -ErrorAction SilentlyContinue
if (-not $installed) {
    throw '未找到 DreamAVArp 服务；请检查 netcfg 安装输出与 INF 安装日志。'
}
if ($installed.Status -ne 'Running') {
    throw "DreamAVArp 服务当前状态为 $($installed.Status)，未进入 RUNNING；请检查驱动程序签名与网络绑定。"
}
Write-Host 'DreamAVArp 已安装并运行；请用合作加载器 drivers.invoke(arp, status) 核对版本与配置。'
