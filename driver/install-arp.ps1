#requires -Version 5.1
<#
.SYNOPSIS
  Install and start the DreamAVArp NDIS lightweight filter (test-signed package).
.DESCRIPTION
  Development / test-only installer. Registers DreamAVArp.inf as an NDIS 6.30
  lightweight filter via netcfg (requires an elevated PowerShell, test signing
  enabled and a signed driver package under bin\x64\<Configuration>\DreamAVArpPackage).
   A mismatched installed or cached image blocks installation. No boot
  configuration is changed and no unrelated network component is removed.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [switch]$TrustTestCertificate
)

$ErrorActionPreference = 'Stop'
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

. (Join-Path $PSScriptRoot 'arp-package.ps1')
$expectedHash = Assert-DreamAVArpPackage -Package $package -Configuration $Configuration -RequireSigned
Assert-DreamAVArpStore -Repository (Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository') -ExpectedHash $expectedHash

function Get-CheckedArpService {
    $driver = Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='DreamAVArp'" -ErrorAction Stop
    if ($driver) {
        $image = ([string]$driver.PathName).Trim('"')
        if (-not $image -or (Get-FileHash -LiteralPath $image -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expectedHash) {
            throw 'DreamAVArp 已注册的镜像与选定驱动包不符，拒绝继续。'
        }
    }
    return $driver
}

$existing = Get-CheckedArpService
if ($existing -and $existing.State -eq 'Running') {
    if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
        throw '现有 ARP 驱动包目录签名无效；拒绝将旧服务视为已验证。'
    }
    Write-Host 'DreamAVArp 服务镜像与选定包一致且处于 RUNNING 状态，跳过重复安装。'
    exit 0
}
if ($existing) {
    throw 'DreamAVArp 服务已存在但未运行；请先核查上次安装及网络绑定，拒绝自动重启。'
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

$checkedHash = Assert-DreamAVArpPackage -Package $package -Configuration $Configuration -RequireSigned
if ($checkedHash -ne $expectedHash) { throw 'ARP 镜像在检查期间发生变化。' }
Assert-DreamAVArpStore -Repository (Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository') -ExpectedHash $expectedHash
if (Get-CheckedArpService) { throw 'ARP 服务在检查期间发生变化；拒绝继续。' }
$netcfg = Join-Path $env:SystemRoot 'System32\netcfg.exe'
Write-Host '通过 netcfg 安装 DreamAVArp NDIS 轻量筛选器（组件 ID：DreamAVArp）'
& $netcfg -l $inf -c s -i DreamAVArp | Out-Host
$installCode = $LASTEXITCODE
if ($installCode -ne 0) {
    throw "netcfg 安装 DreamAVArp 轻量筛选器失败：退出码 $installCode"
}

$deadline = (Get-Date).AddSeconds(10)
do {
    $installed = Get-CheckedArpService
    if ($installed -and $installed.State -eq 'Running') { break }
    Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $deadline)
if (-not $installed) {
    throw '未找到 DreamAVArp 服务；请检查 netcfg 安装输出与 INF 安装日志。'
}
if ($installed.State -ne 'Running') {
    throw "DreamAVArp 服务当前状态为 $($installed.State)，未进入 RUNNING；不会反复启动，请检查签名与网络绑定。"
}
Write-Host 'DreamAVArp 已安装并运行；请用合作加载器 drivers.invoke(arp, status) 核对版本与配置。'
