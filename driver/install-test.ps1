#requires -Version 5.1
<#
.SYNOPSIS
  Install/load the DreamAVKernel test driver. Requires an elevated PowerShell.
.DESCRIPTION
  This is a development/test script, not a production installer. A test-signed
  kernel driver only loads when Windows test signing is enabled and Secure Boot
  is off. Enabling test signing changes boot configuration and requires reboot.
  The script refuses to change boot configuration unless -EnableTestSigning is
  explicitly supplied. This entry point only accepts a finished package;
  -Sign is retained to give legacy callers an explicit error.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
    [string]$OutputRoot = '',
    [switch]$Sign,
    [switch]$TrustTestCertificate,
    [switch]$EnableTestSigning,
    [switch]$Start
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
if ($Sign) {
    throw '安装阶段不再原地重签驱动包。请使用构建阶段已完成签名且清单匹配的包。'
}
. (Join-Path $PSScriptRoot 'kernel-package.ps1')
$releaseDir = Join-Path $output "bin\x64\$Configuration"
$identity = Assert-DreamAVKernelPackage -ReleaseDir $releaseDir -Configuration $Configuration
$expectedPackageId = $identity.PackageId
$packageHash = $identity.Sha256
$package = Join-Path $releaseDir 'DreamAVKernelPackage'
$inf = Join-Path $package 'DreamAVKernel.inf'
$cat = Join-Path $package 'DreamAVKernel.cat'
$service = 'DreamAVKernel'
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$targetSys = Join-Path $env:SystemRoot 'System32\drivers\DreamAVKernel.sys'

function Get-CheckedKernelService {
    if (-not (Test-Path -LiteralPath $serviceKey)) {
        if (Test-Path -LiteralPath $targetSys) {
            throw '内核服务不存在但目标路径已有文件；拒绝覆盖现有镜像。'
        }
        return $null
    }
    $serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
    $parameters = Get-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -ErrorAction Stop
    if ([int]$serviceItem.Type -ne 1 -or [int]$serviceItem.Start -ne 3 -or
        [string]$parameters.DreamAVPackageId -ne $expectedPackageId) {
        throw "现有 $service 服务类型、启动方式或版本与当前包不匹配；拒绝继续。"
    }
    $imagePath = [Environment]::ExpandEnvironmentVariables([string]$serviceItem.ImagePath).Trim('"')
    if ($imagePath.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = Join-Path $env:SystemRoot $imagePath.Substring('\SystemRoot\'.Length)
    } elseif ($imagePath.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = $imagePath.Substring('\??\'.Length)
    }
    if (-not [IO.Path]::IsPathRooted($imagePath) -or
        [IO.Path]::GetFullPath($imagePath) -ne [IO.Path]::GetFullPath($targetSys) -or
        -not (Test-Path -LiteralPath $targetSys -PathType Leaf) -or
        (Get-FileHash -LiteralPath $targetSys -Algorithm SHA256).Hash -ne $packageHash) {
        throw '服务镜像路径或哈希与当前包不匹配；拒绝停止、覆盖或启动。'
    }
    return Get-Service -Name $service -ErrorAction Stop
}

$existing = Get-CheckedKernelService
if ($existing -and $existing.Status -eq 'Running') {
    if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
        throw 'catalog 签名无效；未修改现有服务。'
    }
    Write-Host "$service 已运行；未重复安装，也未停止或替换驱动。"
    return
}
if ($existing -and $existing.Status -ne 'Stopped') { throw '内核服务状态尚不稳定；拒绝继续。' }

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：test signing 驱动无法加载。需在固件中关闭 Secure Boot 后再测试。'
}

$testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
if ($testSigning -notmatch 'testsigning\s+Yes' -and $EnableTestSigning) {
    Write-Warning '即将设置 testsigning on；必须重启后驱动才能加载。'
    bcdedit /set testsigning on | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "设置 testsigning 失败：$LASTEXITCODE" }
    Write-Host '已设置。请重启 Windows，然后重新运行本脚本；驱动服务仍未启动。'
    return
}
if ($Start -and $testSigning -notmatch 'testsigning\s+Yes') {
    throw '启动测试驱动需要先显式启用 test signing 并重启；本次未安装或启动驱动。'
}

if ($TrustTestCertificate) {
    $signature = Get-AuthenticodeSignature -LiteralPath $cat
    if (-not $signature.SignerCertificate) { throw 'catalog 没有可识别的签名证书；拒绝继续。' }
    $thumbprint = $signature.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) { throw 'catalog 签名证书不在本机个人证书存储区。' }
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
        if (Test-Path $certFile) { Remove-Item $certFile -Force }
    }
}

if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
    throw 'catalog 签名无效；控制驱动包未安装。'
}

$checked = Assert-DreamAVKernelPackage -ReleaseDir $releaseDir -Configuration $Configuration
if ($checked.FileHashes -ne $identity.FileHashes) { throw '控制驱动包在检查期间发生变化。' }
if (-not $existing) {
    if (Get-CheckedKernelService) { throw '检查期间出现同名服务，拒绝覆盖。' }
    $rundll = Join-Path $env:SystemRoot 'System32\rundll32.exe'
    Write-Host '通过 DefaultInstall INF 节复制驱动并注册 demand-start 服务'
    $install = Start-Process -FilePath $rundll -ArgumentList @(
        'setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '132', $inf
    ) -Wait -PassThru -NoNewWindow
    if ($install.ExitCode -ne 0) { throw "InstallHinfSection 失败：$($install.ExitCode)" }
}

$verified = Get-CheckedKernelService
if (-not $verified -or $verified.Status -ne 'Stopped') { throw '未找到预期的已停止内核服务；拒绝继续。' }
if ($Start) {
    Write-Host "显式启动 $service"
    & $sc start $service | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc start 失败：$LASTEXITCODE" }
    Get-Service -Name $service | Format-List Name,Status,StartType
} else {
    Write-Host "$service 已安装为 demand-start；未启动或加载。"
}
Write-Host '控制设备状态查询：python -m dreamav.r0 status'
