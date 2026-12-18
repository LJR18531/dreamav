#requires -Version 5.1
<#
.SYNOPSIS
  Install and start the DreamAVWfp test-signed callout driver.
.DESCRIPTION
  Development / test-only installer. Uses pnputil to stage the signed driver
  package, then starts the demand-start service DreamAVWfp. It never deletes
  an existing package or changes boot configuration. Requires an elevated
  PowerShell and test signing enabled (test-signed driver).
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
$package = Join-Path $output "bin\x64\$Configuration\DreamAVWfpPackage"
$sys = Join-Path $package 'DreamAVWfp.sys'
$inf = Join-Path $package 'DreamAVWfp.inf'
$cat = Join-Path $package 'dreamavwfp.cat'
if (-not (Test-Path $cat -PathType Leaf)) {
    $cat = Join-Path $package 'DreamAVWfp.cat'
}
foreach ($file in @($sys, $inf, $cat)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "找不到完整 WFP 驱动包文件：$file；请先运行 driver\build-wfp.ps1 -Configuration $Configuration"
    }
}

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：测试签名的 DreamAVWfp 可能无法加载，需使用正式签名驱动包。'
}
$testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
if ($testSigning -notmatch 'testsigning\s+Yes') {
    throw '当前未启用 testsigning；测试签名的 DreamAVWfp 无法加载。请在隔离测试机显式启用 testsigning 并重启后再试。'
}

if ($TrustTestCertificate) {
    $signer = Get-AuthenticodeSignature -LiteralPath $cat
    if (-not $signer.SignerCertificate) {
        throw 'WFP 驱动目录文件没有可识别的签名证书；请重新构建并签名。'
    }
    $thumbprint = $signer.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) {
        throw 'WFP 驱动签名证书不在本机 LocalMachine\My；无法信任测试证书。'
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
    throw 'WFP 驱动目录签名无效；未安装。请使用带 -TrustTestCertificate 的测试安装或提供正式签名包。'
}

$service = 'DreamAVWfp'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$query = & $sc query $service 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or $query -notmatch 'SERVICE_NAME:\s*DreamAVWfp') {
    Write-Host '通过 pnputil 安装 DreamAVWfp 目录包'
    $pnputil = Join-Path $env:SystemRoot 'System32\pnputil.exe'
    & $pnputil /add-driver $inf /install | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "pnputil 安装 WFP 驱动失败：$LASTEXITCODE" }
    Start-Sleep -Milliseconds 700
    $query = & $sc query $service 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $query -notmatch 'SERVICE_NAME:\s*DreamAVWfp') {
        throw 'pnputil 返回成功，但 DreamAVWfp 服务未创建；未手工伪造服务。'
    }
} else {
    Write-Host 'DreamAVWfp 服务已存在；检查运行状态。'
}

if ($query -match 'STATE\s*:\s*4\s+RUNNING') {
    Write-Host 'DreamAVWfp 已在运行；未重复启动。'
    exit 0
}

Write-Host '启动 DreamAVWfp'
& $sc start $service | Out-Host
if ($LASTEXITCODE -ne 0) {
    $state = & $sc query $service 2>&1 | Out-String
    if ($state -notmatch 'STATE\s*:\s*4\s+RUNNING') {
        throw "sc start DreamAVWfp 失败：$LASTEXITCODE"
    }
}
Start-Sleep -Milliseconds 700
$state = & $sc query $service 2>&1 | Out-String
if ($state -notmatch 'STATE\s*:\s*4\s+RUNNING') {
    throw 'DreamAVWfp 服务未进入 RUNNING 状态。'
}
& $sc query $service | Out-Host
