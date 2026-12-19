#requires -Version 5.1
<#
.SYNOPSIS
  Install DreamAVFilter from its test package. Requires elevated PowerShell.
.DESCRIPTION
  The script refuses boot configuration changes unless explicitly requested.
  It can explicitly trust the test catalog certificate in LocalMachine\Root and TrustedPublisher.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
    [string]$OutputRoot = '',
    [switch]$Sign,
    [switch]$TrustTestCertificate,
    [switch]$EnableTestSigning,
    [switch]$Load
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'os-version.ps1')
Assert-DreamAVSupportedWindowsBuild
. (Join-Path $PSScriptRoot 'filter-package.ps1')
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
$package = Join-Path $output "bin\x64\$Configuration\DreamAVFilterPackage"
$sys = Join-Path $package 'DreamAVFilter.sys'
$inf = Join-Path $package 'DreamAVFilter.inf'
$cat = Join-Path $package 'DreamAVFilter.cat'
if (-not (Test-Path $sys) -or -not (Test-Path $inf) -or -not (Test-Path $cat)) {
    throw '找不到完整过滤器目录包，请先运行 driver\build-filter.ps1。'
}

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：测试签名驱动通常无法加载。'
}
$testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
if ($testSigning -notmatch 'testsigning\s+Yes') {
    if ($EnableTestSigning) {
        Write-Warning '即将启用 testsigning；必须重启，且 Secure Boot 必须关闭。'
        bcdedit /set testsigning on | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "启用 testsigning 失败：$LASTEXITCODE" }
        Write-Host '已设置 testsigning。请重启后重新运行本脚本。'
        return
    }
    throw '当前未启用 testsigning；如确需在隔离测试机启用，请显式加 -EnableTestSigning。'
}

if ($Sign) {
    $subject = 'CN=DreamAV Test Driver'
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $subject } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
            -CertStoreLocation 'Cert:\LocalMachine\My' -KeyUsage DigitalSignature `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3')
    }
    $signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse `
        -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw '找不到 signtool.exe' }
    & $signtool.FullName sign /fd SHA256 /a /s My /sm /n $subject $cat
    if ($LASTEXITCODE -ne 0) { throw "catalog 签名失败：$LASTEXITCODE" }
}

if ($TrustTestCertificate) {
    $signer = Get-AuthenticodeSignature $cat
    if (-not $signer.SignerCertificate) { throw '目录文件没有可识别的签名证书。' }
    $thumbprint = $signer.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $thumbprint } |
        Select-Object -First 1
    if (-not $cert) { throw '签名证书不在本机个人证书存储区。' }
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

if ((Get-AuthenticodeSignature $cat).Status -ne 'Valid') {
    throw '目录文件签名无效；测试包未安装。'
}

$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\DreamAVFilter'
$instanceKey = Get-DreamAVFilterInstanceKey -ServiceKey $serviceKey
$fltmc = Join-Path $env:SystemRoot 'System32\fltmc.exe'
function Test-DreamAVFilterLoaded {
    $output = & $fltmc filters 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "查询 minifilter 状态失败：$LASTEXITCODE" }
    return $output -match '(?im)^\s*DreamAVFilter\s'
}
$packageHash = (Get-FileHash $sys -Algorithm SHA256).Hash
if (Test-Path $serviceKey) {
    $instance = Get-ItemProperty $instanceKey -ErrorAction SilentlyContinue
    $installed = Get-DreamAVFilterPackagePaths -ServiceKey $serviceKey
    $sameBinary = (Get-FileHash $installed.BinaryPath -Algorithm SHA256).Hash -eq $packageHash
    if (-not $sameBinary -or [string]$instance.Altitude -ne '328800') {
        throw '检测到不同的 DreamAVFilter 安装；请先运行卸载脚本，再安装此目录包。'
    }
    Write-Host '相同的 DreamAVFilter 包已安装；未重复写入服务或实例。'
    if ($Load -and -not (Test-DreamAVFilterLoaded)) {
        & $fltmc load DreamAVFilter | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "fltmc load 失败：$LASTEXITCODE" }
        & $fltmc filters | Out-Host
    }
    return
}

$packageInstalled = $false
try {
    $needReboot = Install-DreamAVFilterPackage -InfPath $inf
    $packageInstalled = $true
    if (-not (Test-Path $serviceKey) -or -not (Test-Path $instanceKey)) {
        throw '驱动包已暂存，但服务或 minifilter 实例注册缺失。'
    }
    $service = Get-ItemProperty $serviceKey
    $instance = Get-ItemProperty $instanceKey
    $installed = Get-DreamAVFilterPackagePaths -ServiceKey $serviceKey
    if ([string]$instance.Altitude -ne '328800' -or
        (Get-FileHash $installed.BinaryPath -Algorithm SHA256).Hash -ne $packageHash) {
        throw '安装后的服务镜像或 altitude 与包内容不一致。'
    }
    if ($needReboot) { Write-Warning 'Windows 报告安装需要重启后完成。' }
    if ($Load) {
        & $fltmc load DreamAVFilter | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "fltmc load 失败：$LASTEXITCODE" }
        & $fltmc filters | Out-Host
    }
} catch {
    $installError = $_
    if ($packageInstalled) {
        try {
            $filters = & $fltmc filters 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and $filters -match '(?im)^\s*DreamAVFilter\s') {
                & $fltmc unload DreamAVFilter | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "fltmc unload 失败：$LASTEXITCODE" }
            }
            if (Test-Path $serviceKey) {
                $installed = Get-DreamAVFilterPackagePaths -ServiceKey $serviceKey
                $removal = Uninstall-DreamAVFilterPackage -DriverStoreInf $installed.InfPath
                if ($removal.NeedReboot) { Write-Warning '回滚卸载需要重启后完成。' }
            } else {
                Write-Warning '驱动包已暂存但服务键缺失，无法安全定位已发布 INF；请检查 Driver Store。'
            }
        } catch {
            Write-Warning "安装回滚未完成：$($_.Exception.Message)"
        }
    }
    throw $installError
}

Write-Host 'DreamAVFilter 驱动包已安装；实际挂载状态请以 fltmc filters 输出为准。'
