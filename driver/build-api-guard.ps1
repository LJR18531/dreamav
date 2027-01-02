#requires -Version 5.1
<#
.SYNOPSIS
  Build DreamAVApiGuard.sys (WDK 10.0.26100.0, x64 Native driver).
.DESCRIPTION
  Builds the kernel API interception control driver, verifies the PE image,
  packages DreamAVApiGuard.inf, runs InfVerif/Inf2Cat and writes build-info.json.
  Signing uses dreamav.pfx + dreamav.pfx.password when present; use -SkipSign to
  disable, or -RequireSign in CI. Loading is separate and requires an elevated
  test-signed host.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$Clean,
    [string]$OutputRoot = '',
    [string]$PfxPath = '',
    [string]$PfxPasswordFile = '',
    [string]$SignToolPath = '',
    [string]$TimestampUrl = '',
    [switch]$SkipSign,
    [switch]$RequireSign
)

$ErrorActionPreference = 'Stop'
$driverRoot = $PSScriptRoot
$repoRoot = Split-Path -Parent $driverRoot
$project = Join-Path $driverRoot 'DreamAVApiGuard\DreamAVApiGuard.vcxproj'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "找不到 vswhere: $vswhere" }
$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw '找不到 MSBuild（需要 Visual Studio C++ 工作负载）' }

$wdk = '10.0.26100.0'
$wdkBin = "C:\Program Files (x86)\Windows Kits\10\build\$wdk\bin"
$vsBuildVersion = @('18.0', '17.0') | Where-Object {
    Test-Path (Join-Path $wdkBin "Microsoft.DriverKit.Build.Tasks.$_.dll")
} | Select-Object -First 1
if (-not $vsBuildVersion) { throw "找不到 WDK DriverKit 构建任务：$wdkBin" }

if (-not $OutputRoot) { $OutputRoot = $repoRoot }
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
$outDir = Join-Path $output "bin\x64\$Configuration"
$intDir = Join-Path $output "obj\x64\$Configuration\api-guard"
$common = @($project, "/p:Configuration=$Configuration", '/p:Platform=x64',
            "/p:VisualStudioVersion=$vsBuildVersion", '/p:TreatWarningAsError=true',
            "/p:OutDir=$outDir/", "/p:IntDir=$intDir/", '/m', '/nologo', '/v:minimal')
if ($Clean) { $common += '/t:Rebuild' }

Write-Host "[1/5] MSBuild $Configuration x64 (WDK tasks $vsBuildVersion)" -ForegroundColor Cyan
& $msbuild @common
if ($LASTEXITCODE -ne 0) { throw "DreamAVApiGuard 构建失败，退出码 $LASTEXITCODE" }

$built = Join-Path $outDir 'DreamAVApiGuard.sys'
if (-not (Test-Path -LiteralPath $built -PathType Leaf)) { throw "构建结束但找不到 $built" }

Write-Host '[2/5] 检查 PE：Native 子系统 + Check integrity' -ForegroundColor Cyan
$dumpbin = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Sort-Object -Descending | Select-Object -First 1
if (-not $dumpbin) { throw '找不到 MSVC dumpbin.exe' }
$headers = & $dumpbin /headers $built | Out-String
if ($LASTEXITCODE -ne 0) { throw "dumpbin 失败：$LASTEXITCODE" }
if ($headers -notmatch 'Check integrity') { throw 'DreamAVApiGuard.sys 缺少 /INTEGRITYCHECK' }
if ($headers -notmatch 'subsystem \(Native\)') { throw 'DreamAVApiGuard.sys 不是 Native 子系统' }

$packageDir = Join-Path $outDir 'DreamAVApiGuardPackage'
New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
$sys = Join-Path $packageDir 'DreamAVApiGuard.sys'
$inf = Join-Path $packageDir 'DreamAVApiGuard.inf'
$cat = Join-Path $packageDir 'DreamAVApiGuard.cat'
Copy-Item -LiteralPath $built -Destination $sys -Force
Copy-Item -LiteralPath (Join-Path $driverRoot 'DreamAVApiGuard\DreamAVApiGuard.inf') -Destination $inf -Force
Remove-Item -LiteralPath $cat -ErrorAction SilentlyContinue

$sysSigning = 'unsigned'
$catSigning = 'unsigned'
$signHelper = Join-Path $driverRoot 'sign-helper.ps1'
if ($SkipSign -or -not (Test-Path -LiteralPath $signHelper -PathType Leaf)) {
    if ($RequireSign) { throw 'RequireSign 已指定，但签名助手不可用或指定了 SkipSign。' }
} else {
    . $signHelper
    if (-not $PfxPath) { $PfxPath = Join-Path $repoRoot 'dreamav.pfx' }
    if (-not $PfxPasswordFile) { $PfxPasswordFile = Join-Path $repoRoot 'dreamav.pfx.password' }
    $sysSigning = Invoke-DreamAVDriverSign -Files @($sys) -PfxPath $PfxPath -PasswordFile $PfxPasswordFile `
        -SignToolPath $SignToolPath -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign
}

$infverif = Join-Path "C:\Program Files (x86)\Windows Kits\10\Tools\$wdk\x64" 'InfVerif.exe'
if (-not (Test-Path -LiteralPath $infverif -PathType Leaf)) {
    $infverif = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Tools' -Recurse -Filter InfVerif.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $infverif) { throw '找不到 InfVerif.exe' }
    $infverif = $infverif.FullName
}
Write-Host '[3/5] InfVerif 控制驱动 INF' -ForegroundColor Cyan
& $infverif (Join-Path $driverRoot 'DreamAVApiGuard\DreamAVApiGuard.inf') /h 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { throw "InfVerif 失败：$LASTEXITCODE" }

$inf2cat = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\$wdk" -Recurse -Filter Inf2Cat.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\(x64|x86)\\' } | Sort-Object FullName | Select-Object -First 1
if (-not $inf2cat) { throw "找不到 WDK $wdk 的 Inf2Cat.exe" }
Write-Host '[4/5] Inf2Cat 控制驱动目录包' -ForegroundColor Cyan
& $inf2cat.FullName "/driver:$packageDir" '/os:10_X64'
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat 失败：$LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $cat -PathType Leaf)) { throw "Inf2Cat 没有生成目录文件：$cat" }

if ($sysSigning -ne 'unsigned' -and (Test-Path -LiteralPath $signHelper -PathType Leaf)) {
    . $signHelper
    $catSigning = Invoke-DreamAVDriverSign -Files @($cat) -PfxPath $PfxPath -PasswordFile $PfxPasswordFile `
        -SignToolPath $SignToolPath -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign
}

Write-Host '[5/5] 生成 build-info.json' -ForegroundColor Cyan
$hash = (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash
$info = [ordered]@{
    driver = 'DreamAVApiGuard'
    driver_version = '1.8.1'
    abi = 1
    built_at = (Get-Date).ToString('o')
    configuration = $Configuration
    platform = 'x64'
    toolset = 'WindowsKernelModeDriver10.0'
    wdk = $wdk
    vs_build_tasks = $vsBuildVersion
    sys = $sys
    package = $packageDir
    catalog = $cat
    size = (Get-Item -LiteralPath $sys).Length
    sha256 = $hash
    integrity_check = $true
    signed = (Get-AuthenticodeSignature -LiteralPath $sys).Status.ToString()
    signing = @{ sys = $sysSigning; catalog = $catSigning }
    limits = @(
        'Uses documented kernel callbacks (ObRegisterCallbacks, CmRegisterCallbackEx, PsSetCreateProcessNotifyRoutineEx); no SSDT/ntoskrnl patching',
        'No built-in rules; partner loader must upload rules via IOCTL',
        'Fixed in-memory rule table (512 rules; 480 rules per tenant with 32 reserved slots) and bounded event ring (128 events, 64 per tenant)',
        'Requires test signing or a production-signed package to load'
    )
}
$info | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $outDir 'DreamAVApiGuard-build-info.json') -Encoding utf8

Write-Host "OK $sys" -ForegroundColor Green
Write-Host "SHA256 $hash"
Write-Host "签名状态：$($info.signed)"