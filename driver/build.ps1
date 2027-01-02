#requires -Version 5.1
<#
.SYNOPSIS
  Build DreamAVKernel.sys without requiring a full Visual Studio WDK project wizard.

.DESCRIPTION
  The installed WDK (10.0.26100.0) ships DriverKit build tasks for VS 17 while
  this machine has VS 18. The tasks are versioned by VisualStudioVersion, so the
  script selects 17.0 for the MSBuild invocation when the 18.0 task assembly is
  absent. This only affects the WDK packaging task lookup; the compiler remains
  the installed MSVC toolchain.

  By default the built .sys and catalog are signed automatically when
  dreamav.pfx + dreamav.pfx.password exist. Use -SkipSign to disable, or
  -RequireSign in CI. Loading is still separate and requires explicit approval.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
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
. (Join-Path $driverRoot 'sign-helper.ps1')
. (Join-Path $driverRoot 'kernel-package.ps1')
if (-not $PfxPath) { $PfxPath = Join-Path $repoRoot 'dreamav.pfx' }
if (-not $PfxPasswordFile) { $PfxPasswordFile = Join-Path $repoRoot 'dreamav.pfx.password' }
$project = Join-Path $driverRoot 'DreamAVKernel\DreamAVKernel.vcxproj'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "找不到 vswhere: $vswhere" }

$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
    -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw '找不到 MSBuild（需要 Visual Studio C++ 工作负载）' }

$wdkBin = 'C:\Program Files (x86)\Windows Kits\10\build\10.0.26100.0\bin'
$vsBuildVersion = '17.0'
if (Test-Path (Join-Path $wdkBin 'Microsoft.DriverKit.Build.Tasks.18.0.dll')) {
    $vsBuildVersion = '18.0'
} elseif (-not (Test-Path (Join-Path $wdkBin 'Microsoft.DriverKit.Build.Tasks.17.0.dll'))) {
    throw "找不到 WDK DriverKit 构建任务：$wdkBin"
}

$common = @($project, "/p:Configuration=$Configuration", '/p:Platform=x64',
            "/p:VisualStudioVersion=$vsBuildVersion", '/p:TreatWarningAsError=true',
            '/m', '/nologo', '/v:minimal')
$outDir = Join-Path $repoRoot "bin\x64\$Configuration"
if ($OutputRoot) {
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
    $outDir = Join-Path $output "bin\x64\$Configuration"
    $intDir = Join-Path $output "obj\x64\$Configuration\kernel"
    $common += "/p:OutDir=$outDir/", "/p:IntDir=$intDir/"
}
if ($Clean) { $common += '/t:Rebuild' }

Write-Host "[1/4] MSBuild $Configuration x64 (WDK tasks $vsBuildVersion)" -ForegroundColor Cyan
& $msbuild @common
if ($LASTEXITCODE -ne 0) { throw "驱动构建失败，退出码 $LASTEXITCODE" }

$sys = Join-Path $outDir 'DreamAVKernel.sys'
if (-not (Test-Path $sys)) { throw "构建结束但找不到 $sys" }

Write-Host '[2/4] 检查 PE：Native 子系统 + Check integrity' -ForegroundColor Cyan
$dumpbin = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
    -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Sort-Object -Descending | Select-Object -First 1
if (-not $dumpbin) { throw '找不到 MSVC dumpbin.exe' }
$headers = & $dumpbin /headers $sys | Out-String
if ($LASTEXITCODE -ne 0) { throw "dumpbin 失败：$LASTEXITCODE" }
if ($headers -notmatch 'Check integrity') { throw '驱动缺少 /INTEGRITYCHECK（进程回调注册会失败）' }
if ($headers -notmatch 'subsystem \(Native\)') { throw '驱动不是 Native 子系统' }

Write-Host '[2.5/6] 签名 .sys（自动；可用 -SkipSign 关闭）' -ForegroundColor Cyan
$sysSigning = Invoke-DreamAVDriverSign -Files @($sys) -PfxPath $PfxPath `
    -PasswordFile $PfxPasswordFile -SignToolPath $SignToolPath `
    -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign


Write-Host '[3/6] 生成控制驱动 INF 包' -ForegroundColor Cyan
$inf = Join-Path $driverRoot 'DreamAVKernel\DreamAVKernel.inf'
$packageDir = Join-Path $outDir 'DreamAVKernelPackage'
New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
Copy-Item $sys (Join-Path $packageDir 'DreamAVKernel.sys') -Force
Copy-Item $inf (Join-Path $outDir 'DreamAVKernel.inf') -Force
Copy-Item $inf (Join-Path $packageDir 'DreamAVKernel.inf') -Force

$infverif = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Tools' -Recurse `
    -Filter infverif.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $infverif) { throw '找不到 InfVerif.exe' }
Write-Host '[4/6] InfVerif 控制驱动 INF（WHQL 规则）' -ForegroundColor Cyan
& $infverif.FullName $inf /h 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { throw "InfVerif 失败：$LASTEXITCODE" }

$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0' -Recurse `
    -Filter Inf2Cat.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\(x64|x86)\\' } |
    Sort-Object FullName | Select-Object -First 1
if (-not $inf2cat) { throw '找不到 WDK 10.0.26100.0 的 Inf2Cat.exe' }
Write-Host '[5/6] Inf2Cat 控制驱动目录包' -ForegroundColor Cyan
& $inf2cat.FullName "/driver:$packageDir" "/os:10_X64"
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat 失败：$LASTEXITCODE" }
$cat = Join-Path $packageDir 'DreamAVKernel.cat'
if (-not (Test-Path $cat)) { throw "Inf2Cat 没有生成目录文件：$cat" }

Write-Host '[5.5/6] 签名 catalog（自动）' -ForegroundColor Cyan
$catSigning = Invoke-DreamAVDriverSign -Files @($cat) -PfxPath $PfxPath `
    -PasswordFile $PfxPasswordFile -SignToolPath $SignToolPath `
    -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign


$pdb = [IO.Path]::ChangeExtension($sys, '.pdb')
if (Test-Path $pdb) { Write-Host "PDB: $pdb" }

Write-Host '[6/6] 生成 build-info.json' -ForegroundColor Cyan
$hash = (Get-FileHash $sys -Algorithm SHA256).Hash
$info = [ordered]@{
    built_at = (Get-Date).ToString('o')
    configuration = $Configuration
    platform = 'x64'
    toolset = 'WindowsKernelModeDriver10.0'
    wdk = '10.0.26100.0'
    vs_build_tasks = $vsBuildVersion
    sys = $sys
    driver_version = (Get-DreamAVKernelVersion)
    package = $packageDir
    catalog = $cat
    size = (Get-Item $sys).Length
    sha256 = $hash
    inf_sha256 = (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash
    cat_sha256 = (Get-FileHash -LiteralPath $cat -Algorithm SHA256).Hash
    integrity_check = $true
    signed = (Get-AuthenticodeSignature $sys).Status.ToString()
    signing = @{ sys = $sysSigning; catalog = $catSigning }
}
$info | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $outDir 'build-info.json') -Encoding utf8
$null = Assert-DreamAVKernelPackage -ReleaseDir $outDir -Configuration $Configuration

Write-Host "OK $sys" -ForegroundColor Green
Write-Host "SHA256 $hash"
Write-Host "签名状态：$($info.signed)（未签名 .sys 不能直接加载）"
