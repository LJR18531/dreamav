#requires -Version 5.1
<#
.SYNOPSIS
  Build a test package for DreamAVFilter.

.DESCRIPTION
  Builds the minifilter and its INF/catalog package. It signs .sys/catalog by
  default when dreamav.pfx + dreamav.pfx.password exist; -SkipSign disables.
  It does not load the driver or change test-signing boot configuration.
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
if (-not $PfxPath) { $PfxPath = Join-Path $repoRoot 'dreamav.pfx' }
if (-not $PfxPasswordFile) { $PfxPasswordFile = Join-Path $repoRoot 'dreamav.pfx.password' }
$project = Join-Path $driverRoot 'DreamAVFilter\DreamAVFilter.vcxproj'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "找不到 vswhere: $vswhere" }

$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
    -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw '找不到 MSBuild' }
$wdkBin = 'C:\Program Files (x86)\Windows Kits\10\build\10.0.26100.0\bin'
$vsBuildVersion = '17.0'
if (Test-Path (Join-Path $wdkBin 'Microsoft.DriverKit.Build.Tasks.18.0.dll')) {
    $vsBuildVersion = '18.0'
}

$common = @($project, "/p:Configuration=$Configuration", '/p:Platform=x64',
            "/p:VisualStudioVersion=$vsBuildVersion", '/p:TreatWarningAsError=true',
            '/m', '/nologo', '/v:minimal')
$outDir = Join-Path $repoRoot "bin\x64\$Configuration"
if ($OutputRoot) {
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
    $outDir = Join-Path $output "bin\x64\$Configuration"
    $intDir = Join-Path $output "obj\x64\$Configuration\filter"
    $common += "/p:OutDir=$outDir/", "/p:IntDir=$intDir/"
}
if ($Clean) { $common += '/t:Rebuild' }

Write-Host "[1/5] MSBuild $Configuration x64 (DreamAVFilter)" -ForegroundColor Cyan
& $msbuild @common
if ($LASTEXITCODE -ne 0) { throw "微过滤器构建失败，退出码 $LASTEXITCODE" }

$sys = Join-Path $outDir 'DreamAVFilter.sys'
if (-not (Test-Path $sys)) { throw "找不到 $sys" }
$inf = Join-Path $driverRoot 'DreamAVFilter\DreamAVFilter.inf'
$packageDir = Join-Path $outDir 'DreamAVFilterPackage'
New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
Copy-Item $sys (Join-Path $packageDir 'DreamAVFilter.sys') -Force
Copy-Item $inf (Join-Path $packageDir 'DreamAVFilter.inf') -Force

Write-Host '[2/5] 检查 PE：Native 子系统' -ForegroundColor Cyan
$dumpbin = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
    -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Sort-Object -Descending | Select-Object -First 1
if (-not $dumpbin) { throw '找不到 MSVC dumpbin.exe' }
$headers = & $dumpbin /headers $sys | Out-String
if ($LASTEXITCODE -ne 0) { throw "dumpbin 失败：$LASTEXITCODE" }
if ($headers -notmatch 'subsystem \(Native\)') { throw '微过滤器不是 Native 子系统' }

Write-Host '[2.5/5] 签名 .sys（自动；可用 -SkipSign 关闭）' -ForegroundColor Cyan
$sysSigning = Invoke-DreamAVDriverSign -Files @($sys) -PfxPath $PfxPath `
    -PasswordFile $PfxPasswordFile -SignToolPath $SignToolPath `
    -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign

# The package must contain the signed binary, not the pre-signing build output.
Copy-Item $sys (Join-Path $packageDir 'DreamAVFilter.sys') -Force
$packagedSignature = (Get-AuthenticodeSignature (Join-Path $packageDir 'DreamAVFilter.sys')).Status.ToString()
if ($packagedSignature -ne 'Valid' -and -not $SkipSign) {
    throw "过滤器包内的 DreamAVFilter.sys 签名无效：$packagedSignature"
}


Write-Host '[3/5] InfVerif' -ForegroundColor Cyan
$infverif = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Tools' -Recurse `
    -Filter infverif.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $infverif) { throw '找不到 InfVerif.exe' }
& $infverif.FullName /w /wbuild 10.0.26100 $inf 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { throw "InfVerif 失败：$LASTEXITCODE" }

Write-Host '[4/5] 生成驱动目录包与 catalog' -ForegroundColor Cyan
$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0' -Recurse `
    -Filter Inf2Cat.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\(x64|x86)\\' } |
    Sort-Object FullName | Select-Object -First 1
if (-not $inf2cat) { throw '找不到 WDK 10.0.26100.0 的 Inf2Cat.exe' }
$catalogTargets = '10_VB_X64,10_CO_X64,10_NI_X64,10_GE_X64'
& $inf2cat.FullName "/driver:$packageDir" "/os:$catalogTargets"
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat 失败：$LASTEXITCODE" }
$cat = Join-Path $packageDir 'DreamAVFilter.cat'
if (-not (Test-Path $cat)) { throw "Inf2Cat 没有生成目录文件：$cat" }

Write-Host '[4.5/5] 签名 catalog（自动）' -ForegroundColor Cyan
$catSigning = Invoke-DreamAVDriverSign -Files @($cat) -PfxPath $PfxPath `
    -PasswordFile $PfxPasswordFile -SignToolPath $SignToolPath `
    -TimestampUrl $TimestampUrl -SkipSign:$SkipSign -RequireSign:$RequireSign


Write-Host '[5/5] 生成 build-info' -ForegroundColor Cyan
$hash = (Get-FileHash $sys -Algorithm SHA256).Hash
$info = [ordered]@{
    built_at = (Get-Date).ToString('o')
    configuration = $Configuration
    platform = 'x64'
    minimum_windows_build = 19041
    catalog_targets = $catalogTargets.Split(',')
    runtime_verified = $false
    kind = 'minifilter-gate-test-package'
    altitude = '328800'
    toolset = 'WindowsKernelModeDriver10.0'
    sys = $sys
    package = $packageDir
    size = (Get-Item $sys).Length
    sha256 = $hash
    catalog = $cat
    signed = (Get-AuthenticodeSignature $sys).Status.ToString()
    signing = @{ sys = $sysSigning; catalog = $catSigning }
}
$info | ConvertTo-Json | Set-Content -Path (Join-Path $outDir 'filter-build-info.json') -Encoding utf8
Write-Host "OK $sys" -ForegroundColor Green
Write-Host "SHA256 $hash"
Write-Host "签名状态：$($info.signed)（未签名，不能直接加载）"
