#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [string]$TestCertificateThumbprint = '',
    [ValidateSet('DreamAVWfp', 'DreamAVGuard')][string]$Driver = 'DreamAVWfp',
    [string]$LinkToolPath = ''
)

$ErrorActionPreference = 'Stop'
$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$wdk = '10.0.26100.0'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$msbuild = & $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -find 'MSBuild\Current\Bin\amd64\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw 'MSBuild x64 was not found.' }
$taskDir = Join-Path $kit "build\$wdk\bin"
$wdkTaskVersion = @('18.0', '17.0') | Where-Object {
    Test-Path (Join-Path $taskDir "Microsoft.DriverKit.Build.Tasks.$_.dll")
} | Select-Object -First 1
if (-not $wdkTaskVersion) { throw "WDK MSBuild tasks not found: $taskDir" }

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $Exe) failed ($LASTEXITCODE)." }
}

if (-not $OutputRoot) { $OutputRoot = Split-Path -Parent $PSScriptRoot }
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
$out = Join-Path $root "bin\x64\$Configuration"
$obj = Join-Path $root "obj\x64\$Configuration\$Driver"
$source = Join-Path $PSScriptRoot $Driver
$package = Join-Path $out "${Driver}Package"
$sys = Join-Path $package "$Driver.sys"
$inf = Join-Path $package "$Driver.inf"
$cat = Join-Path $package "$Driver.cat"
$manifest = Join-Path $package 'build-info.json'
$signTool = Join-Path $kit "bin\$wdk\x64\signtool.exe"
$infverif = Join-Path $kit "Tools\$wdk\x64\InfVerif.exe"
$inf2cat = Join-Path $kit "bin\$wdk\x86\Inf2Cat.exe"
$dumpbin = & $vswhere -latest -products '*' -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Sort-Object -Descending | Select-Object -First 1
if (-not $dumpbin) { throw 'MSVC dumpbin.exe was not found.' }

$signArgs = @()
if ($TestCertificateThumbprint) {
    if ($TestCertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid test certificate thumbprint.' }
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$TestCertificateThumbprint"
    if (-not $cert.HasPrivateKey -or $cert.Subject -ne $cert.Issuer) {
        throw 'Specify a self-signed code signing certificate from CurrentUser\My for the isolated VM.'
    }
    $signArgs = @('sign', '/fd', 'SHA256', '/s', 'My', '/sha1', $TestCertificateThumbprint)
}

New-Item -ItemType Directory -Path $obj -Force | Out-Null
$analysis = Join-Path $obj 'msbuild-analysis.log'
$toolsetArgs = @()
if ($LinkToolPath) { $toolsetArgs = @("/p:LinkToolPath=$LinkToolPath") }
$buildArgs = @((Join-Path $source "$Driver.vcxproj"), '/t:Rebuild', '/p:Platform=x64',
    "/p:Configuration=$Configuration", "/p:VisualStudioVersion=$wdkTaskVersion", "/p:OutDir=$out/",
    "/p:IntDir=$obj/", '/p:RunCodeAnalysis=true') + $toolsetArgs + @('/nologo', '/v:minimal',
    "/flp:logfile=$analysis;verbosity=diagnostic")
Invoke-Checked $msbuild $buildArgs
$reports = @(Get-ChildItem -LiteralPath $obj -Filter '*.nativecodeanalysis.xml' -File -Recurse)
$expectedReports = @(Get-ChildItem -LiteralPath $source -Filter '*.c' -File |
    ForEach-Object { "$($_.BaseName).nativecodeanalysis.xml" })
if ($reports.Count -ne $expectedReports.Count -or (Compare-Object $expectedReports @($reports.Name))) {
    throw 'MSVC analysis logs did not cover every source file.'
}
$wdm = Join-Path $kit "Include\$wdk\km\wdm.h"
$ntddk = Join-Path $kit "Include\$wdk\km\ntddk.h"
$poolHelpers = @('ExAllocatePoolZero', 'ExAllocatePoolQuotaZero', 'ExAllocatePoolPriorityZero',
                 'ExAllocatePoolQuotaUninitialized')
$wdkDiagnostics = 0
foreach ($report in $reports) {
    [xml]$result = Get-Content -LiteralPath $report.FullName -Raw -Encoding UTF8
    if ($result.DocumentElement.Name -ne 'DEFECTS') { throw "Unexpected MSVC report: $report" }
    foreach ($defect in $result.SelectNodes('/DEFECTS/DEFECT')) {
        $code = [string]$defect.DEFECTCODE
        $diagPath = [string]$defect.SFA.FILEPATH
        $diagFile = [string]$defect.SFA.FILENAME
        if (-not $diagPath -and -not $diagFile -and $code -eq '20050' -and
            [string]$defect.DESCRIPTION -match 'AllocatingFunctionList\.xml') {
            # The installed WDK lacks this optional concurrency-analysis data
            # file; c1 reports C20050 with no source location. It is not a
            # diagnostic in DreamAV driver sources.
            $wdkDiagnostics++
            continue
        }
        $file = Join-Path $diagPath $diagFile
        if (($file -ieq $wdm -and ($code -eq '28301' -or
            ($defect.FUNCTION -in $poolHelpers -and $code -in @('28160', '28118', '6387')) -or
            ($defect.FUNCTION -eq 'MmGetSystemRoutineAddress' -and $code -in @('28252', '28253')))) -or
            ($file -ieq $ntddk -and $code -in @('28132', '28230', '28285'))) {
            $wdkDiagnostics++
        } else {
            throw "Unexpected MSVC analysis diagnostic C${code}: $($defect.DESCRIPTION) ($file at $($defect.SFA.LINE))."
        }
    }
}
$built = Join-Path $out "$Driver.sys"
$headers = & $dumpbin /headers $built | Out-String
if ($LASTEXITCODE -ne 0 -or $headers -notmatch 'subsystem \(Native\)' -or $headers -notmatch '8664 machine') {
    throw 'The compiled image is not an x64 Native driver.'
}
New-Item -ItemType Directory -Path $package -Force | Out-Null
Remove-Item -LiteralPath $manifest, $cat -ErrorAction SilentlyContinue
Copy-Item -LiteralPath $built -Destination $sys -Force
Copy-Item -LiteralPath (Join-Path $source "$Driver.inf") -Destination $inf -Force
$driverVer = Select-String -LiteralPath $inf -Pattern '^DriverVer\s*=\s*[^,]+,([0-9.]+)$'
if (-not $driverVer) { throw "Missing version in $inf." }
if ($signArgs.Count) { Invoke-Checked $signTool ($signArgs + $sys) }
Invoke-Checked $infverif @('/w', $inf)
Invoke-Checked $inf2cat @("/driver:$package", '/os:10_GE_X64', '/uselocaltime')
if ($signArgs.Count) { Invoke-Checked $signTool ($signArgs + $cat) }

$evidence = Join-Path $root "evidence\$Configuration\$Driver"
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
foreach ($report in $reports) { Copy-Item -LiteralPath $report.FullName -Destination $evidence -Force }
$limits = if ($Driver -eq 'DreamAVWfp') {
    @('Panel rules without AppId/PID selectors (address, protocol, port, explicit BLOCK and app-free default deny) are enforced per packet at IPv4/IPv6 transport layers for every IP protocol',
      'Program-scoped PERMIT/default-deny remains ALE authorization; packet layers have no process context',
      'Existing tracked TCP flows are re-evaluated and aborted when the rule table changes; UDP/ICMP have no flow context and are enforced per packet by packet-layer rules',
      'Block-event ring is a bounded in-memory snapshot (256 entries), not persistent logging',
      'Volatile table; no boot-time enforcement and filters are not restored after BFE restart')
} else {
    @('Dedicated local NTFS directory and registry subtree only', 'Path-only process selection',
      'Content rollback for explicit broker operations; not a general backup filter',
      'Policy resets on control disconnect')
}
$info = [ordered]@{
    driver = $Driver
    driver_version = $driverVer.Matches[0].Groups[1].Value
    abi = if ($Driver -eq 'DreamAVWfp') { 2 } else { 1 }
    configuration = $Configuration
    target = 'Windows 11 x64, primary VM target 25H2 (runtime compatibility not measured)'
    build_host = [Environment]::OSVersion.Version.ToString()
    wdk = $wdk
    signature = if ($signArgs.Count) { 'test-only' } else { 'unsigned' }
    files = @(Get-FileHash -LiteralPath $sys, $inf, $cat -Algorithm SHA256 | ForEach-Object {
        @{ name = Split-Path -Leaf $_.Path; sha256 = $_.Hash }
    })
    static_analysis = @($reports | ForEach-Object { $_.Name })
    accepted_wdk_diagnostics = $wdkDiagnostics
    driver_source_diagnostics = 0
    limits = @($limits) + @('Requires isolated-VM validation')
}
$info | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8
Write-Host "Built $package"
