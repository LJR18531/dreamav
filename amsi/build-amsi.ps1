#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [string]$SignCertificateThumbprint = ''
)

$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) { throw 'vswhere.exe not found.' }
$vcvars = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat not found.' }
$sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$sdkLib = Get-ChildItem -LiteralPath (Join-Path $sdkRoot 'Lib') -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    ForEach-Object { Join-Path $_.FullName 'um\x64\amsi.lib' } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $sdkLib) {
    $sdkLib = Join-Path $sdkRoot 'Lib\10.0.26100.0\um\x64\amsi.lib'
    if (-not (Test-Path -LiteralPath $sdkLib)) { throw "amsi.lib not found: $sdkLib" }
}

$root = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) } else { Split-Path -Parent $PSScriptRoot }
$source = Join-Path $PSScriptRoot 'DreamAVAmsiProvider'
$out = Join-Path $root "bin\amsi\$Configuration"
$obj = Join-Path $root "obj\amsi\$Configuration"
New-Item -ItemType Directory -Path $out, $obj -Force | Out-Null

$cpp = Join-Path $source 'DreamAVAmsiProvider.cpp'
$def = Join-Path $source 'DreamAVAmsiProvider.def'
$dll = Join-Path $out 'DreamAVAmsiProvider.dll'
$compile = ('cl.exe /nologo /LD /EHsc /O2 /W4 /utf-8 /GS /guard:cf /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 ' +
    '/I"{0}" "{1}" /Fe:"{2}" /link /DEF:"{3}" /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /guard:cf amsi.lib ole32.lib oleaut32.lib advapi32.lib' `
    -f $source, $cpp, $dll, $def)
$command = 'call "{0}" >nul && cd /d "{1}" && {2}' -f $vcvars, $obj, $compile
& cmd.exe /d /s /c $command
if ($LASTEXITCODE -ne 0) { throw "AMSI provider build failed ($LASTEXITCODE)." }
if (-not (Test-Path -LiteralPath $dll)) { throw 'Build did not produce DreamAVAmsiProvider.dll.' }

$dumpbinCommand = 'call "{0}" >nul && dumpbin.exe /nologo /exports "{1}"' -f $vcvars, $dll
$exports = (& cmd.exe /d /s /c $dumpbinCommand | Out-String)
if ($LASTEXITCODE -ne 0) { throw 'dumpbin failed while checking DLL exports.' }
foreach ($name in @('DllGetClassObject', 'DllCanUnloadNow', 'DllRegisterServer', 'DllUnregisterServer')) {
    if ($exports -notmatch [regex]::Escape($name)) { throw "Missing required export: $name" }
}

if ($SignCertificateThumbprint) {
    if ($SignCertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid certificate thumbprint.' }
    $signtool = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
    if (-not (Test-Path -LiteralPath $signtool)) { throw 'signtool.exe not found.' }
    & $signtool sign /fd SHA256 /s My /sha1 $SignCertificateThumbprint $dll | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'signtool failed.' }
}

$hash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
Write-Host ("Built {0}" -f $dll)
Write-Host ("SHA256 {0}" -f $hash)
