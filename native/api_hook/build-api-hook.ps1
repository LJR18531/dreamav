#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$OutputRoot = ''
)

$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) { throw 'vswhere.exe not found.' }
$vcvars = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat not found.' }

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$root = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    Join-Path $repoRoot "bin\api_hook\$Configuration"
}
$obj = Join-Path $repoRoot "obj\api_hook\$Configuration"
New-Item -ItemType Directory -Path $root, $obj -Force | Out-Null

$dll = Join-Path $root 'DreamAVApiHook.dll'
$probe = Join-Path $root 'api_hook_probe.exe'
$dllSources = @(
    (Join-Path $PSScriptRoot 'DreamAVApiHook.cpp'),
    (Join-Path $PSScriptRoot 'hook_engine.cpp'),
    (Join-Path $PSScriptRoot 'loader_client.cpp')
)
$dllArgs = ($dllSources | ForEach-Object { '"{0}"' -f $_ }) -join ' '
$compileDll = ('cl.exe /nologo /LD /std:c++17 /EHsc /O2 /W4 /DUNICODE /D_UNICODE /DDREAMAV_API_HOOK_EXPORTS /D_WIN32_WINNT=0x0A00 ' +
    '/I"{0}" {1} /Fe:"{2}" /link /INCREMENTAL:NO bcrypt.lib advapi32.lib' `
    -f $PSScriptRoot, $dllArgs, $dll)
$compileProbe = ('cl.exe /nologo /std:c++17 /EHsc /O2 /W4 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 ' +
    '/I"{0}" "{1}" /Fe:"{2}" /link /INCREMENTAL:NO advapi32.lib' `
    -f $PSScriptRoot, (Join-Path $PSScriptRoot 'api_hook_probe.cpp'), $probe)

$command = 'call "{0}" >nul && cd /d "{1}" && {2} && {3}' -f $vcvars, $obj, $compileDll, $compileProbe
& cmd.exe /d /s /c $command
if ($LASTEXITCODE -ne 0) { throw "API hook build failed ($LASTEXITCODE)." }
foreach ($artifact in @($dll, $probe)) {
    if (-not (Test-Path -LiteralPath $artifact)) { throw "Build did not produce $artifact." }
    $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    Write-Host ("Built {0} ({1} bytes, SHA256 {2})" -f $artifact, (Get-Item -LiteralPath $artifact).Length, $hash)
}