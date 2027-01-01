# DreamAV native library build script.
#
# NativeAOT needs the MSVC toolchain. This script loads vcvarsall.bat first,
# then runs dotnet publish. Without vcvarsall, publish fails at link.exe.
#
# NOTE: keep this file ASCII-only. Windows PowerShell 5.1 reads scripts without
# a BOM as ANSI, so non-ASCII comments break parsing.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File csharp\build-native.ps1

$ErrorActionPreference = 'Stop'

$vsRoot = $env:DREAMAV_VS_ROOT
if (-not $vsRoot) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $vsRoot = (& $vswhere -latest -products * -property installationPath | Select-Object -First 1)
    }
}
if (-not $vsRoot) {
    $candidates = @(
        'C:\Program Files\Microsoft Visual Studio\2022\Community',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise',
        'C:\Program Files\Microsoft Visual Studio\2026\Community',
        'C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools'
    )
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'VC\Auxiliary\Build\vcvarsall.bat')) {
            $vsRoot = $candidate
            break
        }
    }
}
if (-not $vsRoot) {
    Write-Error "Visual Studio not found; set DREAMAV_VS_ROOT to the Visual Studio installation directory."
}
$vcvars = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) {
    Write-Error "vcvarsall.bat not found: $vcvars"
}

$project = Join-Path $PSScriptRoot 'src\DreamAV.Native\DreamAV.Native.csproj'
$outDir = Join-Path $PSScriptRoot 'dist\native'

$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'

$cmd = "`"$vcvars`" x64 >nul 2>&1 && dotnet publish `"$project`" -c Release -r win-x64 -o `"$outDir`" --nologo"
Write-Host "[build] NativeAOT shared library ..."
cmd /c $cmd
if ($LASTEXITCODE -ne 0) {
    Write-Error "build failed, exit code $LASTEXITCODE"
}

$dll = Join-Path $outDir 'DreamAV.Native.dll'
if (-not (Test-Path $dll)) {
    Write-Error "output not found: $dll"
}

$size = [math]::Round((Get-Item $dll).Length / 1KB, 1)
Write-Host "[done] $dll ($size KB)"

Copy-Item $dll (Join-Path $outDir 'dreamav.dll') -Force
Copy-Item (Join-Path $PSScriptRoot 'src\DreamAV.Native\dreamav.h') $outDir -Force
Write-Host "[done] copied to dreamav.dll and synced dreamav.h"
