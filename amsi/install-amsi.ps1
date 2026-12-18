#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$DllPath = '',
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell (AMSI registration writes HKLM).'
}
$regsvr32 = Join-Path $env:SystemRoot 'System32\regsvr32.exe'
function Invoke-RegSvr32([string[]]$Arguments) {
    # regsvr32 is a GUI-subsystem executable; `& regsvr32` can leave
    # $LASTEXITCODE empty even when registration succeeded. Wait explicitly.
    $process = Start-Process -FilePath $regsvr32 -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
    if ($process.ExitCode -ne 0) {
        throw "regsvr32 failed: $($process.ExitCode)"
    }
}
if (-not $DllPath) {
    $DllPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'bin\amsi\Release\DreamAVAmsiProvider.dll'
}
$DllPath = [IO.Path]::GetFullPath($DllPath)

if ($Unregister) {
    $target = Join-Path $env:ProgramData 'DreamAV\AMSI\DreamAVAmsiProvider.dll'
    $candidate = if (Test-Path -LiteralPath $target) { $target }
                 elseif (Test-Path -LiteralPath $DllPath) { $DllPath }
                 else { throw "AMSI provider not found: $target" }
    Invoke-RegSvr32 @('/s', '/u', $candidate)
    Write-Host 'DreamAV AMSI provider unregistered.'
    exit 0
}

if (-not (Test-Path -LiteralPath $DllPath)) { throw "AMSI provider not found: $DllPath" }

# The DLL is loaded in-process by script hosts. Keep it in a stable, ACL-restricted
# directory rather than the build tree.
$targetDir = Join-Path $env:ProgramData 'DreamAV\AMSI'
New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
$target = Join-Path $targetDir 'DreamAVAmsiProvider.dll'
Copy-Item -LiteralPath $DllPath -Destination $target -Force
Invoke-RegSvr32 @('/s', $target)

Write-Host "Registered DreamAV AMSI provider: $target"
Write-Host 'Start the broker separately (elevated or as the DreamAV service context):'
Write-Host '  python -m dreamav amsi serve'
Write-Host 'AMSI provider loading still follows Windows Code Integrity policy; test signing is not a PPL/ELAM grant.'
