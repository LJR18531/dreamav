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
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$providerClsid = '{7D3E5C2A-9B4E-4A42-9C3D-6F1A2B8C4D51}'
$targetDir = Join-Path $env:ProgramData 'DreamAV\AMSI'
$target = Join-Path $targetDir 'DreamAVAmsiProvider.dll'

function Invoke-RegSvr32([string[]]$Arguments) {
    # regsvr32 is a GUI-subsystem executable; `& regsvr32` can leave
    # $LASTEXITCODE empty even when registration succeeded. Wait explicitly.
    $process = Start-Process -FilePath $regsvr32 -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
    if ($process.ExitCode -ne 0) {
        throw "regsvr32 failed: $($process.ExitCode)"
    }
}

function Set-StrictAcl([string]$Path, [switch]$Directory) {
    # SYSTEM + Administrators full control; authenticated users read/execute only
    # (script hosts run as normal users and load the DLL in-process).
    $inherit = if ($Directory) { '(OI)(CI)' } else { '' }
    & $icacls $Path /inheritance:r /grant:r `
        "*S-1-5-18:${inherit}F" `
        "*S-1-5-32-544:${inherit}F" `
        "*S-1-5-32-545:${inherit}RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed: $Path ($LASTEXITCODE)" }
}

if (-not $DllPath) {
    $DllPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'bin\amsi\Release\DreamAVAmsiProvider.dll'
}
$DllPath = [IO.Path]::GetFullPath($DllPath)

if ($Unregister) {
    $candidate = if (Test-Path -LiteralPath $target) { $target }
                 elseif (Test-Path -LiteralPath $DllPath) { $DllPath }
                 else { throw "AMSI provider not found: $target" }
    Invoke-RegSvr32 @('/s', '/u', $candidate)
    # A DLL currently loaded by a script host stays locked; removal is best-effort.
    if (Test-Path -LiteralPath $target) {
        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
    }
    if ((Test-Path -LiteralPath $targetDir) -and -not (Get-ChildItem -LiteralPath $targetDir -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $targetDir -Force -ErrorAction SilentlyContinue
    }
    Write-Host 'DreamAV AMSI provider unregistered.'
    exit 0
}

if (-not (Test-Path -LiteralPath $DllPath)) { throw "AMSI provider not found: $DllPath" }

# The DLL is loaded in-process by script hosts. Keep it in a stable, ACL-restricted
# directory rather than the build tree.
New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
Set-StrictAcl -Path $targetDir -Directory

$staging = Join-Path $targetDir ("DreamAVAmsiProvider.{0}.tmp" -f [Guid]::NewGuid().ToString('N'))
try {
    Copy-Item -LiteralPath $DllPath -Destination $staging -Force
    Set-StrictAcl -Path $staging
    Move-Item -LiteralPath $staging -Destination $target -Force
} finally {
    if (Test-Path -LiteralPath $staging) {
        Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue
    }
}
Invoke-RegSvr32 @('/s', $target)

$key = "HKLM:\SOFTWARE\Microsoft\AMSI\Providers\$providerClsid"
$inproc = "HKLM:\SOFTWARE\Classes\CLSID\$providerClsid\InProcServer32"
if (-not (Test-Path -LiteralPath $key) -or -not (Test-Path -LiteralPath $inproc)) {
    throw 'AMSI provider registration keys were not created.'
}
$registered = (Get-ItemProperty -LiteralPath $inproc -ErrorAction Stop).'(default)'
if ($registered -ne $target) {
    throw "AMSI provider InprocServer32 mismatch: $registered"
}

$hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
Write-Host "Registered DreamAV AMSI provider: $target"
Write-Host "SHA256 $hash"
Write-Host 'Start the broker separately (elevated or as the DreamAV service context):'
Write-Host '  python -m dreamav amsi serve'
Write-Host 'AMSI provider loading still follows Windows Code Integrity policy; test signing is not a PPL/ELAM grant.'