#requires -Version 5.1
<#
.SYNOPSIS
  Elevated real-machine validation for DreamAVFilter (protocol 10).
.DESCRIPTION
  Unloads any loaded DreamAVFilter, replaces the installed test package with the
  freshly signed build from driver\build-filter.ps1, loads it, runs
  tools\verify_filter_access.py, then unloads it again (service stays installed
  and stopped, matching the pre-test state).
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $repo 'evidence\filter_validation_20261219'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logPath = Join-Path $logDir 'elevated_install_test.log'
Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8

function Log {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

$fltmc = Join-Path $env:SystemRoot 'System32\fltmc.exe'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\DreamAVFilter'
$testExit = 1
try {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator rights required'
    }
    Log ("Elevated start: user={0} configuration={1}" -f (whoami), $Configuration)

    $filters = & $fltmc filters 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "fltmc filters failed: $LASTEXITCODE" }
    if ($filters -match '(?im)^\s*DreamAVFilter\s') {
        Log 'Unloading currently loaded DreamAVFilter'
        & $fltmc unload DreamAVFilter 2>&1 | ForEach-Object { Log ("FLTMC: " + $_) }
        if ($LASTEXITCODE -ne 0) { throw "fltmc unload failed: $LASTEXITCODE" }
        Start-Sleep -Milliseconds 600
    } else {
        Log 'DreamAVFilter not loaded before test'
    }

    $packageSys = Join-Path $repo "bin\x64\$Configuration\DreamAVFilterPackage\DreamAVFilter.sys"
    $packageHash = (Get-FileHash -LiteralPath $packageSys -Algorithm SHA256).Hash
    if (Test-Path $serviceKey) {
        $installed = $null
        try {
            . (Join-Path $repo 'driver\filter-package.ps1')
            $installed = Get-DreamAVFilterPackagePaths -ServiceKey $serviceKey
        } catch {
            Log ("Existing service could not be inspected: " + $_.Exception.Message)
        }
        if ($installed) {
            $oldSig = Get-AuthenticodeSignature -LiteralPath $installed.BinaryPath
            $oldHash = (Get-FileHash -LiteralPath $installed.BinaryPath -Algorithm SHA256).Hash
            Log ("EXISTING_SYS path={0} signature={1} sha256={2}" -f $installed.BinaryPath, $oldSig.Status, $oldHash)
            if ($oldHash -eq $packageHash) {
                Log 'Installed package already matches the freshly signed build; skipping reinstall'
            } else {
                Log 'Existing DreamAVFilter package differs; uninstalling before upgrade'
                $removal = Uninstall-DreamAVFilterPackage -DriverStoreInf $installed.InfPath
                Log ("OLD_REMOVED published={0} need_reboot={1}" -f $removal.PublishedInf, $removal.NeedReboot)
                if ($removal.NeedReboot) {
                    throw 'Old filter package requires reboot; continuing would mix packages'
                }
                Start-Sleep -Seconds 1
                if (Test-Path $serviceKey) {
                    Log 'Service key still marked for deletion; running sc delete on DreamAVFilter'
                    & sc.exe delete DreamAVFilter 2>&1 | ForEach-Object { Log ("SC_DELETE: " + $_) }
                    Start-Sleep -Milliseconds 800
                }
                if (Test-Path $serviceKey) {
                    throw 'Old DreamAVFilter service still exists after package uninstall'
                }
            }
        } else {
            Log 'Existing service key is not a DreamAVFilter Driver Store package; removing by service name'
            & sc.exe delete DreamAVFilter 2>&1 | ForEach-Object { Log ("SC_DELETE: " + $_) }
            Start-Sleep -Milliseconds 800
            if (Test-Path $serviceKey) { throw 'Stale DreamAVFilter service could not be removed' }
        }
    }

    Log 'Installing/loading signed package via install-filter-test.ps1 -Load'
    & (Join-Path $repo 'driver\install-filter-test.ps1') -Configuration $Configuration -Load 2>&1 |
        ForEach-Object { Log ("INSTALL: " + $_) }
    if (-not (Test-Path $serviceKey)) { throw 'DreamAVFilter service missing after install' }
    $filters = & $fltmc filters 2>&1 | Out-String
    Log ("FILTERS_LOADED:`n" + $filters)
    if ($filters -notmatch '(?im)^\s*DreamAVFilter\s') {
        throw 'DreamAVFilter not present in fltmc filters after load'
    }
    $service = Get-ItemProperty -LiteralPath $serviceKey
    Log ("SERVICE_IMAGE=" + [string]$service.ImagePath)

    $python = Join-Path $repo '.venv\Scripts\python.exe'
    $verify = Join-Path $repo 'tools\verify_filter_access.py'
    $testLog = Join-Path $logDir 'filter_access_test.log'
    $testErrLog = Join-Path $logDir 'filter_access_test.stderr.log'
    $env:PYTHONIOENCODING = 'utf-8'
    $env:PYTHONUTF8 = '1'
    Log 'Running tools\verify_filter_access.py'
    $proc = Start-Process -FilePath $python -ArgumentList @($verify) -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $testLog -RedirectStandardError $testErrLog
    $testExit = $proc.ExitCode
    if (Test-Path -LiteralPath $testErrLog) {
        $errText = Get-Content -LiteralPath $testErrLog -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($errText -and $errText.Trim().Length -gt 0) {
            Log ("PYTHON_STDERR:`n" + $errText)
        }
    }
    Log ("VERIFY_EXIT=" + $testExit)

    Log 'Unloading DreamAVFilter after test (service remains installed and stopped)'
    $filters = & $fltmc filters 2>&1 | Out-String
    if ($filters -match '(?im)^\s*DreamAVFilter\s') {
        & $fltmc unload DreamAVFilter 2>&1 | ForEach-Object { Log ("FLTMC: " + $_) }
        if ($LASTEXITCODE -ne 0) { throw "fltmc unload after test failed: $LASTEXITCODE" }
        Start-Sleep -Milliseconds 600
    }
    $after = & $fltmc filters 2>&1 | Out-String
    Log ("FILTERS_AFTER:`n" + $after)
    if ($after -match '(?im)^\s*DreamAVFilter\s') {
        throw 'DreamAVFilter still loaded after unload'
    }
    $sc = sc.exe query DreamAVFilter 2>&1 | Out-String
    Log ("SC_AFTER:`n" + $sc)

    $sys = Join-Path $repo "bin\x64\$Configuration\DreamAVFilterPackage\DreamAVFilter.sys"
    $cat = Join-Path $repo "bin\x64\$Configuration\DreamAVFilterPackage\dreamavfilter.cat"
    $installedPath = ([Environment]::ExpandEnvironmentVariables(
        ([string]$service.ImagePath).Replace('\SystemRoot\', (Join-Path $env:SystemRoot '')))).Trim('"')
    $summary = [ordered]@{
        ok = ($testExit -eq 0)
        configuration = $Configuration
        verify_exit = $testExit
        package_sys_sha256 = (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash
        package_sys_signature = (Get-AuthenticodeSignature -LiteralPath $sys).Status.ToString()
        package_cat_signature = (Get-AuthenticodeSignature -LiteralPath $cat).Status.ToString()
        installed_sys_path = $installedPath
        installed_sys_sha256 = if (Test-Path -LiteralPath $installedPath) {
            (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash
        } else { '' }
        installed_sys_signature = if (Test-Path -LiteralPath $installedPath) {
            (Get-AuthenticodeSignature -LiteralPath $installedPath).Status.ToString()
        } else { '' }
        driver_loaded_after_test = $false
        completed_at = (Get-Date).ToString('o')
    }
    $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $logDir 'summary.json') -Encoding UTF8
    Log ("DONE ok={0}" -f $summary.ok)
    if ($testExit -ne 0) { exit 1 }
    exit 0
} catch {
    Log ("ERROR: " + $_.Exception.Message)
    Log ("STACK: " + $_.ScriptStackTrace)
    try { & $fltmc unload DreamAVFilter 2>&1 | Out-Null } catch { }
    exit 1
}