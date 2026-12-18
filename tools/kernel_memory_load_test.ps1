#requires -Version 5.1
<#
.SYNOPSIS
  Load the test-signed DreamAVKernel 0.13.10 memory scanner, run a bounded probe,
  then stop/delete the service. Requires an elevated PowerShell.

.DESCRIPTION
  This is a development validation script, not a production installer.
  It never changes bcdedit/test-signing settings. If testsigning is not already
  enabled, it stops before creating a service.
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [switch]$ThreadProbe,
    [switch]$SelfPplProbe,
    [switch]$EtwTiProbe,
    [switch]$EtwTiSidecar,
    [switch]$EtwTiGuard
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path $repo 'evidence\kernel_memory_validation'
}
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logPath = Join-Path $OutDir "kernel_memory_$stamp.log"
$probeJson = Join-Path $OutDir "kernel_memory_probe_$stamp.json"
$summaryPath = Join-Path $OutDir "kernel_memory_summary_$stamp.json"
$service = 'DreamAVKernelTest'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$sys = Join-Path $repo 'bin\x64\Release\DreamAVKernel.sys'
$package = Join-Path $repo 'bin\x64\Release\DreamAVKernelPackage'
$python = Join-Path $repo '.venv\Scripts\python.exe'
$probe = Join-Path $repo 'tools\kernel_memory_probe.py'
$summary = [ordered]@{
    started_at = (Get-Date).ToString('o')
    service = $service
    driver = $sys
    driver_hash = ''
    testsigning = ''
    secure_boot = $null
    service_created = $false
    service_started = $false
    probe_exit = $null
    probe_json = $probeJson
    cleanup = [ordered]@{}
    errors = @()
}

function Write-Step([string]$Text) {
    $line = "[$(Get-Date -Format o)] $Text"
    Write-Host $line -ForegroundColor Cyan
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

try {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限。'
    }
    foreach ($file in @($sys, $python, $probe)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "找不到文件：$file"
        }
    }
    $signature = Get-AuthenticodeSignature $sys
    if ($signature.Status -ne 'Valid') {
        throw "驱动签名无效：$($signature.Status) $($signature.StatusMessage)"
    }
    Add-Content -LiteralPath $logPath -Value "driver=$sys" -Encoding UTF8
    Add-Content -LiteralPath $logPath -Value "hash=$((Get-FileHash $sys -Algorithm SHA256).Hash)" -Encoding UTF8
    Add-Content -LiteralPath $logPath -Value "signature=$($signature.Status)" -Encoding UTF8
    $summary.driver_hash = (Get-FileHash $sys -Algorithm SHA256).Hash
    $summary.driver_size = (Get-Item $sys).Length
    $summary.signature = $signature.Status.ToString()

    $testSigningText = (& bcdedit /enum '{current}' 2>&1 | Out-String)
    $summary.testsigning = $testSigningText
    if ($testSigningText -notmatch 'testsigning\s+Yes') {
        throw 'testsigning 未启用；未创建或启动驱动服务。请先显式启用并重启，或改用隔离测试机。'
    }
    try {
        $summary.secure_boot = Confirm-SecureBootUEFI
    } catch {
        $summary.secure_boot = $null
    }
    if ($summary.secure_boot -eq $true) {
        throw 'Secure Boot 已开启；测试签名驱动无法加载。'
    }

    Write-Step "安装临时服务 $service -> $sys"
    & $sc query $service 2>$null | Out-Host
    if ($LASTEXITCODE -eq 0) {
        & $sc stop $service 2>$null | Out-Host
        Start-Sleep -Milliseconds 800
        & $sc delete $service 2>$null | Out-Host
        Start-Sleep -Milliseconds 500
    }
    $binPath = '\??\' + $sys
    & $sc create $service type= kernel start= demand error= normal binPath= $binPath | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "sc create 失败：$LASTEXITCODE"
    }
    $summary.service_created = $true
    & $sc description $service 'DreamAV test memory scanner (temporary)' | Out-Null

    Write-Step '启动临时驱动服务'
    & $sc start $service | Out-Host
    if ($LASTEXITCODE -ne 0) {
        & $sc query $service | Out-Host
        throw "sc start 失败：$LASTEXITCODE"
    }
    Start-Sleep -Milliseconds 800
    $query = (& $sc query $service | Out-String)
    $summary.service_query = $query.Trim()
    if ($query -notmatch 'RUNNING') {
        throw "服务未进入 RUNNING：$query"
    }
    $summary.service_started = $true

    Write-Step '运行内核内存探针（高权限 Python）'
    & $python $probe --out $probeJson 2>&1 | ForEach-Object {
        Write-Host $_
        Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
    }
    $summary.probe_exit = $LASTEXITCODE
    if (Test-Path -LiteralPath $probeJson -PathType Leaf) {
        $probeResult = Get-Content -LiteralPath $probeJson -Raw -Encoding UTF8 | ConvertFrom-Json
        $summary.probe_ok = [bool]$probeResult.ok
        $summary.probe_errors = @($probeResult.errors)
    } else {
        $summary.probe_ok = $false
        $summary.probe_errors = @('probe did not write JSON')
    }

    if ($ThreadProbe) {
        Write-Step '运行内核线程终止探针'
        $threadProbeScript = Join-Path $repo 'tools\thread_terminate_probe.py'
        if (-not (Test-Path -LiteralPath $threadProbeScript -PathType Leaf)) {
            throw "找不到线程终止探针：$threadProbeScript"
        }
        $threadJson = Join-Path $OutDir "thread_terminate_probe_$stamp.json"
        & $python $threadProbeScript --out $threadJson 2>&1 | ForEach-Object {
            Write-Host $_
            Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
        }
        $summary.thread_probe_exit = $LASTEXITCODE
        $summary.thread_probe_json = $threadJson
        if (Test-Path -LiteralPath $threadJson -PathType Leaf) {
            $threadResult = Get-Content -LiteralPath $threadJson -Raw -Encoding UTF8 | ConvertFrom-Json
            $summary.thread_probe_ok = [bool]$threadResult.ok
            $summary.thread_probe_errors = @($threadResult.errors)
        } else {
            $summary.thread_probe_ok = $false
            $summary.thread_probe_errors = @('thread probe did not write JSON')
        }
    }

    if ($SelfPplProbe) {
        Write-Step '运行实验性自保护探针（仅当前进程）'
        $selfPplScript = Join-Path $repo 'tools\self_ppl_probe.py'
        if (-not (Test-Path -LiteralPath $selfPplScript -PathType Leaf)) {
            throw "找不到自保护探针：$selfPplScript"
        }
        $selfPplJson = Join-Path $OutDir "self_ppl_probe_$stamp.json"
        & $python $selfPplScript --out $selfPplJson 2>&1 | ForEach-Object {
            Write-Host $_
            Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
        }
        $summary.self_ppl_probe_exit = $LASTEXITCODE
        $summary.self_ppl_probe_json = $selfPplJson
        if (Test-Path -LiteralPath $selfPplJson -PathType Leaf) {
            $selfPplResult = Get-Content -LiteralPath $selfPplJson -Raw -Encoding UTF8 | ConvertFrom-Json
            $summary.self_ppl_probe_ok = [bool]$selfPplResult.ok
            $summary.self_ppl_probe_errors = @($selfPplResult.errors)
        } else {
            $summary.self_ppl_probe_ok = $false
            $summary.self_ppl_probe_errors = @('self-PPL probe did not write JSON')
        }
    }

    if ($EtwTiProbe) {
        Write-Step '运行 PPL + ETW-TI 访问探针'
        $etwTiScript = Join-Path $repo 'tools\etw_ti_ppl_probe.py'
        if (-not (Test-Path -LiteralPath $etwTiScript -PathType Leaf)) {
            throw "找不到 ETW-TI 探针：$etwTiScript"
        }
        $etwTiJson = Join-Path $OutDir "etw_ti_ppl_probe_$stamp.json"
        & $python $etwTiScript --out $etwTiJson 2>&1 | ForEach-Object {
            Write-Host $_
            Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
        }
        $summary.etw_ti_probe_exit = $LASTEXITCODE
        $summary.etw_ti_probe_json = $etwTiJson
        if (Test-Path -LiteralPath $etwTiJson -PathType Leaf) {
            $etwTiResult = Get-Content -LiteralPath $etwTiJson -Raw -Encoding UTF8 | ConvertFrom-Json
            $summary.etw_ti_probe_ok = [bool]$etwTiResult.ok
            $summary.etw_ti_probe_errors = @($etwTiResult.errors)
        } else {
            $summary.etw_ti_probe_ok = $false
            $summary.etw_ti_probe_errors = @('ETW-TI probe did not write JSON')
        }
    }

    if ($EtwTiSidecar) {
        Write-Step '运行 Rust sidecar + 自保护 ETW-TI 捕获（8 秒）'
        $sidecarScript = Join-Path $repo 'tools\etw_ti_sidecar_probe.py'
        if (-not (Test-Path -LiteralPath $sidecarScript -PathType Leaf)) {
            throw "找不到 ETW-TI sidecar 探针：$sidecarScript"
        }
        $sidecarJson = Join-Path $OutDir "etw_ti_sidecar_$stamp.json"
        & $python $sidecarScript --out $sidecarJson --duration 10 --keywords 0xAFCCC --enable-vm-logging 2>&1 | ForEach-Object {
            Write-Host $_
            Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
        }
        $summary.etw_ti_sidecar_exit = $LASTEXITCODE
        $summary.etw_ti_sidecar_json = $sidecarJson
        if (Test-Path -LiteralPath $sidecarJson -PathType Leaf) {
            $sidecarResult = Get-Content -LiteralPath $sidecarJson -Raw -Encoding UTF8 | ConvertFrom-Json
            $summary.etw_ti_sidecar_ok = [bool]$sidecarResult.ok
            $summary.etw_ti_sidecar_events = $sidecarResult.checks.events
            $summary.etw_ti_sidecar_providers = @($sidecarResult.checks.providers.PSObject.Properties.Name)
            $summary.etw_ti_sidecar_errors = @($sidecarResult.errors)
        } else {
            $summary.etw_ti_sidecar_ok = $false
            $summary.etw_ti_sidecar_errors = @('ETW-TI sidecar probe did not write JSON')
        }
    }

    if ($EtwTiGuard) {
        Write-Step '运行 Guard ETW-TI 行为源端到端探针（5 秒）'
        $guardScript = Join-Path $repo 'tools\guard_etw_ti_probe.py'
        if (-not (Test-Path -LiteralPath $guardScript -PathType Leaf)) {
            throw "找不到 Guard ETW-TI 探针：$guardScript"
        }
        $guardJson = Join-Path $OutDir "guard_etw_ti_$stamp.json"
        & $python $guardScript --out $guardJson --wait 4 --inject 2>&1 | ForEach-Object {
            Write-Host $_
            Add-Content -LiteralPath $logPath -Value $_ -Encoding UTF8
        }
        $summary.guard_etw_ti_exit = $LASTEXITCODE
        $summary.guard_etw_ti_json = $guardJson
        if (Test-Path -LiteralPath $guardJson -PathType Leaf) {
            $guardResult = Get-Content -LiteralPath $guardJson -Raw -Encoding UTF8 | ConvertFrom-Json
            $summary.guard_etw_ti_ok = [bool]$guardResult.ok
            $summary.guard_etw_ti_raw_events = $guardResult.checks.threat_intel.raw_events
            $summary.guard_etw_ti_errors = @($guardResult.errors)
        } else {
            $summary.guard_etw_ti_ok = $false
            $summary.guard_etw_ti_errors = @('Guard ETW-TI probe did not write JSON')
        }
    }
}
catch {
    $summary.errors += $_.Exception.Message
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    Write-Step '清理临时驱动服务'
    if ($summary.service_created) {
        & $sc stop $service 2>&1 | Out-Host
        Start-Sleep -Milliseconds 800
        & $sc delete $service 2>&1 | Out-Host
        Start-Sleep -Milliseconds 500
        $after = (& $sc query $service 2>&1 | Out-String)
        $summary.cleanup.service_query_after = $after.Trim()
        $summary.cleanup.service_removed = ($LASTEXITCODE -ne 0)
        $summary.cleanup.driver_still_present = Test-Path -LiteralPath $sys
    }
    $summary.finished_at = (Get-Date).ToString('o')
    $summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Host "SUMMARY $summaryPath" -ForegroundColor Green
    Add-Content -LiteralPath $logPath -Value "SUMMARY $summaryPath" -Encoding UTF8
}
if ($summary.errors.Count -gt 0) {
    exit 2
}
if (-not $summary.probe_ok -or $summary.probe_exit -ne 0) {
    exit 1
}
if ($ThreadProbe -and (-not $summary.thread_probe_ok -or $summary.thread_probe_exit -ne 0)) {
    exit 1
}
if ($SelfPplProbe -and (-not $summary.self_ppl_probe_ok -or $summary.self_ppl_probe_exit -ne 0)) {
    exit 1
}
if ($EtwTiProbe -and (-not $summary.etw_ti_probe_ok -or $summary.etw_ti_probe_exit -ne 0)) {
    exit 1
}
if ($EtwTiSidecar -and (-not $summary.etw_ti_sidecar_ok -or $summary.etw_ti_sidecar_exit -ne 0)) {
    exit 1
}
if ($EtwTiGuard -and (-not $summary.guard_etw_ti_ok -or $summary.guard_etw_ti_exit -ne 0)) {
    exit 1
}
exit 0
