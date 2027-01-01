param(
    [int]$DurationSeconds = 1800,
    [int]$SampleSeconds = 30,
    [string]$OutDir = '',
    [string]$Exe = '',
    [string]$SessionName = 'DreamAV-ETW-SOAK'
)

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'evidence\etw_soak' }
if (-not $Exe) { $Exe = Join-Path $RepoRoot 'rust\dreamav-etw\target\release\dreamav-etw.exe' }

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-JsonFile([string]$Path, $Value) {
    $Value | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-LineCount([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    $count = 0
    $reader = [System.IO.File]::OpenText($Path)
    try {
        while ($null -ne $reader.ReadLine()) { $count++ }
    } finally {
        $reader.Dispose()
    }
    return $count
}

function Get-EtwSessions {
    $rows = @()
    try {
        $rows = @(logman query -ets 2>$null | ForEach-Object { $_.Trim() } | Select-String -Pattern '^DreamAV-ETW-' | ForEach-Object { $_.Line })
    } catch {
        $rows = @()
    }
    return $rows
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$runDir = Join-Path $OutDir ('run-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force -Path $runDir | Out-Null

$stdoutPath = Join-Path $runDir 'events.ndjson'
$stderrPath = Join-Path $runDir 'stderr.txt'
$exitCodePath = Join-Path $runDir 'exitcode.txt'
$batchPath = Join-Path $runDir 'run.cmd'
$samplesPath = Join-Path $runDir 'samples.csv'
$startedFile = Join-Path $runDir 'started.json'
$exitFile = Join-Path $runDir 'exit.json'
$residueFile = Join-Path $runDir 'residue.txt'

if (-not (Test-Path -LiteralPath $Exe)) {
    throw "sidecar not found: $Exe"
}
$hash = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "soak must run elevated; current token is not administrator"
}
if ($SampleSeconds -lt 2) { $SampleSeconds = 2 }

$preexisting = @(Get-EtwSessions)
$preexisting | Set-Content -LiteralPath (Join-Path $runDir 'preexisting_sessions.txt') -Encoding UTF8
$staleUncleared = @()
if ($preexisting.Count -gt 0) {
    foreach ($line in $preexisting) {
        if ($line -match '^(DreamAV-ETW-\S+)') {
            $stale = $Matches[1]
            logman stop $stale -ets 2>$null | Out-Null
            logman delete $stale -ets 2>$null | Out-Null
        }
    }
    # Old sessions may still be cleaning up asynchronously; wait up to 10s.
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Seconds 1
        if (@(Get-EtwSessions).Count -eq 0) { break }
    }
    $staleUncleared = @(Get-EtwSessions)
    $staleUncleared | Set-Content -LiteralPath (Join-Path $runDir 'stale_uncleared.txt') -Encoding UTF8
}

$startedAt = Get-Date
Write-JsonFile $startedFile ([pscustomobject]@{
    started_at = $startedAt.ToString('o')
    exe = $Exe
    exe_sha256 = $hash
    duration_seconds = $DurationSeconds
    sample_seconds = $SampleSeconds
    session_name = $SessionName
    admin = $isAdmin
    whoami = (whoami)
    os = [System.Environment]::OSVersion.VersionString
    powershell = $PSVersionTable.PSVersion.ToString()
    preexisting_dreamav_etw_sessions = $preexisting
    stale_uncleared = $staleUncleared
})

$batch = @(
    '@echo off',
    ('"{0}" --provider kernel-process --duration {1} --keywords 0x10 --session-name "{2}" --out - > "{3}" 2> "{4}"' -f $Exe, $DurationSeconds, $SessionName, $stdoutPath, $stderrPath),
    ('echo %ERRORLEVEL% > "{0}"' -f $exitCodePath)
) -join "`r`n"
Set-Content -LiteralPath $batchPath -Value $batch -Encoding ASCII

$launcher = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" `
    -ArgumentList '/d','/c',('"{0}"' -f $batchPath) -PassThru -WindowStyle Hidden

$sidecarPid = 0
$sidecar = $null
$findDeadline = $startedAt.AddSeconds(15)
while ((Get-Date) -lt $findDeadline) {
    Start-Sleep -Milliseconds 200
    $candidate = Get-Process -Name 'dreamav-etw' -ErrorAction SilentlyContinue |
        Where-Object { $_.StartTime -ge $startedAt.AddSeconds(-2) } |
        Sort-Object StartTime -Descending |
        Select-Object -First 1
    if ($null -ne $candidate) {
        $sidecar = $candidate
        $sidecarPid = $candidate.Id
        break
    }
    if (Test-Path -LiteralPath $exitCodePath) { break }
}

$sampleIndex = 0
function Add-Sample {
    param([string]$Phase)
    $now = Get-Date
    $elapsed = [math]::Round(($now - $startedAt).TotalSeconds, 1)
    $row = [pscustomobject]@{
        phase = $Phase
        time = $now.ToString('o')
        elapsed_s = $elapsed
        pid = $sidecarPid
        handles = $null
        threads = $null
        working_set_mib = $null
        cpu_seconds = $null
        responding = $null
        exited = $true
    }
    try {
        $live = Get-Process -Id $sidecarPid -ErrorAction Stop
        $row.handles = $live.Handles
        $row.threads = $live.Threads.Count
        $row.working_set_mib = [math]::Round($live.WorkingSet64 / 1MB, 2)
        $row.cpu_seconds = [math]::Round($live.TotalProcessorTime.TotalSeconds, 3)
        $row.responding = $live.Responding
        $row.exited = $false
    } catch {
        $row.exited = $true
    }
    $row | Export-Csv -LiteralPath $samplesPath -NoTypeInformation -Append -Encoding UTF8
}

Add-Sample 'start'
$deadline = $startedAt.AddSeconds($DurationSeconds + 120)
while ((Get-Date) -lt $deadline) {
    if (Test-Path -LiteralPath $exitCodePath) { break }
    Start-Sleep -Seconds $SampleSeconds
    $sampleIndex++
    Add-Sample ("t{0}" -f $sampleIndex)
}

$sidecarAlive = $false
try {
    if ($sidecarPid -gt 0) {
        $sidecarAlive = $null -ne (Get-Process -Id $sidecarPid -ErrorAction SilentlyContinue)
    }
} catch {
    $sidecarAlive = $false
}
if ($sidecarAlive) {
    Stop-Process -Id $sidecarPid -Force -ErrorAction SilentlyContinue
}
if (-not $launcher.HasExited) {
    Start-Sleep -Seconds 2
}
if (-not $launcher.HasExited) {
    Stop-Process -Id $launcher.Id -Force -ErrorAction SilentlyContinue
}
$exitCode = $null
if (Test-Path -LiteralPath $exitCodePath) {
    $exitText = (Get-Content -LiteralPath $exitCodePath -Raw).Trim()
    if ($exitText -match '^-?\d+$') {
        $exitCode = [int]$exitText
    }
}
Add-Sample 'exit'

$eventCount = Get-LineCount $stdoutPath
$stderrLines = @()
if (Test-Path -LiteralPath $stderrPath) {
    $stderrLines = @([System.IO.File]::ReadAllLines($stderrPath))
    if ($stderrLines.Count -gt 30) {
        $stderrLines = @($stderrLines[($stderrLines.Count - 30)..($stderrLines.Count - 1)])
    }
}

Start-Sleep -Seconds 10
$sessions = @(Get-EtwSessions)
Set-Content -LiteralPath $residueFile -Value ($sessions -join "`n") -Encoding UTF8
$residualProcesses = @(Get-Process -Name 'dreamav-etw' -ErrorAction SilentlyContinue)
$newSessions = @($sessions | Where-Object { $preexisting -notcontains $_ })

$ok = ($exitCode -eq 0) -and ($eventCount -gt 0) -and ($newSessions.Count -eq 0) -and ($residualProcesses.Count -eq 0) -and ($staleUncleared.Count -eq 0)
Write-JsonFile $exitFile ([pscustomobject]@{
    ok = $ok
    exit_code = $exitCode
    duration_seconds = $DurationSeconds
    elapsed_seconds = [math]::Round(((Get-Date) - $startedAt).TotalSeconds, 1)
    event_count = $eventCount
    samples = $sampleIndex + 2
    sidecar_pid = $sidecarPid
    residual_sessions = $sessions
    new_sessions = $newSessions
    stale_uncleared = $staleUncleared
    residual_processes = @($residualProcesses | ForEach-Object { $_.Id })
    stderr_tail = $stderrLines
    stdout = $stdoutPath
    samples_csv = $samplesPath
    session_name = $SessionName
})

Write-Output ("run_dir=" + $runDir)
Write-Output ("ok=" + $ok)
Write-Output ("exit_code=" + $exitCode)
Write-Output ("event_count=" + $eventCount)
Write-Output ("residual_sessions=" + $sessions.Count)
exit $(if ($ok) { 0 } else { 1 })
