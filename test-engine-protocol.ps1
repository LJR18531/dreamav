<#
.SYNOPSIS
    BrewTotal Engine Protocol Conformance Test (Fixed Version)
.DESCRIPTION
    Tests an engine's compliance with the BrewTotal Engine-Platform Interaction Specification.
    Covers: startup handshake, standard scan, malformed input robustness, multiple scans, EXIT command.
.PARAMETER ExePath
    Path to the engine executable.
.PARAMETER ReadyTimeoutSec
    Timeout in seconds for the ready handshake (default: 30).
.PARAMETER ScanTimeoutSec
    Timeout in seconds for each scan request (default: 25).
.PARAMETER ExitTimeoutSec
    Timeout in seconds for the EXIT command (default: 5).
.EXAMPLE
    .\test-engine-protocol.ps1 -ExePath "C:\engines\MyEngine\scanner.exe"
#>

param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$ExePath,

    [int]$ReadyTimeoutSec = 30,
    [int]$ScanTimeoutSec = 25,
    [int]$ExitTimeoutSec = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── Constants ──────────────────────────────────────────────────────────

$VALID_STATUS_CODES = @(
    'SUCCESS', 'ERR_PARTIAL', 'ERR_INITIALIZATION', 'ERR_LICENSE',
    'ERR_FILE_ACCESS', 'ERR_UNSUPPORTED', 'ERR_EXTRACTION',
    'ERR_NETWORK', 'ERR_TIMEOUT', 'ERR_RESOURCE', 'ERR_INTERNAL'
)

$VALID_VERDICTS = @('Malware', 'Suspicious', 'Benign', 'Undetected')

$SUCCESS_CODES = @('SUCCESS', 'ERR_PARTIAL')

$PE_CANDIDATES = @(
    'notepad.exe', 'calc.exe', 'mspaint.exe', 'write.exe',
    'xcopy.exe', 'hostname.exe', 'where.exe',
    'whoami.exe', 'tasklist.exe', 'findstr.exe', 'sort.exe', 'cmd.exe'
)

# ── State ──────────────────────────────────────────────────────────────

$script:results = [System.Collections.ArrayList]::new()
$script:passCount = 0
$script:failCount = 0

# ── Helper Functions ───────────────────────────────────────────────────

function Add-Result {
    param([string]$Phase, [string]$Test, [bool]$Pass, [string]$Detail = '')
    [void]$script:results.Add([PSCustomObject]@{
        Phase = $Phase; Test = $Test; Pass = $Pass; Detail = $Detail
    })
    if ($Pass) { $script:passCount++ } else { $script:failCount++ }
}

function Write-Pass {
    param([string]$Message)
    Write-Host "  [PASS] " -ForegroundColor Green -NoNewline
    Write-Host $Message
}

function Write-Fail {
    param([string]$Message, [string]$Detail = '')
    Write-Host "  [FAIL] " -ForegroundColor Red -NoNewline
    Write-Host $Message
    if ($Detail) {
        Write-Host "         Detail: $Detail" -ForegroundColor DarkRed
    }
}

function Write-Phase {
    param([string]$Message)
    Write-Host "`n-- $Message --" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "  $Message" -ForegroundColor Gray
}

function Find-SystemPE {
    $sys32 = [System.IO.Path]::Combine($env:SystemRoot, 'System32')
    foreach ($candidate in $PE_CANDIDATES) {
        $fullPath = [System.IO.Path]::Combine($sys32, $candidate)
        if (Test-Path $fullPath) {
            try {
                $fs = [System.IO.File]::Open($fullPath, 'Open', 'Read', 'ReadWrite')
                $fs.Close()
                return $fullPath
            } catch {
                continue
            }
        }
    }
    return $null
}

function New-TaskId {
    return "test_$(Get-Date -Format 'yyyyMMddHHmmss')_$([guid]::NewGuid().ToString().Substring(0,8))"
}

function New-ScanRequestJson {
    param([string]$TaskId, [string]$FilePath, [string]$FileName, [int]$TimeoutMs)

    $request = [ordered]@{
        task_info = [ordered]@{
            task_id    = $TaskId
            priority   = 'NORMAL'
            timeout_ms = $TimeoutMs
        }
        target = [ordered]@{
            type      = 'LOCAL_PATH'
            file_path = $FilePath.Replace('\', '/')
            file_name = $FileName
            sha256    = $null
        }
        scan_options = [ordered]@{
            enable_heuristics = $true
            max_archive_depth = 3
            max_file_size_mb  = 500
        }
    }

    $json = $request | ConvertTo-Json -Depth 5
    return ($json -replace '\r?\n\s*', '')
}

function Wait-JsonLine {
    param(
        [System.Collections.Concurrent.ConcurrentQueue[string]]$Queue,
        [int]$TimeoutSec,
        [System.Diagnostics.Process]$Process
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if ($Process.HasExited) {
            $line = $null
            while ($Queue.TryDequeue([ref]$line)) {
                $trimmed = $line.Trim()
                if ($trimmed.StartsWith('{')) { return $trimmed }
            }
            return $null
        }
        $line = $null
        if ($Queue.TryDequeue([ref]$line)) {
            $trimmed = $line.Trim()
            if ($trimmed.StartsWith('{')) { return $trimmed }
            continue
        }
        Start-Sleep -Milliseconds 50
    }
    return $null
}

function Test-ReadyResponse {
    param([string]$JsonStr)
    try {
        $json = $JsonStr | ConvertFrom-Json
        if (-not $json.engine_status) { return @{ Valid = $false; Reason = 'Missing engine_status' } }
        if ($json.engine_status.code -ne 'SUCCESS') {
            return @{ Valid = $false; Reason = "code='$($json.engine_status.code)', expected 'SUCCESS'" }
        }
        if (-not $json.engine_status.message) { return @{ Valid = $false; Reason = 'Missing engine_status.message' } }
        return @{ Valid = $true; Reason = "$($json.engine_status.message)" }
    } catch {
        return @{ Valid = $false; Reason = "JSON parse error: $_" }
    }
}

function Test-ScanResponse {
    param([string]$JsonStr, [string]$ExpectedTaskId)
    try {
        $json = $JsonStr | ConvertFrom-Json

        if (-not $json.target_info) { return @{ Valid = $false; Reason = 'Missing target_info' } }
        if ($json.target_info.task_id -ne $ExpectedTaskId) {
            return @{ Valid = $false; Reason = "task_id mismatch: expected '$ExpectedTaskId', got '$($json.target_info.task_id)'" }
        }

        if (-not $json.engine_status) { return @{ Valid = $false; Reason = 'Missing engine_status' } }
        
        # A valid scan must return SUCCESS or ERR_PARTIAL, not an internal error.
        if ($json.engine_status.code -notin $SUCCESS_CODES) {
            return @{ Valid = $false; Reason = "Engine failed standard scan! code: '$($json.engine_status.code)', msg: $($json.engine_status.message)" }
        }
        
        if (-not $json.engine_status.message) { return @{ Valid = $false; Reason = 'Missing engine_status.message' } }

        # 因为已经是 SUCCESS，所以必须包含 scan_result 节点
        if (-not $json.scan_result) { return @{ Valid = $false; Reason = 'Missing scan_result' } }
        if ($json.scan_result.verdict -notin $VALID_VERDICTS) {
            return @{ Valid = $false; Reason = "Invalid verdict: '$($json.scan_result.verdict)'" }
        }
        if ($null -ne $json.scan_result.confidence) {
            $conf = [double]$json.scan_result.confidence
            if ($conf -lt 0 -or $conf -gt 100) {
                return @{ Valid = $false; Reason = "confidence out of range: $conf" }
            }
        }

        $verdict = if ($json.scan_result) { $json.scan_result.verdict } else { 'N/A' }
        return @{ Valid = $true; Reason = "verdict=$verdict, code=$($json.engine_status.code)" }
    } catch {
        return @{ Valid = $false; Reason = "JSON parse error: $_" }
    }
}

function Test-ErrorResponse {
    param([string]$JsonStr)
    try {
        $json = $JsonStr | ConvertFrom-Json

        if (-not $json.target_info) {
            return @{ Valid = $false; Reason = 'Missing target_info (required even in error responses, spec 2.2)' }
        }
        if (-not $json.engine_status) { return @{ Valid = $false; Reason = 'Missing engine_status' } }
        if ($json.engine_status.code -notin $VALID_STATUS_CODES) {
            return @{ Valid = $false; Reason = "Invalid engine_status.code: '$($json.engine_status.code)'" }
        }
        if ($json.engine_status.code -eq 'SUCCESS') {
            return @{ Valid = $false; Reason = 'Expected error code but got SUCCESS' }
        }
        if (-not $json.engine_status.message) { return @{ Valid = $false; Reason = 'Missing engine_status.message' } }

        return @{ Valid = $true; Reason = "code=$($json.engine_status.code)" }
    } catch {
        return @{ Valid = $false; Reason = "JSON parse error: $_" }
    }
}

function Test-ExitResponse {
    param([string]$JsonStr)
    try {
        $json = $JsonStr | ConvertFrom-Json
        if (-not $json.engine_status) { return @{ Valid = $false; Reason = 'Missing engine_status' } }
        if ($json.engine_status.code -ne 'SUCCESS') {
            return @{ Valid = $false; Reason = "Expected SUCCESS, got '$($json.engine_status.code)'" }
        }
        return @{ Valid = $true; Reason = "$($json.engine_status.message)" }
    } catch {
        return @{ Valid = $false; Reason = "JSON parse error: $_" }
    }
}

function Get-TruncatedRaw {
    param([string]$Text, [int]$MaxLen = 200)
    if ($Text.Length -le $MaxLen) { return $Text }
    return $Text.Substring(0, $MaxLen) + '...'
}

function Show-Encoding {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return }

    Write-Host ""
    Write-Host "  [Encoding Diagnostic]" -ForegroundColor Magenta

    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $rawBytes = $latin1.GetBytes($Text)

    $encodings = @(
        @{ Name = 'UTF-8';  Enc = [System.Text.Encoding]::UTF8 },
        @{ Name = 'GBK';    Enc = [System.Text.Encoding]::GetEncoding(936) },
        @{ Name = 'GB2312'; Enc = [System.Text.Encoding]::GetEncoding(20936) }
    )

    foreach ($e in $encodings) {
        try {
            $decoded = $e.Enc.GetString($rawBytes)
            $truncated = if ($decoded.Length -gt 200) { $decoded.Substring(0, 200) + '...' } else { $decoded }
            Write-Host "    $($e.Name): " -ForegroundColor Magenta -NoNewline
            Write-Host $truncated
        } catch {
            Write-Host "    $($e.Name): " -ForegroundColor Magenta -NoNewline
            Write-Host "[decode error: $_]" -ForegroundColor DarkRed
        }
    }
    Write-Host ""
}

# ── Main ───────────────────────────────────────────────────────────────

Write-Host ""
Write-Host "========================================================" -ForegroundColor Yellow
Write-Host "  BrewTotal Engine Protocol Conformance Test (Fixed)" -ForegroundColor Yellow
Write-Host "========================================================" -ForegroundColor Yellow

# ── Phase 0: Environment ──

Write-Phase "Phase 0: Environment Check"

$isWindows = [System.Environment]::OSVersion.Platform -eq 'Win32NT'
if ($isWindows) {
    Write-Pass "Windows detected: $([System.Environment]::OSVersion.VersionString)"
    Add-Result '0. Environment' 'Windows OS' $true
} else {
    Write-Fail "Not running on Windows"
    Add-Result '0. Environment' 'Windows OS' $false 'Non-Windows platform'
    Write-Host "`nThis test requires Windows. Exiting." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $ExePath)) {
    Write-Fail "Executable not found: $ExePath"
    Add-Result '0. Environment' 'EXE exists' $false $ExePath
    Write-Host "`nCannot proceed. Exiting." -ForegroundColor Red
    exit 1
}
$ExePath = (Resolve-Path $ExePath).Path
Write-Pass "Executable: $ExePath"
Add-Result '0. Environment' 'EXE exists' $true

$exeDir = [System.IO.Path]::GetDirectoryName($ExePath)
Write-Info "Working directory: $exeDir"

$peFile = Find-SystemPE
if (-not $peFile) {
    Write-Fail "No accessible system PE file found"
    Add-Result '0. Environment' 'System PE file' $false
    Write-Host "`nCannot proceed. Exiting." -ForegroundColor Red
    exit 1
}
$peFileName = [System.IO.Path]::GetFileName($peFile)
Write-Pass "Test file: $peFileName ($peFile)"
Add-Result '0. Environment' 'System PE file' $true $peFileName

# ── Phase 1: Startup & Ready Handshake ──

Write-Phase "Phase 1: Startup & Ready Handshake"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $ExePath
$psi.WorkingDirectory = $exeDir
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding(28591)

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi

$stdoutQueue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$stderrQueue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()

try {
    [void]$proc.Start()
} catch {
    Write-Fail "Failed to start process: $_"
    Add-Result '1. Ready' 'Process start' $false "$_"
    exit 1
}

Write-Info "Process started (PID: $($proc.Id))"

$stdoutSub = Register-ObjectEvent -InputObject $proc -EventName OutputDataReceived -Action {
    if ($null -ne $Event.SourceEventArgs.Data) {
        $Event.MessageData.Enqueue($Event.SourceEventArgs.Data)
    }
} -MessageData $stdoutQueue

$stderrSub = Register-ObjectEvent -InputObject $proc -EventName ErrorDataReceived -Action {
    if ($null -ne $Event.SourceEventArgs.Data) {
        $Event.MessageData.Enqueue($Event.SourceEventArgs.Data)
    }
} -MessageData $stderrQueue

$proc.BeginOutputReadLine()
$proc.BeginErrorReadLine()

Write-Pass "Process started"
Add-Result '1. Ready' 'Process start' $true "PID=$($proc.Id)"

$readySw = [System.Diagnostics.Stopwatch]::StartNew()
$readyJson = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ReadyTimeoutSec -Process $proc
$readyElapsed = $readySw.Elapsed.TotalSeconds

if (-not $readyJson) {
    if ($proc.HasExited) {
        Write-Fail "Process exited before ready (code: $($proc.ExitCode))"
        Add-Result '1. Ready' 'Ready handshake' $false "Exited code=$($proc.ExitCode)"
    } else {
        Write-Fail "Ready handshake timeout after ${ReadyTimeoutSec}s"
        Add-Result '1. Ready' 'Ready handshake' $false "Timeout ${ReadyTimeoutSec}s"
    }
    $stderrLine = $null
    $stderrLines = @()
    while ($stderrQueue.TryDequeue([ref]$stderrLine)) { $stderrLines += $stderrLine }
    if ($stderrLines.Count -gt 0) {
        Write-Info "stderr ($($stderrLines.Count) lines):"
        $stderrLines | Select-Object -First 5 | ForEach-Object { Write-Host "         > $_" -ForegroundColor DarkYellow }
    }
    try { $proc.Kill() } catch {}
    exit 1
}

$readyResult = Test-ReadyResponse -JsonStr $readyJson
if ($readyResult.Valid) {
    Write-Pass "Ready handshake OK ($([math]::Round($readyElapsed, 2))s): $($readyResult.Reason)"
    Add-Result '1. Ready' 'Ready handshake' $true "$([math]::Round($readyElapsed, 2))s"
} else {
    Write-Fail "Ready handshake invalid: $($readyResult.Reason)"
    Add-Result '1. Ready' 'Ready handshake' $false $readyResult.Reason
    Write-Info "Raw: $(Get-TruncatedRaw $readyJson)"
    Show-Encoding $readyJson
}

# ── Phase 2: Standard Scan ──

Write-Phase "Phase 2: Standard Scan"

$taskId1 = New-TaskId
$requestJson1 = New-ScanRequestJson -TaskId $taskId1 -FilePath $peFile -FileName $peFileName -TimeoutMs ($ScanTimeoutSec * 1000)

Write-Info "Task ID: $taskId1"
Write-Info "Sending request..."

try {
    $proc.StandardInput.WriteLine($requestJson1)
    $proc.StandardInput.Flush()
    Write-Pass "Request sent"
    Add-Result '2. Scan' 'Send request' $true
} catch {
    Write-Fail "Failed to write stdin: $_"
    Add-Result '2. Scan' 'Send request' $false "$_"
}

$scanSw = [System.Diagnostics.Stopwatch]::StartNew()
$scanJson1 = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ScanTimeoutSec -Process $proc
$scanElapsed1 = $scanSw.Elapsed.TotalSeconds

if (-not $scanJson1) {
    Write-Fail "Scan response timeout after ${ScanTimeoutSec}s"
    Add-Result '2. Scan' 'Receive response' $false "Timeout ${ScanTimeoutSec}s"
} else {
    Write-Pass "Response received ($([math]::Round($scanElapsed1, 2))s)"
    Add-Result '2. Scan' 'Receive response' $true "$([math]::Round($scanElapsed1, 2))s"

    $scanResult1 = Test-ScanResponse -JsonStr $scanJson1 -ExpectedTaskId $taskId1
    if ($scanResult1.Valid) {
        Write-Pass "Response valid: $($scanResult1.Reason)"
        Add-Result '2. Scan' 'Response structure' $true $scanResult1.Reason
    } else {
        Write-Fail "Response invalid: $($scanResult1.Reason)"
        Add-Result '2. Scan' 'Response structure' $false $scanResult1.Reason
    }
    Write-Info "Raw: $(Get-TruncatedRaw $scanJson1)"
    Show-Encoding $scanJson1
}

$stderrLine = $null
$hasStderr = $false
while ($stderrQueue.TryDequeue([ref]$stderrLine)) { $hasStderr = $true }
if ($hasStderr) {
    Write-Fail "Engine wrote to stderr (spec 3.1 violation)"
    Add-Result '2. Scan' 'No stderr output' $false 'Spec 3.1 violation'
} else {
    Write-Pass "No stderr output (spec 3.1 OK)"
    Add-Result '2. Scan' 'No stderr output' $true
}

# ── Phase 3: Malformed Input Robustness ──

Write-Phase "Phase 3: Malformed Input Robustness"

Write-Info "Sending malformed input: NOT_JSON{{{"
try {
    $proc.StandardInput.WriteLine('NOT_JSON{{{')
    $proc.StandardInput.Flush()
} catch {
    Write-Fail "Failed to send malformed input: $_"
    Add-Result '3. Robustness' 'Send malformed input' $false "$_"
}

$malSw = [System.Diagnostics.Stopwatch]::StartNew()
$malJson = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ScanTimeoutSec -Process $proc
$malElapsed = $malSw.Elapsed.TotalSeconds

if ($proc.HasExited) {
    Write-Fail "Engine crashed after malformed input (spec 3.5 violation)"
    Add-Result '3. Robustness' 'Survives malformed input' $false 'Process exited'
} elseif (-not $malJson) {
    Write-Fail "No error response after malformed input (timeout)"
    Add-Result '3. Robustness' 'Error response received' $false "Timeout ${ScanTimeoutSec}s"
} else {
    Write-Pass "Response received ($([math]::Round($malElapsed, 2))s)"
    Add-Result '3. Robustness' 'Survives malformed input' $true

    $errResult = Test-ErrorResponse -JsonStr $malJson
    if ($errResult.Valid) {
        Write-Pass "Error response valid: $($errResult.Reason)"
        Add-Result '3. Robustness' 'Error response structure' $true $errResult.Reason
    } else {
        Write-Fail "Error response invalid: $($errResult.Reason)"
        Add-Result '3. Robustness' 'Error response structure' $false $errResult.Reason
    }
    Write-Info "Raw: $(Get-TruncatedRaw $malJson)"
    Show-Encoding $malJson
}

if (-not $proc.HasExited) {
    Write-Info "Verifying engine still responsive..."

    $taskId2 = New-TaskId
    $requestJson2 = New-ScanRequestJson -TaskId $taskId2 -FilePath $peFile -FileName $peFileName -TimeoutMs ($ScanTimeoutSec * 1000)

    try {
        $proc.StandardInput.WriteLine($requestJson2)
        $proc.StandardInput.Flush()
    } catch {
        Write-Fail "Failed to send recovery scan: $_"
        Add-Result '3. Robustness' 'Post-malformed scan' $false "$_"
    }

    $recSw = [System.Diagnostics.Stopwatch]::StartNew()
    $recJson = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ScanTimeoutSec -Process $proc
    $recElapsed = $recSw.Elapsed.TotalSeconds

    if (-not $recJson) {
        Write-Fail "Engine unresponsive after malformed input"
        Add-Result '3. Robustness' 'Post-malformed scan' $false 'Timeout'
    } else {
        $recResult = Test-ScanResponse -JsonStr $recJson -ExpectedTaskId $taskId2
        if ($recResult.Valid) {
            Write-Pass "Engine recovered: $($recResult.Reason) ($([math]::Round($recElapsed, 2))s)"
            Add-Result '3. Robustness' 'Post-malformed scan' $true $recResult.Reason
        } else {
            Write-Fail "Post-malformed scan invalid: $($recResult.Reason)"
            Add-Result '3. Robustness' 'Post-malformed scan' $false $recResult.Reason
        }
    }
} else {
    Write-Fail "Cannot test recovery - engine already exited"
    Add-Result '3. Robustness' 'Post-malformed scan' $false 'Engine exited'
}

# ── Phase 4: Multiple Scans ──

Write-Phase "Phase 4: Multiple Scans (3 consecutive)"

$multiPass = 0
$multiFail = 0

for ($i = 1; $i -le 3; $i++) {
    if ($proc.HasExited) {
        Write-Fail "Process exited before scan #$i"
        Add-Result '4. Multi-scan' "Scan #$i" $false 'Process exited'
        $multiFail++
        continue
    }

    $taskIdM = New-TaskId
    $requestJsonM = New-ScanRequestJson -TaskId $taskIdM -FilePath $peFile -FileName $peFileName -TimeoutMs ($ScanTimeoutSec * 1000)

    Write-Info "Scan #$i ..."

    try {
        $proc.StandardInput.WriteLine($requestJsonM)
        $proc.StandardInput.Flush()
    } catch {
        Write-Fail "stdin write failed: $_"
        Add-Result '4. Multi-scan' "Scan #$i" $false "$_"
        $multiFail++
        continue
    }

    $mSw = [System.Diagnostics.Stopwatch]::StartNew()
    $mJson = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ScanTimeoutSec -Process $proc
    $mElapsed = $mSw.Elapsed.TotalSeconds

    if (-not $mJson) {
        Write-Fail "Scan #$i timeout"
        Add-Result '4. Multi-scan' "Scan #$i" $false 'Timeout'
        $multiFail++
    } else {
        $mResult = Test-ScanResponse -JsonStr $mJson -ExpectedTaskId $taskIdM
        if ($mResult.Valid) {
            Write-Pass "Scan #$i OK: $($mResult.Reason) ($([math]::Round($mElapsed, 2))s)"
            Add-Result '4. Multi-scan' "Scan #$i" $true "$([math]::Round($mElapsed, 2))s"
            $multiPass++
        } else {
            Write-Fail "Scan #$i invalid: $($mResult.Reason)"
            Add-Result '4. Multi-scan' "Scan #$i" $false $mResult.Reason
            $multiFail++
        }
    }
}

# ── Phase 5: EXIT Command ──

Write-Phase "Phase 5: EXIT Command"

if ($proc.HasExited) {
    Write-Fail "Process already exited (code: $($proc.ExitCode))"
    Add-Result '5. EXIT' 'Send EXIT command' $false "Already exited code=$($proc.ExitCode)"
} else {
    Write-Info "Sending EXIT command..."
    try {
        $proc.StandardInput.WriteLine('{"command":"EXIT"}')
        $proc.StandardInput.Flush()
    } catch {
        Write-Fail "Failed to send EXIT: $_"
        Add-Result '5. EXIT' 'Send EXIT command' $false "$_"
    }

    $exitSw = [System.Diagnostics.Stopwatch]::StartNew()
    $exitJson = Wait-JsonLine -Queue $stdoutQueue -TimeoutSec $ExitTimeoutSec -Process $proc
    $exitElapsed = $exitSw.Elapsed.TotalSeconds

    if (-not $exitJson) {
        Write-Fail "No EXIT confirmation (timeout ${ExitTimeoutSec}s)"
        Add-Result '5. EXIT' 'EXIT confirmation' $false 'Timeout'
    } else {
        $exitResult = Test-ExitResponse -JsonStr $exitJson
        if ($exitResult.Valid) {
            Write-Pass "EXIT confirmation OK ($([math]::Round($exitElapsed, 2))s): $($exitResult.Reason)"
            Add-Result '5. EXIT' 'EXIT confirmation' $true $exitResult.Reason
        } else {
            Write-Fail "EXIT confirmation invalid: $($exitResult.Reason)"
            Add-Result '5. EXIT' 'EXIT confirmation' $false $exitResult.Reason
        }
    }

    if (-not $proc.HasExited) {
        Write-Info "Waiting for process to exit..."
        $proc.WaitForExit(3000) | Out-Null
    }

    if ($proc.HasExited) {
        if ($proc.ExitCode -eq 0) {
            Write-Pass "Process exited with code 0"
            Add-Result '5. EXIT' 'Clean exit (code 0)' $true
        } else {
            Write-Fail "Process exited with code $($proc.ExitCode) (expected 0)"
            Add-Result '5. EXIT' 'Clean exit (code 0)' $false "Exit code: $($proc.ExitCode)"
        }
    } else {
        Write-Fail "Process did not exit after EXIT command"
        Add-Result '5. EXIT' 'Process exit' $false 'Still running'
        try { $proc.Kill() } catch {}
    }
}

# ── Cleanup ──

Unregister-Event -SourceIdentifier $stdoutSub.Name -ErrorAction SilentlyContinue
Unregister-Event -SourceIdentifier $stderrSub.Name -ErrorAction SilentlyContinue

if (-not $proc.HasExited) {
    try { $proc.Kill() } catch {}
}
$proc.Dispose()

# ── Summary ──

Write-Host ""
Write-Host "========================================================" -ForegroundColor Yellow
Write-Host "  Test Summary" -ForegroundColor Yellow
Write-Host "========================================================" -ForegroundColor Yellow
Write-Host ""

Write-Host ("  {0,-28} {1,-32} {2,-6} {3}" -f "Phase", "Test", "Result", "Detail")
Write-Host ("  " + ([string]::new([char]0x2500, 90)))

foreach ($r in $script:results) {
    $color = if ($r.Pass) { 'Green' } else { 'Red' }
    $status = if ($r.Pass) { 'PASS' } else { 'FAIL' }
    Write-Host ("  {0,-28} {1,-32} " -f $r.Phase, $r.Test) -NoNewline
    Write-Host ("{0,-6} " -f $status) -ForegroundColor $color -NoNewline
    Write-Host $r.Detail
}

$total = $script:passCount + $script:failCount
Write-Host ""
Write-Host "  Total: $total  " -NoNewline
Write-Host "PASS: $($script:passCount) " -ForegroundColor Green -NoNewline
$failColor = if ($script:failCount -gt 0) { 'Red' } else { 'Green' }
Write-Host "FAIL: $($script:failCount)" -ForegroundColor $failColor

if ($script:failCount -eq 0) {
    Write-Host "`n  All tests passed!" -ForegroundColor Green
} else {
    Write-Host "`n  Some tests failed. Review details above." -ForegroundColor Red
}

Write-Host ""
exit $script:failCount
