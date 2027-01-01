$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$oldPid = 153136
$log = Join-Path $root 'evidence\etw_soak\final_launch.txt'
function Write-Log([string]$Text) {
    $line = (Get-Date -Format o) + ' ' + $Text
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Write-Log "waiting for old sidecar pid=$oldPid"
$deadline = (Get-Date).AddMinutes(40)
while (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {
    if ((Get-Date) -gt $deadline) { throw "timed out waiting for old sidecar" }
    Start-Sleep -Seconds 10
}
Write-Log "old sidecar exited; waiting for exit.json"
$oldRun = Get-ChildItem (Join-Path $root 'evidence\etw_soak\soak30') -Directory |
    Sort-Object Name -Descending | Select-Object -First 1
$exitFile = Join-Path $oldRun.FullName 'exit.json'
$deadline = (Get-Date).AddMinutes(3)
while (-not (Test-Path -LiteralPath $exitFile)) {
    if ((Get-Date) -gt $deadline) { throw "timed out waiting for $exitFile" }
    Start-Sleep -Seconds 2
}
$oldExit = Get-Content -LiteralPath $exitFile -Raw | ConvertFrom-Json
Write-Log ("old soak ok=" + $oldExit.ok + " exit=" + $oldExit.exit_code + " events=" + $oldExit.event_count)

$source = Join-Path $root 'rust\dreamav-etw\target-until\release\dreamav-etw.exe'
$target = Join-Path $root 'rust\dreamav-etw\target\release\dreamav-etw.exe'
Copy-Item -LiteralPath $source -Destination $target -Force
$hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
Write-Log "copied final sidecar; sha256=$hash"
if ($hash -ne '99C95D4CE5422D7DF8D05976CB88026F273AEBCAF4E67D43A94DCDBDC2713C9F') {
    throw "unexpected sidecar hash: $hash"
}

$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$script = Join-Path $root 'rust\dreamav-etw\scripts\soak.ps1'
$outDir = Join-Path $root 'evidence\etw_soak\soak30-final'
$args = @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script,
    '-DurationSeconds', '1800', '-SampleSeconds', '30', '-OutDir', $outDir
)
$p = Start-Process -FilePath $ps -ArgumentList $args -Verb RunAs -PassThru -WindowStyle Hidden
Write-Log "final soak launcher pid=$($p.Id) outDir=$outDir"
