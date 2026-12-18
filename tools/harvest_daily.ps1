# DreamAV daily MalwareBazaar harvest (Windows Task Scheduler entry; silent, workspace-only).
# Runs at 13:00 daily. Pulls newest uploads, then fills from the existing tag index up to 950.
# Logs: data/logs/harvest_YYYYMMDD.log
param(
    [switch]$DryRun,
    [int]$MaxDownload = 950,
    [int]$RecentRounds = 6
)
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$date = Get-Date -Format "yyyyMMdd"
$logDir = Join-Path $root "data\logs"
New-Item -ItemType Directory -Force $logDir | Out-Null
$log = Join-Path $logDir "harvest_$date.log"
function Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"), $msg
    Add-Content -Path $log -Value $line -Encoding utf8
}
$py = Join-Path $root ".venv\Scripts\python.exe"
$harvest = Join-Path $root "tools\harvest_malwarebazaar.py"
$selection = Join-Path $root "data\corpus\mb_daily_sel_$date.csv"
$dailyManifest = Join-Path $root "data\corpus\mb_daily_$date.csv"
$master = Join-Path $root "data\corpus\manifest_mb_daily_all.csv"

Log "=== start dryRun=$DryRun max=$MaxDownload ==="
try {
    Log "[1/4] recent"
    & $py $harvest recent --rounds $RecentRounds --interval 20 --sleep 0.5 *>> $log
    Log "[2/4] build selection"
    $report = Join-Path $root "data\reports\mb_daily_build_$date.json"
    & $py $harvest build --min-first-seen 2000-01-01 --limit 1000 --per-signature 40 --types exe,dll,sys --selection $selection --report $report *>> $log
    if (-not (Test-Path $selection)) { Log "no selection; exit"; exit 0 }
    if ($DryRun) { Log "dryRun: skip download"; exit 0 }
    Log "[3/4] download"
    & $py $harvest download --selection $selection --out-dir (Join-Path $root "data\raw\mb_daily\files") --manifest $dailyManifest --workers 2 --sleep 0.8 --limit $MaxDownload *>> $log
    Log "[4/4] merge manifest"
    & $py (Join-Path $root "tools\merge_mb_manifests.py") --out $master --inputs $dailyManifest *>> $log
    $n = 0
    if (Test-Path $master) { $n = (Import-Csv $master | Measure-Object).Count }
    Log "=== done: master=$n ==="
} catch {
    Log ("ERROR: " + $_.Exception.Message)
    exit 1
}
exit 0
