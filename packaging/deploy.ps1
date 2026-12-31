# Deploy a fresh DreamAV build over an existing install folder.
#   powershell -ExecutionPolicy Bypass -File packaging\deploy.ps1 -Target "D:\Apps\DreamAV"
# Keeps user data (config.json, logs, reports, data\rules_external, data\corpus) and
# replaces the program files (exe, _internal, webhost, browser-extension, data\models, tools).
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$Source = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Source) { $Source = Join-Path $root 'dist\DreamAV' }
if (-not (Test-Path (Join-Path $Source 'DreamAV.exe'))) {
    throw "Source build not found: $Source"
}
$Target = [System.IO.Path]::GetFullPath($Target)
New-Item -ItemType Directory -Force -Path $Target | Out-Null

Get-Process -Name 'DreamAV', 'DreamAV.WebHost' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

# Program directories are replaced completely so stale modules never survive.
foreach ($dir in @('_internal', 'webhost', 'browser-extension', 'tools')) {
    $old = Join-Path $Target $dir
    if (Test-Path $old) { Remove-Item -Recurse -Force $old }
}
# data\models is part of the build; keep user rules and corpus data.
$models = Join-Path $Target 'data\models'
if (Test-Path $models) { Remove-Item -Recurse -Force $models }
# data\rules\oss 是程序托管的开源规则包（非用户规则），整目录刷新避免旧规则残留；
# 用户自定义规则仍在 data\rules_external，部署时保留。
$ossRules = Join-Path $Target 'data\rules\oss'
if (Test-Path -LiteralPath $ossRules) { Remove-Item -LiteralPath $ossRules -Recurse -Force }

$excludeDirs = @('logs', 'reports', 'samples', 'incoming_samples', 'data\corpus', 'data\raw', 'data\rules_external')
$excludeFiles = @('config.json')
$robocopyArgs = @($Source, $Target, '/E', '/COPY:DAT', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
foreach ($d in $excludeDirs) { $robocopyArgs += @('/XD', (Join-Path $Target $d)) }
foreach ($f in $excludeFiles) { $robocopyArgs += @('/XF', $f) }
& robocopy @robocopyArgs | Out-Null
$code = $LASTEXITCODE
if ($code -ge 8) { throw "robocopy failed with exit code $code" }

$exe = Join-Path $Target 'DreamAV.exe'
$ver = (Get-Item $exe).VersionInfo.FileVersion
Write-Host ("[deploy] replaced program files in {0} (DreamAV.exe {1})" -f $Target, $ver) -ForegroundColor Green
Write-Host "[deploy] kept: config.json, logs, reports, data\corpus, data\rules_external" -ForegroundColor DarkGray
