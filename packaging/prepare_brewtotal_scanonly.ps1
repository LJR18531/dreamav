# Finalize the headless scan-only BrewTotal onedir and create an upload ZIP.
# Source is never modified. No guard/WESP/R0/driver/URL/CloudMirror assets.
param(
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$Destination,
    [switch]$Force,
    [switch]$Zip
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = (Resolve-Path -LiteralPath $Source).Path
$dst = [System.IO.Path]::GetFullPath($Destination)
if ($dst.Length -lt 8 -or $dst -match '^[A-Za-z]:\\?$') { throw "Refusing destination: $dst" }
if (-not (Test-Path -LiteralPath (Join-Path $src 'DreamAV.BrewTotal.exe'))) {
    throw "Source is not a BrewTotal build: $src"
}
if (Test-Path -LiteralPath $dst) {
    if (-not $Force) { throw "Destination exists; pass -Force: $dst" }
    Remove-Item -LiteralPath $dst -Recurse -Force
}
New-Item -ItemType Directory -Path $dst -Force | Out-Null
Copy-Item -Path (Join-Path $src '*') -Destination $dst -Recurse -Force

Copy-Item -LiteralPath (Join-Path $root 'packaging/config.brewtotal-scanonly.json') -Destination (Join-Path $dst 'config.json') -Force

# PyInstaller keeps datas under _internal; move the engine-visible data/tools/rust
# next to the exe, as the normal DreamAV build does.
foreach ($name in @('data', 'tools', 'rust')) {
    $s = Join-Path $dst "_internal/$name"
    if (Test-Path -LiteralPath $s) {
        $d = Join-Path $dst $name
        if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force }
        Move-Item -LiteralPath $s -Destination $d
    }
}

$remove = @(
    '_internal/unicorn/lib/unicorn.lib',
    'webhost', 'docs', 'driver', 'browser-extension',
    'data/rules/url_blacklist.json',
    'data/rules/url_blacklist.json.index.json',
    'data/rules/url_blacklist.json.sqlite3',
    'data/logs', 'data/cache', 'data/history', 'data/quarantine'
)
foreach ($rel in $remove) {
    $p = Join-Path $dst $rel
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}

$python = Join-Path $root '.venv\Scripts\python.exe'
$slim = Join-Path $root 'packaging\slim_release.py'
if ((Test-Path -LiteralPath $python) -and (Test-Path -LiteralPath $slim)) {
    & $python $slim $dst
    if ($LASTEXITCODE -ne 0) { throw "发布包瘦身失败（退出码 $LASTEXITCODE）" }
}

$total = (Get-ChildItem -LiteralPath $dst -Recurse -File | Measure-Object Length -Sum)
Write-Host ("Destination: {0}" -f $dst)
Write-Host ("Size: {0:N2} MB / {1:N0} files" -f ($total.Sum / 1MB), $total.Count)

if ($Zip) {
    $seven = Join-Path $root 'tools/unpack_tools/7z/7z.exe'
    $zipPath = "$dst.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Push-Location $dst
    try {
        & $seven a -tzip -mx=9 -mmt=on $zipPath '*'
        if ($LASTEXITCODE -ne 0) { throw "7z failed: $LASTEXITCODE" }
    } finally { Pop-Location }
    $z = Get-Item -LiteralPath $zipPath
    Write-Host ("ZIP: {0} ({1:N2} MB)" -f $z.FullName, ($z.Length / 1MB))
}
