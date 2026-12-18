# Build a slim DreamAV BrewTotal upload package from a PyInstaller onedir.
# The source tree is never modified; all deletes happen inside Destination.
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
if ($dst.Length -lt 8 -or $dst -match '^[A-Za-z]:\\?$') {
    throw "Refusing dangerous destination: $dst"
}
if (-not (Test-Path -LiteralPath (Join-Path $src 'DreamAV.BrewTotal.exe'))) {
    throw "Source is not a valid BrewTotal build: $src"
}
if (Test-Path -LiteralPath $dst) {
    if (-not $Force) { throw "Destination exists; pass -Force to replace: $dst" }
    Remove-Item -LiteralPath $dst -Recurse -Force
}
New-Item -ItemType Directory -Path $dst -Force | Out-Null
Copy-Item -Path (Join-Path $src '*') -Destination $dst -Recurse -Force

# 1) Production + deep/no-cloud config instead of build.ps1's high-recall overlay.
$deepConfig = Join-Path $root 'packaging/config.brewtotal.json'
if (-not (Test-Path -LiteralPath $deepConfig)) {
    throw "Missing deep config: $deepConfig"
}
Copy-Item -LiteralPath $deepConfig -Destination (Join-Path $dst 'config.json') -Force

# 2) Add production model files that the spec does not list explicitly.
$models = Join-Path $root 'data/models'
$dstModels = Join-Path $dst 'data/models'
New-Item -ItemType Directory -Path $dstModels -Force | Out-Null
foreach ($rel in @(
    'tree_v28.txt', 'tree_v28.meta.json',
    'malconv.pt', 'malconv.meta.json',
    'vision/bitremal.pt'
)) {
    $s = Join-Path $models $rel
    if (Test-Path -LiteralPath $s) {
        $d = Join-Path $dstModels $rel
        New-Item -ItemType Directory -Path (Split-Path -Parent $d) -Force | Out-Null
        Copy-Item -LiteralPath $s -Destination $d -Force
    }
}

# 3) Remove assets that are not used by the headless scan protocol.
$remove = @(
    'DreamAV.exe',
    '_internal/unicorn/lib/unicorn.lib',
    'webhost',
    'browser-extension',
    'driver',
    'docs',
    'data/rules/url_blacklist.json',
    'data/rules/url_blacklist.json.index.json',
    'data/rules/url_blacklist.json.sqlite3',
    'data/guard/backup',
    'data/logs',
    'data/cache',
    'data/history',
    'data/quarantine'
)
foreach ($rel in $remove) {
    $p = Join-Path $dst $rel
    if (Test-Path -LiteralPath $p) {
        Remove-Item -LiteralPath $p -Recurse -Force
    }
}

# 4) Keep only the two production trees; drop old tuning trees and old vision models.
$keepTrees = @('tree_v20_hdr', 'tree_v28')
Get-ChildItem -LiteralPath (Join-Path $dst 'data/models') -File -ErrorAction SilentlyContinue |
    Where-Object {
        $base = $_.Name -replace '\.meta\.json$','' -replace '\.txt$',''
        ($_.Name -match '^tree_.*(\.txt|\.meta\.json)$') -and ($keepTrees -notcontains $base)
    } |
    Remove-Item -Force
Get-ChildItem -LiteralPath (Join-Path $dst 'data/models/vision') -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^bitremal_(old|v4)' } |
    Remove-Item -Force

# The hash lists live in the project data/models but are not listed by the
# PyInstaller spec; copy them explicitly for the packaged engine's trust path.
foreach ($rel in @('hash_blacklist.txt', 'hash_whitelist.txt')) {
    $s = Join-Path $root "data/models/$rel"
    if (Test-Path -LiteralPath $s) {
        Copy-Item -LiteralPath $s -Destination (Join-Path $dst "data/models/$rel") -Force
    }
}

$total = (Get-ChildItem -LiteralPath $dst -Recurse -File | Measure-Object Length -Sum)
Write-Host ("Destination: {0}" -f $dst)
Write-Host ("Size: {0:N2} MB / {1:N0} files" -f ($total.Sum / 1MB), $total.Count)

if ($Zip) {
    $seven = Join-Path $root 'tools/unpack_tools/7z/7z.exe'
    if (-not (Test-Path -LiteralPath $seven)) { throw "7z not found: $seven" }
    $zipPath = "$dst.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Push-Location $dst
    try {
        & $seven a -tzip -mx=9 -mmt=on $zipPath '*'
        if ($LASTEXITCODE -ne 0) { throw "7z failed: $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
    $z = Get-Item -LiteralPath $zipPath
    Write-Host ("ZIP: {0} ({1:N2} MB)" -f $z.FullName, ($z.Length / 1MB))
}
