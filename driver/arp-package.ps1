#requires -Version 5.1
# Read-only checks shared by packaging and the test installer. A manifest is
# a consistency check, not a replacement for Windows catalog verification.
function Get-DreamAVFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            return ([System.BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '')
        } finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Assert-DreamAVArpInf {
    param([Parameter(Mandatory)][string]$Path)

    # Check the identity fields of this project's INF, not arbitrary INF syntax.
    # A second or decorated value could otherwise override a matching line.
    $rules = @{
        Signature = @('Version', '^Signature\s*=\s*"\$WINDOWS NT\$"$')
        Class = @('Version', '^Class\s*=\s*NetService$')
        ClassGUID = @('Version', '^ClassGUID\s*=\s*\{4D36E974-E325-11CE-BFC1-08002BE10318\}$')
        DriverVer = @('Version', '^DriverVer\s*=\s*\d{1,2}/\d{1,2}/\d{4},1\.1\.0\.0$')
        CatalogFile = @('Version', '^CatalogFile\s*=\s*DreamAVArp\.cat$')
        AddService = @('Install.Services', '^AddService\s*=\s*DreamAVArp,,DreamAVArp\.Service$')
        ServiceType = @('DreamAVArp.Service', '^ServiceType\s*=\s*1$')
        StartType = @('DreamAVArp.Service', '^StartType\s*=\s*3$')
        ServiceBinary = @('DreamAVArp.Service', '^ServiceBinary\s*=\s*%13%\\DreamAVArp\.sys$')
        AddReg = @('DreamAVArp.Service', '^AddReg\s*=\s*DreamAVArp\.ServiceReg$')
        PackageId = @('DreamAVArp.ServiceReg', '^HKR,Parameters,DreamAVArpPackageId,0x00000000,"DreamAVArp-1\.1\.0"$')
    }
    $seen = @{}
    $sections = @{}
    $section = ''
    foreach ($raw in Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop) {
        $line = ($raw -split ';', 2)[0].Trim()
        if ($line -match '^\[([^\]]+)\]$') {
            $section = $Matches[1]
            if ($sections.ContainsKey($section)) { throw "Duplicate DreamAVArp INF section: $section" }
            $sections[$section] = $true
            continue
        }
        if ($line -match '^([a-z]+)(?:\.[^=]+)?\s*=') {
            $key = $Matches[1]
            # Network configuration has a separate, non-service AddReg.
            if ($key -eq 'AddReg' -and $section -eq 'Install') { continue }
        } elseif ($line -match '^HKR\s*,.*\bDreamAVArpPackageId\b') {
            $key = 'PackageId'
        } else { continue }
        if (!$rules.ContainsKey($key)) { continue }
        $rule = $rules[$key]
        if ($seen.ContainsKey($key) -or $section -ne $rule[0] -or $line -notmatch $rule[1]) {
            throw "DreamAVArp INF has a duplicate or incompatible $key."
        }
        $seen[$key] = $true
    }
    if ($seen.Count -ne $rules.Count) { throw 'DreamAVArp INF identity is incomplete.' }
}

function Assert-DreamAVArpPackage {
    param([Parameter(Mandatory)][string]$Package,
          [Parameter(Mandatory)][ValidateSet('Debug', 'Release')][string]$Configuration,
          [switch]$RequireSigned)

    $manifest = Join-Path $Package 'build-info.json'
    $json = Get-Content -LiteralPath $manifest -Encoding UTF8 -Raw -ErrorAction Stop
    # ConvertFrom-Json can unwrap singleton arrays. Also guard against PowerShell
    # coercing booleans/numbers or filtering arrays during scalar comparisons.
    if ($json -notmatch '^\s*\{') { throw 'Refusing incompatible DreamAVArp manifest root.' }
    $info = $json | ConvertFrom-Json -ErrorAction Stop
    $names = @('DreamAVArp.inf', 'DreamAVArp.sys', 'dreamavarp.cat')
    if ($info -isnot [pscustomobject] -or $info.driver -isnot [string] -or $info.driver -ne 'DreamAVArp' -or
        $info.configuration -isnot [string] -or $info.configuration -ne $Configuration -or
        ($info.abi -isnot [int] -and $info.abi -isnot [long]) -or $info.abi -ne 1 -or
        $info.driver_version -isnot [string] -or $info.driver_version -ne '1.1.0.0' -or
        $info.files -isnot [array] -or $info.files.Count -ne $names.Count) {
        throw 'Refusing legacy or incompatible DreamAVArp package. Rebuild version 1.1.0.0.'
    }
    if ($RequireSigned -and ($info.signature -isnot [string] -or $info.signature -notin @('test-only', 'production'))) {
        throw 'A signed DreamAVArp package is required.'
    }
    $expected = @{}
    foreach ($entry in $info.files) {
        if ($entry -isnot [pscustomobject] -or $entry.name -isnot [string] -or $entry.name -notin $names -or
            $expected.ContainsKey($entry.name) -or $entry.sha256 -isnot [string] -or
            $entry.sha256 -notmatch '\A[0-9a-f]{64}\z') {
            throw 'DreamAVArp package hash mismatch or invalid file entry.'
        }
        $expected[$entry.name] = $entry.sha256
    }
    # Never use a filename from the manifest to locate a file on disk.
    foreach ($name in $names) {
        $path = Join-Path $Package $name
        $file = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($file.PSIsContainer -or $file.Length -le 0 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "DreamAVArp package hash mismatch or invalid file: $name"
        }
        $hash = (Get-DreamAVFileSha256 -Path $path)
        if (!$hash -or $hash -ne $expected[$name]) {
            throw "DreamAVArp package hash mismatch or missing entry: $name"
        }
        if ($name -eq 'DreamAVArp.sys') { $sysHash = $hash }
    }
    Assert-DreamAVArpInf -Path (Join-Path $Package 'DreamAVArp.inf')
    if ($RequireSigned) {
        # Presence only. Callers must separately verify trust before deployment.
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Package 'dreamavarp.cat') -ErrorAction Stop
        if (!$signature.SignerCertificate -or !([string]$signature.Status) -or
            [string]$signature.Status -in @('NotSigned', 'HashMismatch')) {
            throw 'DreamAVArp catalog signature is missing or mismatched.'
        }
    }
    return $sysHash
}

function Assert-DreamAVArpStore {
    param([Parameter(Mandatory)][string]$Repository,
          [Parameter(Mandatory)][string]$ExpectedHash)

    # netcfg can bind immediately. Never rely solely on a post-start hash
    # check, and never remove or replace a cached driver automatically.
    foreach ($dir in Get-ChildItem -LiteralPath $Repository -Directory -Filter 'dreamavarp.inf_*' -ErrorAction Stop) {
        $path = Join-Path $dir.FullName 'DreamAVArp.sys'
        if ((Get-DreamAVFileSha256 -Path $path) -ne $ExpectedHash) {
            throw "Different DreamAVArp binary in Driver Store; installation refused: $path"
        }
    }
}
