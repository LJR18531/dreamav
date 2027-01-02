#requires -Version 5.1
# Read-only consistency checks, not a substitute for catalog verification.
# Only use the caller's directory, never paths embedded in a build manifest.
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

function Get-DreamAVKernelVersion {
    return '0.20.1'
}

function Assert-DreamAVKernelPackage {
    param([Parameter(Mandatory)][string]$ReleaseDir,
          [Parameter(Mandatory)][ValidateSet('Debug', 'Release')][string]$Configuration)

    $version = Get-DreamAVKernelVersion
    $packageId = "DreamAVKernel-$version"
    $package = Join-Path $ReleaseDir 'DreamAVKernelPackage'
    $manifest = Join-Path $ReleaseDir 'build-info.json'
    $info = Get-Content -LiteralPath $manifest -Encoding UTF8 -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($info -isnot [pscustomobject] -or $info.driver_version -isnot [string] -or
        $info.driver_version -ne $version -or $info.platform -isnot [string] -or
        $info.platform -ne 'x64' -or $info.configuration -isnot [string] -or
        $info.configuration -ne $Configuration -or
        ($info.size -isnot [int] -and $info.size -isnot [long])) {
        throw "Refusing legacy or incompatible DreamAVKernel package; expected $version x64 $Configuration."
    }

    $expected = @{ sys = $info.sha256; inf = $info.inf_sha256; cat = $info.cat_sha256 }
    foreach ($ext in @('sys', 'inf', 'cat')) {
        $name = "DreamAVKernel.$ext"
        $path = Join-Path $package $name
        $file = Get-Item -LiteralPath $path -ErrorAction Stop
        $hash = (Get-DreamAVFileSha256 -Path $path)
        if (!$hash -or $file.Length -le 0 -or $expected[$ext] -isnot [string] -or
            $hash -ne $expected[$ext] -or ($ext -eq 'sys' -and $file.Length -ne $info.size)) {
            throw "DreamAVKernel manifest mismatch: $name"
        }
        if ($ext -ne 'cat') {
            $copy = Join-Path $ReleaseDir $name
            if ((Get-DreamAVFileSha256 -Path $copy) -ne $hash) {
                throw "DreamAVKernel release copy mismatch: $name"
            }
        }
    }

    $lines = Get-Content -LiteralPath (Join-Path $package 'DreamAVKernel.inf') -Encoding UTF8 -ErrorAction Stop
    $versions = @($lines -match '^\s*DriverVer\s*=')
    $markers = @($lines -match '^\s*HKR,.*\bDreamAVPackageId\b')
    if ($versions.Count -ne 1 -or $versions[0] -notmatch ('^DriverVer\s*=\s*[^,]+,' + [regex]::Escape($version) + '\.0\s*$') -or
        $markers.Count -ne 1 -or $markers[0] -ne ('HKR,"Parameters",DreamAVPackageId,0x00000000,"' + $packageId + '"')) {
        throw 'DreamAVKernel INF version or package ID mismatch.'
    }
    return [pscustomobject]@{
        PackageId = $packageId
        Sha256 = $info.sha256
        FileHashes = $info.sha256 + ':' + $info.inf_sha256 + ':' + $info.cat_sha256
    }
}
