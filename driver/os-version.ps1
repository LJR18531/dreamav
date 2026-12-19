# Shared Windows build checks for DreamAV driver test installers.
function Get-DreamAVWindowsBuild {
    $versionKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $version = Get-ItemProperty -LiteralPath $versionKey -Name CurrentBuildNumber -ErrorAction Stop
    $build = 0
    if (-not [int]::TryParse([string]$version.CurrentBuildNumber, [ref]$build)) {
        throw 'Cannot read the current Windows build number.'
    }
    return $build
}

function Assert-DreamAVSupportedWindowsBuild {
    $build = Get-DreamAVWindowsBuild
    if ($build -lt 19041) {
        throw "DreamAV driver packages target Windows 10 2004 (build 19041) or later; current build is $build."
    }
}
