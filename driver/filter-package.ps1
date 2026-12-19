. (Join-Path $PSScriptRoot 'os-version.ps1')

if (-not ('DreamAV.DriverPackage.NativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace DreamAV.DriverPackage
{
    public static class NativeMethods
    {
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true,
            EntryPoint = "DiInstallDriverW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DiInstallDriver(IntPtr parent, string infPath,
            uint flags, [MarshalAs(UnmanagedType.Bool)] out bool needReboot);

        [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true,
            EntryPoint = "DiUninstallDriverW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DiUninstallDriver(IntPtr parent, string infPath,
            uint flags, [MarshalAs(UnmanagedType.Bool)] out bool needReboot);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true,
            EntryPoint = "SetupGetInfPublishedNameW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetupGetInfPublishedName(string driverStoreInf,
            StringBuilder publishedInf, uint bufferSize, out uint requiredSize);
    }
}
'@
}

function Install-DreamAVFilterPackage {
    param([Parameter(Mandatory)][string]$InfPath)

    $needReboot = $false
    $ok = [DreamAV.DriverPackage.NativeMethods]::DiInstallDriver(
        [IntPtr]::Zero, $InfPath, 0, [ref]$needReboot)
    if (-not $ok) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "DiInstallDriver 失败：Win32 $code"
    }
    return $needReboot
}

function Get-DreamAVFilterInstanceKey {
    param([Parameter(Mandatory)][string]$ServiceKey)

    $build = Get-DreamAVWindowsBuild
    $relativeKey = if ($build -ge 26100) {
        'Parameters\Instances\DreamAVFilter Instance'
    } else {
        'Instances\DreamAVFilter Instance'
    }
    return Join-Path $ServiceKey $relativeKey
}

function Get-DreamAVFilterPackagePaths {
    param([Parameter(Mandatory)][string]$ServiceKey)

    $service = Get-ItemProperty -LiteralPath $ServiceKey -Name ImagePath -ErrorAction Stop
    $binaryPath = ([Environment]::ExpandEnvironmentVariables([string]$service.ImagePath)).Trim('"')
    if ($binaryPath.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $binaryPath = Join-Path $env:SystemRoot $binaryPath.Substring('\SystemRoot\'.Length)
    } elseif ($binaryPath.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $binaryPath = $binaryPath.Substring('\??\'.Length)
    }
    if (-not [IO.Path]::IsPathRooted($binaryPath)) {
        throw "驱动服务镜像路径不是绝对路径：$binaryPath"
    }
    $binaryPath = [IO.Path]::GetFullPath($binaryPath)
    if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
        throw "找不到服务镜像：$binaryPath"
    }
    $infPath = Join-Path (Split-Path -Parent $binaryPath) 'DreamAVFilter.inf'
    if (-not (Test-Path -LiteralPath $infPath -PathType Leaf)) {
        throw "服务镜像不在可识别的 DreamAVFilter Driver Store 包中：$binaryPath"
    }
    return [pscustomobject]@{ BinaryPath = $binaryPath; InfPath = $infPath }
}

function Get-DreamAVFilterPublishedInf {
    param([Parameter(Mandatory)][string]$DriverStoreInf)

    $buffer = New-Object System.Text.StringBuilder 260
    [uint32]$required = 0
    $ok = [DreamAV.DriverPackage.NativeMethods]::SetupGetInfPublishedName(
        $DriverStoreInf, $buffer, [uint32]$buffer.Capacity, [ref]$required)
    if (-not $ok) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "SetupGetInfPublishedName 失败：Win32 $code ($DriverStoreInf)"
    }
    return $buffer.ToString()
}

function Uninstall-DreamAVFilterPackagePath {
    param([Parameter(Mandatory)][string]$InfPath)

    $needReboot = $false
    $ok = [DreamAV.DriverPackage.NativeMethods]::DiUninstallDriver(
        [IntPtr]::Zero, $InfPath, 0, [ref]$needReboot)
    if (-not $ok) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "DiUninstallDriver 失败：Win32 $code ($InfPath)"
    }
    return [pscustomobject]@{ InfPath = $InfPath; NeedReboot = $needReboot }
}

function Uninstall-DreamAVFilterPackage {
    param([Parameter(Mandatory)][string]$DriverStoreInf)

    $publishedInf = Get-DreamAVFilterPublishedInf -DriverStoreInf $DriverStoreInf
    # DiUninstallDriver 需要已发布 INF 的完整路径；SetupGetInfPublishedName 只返回
    # 文件名（如 oem193.inf），直接传入会得到 Win32 2（找不到文件）。
    $publishedPath = $publishedInf
    if (-not [IO.Path]::IsPathRooted($publishedPath)) {
        $publishedPath = Join-Path $env:SystemRoot "INF\$publishedInf"
    }
    if (-not (Test-Path -LiteralPath $publishedPath -PathType Leaf)) {
        throw "找不到已发布 INF：$publishedPath"
    }
    $removal = Uninstall-DreamAVFilterPackagePath -InfPath $publishedPath
    return [pscustomobject]@{
        PublishedInf = $publishedInf
        NeedReboot = $removal.NeedReboot
    }
}
