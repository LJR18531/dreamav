#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [switch]$RemoveTestCertificate
)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限。'
}
$repoRoot = Split-Path -Parent $PSScriptRoot
$output = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    $repoRoot
}
$service = 'DreamAVKernel'
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
$expectedImage = Join-Path $env:SystemRoot 'System32\drivers\DreamAVKernel.sys'
$releaseDir = Join-Path $output "bin\x64\$Configuration"
$package = Join-Path $releaseDir 'DreamAVKernelPackage'
$packageSys = Join-Path $package 'DreamAVKernel.sys'
$packageInf = Join-Path $package 'DreamAVKernel.inf'
. (Join-Path $PSScriptRoot 'kernel-package.ps1')
function Assert-InstalledKernelIdentity {
    $serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
    $serviceParameters = Get-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -ErrorAction Stop
    $packageId = [string]$serviceParameters.DreamAVPackageId
    $current = $packageId -eq ('DreamAVKernel-' + (Get-DreamAVKernelVersion))
    if ([int]$serviceItem.Type -ne 1 -or
        (-not $current -and $packageId -notmatch '^DreamAVKernel-0\.13\.[0-9]+$')) {
        throw 'DreamAVKernel 名称对应的服务缺少预期内核类型或 INF 包标记；为避免删除其他驱动，已中止。'
    }
    $imagePath = [Environment]::ExpandEnvironmentVariables([string]$serviceItem.ImagePath).Trim('"')
    if ($imagePath.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = Join-Path $env:SystemRoot $imagePath.Substring('\SystemRoot\'.Length)
    } elseif ($imagePath.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = $imagePath.Substring('\??\'.Length)
    }
    if (-not [IO.Path]::IsPathRooted($imagePath) -or
        [IO.Path]::GetFullPath($imagePath) -ne [IO.Path]::GetFullPath($expectedImage) -or
        -not (Test-Path -LiteralPath $expectedImage -PathType Leaf)) {
        throw 'DreamAVKernel 服务镜像路径不匹配；为避免删除其他驱动，已中止。'
    }
    foreach ($required in @($packageSys, $packageInf)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            throw "找不到卸载所需控制驱动包文件：$required；未停止服务或卸载。"
        }
    }
    if ($current) {
        $identity = Assert-DreamAVKernelPackage -ReleaseDir $releaseDir -Configuration $Configuration
        $expectedHash = $identity.Sha256
    } else {
        # Older 0.13.x packages have no full manifest. Require their exact INF marker too.
        $markers = @(Get-Content -LiteralPath $packageInf -Encoding UTF8 | Where-Object { $_ -match '^\s*HKR,.*\bDreamAVPackageId\b' })
        if ($markers.Count -ne 1 -or $markers[0] -ne ('HKR,"Parameters",DreamAVPackageId,0x00000000,"' + $packageId + '"')) {
            throw '旧版控制驱动 INF 与服务包标记不一致；未执行卸载。'
        }
        $expectedHash = (Get-FileHash -LiteralPath $packageSys -Algorithm SHA256).Hash
    }
    if (!$expectedHash -or (Get-FileHash -LiteralPath $expectedImage -Algorithm SHA256).Hash -ne $expectedHash) {
        throw "已安装的 DreamAVKernel 与当前 $Configuration 包哈希不同；请使用匹配版本的包卸载。"
    }
    return "$packageId/$expectedHash"
}
$kernelIdentity = if (Test-Path -LiteralPath $serviceKey) { Assert-InstalledKernelIdentity }

$filterService = 'DreamAVFilter'
$filterKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$filterService"
if (Test-Path $filterKey) {
    . (Join-Path $PSScriptRoot 'filter-package.ps1')
    $instanceKey = Join-Path $filterKey 'Parameters\Instances\DreamAVFilter Instance'
    $instance = Get-ItemProperty $instanceKey -ErrorAction SilentlyContinue
    if ([string]$instance.Altitude -ne '328800') {
        throw 'DreamAVFilter 服务名存在，但实例 altitude 不匹配；为避免删除其他驱动，未执行卸载。'
    }
    $installed = Get-DreamAVFilterPackagePaths -ServiceKey $filterKey

    $fltmc = Join-Path $env:SystemRoot 'System32\fltmc.exe'
    $filters = & $fltmc filters 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "查询 minifilter 状态失败：$LASTEXITCODE" }
    if ($filters -match '(?im)^\s*DreamAVFilter\s') {
        & $fltmc unload DreamAVFilter | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "卸载 DreamAVFilter 实例失败：$LASTEXITCODE" }
    }

    $removal = Uninstall-DreamAVFilterPackage -DriverStoreInf $installed.InfPath
    if ($removal.NeedReboot) { Write-Warning 'DreamAVFilter 驱动包卸载需要重启后完成。' }
    if ((Test-Path $filterKey) -and -not $removal.NeedReboot) {
        throw 'Driver Store 报告卸载成功，但 DreamAVFilter 服务仍存在；未手工删除服务或驱动文件。'
    }
    Write-Host "DreamAVFilter 驱动包已从 Driver Store 卸载：$($removal.PublishedInf)"
}

if ($kernelIdentity) {
    if ((Assert-InstalledKernelIdentity) -ne $kernelIdentity) { throw '内核服务或镜像已变化；拒绝继续。' }
    $svc = Get-Service -Name $service -ErrorAction Stop
    if ($svc.Status -eq 'Running') { Stop-Service -Name $service -Force }
    $rundll = Join-Path $env:SystemRoot 'System32\rundll32.exe'
    $uninstall = Start-Process -FilePath $rundll -ArgumentList @(
        'setupapi.dll,InstallHinfSection', 'DefaultUninstall.NTamd64', '132', $packageInf
    ) -Wait -PassThru -NoNewWindow
    if ($uninstall.ExitCode -ne 0) { throw "INF 卸载失败：$($uninstall.ExitCode)" }
    if (Test-Path $serviceKey) {
        throw 'INF 卸载后 DreamAVKernel 服务仍存在；未手工删除驱动文件。'
    }
}
if ($RemoveTestCertificate) {
    $thumbprints = @(Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq 'CN=DreamAV Test Driver' } |
        ForEach-Object { $_.Thumbprint })
    foreach ($store in @('My', 'Root', 'TrustedPublisher')) {
        Get-ChildItem "Cert:\LocalMachine\$store" |
            Where-Object { $thumbprints -contains $_.Thumbprint } |
            Remove-Item -Force
    }
    Write-Host '已删除 DreamAV 测试证书（未关闭 testsigning；如不再测试请手动 bcdedit /set testsigning off 并重启）'
}
