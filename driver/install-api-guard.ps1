#requires -Version 5.1
<#
.SYNOPSIS
  Install/load the DreamAVApiGuard kernel API interception driver (test-signed package).
.DESCRIPTION
  Development/test installer. Requires an elevated PowerShell, a signed package
  under bin\x64\<Configuration>\DreamAVApiGuardPackage, and test signing enabled
  (or a production-signed package). Refuses to overwrite a service that is not
  managed by DreamAV (image path/type/start and DreamAVApiGuard-x.y.z marker).
  Existing DreamAV-managed older packages upgrade in place with -Start: the
  binary is replaced and the DreamAVPackageId marker is updated. Does not
  change boot configuration.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$OutputRoot = '',
    [switch]$TrustTestCertificate,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限。请用“以管理员身份运行”的 PowerShell 执行。'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$output = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    $repoRoot
}
$package = Join-Path $output "bin\x64\$Configuration\DreamAVApiGuardPackage"
$sys = Join-Path $package 'DreamAVApiGuard.sys'
$inf = Join-Path $package 'DreamAVApiGuard.inf'
$cat = Join-Path $package 'DreamAVApiGuard.cat'
foreach ($file in @($sys, $inf, $cat)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "找不到完整 DreamAVApiGuard 驱动包文件：$file；请先运行 driver\build-api-guard.ps1 -Configuration $Configuration 并完成签名"
    }
}

$service = 'DreamAVApiGuard'
$expectedPackageId = 'DreamAVApiGuard-1.3.0'
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$targetSys = Join-Path $env:SystemRoot 'System32\drivers\DreamAVApiGuard.sys'
$packageHash = (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：测试签名的 DreamAVApiGuard 可能无法加载，需使用正式签名驱动包。'
}

if ($TrustTestCertificate) {
    $signature = Get-AuthenticodeSignature -LiteralPath $cat
    if (-not $signature.SignerCertificate) {
        throw 'DreamAVApiGuard 驱动目录文件没有可识别的签名证书；请先用 -Sign 签名或使用正式签名包。'
    }
    $thumbprint = $signature.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) { throw 'DreamAVApiGuard 驱动签名证书不在本机个人证书存储区。' }
    $certFile = Join-Path $env:TEMP ("DreamAV-TestSigner-{0}.cer" -f [guid]::NewGuid().ToString('N'))
    try {
        Export-Certificate -Cert $cert -FilePath $certFile -Type CERT | Out-Null
        foreach ($store in @('Root', 'TrustedPublisher')) {
            $destination = "Cert:\LocalMachine\$store"
            if (-not (Get-ChildItem $destination | Where-Object { $_.Thumbprint -eq $thumbprint })) {
                Import-Certificate -FilePath $certFile -CertStoreLocation $destination | Out-Null
            }
        }
    } finally {
        if (Test-Path -LiteralPath $certFile) { Remove-Item -LiteralPath $certFile -Force }
    }
}
if ((Get-AuthenticodeSignature -LiteralPath $cat).Status -ne 'Valid') {
    throw 'DreamAVApiGuard 驱动目录签名无效；未安装。请使用带 -TrustTestCertificate 的测试安装或提供正式签名包。'
}

$alreadyRunning = $false
if (Test-Path -LiteralPath $serviceKey) {
    $serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
    $imagePath = [Environment]::ExpandEnvironmentVariables([string]$serviceItem.ImagePath).Trim('"')
    if ($imagePath.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = Join-Path $env:SystemRoot $imagePath.Substring('\SystemRoot\'.Length)
    } elseif ($imagePath.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
        $imagePath = $imagePath.Substring('\??\'.Length)
    }
    if (-not [IO.Path]::IsPathRooted($imagePath) -or -not (Test-Path -LiteralPath $imagePath -PathType Leaf)) {
        throw "现有 $service 服务镜像路径无效；未修改服务。"
    }
    $imagePath = [IO.Path]::GetFullPath($imagePath)
    $existingParameters = Get-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -ErrorAction SilentlyContinue
    $existingPackageId = [string]$existingParameters.DreamAVPackageId
    $managedByDreamAV = (
        $imagePath -eq [IO.Path]::GetFullPath($targetSys) -and
        [int]$serviceItem.Type -eq 1 -and
        [int]$serviceItem.Start -eq 3 -and
        $existingPackageId -match '^DreamAVApiGuard-\d+\.\d+\.\d+$'
    )
    if (-not $managedByDreamAV) {
        throw "服务名 $service 已被非 DreamAV 管理的映像占用；为避免覆盖其他驱动，未修改服务。"
    }
    $existing = Get-Service -Name $service -ErrorAction Stop
    $installedHash = (Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash
    if ($installedHash -ne $packageHash -or $existingPackageId -ne $expectedPackageId) {
        if (-not $Start) {
            throw "$service 已安装但二进制或包标记与当前包不同；升级/替换已安装驱动必须显式加 -Start。"
        }
        if ($existing.Status -eq 'Running') {
            & $sc stop $service | Out-Host
            $stopped = $false
            for ($i = 0; $i -lt 30; $i++) {
                Start-Sleep -Milliseconds 500
                if (((& $sc query $service 2>&1 | Out-String) -match 'STATE\s*:\s*1\s+STOPPED')) { $stopped = $true; break }
            }
            if (-not $stopped) { throw "无法在 15 秒内停止 $service；未覆盖驱动文件。" }
        }
        if ($installedHash -ne $packageHash) {
            Copy-Item -LiteralPath $sys -Destination $targetSys -Force
            if ((Get-FileHash -LiteralPath $targetSys -Algorithm SHA256).Hash -ne $packageHash) {
                throw "升级后 $targetSys 哈希与包不一致。"
            }
        }
        $parametersKey = Join-Path $serviceKey 'Parameters'
        Set-ItemProperty -LiteralPath $parametersKey -Name DreamAVPackageId -Value $expectedPackageId
        if ([string](Get-ItemProperty -LiteralPath $parametersKey -ErrorAction Stop).DreamAVPackageId -ne $expectedPackageId) {
            throw "升级后 $service 的 DreamAVPackageId 包标记更新失败。"
        }
        Write-Host "已升级/修复 $service（旧包标记：$existingPackageId）"
    } elseif ($existing.Status -eq 'Running') {
        if (-not $Start) { throw "$service 已运行；本脚本不停止或替换已加载驱动。" }
        $alreadyRunning = $true
    }
} else {
    $testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
    $signature = Get-AuthenticodeSignature -LiteralPath $sys
    $isTestSigned = ($signature.SignerCertificate -and $signature.SignerCertificate.Subject -match 'DreamAV Test Driver')
    if ($isTestSigned -and $testSigning -notmatch 'testsigning\s+Yes') {
        throw '当前未启用 testsigning；测试签名的 DreamAVApiGuard 无法加载。请在隔离测试机显式启用 testsigning 并重启后再试。'
    }
    $rundll = Join-Path $env:SystemRoot 'System32\rundll32.exe'
    Write-Host '通过 DefaultInstall INF 节复制驱动并注册 demand-start 服务'
    $install = Start-Process -FilePath $rundll -ArgumentList @(
        'setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '132', $inf
    ) -Wait -PassThru -NoNewWindow
    if ($install.ExitCode -ne 0) { throw "InstallHinfSection 失败：$($install.ExitCode)" }
}

if (-not (Test-Path -LiteralPath $serviceKey)) { throw 'INF 安装后未创建 DreamAVApiGuard 服务。' }
$serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
if ([int]$serviceItem.Type -ne 1) { throw 'INF 安装后的服务不是内核驱动类型；拒绝继续。' }
if ([int]$serviceItem.Start -ne 3) { throw 'INF 安装后的服务不是 demand-start；拒绝启动。' }
$serviceParameters = Get-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -ErrorAction Stop
if ([string]$serviceParameters.DreamAVPackageId -ne $expectedPackageId) {
    throw '服务缺少匹配的 DreamAVApiGuard INF 包标记；拒绝继续。'
}
$imagePath = [Environment]::ExpandEnvironmentVariables([string]$serviceItem.ImagePath).Trim('"')
if ($imagePath.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
    $imagePath = Join-Path $env:SystemRoot $imagePath.Substring('\SystemRoot\'.Length)
} elseif ($imagePath.StartsWith('\??\', [StringComparison]::OrdinalIgnoreCase)) {
    $imagePath = $imagePath.Substring('\??\'.Length)
}
if (-not [IO.Path]::IsPathRooted($imagePath) -or
    [IO.Path]::GetFullPath($imagePath) -ne [IO.Path]::GetFullPath($targetSys) -or
    -not (Test-Path -LiteralPath $targetSys -PathType Leaf) -or
    (Get-FileHash -LiteralPath $targetSys -Algorithm SHA256).Hash -ne $packageHash) {
    throw 'INF 安装后的服务镜像路径或哈希与 DreamAVApiGuard 包不匹配。'
}

if ($Start -and -not $alreadyRunning) {
    & $sc start $service | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc start 失败：$LASTEXITCODE" }
} elseif (-not $alreadyRunning) {
    Write-Host "$service 已安装为 demand-start；未启动或加载。"
}
Get-Service -Name $service -ErrorAction SilentlyContinue | Format-List Name,Status,StartType
Write-Host '控制设备：\\.\DreamAVApiGuard（只读查询给 IU，修改/规则/锚点需管理员）；使用合作加载器 drivers.invoke(api_guard, ...) 调用。'