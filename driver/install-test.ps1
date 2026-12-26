#requires -Version 5.1
<#
.SYNOPSIS
  Install/load the DreamAVKernel test driver. Requires an elevated PowerShell.
.DESCRIPTION
  This is a development/test script, not a production installer. A test-signed
  kernel driver only loads when Windows test signing is enabled and Secure Boot
  is off. Enabling test signing changes boot configuration and requires reboot.
  The script refuses to change boot configuration unless -EnableTestSigning is
  explicitly supplied.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
    [string]$OutputRoot = '',
    [switch]$Sign,
    [switch]$TrustTestCertificate,
    [switch]$EnableTestSigning,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'os-version.ps1')
Assert-DreamAVSupportedWindowsBuild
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
$package = Join-Path $output "bin\x64\$Configuration\DreamAVKernelPackage"
$sys = Join-Path $package 'DreamAVKernel.sys'
$inf = Join-Path $package 'DreamAVKernel.inf'
$cat = Join-Path $package 'DreamAVKernel.cat'
foreach ($file in @($sys, $inf, $cat)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "找不到完整控制驱动包文件：$file；请先运行 driver\build.ps1"
    }
}
$service = 'DreamAVKernel'
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'
$targetSys = Join-Path $env:SystemRoot 'System32\drivers\DreamAVKernel.sys'

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $null }
if ($secureBoot -eq $true) {
    Write-Warning 'Secure Boot 已开启：test signing 驱动无法加载。需在固件中关闭 Secure Boot 后再测试。'
}

$testSigning = (bcdedit /enum '{current}' 2>$null | Out-String)
if ($testSigning -notmatch 'testsigning\s+Yes' -and $EnableTestSigning) {
    Write-Warning '即将设置 testsigning on；必须重启后驱动才能加载。'
    bcdedit /set testsigning on | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "设置 testsigning 失败：$LASTEXITCODE" }
    Write-Host '已设置。请重启 Windows，然后重新运行本脚本；驱动服务仍未启动。'
    return
}
if ($Start -and $testSigning -notmatch 'testsigning\s+Yes') {
    throw '启动测试驱动需要先显式启用 test signing 并重启；本次未安装或启动驱动。'
}

if ($Sign) {
    $subject = 'CN=DreamAV Test Driver'
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $subject } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        Write-Host "创建测试代码签名证书：$subject"
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
            -CertStoreLocation 'Cert:\LocalMachine\My' -KeyUsage DigitalSignature `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3')
    }
    $signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse `
        -Filter signtool.exe | Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw '找不到 signtool.exe' }
    $sysSignature = Get-AuthenticodeSignature $sys
    if ($sysSignature.Status -ne 'Valid' -or $sysSignature.SignerCertificate.Subject -ne $subject) {
        & $signtool.FullName sign /fd SHA256 /a /s My /sm /n $subject $sys
        if ($LASTEXITCODE -ne 0) { throw "驱动镜像签名失败：$LASTEXITCODE" }
    }
    $inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0' -Recurse `
        -Filter Inf2Cat.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\(x64|x86)\\' } |
        Sort-Object FullName | Select-Object -First 1
    if (-not $inf2cat) { throw '找不到 WDK 10.0.26100.0 的 Inf2Cat.exe' }
    $catalogTargets = '10_VB_X64,10_CO_X64,10_NI_X64,10_GE_X64'
    & $inf2cat.FullName "/driver:$package" "/os:$catalogTargets"
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat 重建签名包失败：$LASTEXITCODE" }
    if (-not (Test-Path $cat -PathType Leaf)) { throw 'Inf2Cat 未重建 DreamAVKernel.cat。' }
    & $signtool.FullName sign /fd SHA256 /a /s My /sm /n $subject $cat
    if ($LASTEXITCODE -ne 0) { throw "catalog 签名失败：$LASTEXITCODE" }
}
$packageHash = (Get-FileHash $sys -Algorithm SHA256).Hash

if ($TrustTestCertificate) {
    $signature = Get-AuthenticodeSignature $cat
    if (-not $signature.SignerCertificate) { throw 'catalog 没有可识别的签名证书；请先用 -Sign 签名。' }
    $thumbprint = $signature.SignerCertificate.Thumbprint
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) { throw 'catalog 签名证书不在本机个人证书存储区。' }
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
        if (Test-Path $certFile) { Remove-Item $certFile -Force }
    }
}

if ((Get-AuthenticodeSignature $cat).Status -ne 'Valid') {
    throw 'catalog 签名无效；控制驱动包未安装。请显式使用 -Sign -TrustTestCertificate。'
}

$expectedPackageId = 'DreamAVKernel-0.13.16'
$alreadyRunning = $false
if (Test-Path $serviceKey) {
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
        $existingPackageId -match '^DreamAVKernel-0\.13\.[0-9]+$'
    )
    if (-not $managedByDreamAV) {
        throw "服务名 $service 已被非 DreamAV 管理的映像占用；为避免覆盖其他驱动，未修改服务。"
    }
    $existing = Get-Service -Name $service -ErrorAction Stop
    $installedHash = (Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash
    if ($installedHash -ne $packageHash) {
        if (-not $Start) {
            throw "$service 已安装但二进制与当前包不同；升级/替换已安装驱动必须显式加 -Start。"
        }
        if ($existing.Status -eq 'Running') {
            Write-Host "停止现有 DreamAV 管理的 $service 以升级 $existingPackageId -> $expectedPackageId"
            & $sc stop $service | Out-Host
            $stopped = $false
            for ($i = 0; $i -lt 30; $i++) {
                Start-Sleep -Milliseconds 500
                $stateText = (& $sc query $service 2>&1 | Out-String)
                if ($stateText -match 'STATE\s*:\s*1\s+STOPPED') { $stopped = $true; break }
            }
            if (-not $stopped) { throw "无法在 15 秒内停止 $service；未覆盖驱动文件。" }
        }
        # 旧驱动的文件 ACL 只授予 TrustedInstaller/SYSTEM；升级时先取得所有权并
        # 授予 Administrators 写权限，再覆盖为我们刚验证过签名和哈希的包内镜像。
        & takeown.exe /F $targetSys /A | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "takeown 失败：$LASTEXITCODE；未覆盖驱动文件。" }
        & icacls.exe $targetSys /grant '*S-1-5-32-544:(F)' | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "icacls 授权失败：$LASTEXITCODE；未覆盖驱动文件。" }
        Copy-Item -LiteralPath $sys -Destination $targetSys -Force
        if ((Get-FileHash -LiteralPath $targetSys -Algorithm SHA256).Hash -ne $packageHash) {
            throw "升级后 $targetSys 哈希与包不一致。"
        }
        Set-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -Name 'DreamAVPackageId' -Value $expectedPackageId
        $serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
        $existingPackageId = $expectedPackageId
        $imagePath = [IO.Path]::GetFullPath($targetSys)
        Write-Host "已替换 DreamAV 管理的 $service 驱动文件并更新包标记为 $expectedPackageId；旧服务 $((Get-Service -Name $service).Status)。"
    } elseif ($existing.Status -eq 'Running') {
        if (-not $Start) {
            throw "$service 已运行；本脚本不停止或替换已加载驱动。"
        }
        $alreadyRunning = $true
        Write-Host "$service 已运行；保持运行，未重复安装。"
    } else {
        Write-Host "$service 已安装相同二进制但处于停止状态；将按当前包配置验证。"
    }
} else {
    $rundll = Join-Path $env:SystemRoot 'System32\rundll32.exe'
    Write-Host '通过 DefaultInstall INF 节复制驱动并注册 demand-start 服务'
    $install = Start-Process -FilePath $rundll -ArgumentList @(
        'setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '132', $inf
    ) -Wait -PassThru -NoNewWindow
    if ($install.ExitCode -ne 0) { throw "InstallHinfSection 失败：$($install.ExitCode)" }
}

if (-not (Test-Path $serviceKey)) { throw 'INF 安装后未创建 DreamAVKernel 服务。' }
$serviceItem = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
if ([int]$serviceItem.Type -ne 1) { throw 'INF 安装后的服务不是内核驱动类型；拒绝继续。' }
if ([int]$serviceItem.Start -ne 3) { throw 'INF 安装后的服务不是 demand-start；拒绝启动。' }
$serviceParameters = Get-ItemProperty -LiteralPath (Join-Path $serviceKey 'Parameters') -ErrorAction Stop
if ([string]$serviceParameters.DreamAVPackageId -ne $expectedPackageId) {
    throw '服务缺少匹配的 DreamAV INF 包标记；拒绝继续。'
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
    throw 'INF 安装后的服务镜像路径或哈希与 DreamAVKernel 包不匹配。'
}

if ($Start -and -not $alreadyRunning) {
    Write-Host "显式启动 $service"
    & $sc start $service | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc start 失败：$LASTEXITCODE" }
    Get-Service -Name $service | Format-List Name,Status,StartType
} elseif ($alreadyRunning) {
    Get-Service -Name $service | Format-List Name,Status,StartType
} else {
    Write-Host "$service 已安装为 demand-start；未启动或加载。"
}
Write-Host '控制设备状态查询：python -m dreamav.r0 status'
