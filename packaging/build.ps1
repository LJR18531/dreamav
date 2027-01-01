# DreamAV 一键打包：PyInstaller onedir -> 移动 data/tools 到 exe 旁边 -> 打 zip
#
# 用法（在仓库根目录或任意位置）：
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1 -NoZip

param(
    [switch]$NoZip,
    [string]$DeployDir = '',
    [string]$OutputRoot = '',
    [string]$DriverOutputRoot = '',
    [string]$ArpDriverOutputRoot = '',
    [string]$ApiGuardDriverOutputRoot = '',
    [switch]$IncludeDrivers,
    [switch]$IncludeValidationDrivers
)

$ErrorActionPreference = 'Stop'
if ($IncludeValidationDrivers -and (-not $OutputRoot -or -not $DriverOutputRoot)) {
    throw 'Including validation driver packages requires both -OutputRoot and -DriverOutputRoot.'
}
if ($IncludeDrivers -and $OutputRoot -and -not $DriverOutputRoot) {
    throw 'Including driver packages in an isolated -OutputRoot requires -DriverOutputRoot.'
}
if ($IncludeValidationDrivers -and ($IncludeDrivers -or $DeployDir)) {
    throw 'Validation driver builds must be packaged separately and cannot be deployed.'
}
$root = Split-Path -Parent $PSScriptRoot
$output = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    $root
}
Set-Location $root

$distPath = Join-Path $output 'dist'
$workPath = Join-Path $output 'build'
$python = Join-Path $root '.venv\Scripts\python.exe'
if ($OutputRoot) {
    Write-Host "[1/4] 使用独立输出：$output" -ForegroundColor Cyan
    if ((Test-Path $distPath) -or (Test-Path $workPath)) {
        throw '输出位置已有 dist 或 build；请指定新的 -OutputRoot。'
    }
} else {
    Write-Host '[1/4] 清理旧产物' -ForegroundColor Cyan
    Get-Process -Name 'DreamAV', 'DreamAV.WebHost' -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
    $lockedWebView = Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains((Join-Path $distPath 'DreamAV')) }
    foreach ($proc in $lockedWebView) { Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $workPath -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $distPath -ErrorAction SilentlyContinue
    if (Test-Path $distPath) {
        throw 'dist 仍被占用；关闭 DreamAV GUI/WebView2 后重试，或使用 -OutputRoot。'
    }
}

Write-Host '[2/4] PyInstaller 打包' -ForegroundColor Cyan
& $python -m PyInstaller (Join-Path $root 'packaging\dreamav.spec') `
    --noconfirm --distpath $distPath --workpath $workPath
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 失败（退出码 $LASTEXITCODE）" }

$app = Join-Path $distPath 'DreamAV'
if (-not (Test-Path (Join-Path $app 'DreamAV.exe'))) { throw "没有生成 DreamAV.exe" }

Write-Host "[3/4] 把 data/ 与 tools/ 移到 exe 旁边（这样模型和日志用户看得见、可写）" -ForegroundColor Cyan
foreach ($name in @('data', 'tools', 'rust')) {
    $src = Join-Path $app "_internal\$name"
    if (Test-Path $src) {
        $dst = Join-Path $app $name
        if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
        Move-Item $src $dst
    }
}
Copy-Item (Join-Path $root 'packaging\使用说明.txt') (Join-Path $app '使用说明.txt') -Force
$browserExtensionSrc = Join-Path $root 'browser-extension'
if (Test-Path $browserExtensionSrc) {
    $browserExtensionDst = Join-Path $app 'browser-extension'
    if (Test-Path $browserExtensionDst) { Remove-Item -Recurse -Force $browserExtensionDst }
    Copy-Item $browserExtensionSrc $browserExtensionDst -Recurse -Force
}
# 随包文档：平台接入规范/版本说明直接放 exe 旁边（PyInstaller 的 datas 会落到
# _internal 下，用户翻不到；docs 目录因此在这里复制，和旧发布包保持一致）。
$docsSrc = Join-Path $root 'docs'
if (Test-Path $docsSrc) {
    $docsDst = Join-Path $app 'docs'
    if (Test-Path $docsDst) { Remove-Item -Recurse -Force $docsDst }
    Copy-Item $docsSrc $docsDst -Recurse -Force
}
# 驱动闭源：发布包不携带 driver/ 源码，只附带专有许可声明；编译后的驱动包
# 仅在显式 -IncludeDrivers 时放入 bin/x64/Release，避免误把源码公开分发。
$driverLicense = Join-Path $root 'driver\LICENSE'
if (Test-Path $driverLicense) {
    Copy-Item $driverLicense (Join-Path $app 'DRIVER-LICENSE.txt') -Force
}
if ($IncludeDrivers) {
    # 未指定 -OutputRoot 时使用标准发布布局：驱动产物默认取仓库根 bin\x64\Release。
    $driverOutput = if ($DriverOutputRoot) {
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DriverOutputRoot)
    } else {
        $root
    }
    $driverRelease = Join-Path $driverOutput 'bin\x64\Release'
    $kernelDriver = Join-Path $driverRelease 'DreamAVKernel.sys'
    $kernelPackage = Join-Path $driverRelease 'DreamAVKernelPackage'
    $filterPackage = Join-Path $driverRelease 'DreamAVFilterPackage'
    $wfpPackage = Join-Path $driverRelease 'DreamAVWfpPackage'
    foreach ($required in @($kernelDriver, (Join-Path $driverRelease 'DreamAVKernel.inf'),
                            (Join-Path $kernelPackage 'DreamAVKernel.sys'),
                            (Join-Path $kernelPackage 'DreamAVKernel.inf'),
                            (Join-Path $kernelPackage 'DreamAVKernel.cat'),
                            (Join-Path $driverRelease 'build-info.json'),
                            (Join-Path $driverRelease 'filter-build-info.json'),
                            (Join-Path $filterPackage 'DreamAVFilter.sys'),
                            (Join-Path $filterPackage 'DreamAVFilter.inf'),
                            (Join-Path $filterPackage 'DreamAVFilter.cat'),
                            (Join-Path $wfpPackage 'DreamAVWfp.sys'),
                            (Join-Path $wfpPackage 'DreamAVWfp.inf'),
                            (Join-Path $wfpPackage 'dreamavwfp.cat'))) {
        if (-not (Test-Path $required -PathType Leaf)) { throw "缺少可选驱动构建产物：$required" }
    }
    $driverPayload = Join-Path $app 'bin\x64\Release'
    New-Item -ItemType Directory -Path $driverPayload -Force | Out-Null
    Copy-Item $kernelDriver $driverPayload -Force
    Copy-Item (Join-Path $driverRelease 'DreamAVKernel.inf') $driverPayload -Force
    Copy-Item $kernelPackage (Join-Path $driverPayload 'DreamAVKernelPackage') -Recurse -Force
    Copy-Item (Join-Path $driverRelease 'build-info.json') $driverPayload -Force
    $filterPayload = Join-Path $driverPayload 'DreamAVFilterPackage'
    Copy-Item $filterPackage $filterPayload -Recurse -Force
    Copy-Item $wfpPackage (Join-Path $driverPayload 'DreamAVWfpPackage') -Recurse -Force
    Copy-Item (Join-Path $driverRelease 'filter-build-info.json') $driverPayload -Force
    # 冻结版「安装并加载驱动」会调用 应用目录\driver\install-*.ps1（脚本以父目录为根，
    # 在 bin\x64\Release 下查找驱动包）。只复制安装/卸载脚本，不携带任何驱动源码。
    $driverScripts = @(
        'install-test.ps1', 'install-wfp.ps1', 'install-filter-test.ps1',
        'filter-package.ps1', 'install-arp.ps1', 'install-api-guard.ps1', 'uninstall.ps1'
    )
    $driverScriptDst = Join-Path $app 'driver'
    New-Item -ItemType Directory -Path $driverScriptDst -Force | Out-Null
    foreach ($name in $driverScripts) {
        $srcScript = Join-Path $root "driver\$name"
        if (-not (Test-Path -LiteralPath $srcScript -PathType Leaf)) { throw "缺少驱动安装脚本：$srcScript" }
        Copy-Item -LiteralPath $srcScript -Destination (Join-Path $driverScriptDst $name) -Force
    }
    if ($ArpDriverOutputRoot) {
        $arpPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArpDriverOutputRoot)
    } else {
        $arpPath = $driverOutput
    }
    $arpPackage = Join-Path $arpPath 'bin\x64\Release\DreamAVArpPackage'
    if (Test-Path (Join-Path $arpPackage 'DreamAVArp.inf') -PathType Leaf) {
        foreach ($required in @((Join-Path $arpPackage 'DreamAVArp.sys'),
                                (Join-Path $arpPackage 'DreamAVArp.inf'),
                                (Join-Path $arpPackage 'dreamavarp.cat'))) {
            if (-not (Test-Path $required -PathType Leaf)) { throw "缺少 DreamAVArp 驱动产物：$required" }
        }
        Copy-Item $arpPackage (Join-Path $driverPayload 'DreamAVArpPackage') -Recurse -Force
    } else {
        Write-Warning '未找到 DreamAVArpPackage；发布包将不包含 ARP 过滤驱动（可用 -ArpDriverOutputRoot 指定其构建输出目录）'
    }
    if ($ApiGuardDriverOutputRoot) {
        $apiGuardPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ApiGuardDriverOutputRoot)
    } else {
        $apiGuardPath = $driverOutput
    }
    $apiGuardPackage = Join-Path $apiGuardPath 'bin\x64\Release\DreamAVApiGuardPackage'
    if (Test-Path (Join-Path $apiGuardPackage 'DreamAVApiGuard.inf') -PathType Leaf) {
        foreach ($required in @((Join-Path $apiGuardPackage 'DreamAVApiGuard.sys'),
                                (Join-Path $apiGuardPackage 'DreamAVApiGuard.inf'),
                                (Join-Path $apiGuardPackage 'dreamavapiguard.cat'))) {
            if (-not (Test-Path $required -PathType Leaf)) { throw "缺少 DreamAVApiGuard 驱动产物：$required" }
        }
        Copy-Item $apiGuardPackage (Join-Path $driverPayload 'DreamAVApiGuardPackage') -Recurse -Force
    } else {
        Write-Warning '未找到 DreamAVApiGuardPackage；发布包将不包含内核 API 拦截驱动（可用 -ApiGuardDriverOutputRoot 指定其构建输出目录）'
    }
}
if ($IncludeValidationDrivers) {
    $driverOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DriverOutputRoot)
    $validationPayload = Join-Path $app 'validation-drivers'
    foreach ($name in @('DreamAVWfp', 'DreamAVGuard')) {
        $package = Join-Path $driverOutput "bin\x64\Release\${name}Package"
        $manifest = Join-Path $package 'build-info.json'
        $info = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
        $expected = @("$name.sys", "$name.inf", "$name.cat")
        if ($info.driver -ne $name -or $info.configuration -ne 'Release' -or
            $info.signature -notin @('unsigned', 'test-only') -or
            @($info.files).Count -ne $expected.Count -or (Compare-Object $expected @($info.files.name))) {
            throw "Invalid validation package manifest: $manifest"
        }
        $target = New-Item -ItemType Directory -Path (Join-Path $validationPayload $name) -Force
        foreach ($file in $info.files) {
            $path = Join-Path $package $file.name
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $file.sha256) {
                throw "Validation package hash mismatch: $path"
            }
            Copy-Item -LiteralPath $path -Destination $target.FullName
        }
        Copy-Item -LiteralPath $manifest -Destination $target.FullName
    }
}
# 默认配置：2026-12-19 起发布包切到版本化候选 A 生产配置
# （configs/candidate_a_v1.json：无泄漏重训单树 + 证据层，无 CNN/vision/hashes）。
Copy-Item (Join-Path $root 'configs\candidate_a_v1.json') (Join-Path $app 'config.json') -Force
# BrewTotal 平台常驻引擎：同一份 exe 复制成独立入口，按 exe 名自动进入 NDJSON 服务
Copy-Item (Join-Path $app 'DreamAV.exe') (Join-Path $app 'DreamAV.BrewTotal.exe') -Force

# 桌面窗口宿主（WebView2）。有 dotnet SDK 就现场发布一份框架依赖版（约 2MB）；
# 没有就跳过，发布包仍然能用默认浏览器打开界面。
$hostSrc = if ($OutputRoot) { Join-Path $workPath 'webhost-fd' } else { Join-Path $root 'csharp\dist\webhost-fd' }
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    Write-Host '      发布 WebView2 桌面宿主（需要 .NET 11 桌面运行时）' -ForegroundColor Cyan
    $hostArgs = @('publish', (Join-Path $root 'csharp\src\DreamAV.WebHost\DreamAV.WebHost.csproj'),
                  '-c', 'Release', '-o', $hostSrc, '--nologo')
    if ($OutputRoot) { $hostArgs += '--artifacts-path', (Join-Path $workPath 'dotnet') }
    & dotnet @hostArgs
    if ($LASTEXITCODE -ne 0) { throw "WebView2 宿主发布失败（退出码 $LASTEXITCODE）" }
    if (-not (Test-Path (Join-Path $hostSrc 'DreamAV.WebHost.exe'))) { throw 'WebView2 宿主未生成' }
}
if (Test-Path (Join-Path $hostSrc 'DreamAV.WebHost.exe')) {
    $hostDst = Join-Path $app 'webhost'
    if (Test-Path $hostDst) { Remove-Item -Recurse -Force $hostDst }
    New-Item -ItemType Directory -Path $hostDst | Out-Null
    Get-ChildItem $hostSrc -File | Where-Object { $_.Extension -ne '.pdb' } |
        Copy-Item -Destination $hostDst
    $rt = Join-Path $hostSrc 'runtimes'
    if (Test-Path $rt) { Copy-Item $rt (Join-Path $hostDst 'runtimes') -Recurse }
} else {
    Write-Host "      跳过桌面宿主（没装 dotnet SDK）：界面会用默认浏览器打开" -ForegroundColor Yellow
}

$slim = Join-Path $root 'packaging\slim_release.py'
if (Test-Path -LiteralPath $slim) {
    Write-Host '      执行发布包瘦身（清理无用依赖、压缩网址库、优化情报库）' -ForegroundColor Cyan
    & $python $slim $app
    if ($LASTEXITCODE -ne 0) { throw "发布包瘦身失败（退出码 $LASTEXITCODE）" }
}

$size = (Get-ChildItem -Recurse $app -File | Measure-Object Length -Sum)
Write-Host ("      产物：{0} 个文件，{1:N0} MB" -f $size.Count, ($size.Sum / 1MB)) -ForegroundColor Green

if (-not $NoZip) {
    Write-Host '[4/4] 压缩成 zip' -ForegroundColor Cyan
    $versionSource = Get-Content (Join-Path $root 'dreamav\__init__.py') -Raw -Encoding UTF8
    if ($versionSource -notmatch '(?m)^__version__\s*=\s*"(\d+\.\d+\.\d+)"') {
        throw '无法读取 DreamAV 版本号'
    }
    $suffix = if ($IncludeValidationDrivers) { 'win64-driver-validation' } else { 'win64' }
    $zip = Join-Path $distPath "DreamAV-$($Matches[1])-$suffix.zip"
    & $python -m zipfile -c $zip $app
    if ($LASTEXITCODE -ne 0) { throw "ZIP 打包失败（退出码 $LASTEXITCODE）" }
    $z = Get-Item $zip
    Write-Host ("      压缩包：{0}（{1:N0} MB）" -f $z.FullName, ($z.Length / 1MB)) -ForegroundColor Green
} else {
    Write-Host "[4/4] 跳过压缩" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "完成。应用目录：$app" -ForegroundColor Green

if ($DeployDir) {
    Write-Host "[deploy] 自动替换目标安装目录：$DeployDir" -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'deploy.ps1') -Source $app -Target $DeployDir
}

exit 0
