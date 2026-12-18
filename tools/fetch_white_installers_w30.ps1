# v30 白样本安装包下载：只下载官方 winget 包，不执行安装。
# 每个包最多等 240 秒，超时杀 winget 并继续，避免一个慢源卡住整批。
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "data\raw\white_installers_w30"
$log = Join-Path $root "data\logs\white_installers_w30.log"
$pkgFile = Join-Path $root "data\config\white_pkgs_w30.txt"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
New-Item -ItemType File -Force -Path $log | Out-Null
$ids = Get-Content $pkgFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith("#") }
foreach ($id in $ids) {
    if (Select-String -Path $log -Pattern "^OK $([regex]::Escape($id))$" -Quiet -ErrorAction SilentlyContinue) {
        Write-Output "[skip] $id"
        continue
    }
    $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Output "[$stamp] $id"
    Add-Content -Path $log -Value "[$stamp] START $id"
    $outFile = Join-Path $env:TEMP ("winget_out_" + [guid]::NewGuid().ToString("N") + ".txt")
    $errFile = Join-Path $env:TEMP ("winget_err_" + [guid]::NewGuid().ToString("N") + ".txt")
    $wargs = @(
        "download", "--id", $id, "--exact",
        "--download-directory", $dir,
        "--accept-package-agreements", "--accept-source-agreements",
        "--disable-interactivity", "--skip-dependencies"
    )
    $p = Start-Process -FilePath "winget.exe" -ArgumentList $wargs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $finished = $p.WaitForExit(240000)
    if (-not $finished) {
        try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
        Add-Content -Path $log -Value "TIMEOUT $id (240s)"
        Write-Output "  TIMEOUT"
    } else {
        $out = ""
        if (Test-Path $outFile) { $out = Get-Content $outFile -Raw -ErrorAction SilentlyContinue }
        if (Test-Path $errFile) { $out += Get-Content $errFile -Raw -ErrorAction SilentlyContinue }
        if ($out) { Add-Content -Path $log -Value $out }
        # Windows PowerShell 5.1 下 Start-Process 的 ExitCode 可能为空；以 winget
        # 自己的成功文案兜底，避免把已下载的包记成 FAIL 后反复重下。
        $okText = $out -match '已成功下载|Successfully downloaded|已下载安装程序'
        if ($p.ExitCode -eq 0 -or $okText) {
            Add-Content -Path $log -Value "OK $id"
            Write-Output "  OK"
        } else {
            Add-Content -Path $log -Value "FAIL $id code=$($p.ExitCode)"
            Write-Output "  FAIL code=$($p.ExitCode)"
        }
    }
    Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue
}
Write-Output "DONE"
