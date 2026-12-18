#requires -Version 5.1
# Shared test-signing helper for DreamAV driver build scripts.
# Does not install certificates or change test-signing policy.

function Resolve-DreamAVSignTool {
    param([string]$SignToolPath = '')
    if ($SignToolPath) {
        if (-not (Test-Path -LiteralPath $SignToolPath)) {
            throw "找不到指定的 signtool.exe: $SignToolPath"
        }
        return (Resolve-Path -LiteralPath $SignToolPath).Path
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $found = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse `
        -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $found) { throw '找不到 signtool.exe（需要 Windows SDK）' }
    return $found.FullName
}

function Invoke-DreamAVDriverSign {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Files,
        [string]$PfxPath = '',
        [string]$PasswordFile = '',
        [string]$SignToolPath = '',
        [string]$TimestampUrl = '',
        [switch]$RequireSign,
        [switch]$SkipSign
    )
    if ($SkipSign) {
        return [pscustomobject]@{ signed = $false; skipped = $true; reason = 'SkipSign' }
    }
    if (-not $PfxPath) { $PfxPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'dreamav.pfx' }
    if (-not (Test-Path -LiteralPath $PfxPath)) {
        if ($RequireSign) { throw "要求签名但找不到 PFX: $PfxPath" }
        Write-Warning "未找到签名 PFX，产物保持未签名：$PfxPath"
        return [pscustomobject]@{ signed = $false; skipped = $true; reason = 'pfx-missing' }
    }
    $password = $env:DREAMAV_PFX_PASSWORD
    if (-not $password -and $PasswordFile) {
        if (-not (Test-Path -LiteralPath $PasswordFile)) {
            throw "找不到 PFX 密码文件: $PasswordFile"
        }
        $password = (Get-Content -LiteralPath $PasswordFile -Raw).Trim()
    }
    if (-not $password) {
        throw '缺少 PFX 密码：设置 DREAMAV_PFX_PASSWORD 或使用 -PfxPasswordFile'
    }
    $signtool = Resolve-DreamAVSignTool -SignToolPath $SignToolPath
    $rows = @()
    foreach ($file in $Files) {
        if (-not (Test-Path -LiteralPath $file)) { throw "待签名文件不存在: $file" }
        $signArgs = @('sign', '/fd', 'SHA256', '/f', $PfxPath, '/p', $password, '/v', $file)
        if ($TimestampUrl) {
            $signArgs = @('sign', '/fd', 'SHA256', '/f', $PfxPath, '/p', $password,
                          '/tr', $TimestampUrl, '/td', 'SHA256', '/v', $file)
        }
        & $signtool @signArgs | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "签名失败：$file（exit $LASTEXITCODE）" }
        & $signtool verify /pa /all $file | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "签名验证失败：$file（exit $LASTEXITCODE）" }
        $sig = Get-AuthenticodeSignature -LiteralPath $file
        $rows += [pscustomobject]@{
            path = (Resolve-Path -LiteralPath $file).Path
            status = $sig.Status.ToString()
            subject = $sig.SignerCertificate.Subject
            thumbprint = $sig.SignerCertificate.Thumbprint
            sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        }
    }
    return [pscustomobject]@{
        signed = $true
        skipped = $false
        tool = $signtool
        timestamp_url = $TimestampUrl
        files = $rows
    }
}
