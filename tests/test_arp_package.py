"""Exercise only the read-only ARP package helper, using inert temporary files."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest


DRIVER = Path(__file__).resolve().parents[1] / "driver"


def test_arp_package_identity_and_contents(tmp_path):
    shells = [exe for name in ("powershell.exe", "pwsh") if (exe := shutil.which(name))]
    if not shells:
        pytest.skip("No PowerShell")
    helper = DRIVER / "arp-package.ps1"
    helper.read_text(encoding="ascii")  # Compatible with Windows PowerShell 5.1 without a BOM.
    shutil.copyfile(helper, tmp_path / "check.ps1")
    source = (DRIVER / "DreamAVArp/DreamAVArp.inf").read_bytes()
    rejected = []

    def fixture(case, reason=None, *, inf=source, sys=b"text image", cat=b"text catalog",
                change=None, **fields):
        package = tmp_path / case
        package.mkdir()
        files = []
        for name, data in (("DreamAVArp.sys", sys), ("DreamAVArp.inf", inf), ("dreamavarp.cat", cat)):
            (package / name).write_bytes(data)
            files.append({"name": name, "sha256": hashlib.sha256(data).hexdigest()})
        files[-1]["name"] = "DreamAVArp.cat"  # Build script may preserve the caller's casing.
        info = dict(driver="DreamAVArp", configuration="Release", abi=1, driver_version="1.1.0.0",
                    signature="unsigned", files=files)
        info.update(fields)
        if change:
            info = change(info)
        (package / "build-info.json").write_text(json.dumps(info), encoding="utf-8-sig")
        if reason:
            rejected.append(dict(case=case, reason=reason))

    fixture("current")
    fixture("debug", configuration="Debug", signature="test-only")
    fixture("production", signature="production")
    fixture("bad_signature", signature=["test-only"])
    fixture("missing_signature", change=lambda m: {k: v for k, v in m.items() if k != "signature"})
    fixture("wrapped", "incompatible", change=lambda m: [m])
    for name, bad in (("driver", ["DreamAVArp"]), ("configuration", ["Release"]),
                      ("driver_version", ["1.1.0.0"]), ("abi", [1]), ("files", {})):
        fixture("type_" + name, "incompatible", **{name: bad})
    for index, bad in enumerate((True, "1", 1.0, 0, None)):
        fixture(f"abi{index}", "incompatible", abi=bad)
    fixture("config", "incompatible", configuration="Debug")
    fixture("extra", "incompatible", change=lambda m: dict(m, files=m["files"] + [m["files"][0]]))
    fixture("missing", "incompatible", change=lambda m: dict(m, files=m["files"][:2]))

    def first_entry(**fields):
        return lambda m: dict(m, files=[dict(m["files"][0], **fields), *m["files"][1:]])

    fixture("duplicate", "hash mismatch", change=first_entry(name="dreamavarp.inf"))
    fixture("othername", "hash mismatch", change=first_entry(name="other.sys"))
    fixture("arrayname", "hash mismatch", change=first_entry(name=["DreamAVArp.sys"]))
    fixture("arrayhash", "hash mismatch", change=first_entry(sha256=[]))
    fixture("badhash", "hash mismatch", change=first_entry(sha256="a" * 64))
    for ext in ("sys", "inf", "cat"):
        fixture("empty" + ext, "hash mismatch", **{ext: b""})  # Hash matches the empty file.

    # Rehash every altered INF. A hash mismatch must not mask a metadata error.
    fixture("duplicate_section", "INF", inf=source + b"\n[vErSiOn]\n")
    fixture("duplicate_key", "INF", inf=source.replace(b"Class=NetService", b"Class=NetService\nClass=NetService"))
    for i, line in enumerate((b"DriverVer=01/01/2027,1.1.0.0", b" driverver = 12/01/2026,1.0.0.0",
                              b"Class = NetClient", b"ClassGUID={wrong}", b"CatalogFile.NTamd64=other.cat",
                              b'HKR, Parameters, DreamAVArpPackageId,0x00000000,"DreamAVArp-1.0.0"')):
        fixture(f"conflict{i}", "INF", inf=source + b"\n" + line + b"\n")
    for i, (key, value) in enumerate(((b"Class=NetService", b"Class=NetClient"),
                                      (b"4D36E974", b"4D36E975"),
                                      (b"DreamAVArp.cat", b"other.cat"),
                                      (b"1.1.0.0", b"1.0.0.0"),
                                      (b"DreamAVArp-1.1.0", b"DreamAVArp-1.0.0"),
                                      (b"[Version]", b"[Other]"),
                                      (b"[DreamAVArp.ServiceReg]", b"[Other]"),
                                      (b"AddReg=DreamAVArp.ServiceReg", b"AddReg=Unused"),
                                      (b"StartType=3", b"StartType=0"),
                                      (b"ServiceType=1", b"ServiceType=2"),
                                      (b"AddService=DreamAVArp,", b"AddService=Other,"),
                                      (b"%13%\\DreamAVArp.sys", b"%13%\\other.sys"))):
        assert source.count(key) == 1
        fixture(f"wrong{i}", "INF", inf=source.replace(key, value))

    (tmp_path / "cases.json").write_text(json.dumps(rejected), encoding="ascii")
    script = r"""
$ErrorActionPreference = 'Stop'
. .\check.ps1
$script:queries = 0
function Get-AuthenticodeSignature {
    [CmdletBinding()]
    param([string]$LiteralPath)
    if ((Split-Path -Leaf $LiteralPath) -ne 'dreamavarp.cat') { throw 'Wrong file' }
    $script:queries++
    return $script:mockResult
}
foreach ($name in 'current','debug') {
    $config = if ($name -eq 'debug') { 'Debug' } else { 'Release' }
    $actual = Assert-DreamAVArpPackage -Package $name -Configuration $config
    $expected = (Get-FileHash -LiteralPath "$name/DreamAVArp.sys" -Algorithm SHA256).Hash
    if ($actual -isnot [string] -or $actual -ne $expected) { throw "Wrong identity: $name" }
}
$cases = Get-Content -Raw -LiteralPath 'cases.json' | ConvertFrom-Json
foreach ($item in $cases) {
    try { $null = Assert-DreamAVArpPackage -Package $item.case -Configuration Release } catch {
        if ($_.Exception.Message -notmatch $item.reason) { throw "$($item.case): $_" }
        continue
    }
    throw "Unexpected acceptance: $($item.case)"
}
function Expect-Unsigned($name, $reason) {
    try { $null = Assert-DreamAVArpPackage -Package $name -Configuration Release -RequireSigned } catch {
        if ($_.Exception.Message -match $reason) { return }
        throw
    }
    throw "Missing signature check: $name"
}
foreach ($name in 'current','bad_signature','missing_signature') {
    Expect-Unsigned $name 'signed DreamAVArp package'
}
if ($script:queries -ne 0) { throw 'Unexpected signature query' }
$script:mockResult = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = $null }
Expect-Unsigned 'production' 'catalog signature'
$script:mockResult.SignerCertificate = 'mock'
foreach ($state in 'NotSigned','HashMismatch') {
    $script:mockResult.Status = $state
    Expect-Unsigned 'production' 'catalog signature'
}
$script:mockResult.Status = 'Valid'
$null = Assert-DreamAVArpPackage -Package production -Configuration Release -RequireSigned
$null = Assert-DreamAVArpPackage -Package debug -Configuration Debug -RequireSigned
if ($script:queries -ne 5) { throw 'Missing signature query' }
"""
    for shell in shells:
        subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                       cwd=tmp_path, check=True, timeout=120)
