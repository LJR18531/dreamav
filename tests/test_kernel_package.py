"""Kernel package consistency only. Never run the build, installer or uninstaller."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from dreamav.r0.client import DRIVER_VERSION


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "driver"
VERSION = f"{DRIVER_VERSION >> 16}.{DRIVER_VERSION >> 8 & 255}.{DRIVER_VERSION & 255}"


def test_kernel_package_version_matches_protocol_and_client():
    header = (DRIVER / "DreamAVKernel/Protocol.h").read_text(encoding="utf-8")
    version = re.search(r"^#define DREAMAV_DRIVER_VERSION (0x[0-9A-Fa-f]+)u", header, re.M)
    assert version and int(version[1], 16) == DRIVER_VERSION
    inf = (DRIVER / "DreamAVKernel/DreamAVKernel.inf").read_text(encoding="utf-8")
    assert re.findall(r"^DriverVer=[^,]+,([0-9.]+)$", inf, re.M) == [VERSION + ".0"]
    assert f'DreamAVPackageId,0x00000000,"DreamAVKernel-{VERSION}"' in inf
    helper = (DRIVER / "kernel-package.ps1").read_text(encoding="ascii")
    assert f"return '{VERSION}'" in helper
    build = (DRIVER / "build.ps1").read_text(encoding="utf-8-sig")
    assert "driver_version = (Get-DreamAVKernelVersion)" in build
    assert "inf_sha256 =" in build and "cat_sha256 =" in build
    assert build.index("Set-Content -Path") < build.index("Assert-DreamAVKernelPackage")


def test_kernel_preflight_precedes_system_changes_and_never_force_upgrades():
    install = (DRIVER / "install-test.ps1").read_text(encoding="utf-8-sig")
    checks = [install.index(s) for s in (
        "if ($Sign) {", "Assert-DreamAVKernelPackage -ReleaseDir", "$existing = Get-CheckedKernelService",
        "bcdedit /set", "Import-Certificate", "$checked = Assert-DreamAVKernelPackage",
        "Start-Process -FilePath", "$verified = Get-CheckedKernelService", "& $sc start")]
    assert checks == sorted(checks)
    assert "DreamAVPackageId -ne $expectedPackageId" in install
    assert "-ne $packageHash" in install and "-ne $identity.FileHashes" in install
    for op in ("& $sc stop", "Stop-Service", "takeown", "icacls", "Copy-Item", "Set-ItemProperty",
               "New-SelfSignedCertificate", "signtool", "0.13.16"):
        assert op.lower() not in install.lower()
    remove = (DRIVER / "uninstall.ps1").read_text(encoding="utf-8-sig")
    assert "Get-DreamAVKernelVersion" in remove and "Assert-DreamAVKernelPackage" in remove
    assert remove.index("$kernelIdentity = if") < remove.index("& $fltmc unload")
    assert remove.index("(Assert-InstalledKernelIdentity) -ne $kernelIdentity") < remove.index("Stop-Service")
    pack = (ROOT / "packaging/build.ps1").read_text(encoding="utf-8-sig")
    assert "'kernel-package.ps1'" in pack
    assert pack.index("Assert-DreamAVKernelPackage -ReleaseDir $driverRelease") < pack.index(
        "-Destination $kernelPayload") < pack.index("Assert-DreamAVKernelPackage -ReleaseDir $driverPayload")


def test_kernel_package_accepts_consistent_fixture_and_rejects_stale_mixed_files(tmp_path):
    shells = [path for command in ("powershell.exe", "pwsh") if (path := shutil.which(command))]
    if not shells:
        pytest.skip("No PowerShell")
    # All .sys and .cat files below are short strings in the test directory.
    # Each invalid fixture differs from the control in one property only.
    inf = (DRIVER / "DreamAVKernel/DreamAVKernel.inf").read_bytes()
    image, catalog = b"mock kernel", b"mock catalog"
    shutil.copyfile(DRIVER / "kernel-package.ps1", tmp_path / "check.ps1")

    def fixture(case, *, content=inf, **overrides):
        release = tmp_path / case
        package = release / "DreamAVKernelPackage"
        package.mkdir(parents=True)
        for directory in (package, release):
            (directory / "DreamAVKernel.sys").write_bytes(image)
            (directory / "DreamAVKernel.inf").write_bytes(content)
        (package / "DreamAVKernel.cat").write_bytes(catalog)
        manifest = dict(configuration="Release", platform="x64", driver_version=VERSION,
                        size=len(image), sha256=hashlib.sha256(image).hexdigest(),
                        inf_sha256=hashlib.sha256(content).hexdigest(),
                        cat_sha256=hashlib.sha256(catalog).hexdigest())
        manifest.update(overrides)
        (release / "build-info.json").write_text(json.dumps(manifest), encoding="utf-8-sig")
        return package

    fixture("current")
    fixture("legacy", driver_version="0.13.16")
    fixture("wrongconfig", configuration="Debug")
    fixture("wrongarch", platform="x86")
    fixture("wrongsize", size=len(image) + 1)
    fixture("missinghash", cat_sha256=None)
    for ext in ("inf", "sys", "cat"):
        (fixture("mixed" + ext) / f"DreamAVKernel.{ext}").write_bytes(b"stale")
    for ext in ("inf", "sys"):
        (fixture("copy" + ext).parent / f"DreamAVKernel.{ext}").write_bytes(b"stale")
    ver = VERSION.encode("ascii")
    fixture("oldmarker", content=inf.replace(b"DreamAVKernel-" + ver, b"DreamAVKernel-0.13.16"))
    fixture("oldinf", content=inf.replace(b"," + ver + b".0", b",0.13.16.0"))
    fixture("duplicate", content=inf + b"\nDriverVer=01/01/2027,0.13.16.0\n")
    script = r"""
$ErrorActionPreference = 'Stop'
. .\check.ps1
function Check-Fixture($dir) {
    Assert-DreamAVKernelPackage -ReleaseDir $dir -Configuration Release
}
function Expect-Rejection($dir, $reason) {
    try { $null = Check-Fixture $dir } catch {
        if ($_.Exception.Message -match $reason) { return }
        throw
    }
    throw "Unexpected acceptance: $dir"
}
$identity = Check-Fixture 'current'
if ($identity.PackageId -ne ('DreamAVKernel-' + (Get-DreamAVKernelVersion)) -or
    $identity.Sha256 -ne (Get-FileHash -LiteralPath 'current/DreamAVKernel.sys' -Algorithm SHA256).Hash) {
    throw 'Wrong package identity'
}
foreach ($case in 'legacy','wrongconfig','wrongarch') { Expect-Rejection $case 'incompatible' }
foreach ($case in 'wrongsize','missinghash','mixedinf','mixedsys','mixedcat') { Expect-Rejection $case 'manifest mismatch' }
foreach ($case in 'copyinf','copysys') { Expect-Rejection $case 'copy mismatch' }
foreach ($case in 'oldmarker','oldinf','duplicate') { Expect-Rejection $case 'INF version' }
"""
    for shell in shells:
        subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                       cwd=tmp_path, check=True, timeout=120)
