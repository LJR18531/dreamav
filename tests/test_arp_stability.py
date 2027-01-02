"""Exercise the real ARP C routines offline; never load or open a driver."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests._driver_c import run_harness

ROOT = Path(__file__).resolve().parents[1]
ARP = ROOT / "driver" / "DreamAVArp"
SOURCE = (ARP / "Driver.c").read_text(encoding="utf-8")


def _section(start: str, stop: str) -> str:
    first = SOURCE.index(start)
    return SOURCE[first:SOURCE.index(stop, first)]


def test_actual_callbacks_and_frame_parser_in_user_mode(tmp_path):
    sections = [
        _section("#define DREAMAV_ARP_MAX_LEARN", "static NDIS_HANDLE g_FilterDriverHandle"),
        _section("static KSPIN_LOCK g_ArpLock", "static NDIS_STRING g_FriendlyName"),
        _section("static BOOLEAN DreamAVArpEqual(", "static VOID DreamAVArpCancelSend("),
        _section("static NDIS_STATUS DreamAVArpAttach(", "static NDIS_STATUS DreamAVArpSetOptions("),
        _section("static VOID DreamAVArpFillStatusLocked(", "static NTSTATUS DreamAVArpDispatch("),
    ]
    (tmp_path / "arp_callbacks.inc").write_text("\n".join(sections), encoding="utf-8")
    shutil.copyfile(ARP / "dreamav_arp_abi.h", tmp_path / "dreamav_arp_abi.h")
    run_harness(tmp_path, "arp_ndis_offline.c")


def test_ndis_owns_oid_requests_and_control_device_pnp():
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", SOURCE, flags=re.DOTALL)
    assert not re.search(r"\bNdisF(?:Cancel)?(?:Direct)?OidRequest(?:Complete)?\b", code)
    assert not re.search(r"characteristics\.\w*Oid\w*Handler\s*=", code)
    assert "NdisZeroMemory(&characteristics, sizeof(characteristics));" in code
    assert set(re.findall(r"g_MajorFunctions\[(IRP_MJ_\w+)\]\s*=", code)) == {
        "IRP_MJ_CLOSE", "IRP_MJ_CREATE", "IRP_MJ_CLEANUP", "IRP_MJ_DEVICE_CONTROL"}
    assert "attributes.DeviceClassGuid = NULL;" in code
    rollback = code.split("if (!NT_SUCCESS(DreamAVArpRegisterControlDevice()))", 1)[1]
    assert rollback.index("NdisFDeregisterFilterDriver(") < rollback.index("return STATUS_UNSUCCESSFUL;")
    unload = _section("static VOID DreamAVArpDriverUnload(", "static NTSTATUS DreamAVArpRegisterControlDevice(")
    assert unload.index("NdisDeregisterDeviceEx(") < unload.index("NdisFDeregisterFilterDriver(")


def test_package_checks_precede_side_effects():
    install = (ROOT / "driver/install-arp.ps1").read_text(encoding="utf-8-sig")
    checks = [install.index(op) for op in ("Assert-DreamAVArpPackage -Package",
              "Assert-DreamAVArpStore -Repository", "$existing = Get-CheckedArpService",
              "Import-Certificate", "& $netcfg -l $inf -c s -i DreamAVArp")]
    assert checks == sorted(checks)
    assert not re.search(r"\b(?:Start-Service|Restart-Service|sc(?:\.exe)?\s+start)\b", install, re.IGNORECASE)
    build = (ROOT / "driver/build-arp.ps1").read_text(encoding="utf-8-sig")
    assert "dumpbin /imports" in build and "OidRequest(?:Complete)?" in build
    package = (ROOT / "packaging/build.ps1").read_text(encoding="utf-8-sig")
    assert package.count("Assert-DreamAVArpPackage -Package") == 2
    for entry in (install, package):
        check_lines = [line for line in entry.splitlines() if "Assert-DreamAVArpPackage -Package" in line]
        assert len(check_lines) == 2 and all("-RequireSigned" in line for line in check_lines)
    assert "$copiedArpHash -ne $arpHash" in package and "-ne $arpManifestHash" in package
    assert "-ne 'Valid'" in package and "$checkedHash -ne $expectedHash" in install


def test_read_only_package_check_rejects_stale_or_mixed_files(tmp_path):
    shell = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not shell:
        pytest.skip("No PowerShell")
    # All SYS and CAT test fixtures are just inert text. No system store access.
    package = tmp_path / "package"
    package.mkdir()
    repo = tmp_path / "store"
    cached = repo / "dreamavarp.inf_amd64_fixture"
    cached.mkdir(parents=True)
    inf = (ARP / "DreamAVArp.inf").read_bytes()
    files = {"DreamAVArp.inf": inf, "DreamAVArp.sys": b"current", "dreamavarp.cat": b"catalog"}
    for name, data in files.items():
        (package / name).write_bytes(data)
    (cached / "DreamAVArp.sys").write_bytes(b"current")
    manifest = {"driver": "DreamAVArp", "configuration": "Release", "driver_version": "1.1.0.0",
                "abi": 1, "files": [{"name": n, "sha256": hashlib.sha256(b).hexdigest()}
                                     for n, b in files.items()]}
    (package / "build-info.json").write_text(json.dumps(manifest), encoding="utf-8")
    shutil.copyfile(ROOT / "driver/arp-package.ps1", tmp_path / "check.ps1")
    script = r"""
$ErrorActionPreference = 'Stop'
. .\check.ps1
function Check-Package {
    $h = Assert-DreamAVArpPackage -Package package -Configuration Release
    Assert-DreamAVArpStore -Repository store -ExpectedHash $h
}
function Expect-Rejection($reason) {
    try { Check-Package } catch { if ($_.Exception.Message -match $reason) { return }; throw }
    throw "Unexpected acceptance: $reason"
}
Check-Package
Set-Content -LiteralPath 'store/dreamavarp.inf_amd64_fixture/DreamAVArp.sys' -Value old
Expect-Rejection 'Different DreamAVArp'
Set-Content -LiteralPath 'package/DreamAVArp.sys' -Value changed
Expect-Rejection 'hash mismatch'
$info = Get-Content -Raw 'package/build-info.json' | ConvertFrom-Json
$info.driver_version = '1.0.0.0'
$info | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 'package/build-info.json'
Expect-Rejection 'Refusing legacy'
"""
    subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                   cwd=tmp_path, check=True, timeout=180)
