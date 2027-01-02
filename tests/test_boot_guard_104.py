"""0.104.0 regression tests: Rust/py boot-region analyzer + BootGuard audit.

Covers:
- MBR/GPT/VBR structured analysis in Rust with Python fallback parity;
- embedded PE / entropy / CRC / GPT primary-backup mismatch / VBR anomalies;
- read-only BIOS/UEFI boot-chain firmware + boot file audit;
- baseline snapshot, change detection and history;
- scan category metadata and WebAPI/CLI exposure.
"""
from __future__ import annotations

import struct
import zlib

import pytest

from dreamav import rust_core
from dreamav.scan import boot_guard as bg


def _make_mbr(parts) -> bytes:
    data = bytearray(512)
    data[:8] = b"\x33\xc0\x8e\xd0\xbc\x00\x7c\x8e\xd8"
    for index, (boot, part_type, start, count) in enumerate(parts):
        off = 446 + index * 16
        data[off] = boot
        data[off + 4] = part_type
        struct.pack_into("<II", data, off + 8, start, count)
    data[510] = 0x55
    data[511] = 0xAA
    return bytes(data)


def _make_gpt_disk(total_sectors: int = 131072, sector_size: int = 512,
                   type_guid_hex: str = "A2A0D0EBE5B9334487C068B6B72699C7"):
    entry_count, entry_size = 128, 128
    entries = bytearray(entry_count * entry_size)
    entries[0:16] = bytes.fromhex(type_guid_hex)
    entries[16:32] = b"\x11" * 16
    struct.pack_into("<QQQ", entries, 32, 2048, 100000, 0)
    name = "EFI System".encode("utf-16le")
    entries[56:56 + len(name)] = name
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = bytes(range(16))

    def header(current_lba: int, backup_lba: int, entries_lba: int) -> bytes:
        raw = bytearray(sector_size)
        raw[0:8] = b"EFI PART"
        struct.pack_into("<I", raw, 8, 0x00010000)
        struct.pack_into("<I", raw, 12, 92)
        struct.pack_into("<Q", raw, 24, current_lba)
        struct.pack_into("<Q", raw, 32, backup_lba)
        struct.pack_into("<Q", raw, 40, 34)
        struct.pack_into("<Q", raw, 48, total_sectors - 34)
        raw[56:72] = disk_guid
        struct.pack_into("<Q", raw, 72, entries_lba)
        struct.pack_into("<I", raw, 80, entry_count)
        struct.pack_into("<I", raw, 84, entry_size)
        struct.pack_into("<I", raw, 88, entries_crc)
        crc = zlib.crc32(bytes(raw[:92])) & 0xFFFFFFFF
        struct.pack_into("<I", raw, 16, crc)
        return bytes(raw)

    last_lba = total_sectors - 1
    primary = header(1, last_lba, 2) + bytes(entries)
    backup = bytes(entries) + header(last_lba, 1, last_lba - 32)
    mbr = _make_mbr([(0x00, 0xEE, 1, total_sectors - 1)])
    return mbr, primary, backup, total_sectors * sector_size


def _make_vbr(fs: str) -> bytes:
    vbr = bytearray(512)
    vbr[0:3] = b"\xeb\x52\x90"
    if fs == "NTFS":
        vbr[3:11] = b"NTFS    "
        struct.pack_into("<H", vbr, 11, 512)
        vbr[13] = 8
        struct.pack_into("<Q", vbr, 40, 100000)
    elif fs == "FAT32":
        vbr[3:11] = b"MSDOS5.0"
        struct.pack_into("<H", vbr, 11, 512)
        vbr[13] = 8
        struct.pack_into("<H", vbr, 14, 32)
        vbr[16] = 2
        struct.pack_into("<I", vbr, 32, 200000)
        vbr[82:90] = b"FAT32   "
    elif fs == "BitLocker":
        vbr[3:11] = b"-FVE-FS-"
    code = b"This program cannot be run in DOS mode.\r\n"
    vbr[100:100 + len(code)] = code
    vbr[510] = 0x55
    vbr[511] = 0xAA
    return bytes(vbr)


def _clean_kwargs() -> dict:
    mbr, primary, backup, disk_size = _make_gpt_disk()
    return {
        "mbr": mbr,
        "gpt_primary": primary,
        "gpt_backup": backup,
        "vbrs": [{"name": "C:", "data": _make_vbr("NTFS")}],
        "sector_size": 512,
        "disk_size": disk_size,
    }


def _assert_parity(kwargs: dict) -> dict:
    rust_result = bg.analyze_boot_buffers(**kwargs)
    py_result = bg._py_boot_analyze(**kwargs)
    assert rust_result["engine"] == ("rust" if rust_core.boot_available() else "python-fallback")
    rust_cmp = dict(rust_result)
    py_cmp = dict(py_result)
    rust_cmp.pop("engine", None)
    py_cmp.pop("engine", None)
    assert rust_cmp == py_cmp
    return rust_result


def test_boot_analyze_valid_gpt_and_vbr_clean():
    if not rust_core.boot_available():
        pytest.skip("deployed dreamav_core.dll lacks boot.analyze")
    report = _assert_parity(_clean_kwargs())
    assert report["verdict"] == "clean", report["anomalies"]
    assert report["mbr"]["signature_valid"] is True
    assert report["mbr"]["primary_gpt_protective"] is True
    gpt = report["gpt"]
    assert gpt["present"] and gpt["valid"] and gpt["backup_matches"] is True
    assert gpt["partitions"][0]["name"] == "EFI System"
    assert gpt["partitions"][0]["last_lba"] == 100000
    assert gpt["esp_present"] is False and gpt["esp_partitions"] == []
    vbr = report["vbrs"][0]
    assert vbr["filesystem"] == "NTFS" and vbr["anomalies"] == []


def test_boot_analyze_detects_mbr_embedded_pe_and_high_entropy():
    mbr = bytearray(_make_mbr([(0x80, 0x07, 2048, 100000)]))
    for index in range(440):
        mbr[10 + index] = (index * 73 + 19) & 0xFF
    mbr[200:202] = b"MZ"
    struct.pack_into("<I", mbr, 200 + 0x3C, 64)
    mbr[200 + 64:200 + 68] = b"PE\x00\x00"
    report = _assert_parity({
        "mbr": bytes(mbr), "sector_size": 512, "disk_size": 100_000_000,
    })
    codes = {item["code"] for item in report["anomalies"]}
    assert "mbr.embedded_pe" in codes
    assert "mbr.high_entropy_boot_code" in codes
    assert report["verdict"] == "malicious"


def test_boot_analyze_gpt_backup_crc_and_mismatch():
    kwargs = _clean_kwargs()
    backup = bytearray(kwargs["gpt_backup"])
    backup[0] ^= 0xFF  # corrupt partition entry bytes -> entries CRC mismatch
    kwargs["gpt_backup"] = bytes(backup)
    report = _assert_parity(kwargs)
    codes = {item["code"] for item in report["anomalies"]}
    assert "gpt.backup_entries_crc_mismatch" in codes
    assert "gpt.backup_invalid" in codes
    assert report["gpt"]["primary_valid"] is True
    assert report["gpt"]["backup_valid"] is False
    assert report["gpt"]["backup_matches"] is False


def test_boot_analyze_gpt_header_crc_corruption():
    kwargs = _clean_kwargs()
    primary = bytearray(kwargs["gpt_primary"])
    primary[56] ^= 0xFF  # disk GUID changed without header CRC update
    kwargs["gpt_primary"] = bytes(primary)
    report = _assert_parity(kwargs)
    codes = {item["code"] for item in report["anomalies"]}
    assert "gpt.primary_header_crc_mismatch" in codes
    assert "gpt.primary_invalid" in codes
    # Backup is still valid and provides the fallback partition table.
    assert report["gpt"]["backup_valid"] is True
    partitions = report["gpt"]["partitions"]
    assert partitions and partitions[0]["name"] == "EFI System"


def test_boot_analyze_vbr_unknown_and_bad_signature():
    bad = bytearray(_make_vbr("NTFS"))
    bad[510] = 0x00
    bad[511] = 0x00
    unknown = bytearray(512)
    unknown[0:3] = b"\xeb\x3c\x90"
    unknown[3:11] = b"WEIRDOS!"
    unknown[510] = 0x55
    unknown[511] = 0xAA
    report = _assert_parity({
        "vbrs": [
            {"name": "D:", "data": bytes(bad)},
            {"name": "E:", "data": bytes(unknown)},
            {"name": "F:", "data": _make_vbr("BitLocker")},
        ],
        "sector_size": 512,
    })
    by_name = {item["name"]: item for item in report["vbrs"]}
    assert by_name["D:"]["signature_valid"] is False
    assert any(a["code"] == "vbr.invalid_signature" for a in by_name["D:"]["anomalies"])
    assert by_name["E:"]["filesystem"] == "unknown"
    assert any(a["code"] == "vbr.unknown_filesystem" for a in by_name["E:"]["anomalies"])
    assert by_name["F:"]["filesystem"] == "BitLocker"
    assert all(a["message"] == a["message"] for a in report["anomalies"])


def test_boot_analyze_rejects_bad_sector_size_and_oversize():
    assert rust_core.boot_analyze(mbr=b"\x00" * 512, sector_size=777) is None
    with pytest.raises(ValueError):
        bg.analyze_boot_buffers(mbr=b"\x00" * 512, sector_size=777)
    with pytest.raises(ValueError):
        bg._py_boot_analyze(mbr=b"\x00" * 512, sector_size=777)


def _firmware_fixture(**overrides) -> dict:
    fw = {
        "available": True,
        "firmware_type": "uefi",
        "firmware_type_code": 2,
        "identity": {
            "bios_vendor": "TestVendor",
            "bios_version": "1.2.3",
            "bios_release_date": "2026-01-01",
            "system_manufacturer": "TestMaker",
            "system_product": "TestBox",
            "system_version": "1.0",
        },
        "bios": {"BIOSVendor": "TestVendor", "BIOSVersion": "1.2.3",
                 "BIOSReleaseDate": "2026-01-01"},
        "start_text": "",
        "secure_boot": True,
        "testsigning": False,
        "debug_boot": False,
        "no_integrity_checks": False,
        "vbs_enabled": True,
        "hvci_enabled": True,
        "run_as_ppl": 2,
        "run_as_ppl_boot": 2,
    }
    fw.update(overrides)
    return fw


def _boot_files_fixture(digest: str = "a" * 64) -> list[dict]:
    return [
        {
            "label": label, "path": rf"C:\Windows\System32\{label}",
            "role": role, "firmware": "any", "size": 12345,
            "sha256": digest, "verified": True, "signed": True,
            "verify_kind": "embedded", "verify_error": "",
        }
        for label, role in (
            ("ntoskrnl.exe", "Windows 内核"),
            ("bootmgfw.efi", "UEFI 引导管理器"),
            ("winload.efi", "UEFI 系统加载器"),
        )
    ]


def _disk_fixture(esp: bool = False) -> dict:
    guid = ("28732AC11FF8D211BA4B00A0C93EC93B" if esp
            else "A2A0D0EBE5B9334487C068B6B72699C7")
    mbr, primary, backup, disk_size = _make_gpt_disk(type_guid_hex=guid)
    return {
        "index": 0, "path": r"\\.\PhysicalDrive0", "mbr": mbr,
        "gpt_primary": primary, "gpt_backup": backup,
        "sector_size": 512, "size_bytes": disk_size,
    }


def test_gpt_esp_semantic_field_and_baseline_disappearance(tmp_path):
    baseline = tmp_path / "baseline.json"
    history = tmp_path / "history.json"
    common = dict(
        firmware=_firmware_fixture(), boot_files=_boot_files_fixture(),
        volumes=[{"name": "C:", "data": _make_vbr("NTFS")}],
        baseline_path=baseline, history_path=history,
    )
    first = bg.audit_boot(record=True, include_clean=True,
                          disks=[_disk_fixture(esp=True)], **common)
    assert first["ok"] is True
    gpt_row = next(item for item in first["items"] if item["kind"] == "gpt")
    assert gpt_row["esp_present"] is True
    assert gpt_row["esp_partitions"] == [0]
    # Direct analyzer contract: valid GPT with ESP type GUID.
    direct = bg.analyze_boot_buffers(
        mbr=_disk_fixture(esp=True)["mbr"],
        gpt_primary=_disk_fixture(esp=True)["gpt_primary"],
        gpt_backup=_disk_fixture(esp=True)["gpt_backup"],
        sector_size=512, disk_size=_disk_fixture(esp=True)["size_bytes"],
    )
    assert direct["gpt"]["valid"] is True
    assert direct["gpt"]["esp_present"] is True
    assert direct["gpt"]["esp_partitions"] == [0]

    # Replace ESP with a normal data partition and recompute valid GPT CRCs:
    # structurally legal GPT, but ESP disappeared from the baseline.
    vanished = bg.audit_boot(disks=[_disk_fixture(esp=False)], **common)
    assert vanished["baseline"]["status"] == "changed"
    change = next(item for item in vanished["baseline"]["changes"]
                  if item["code"] == "gpt_esp_missing")
    assert change["severity"] == "critical"
    assert change["old"]["present"] is True
    assert change["new"]["present"] is False
    codes = {code for item in vanished["items"] for code in (item.get("codes") or [])}
    assert "gpt_esp_missing" in codes
    assert "gpt_changed" in codes


def test_audit_boot_offline_record_and_baseline_changes(tmp_path):
    baseline = tmp_path / "baseline.json"
    history = tmp_path / "history.json"
    common = dict(
        firmware=_firmware_fixture(), boot_files=_boot_files_fixture(),
        disks=[_disk_fixture()], volumes=[{"name": "C:", "data": _make_vbr("NTFS")}],
        baseline_path=baseline, history_path=history,
    )
    first = bg.audit_boot(record=True, **common)
    assert first["ok"] is True
    assert first["risky_count"] == 0, [i for i in first["items"] if i["risky"]]
    assert first["clean_count"] >= 10
    assert first["baseline"]["status"] == "initialized"
    assert baseline.is_file() and history.is_file()

    # Second run unchanged -> no new history entry, status unchanged.
    second = bg.audit_boot(record=True, **common)
    assert second["baseline"]["status"] == "unchanged"
    assert bg.boot_history(limit=10, baseline_path=baseline, history_path=history)["total"] == 1

    # Now tamper: MBR boot code, Secure Boot on->off, boot file hash, VBR bytes.
    tampered_disk = _disk_fixture()
    tampered_mbr = bytearray(tampered_disk["mbr"])
    tampered_mbr[100] ^= 0x5A
    tampered_disk["mbr"] = bytes(tampered_mbr)
    tampered_vbr = bytearray(_make_vbr("NTFS"))
    tampered_vbr[120] ^= 0x33
    changed = bg.audit_boot(
        record=True,
        firmware=_firmware_fixture(secure_boot=False),
        boot_files=_boot_files_fixture("b" * 64),
        disks=[tampered_disk],
        volumes=[{"name": "C:", "data": bytes(tampered_vbr)}],
        baseline_path=baseline, history_path=history,
    )
    assert changed["baseline"]["status"] == "changed"
    codes = {code for item in changed["items"] for code in (item.get("codes") or [])}
    assert "secure_boot_disabled" in codes
    assert "boot_file_modified" in codes
    assert "mbr_changed" in codes
    assert "vbr_changed" in codes
    assert "baseline" in {item["kind"] for item in changed["items"]}
    hist = bg.boot_history(limit=10, baseline_path=baseline, history_path=history)
    assert hist["total"] == 2
    latest = hist["items"][0]
    assert latest["change_count"] >= 4
    assert hist["baseline_at"]


def test_audit_boot_detects_firmware_risks_and_missing_boot_files(tmp_path):
    baseline = tmp_path / "baseline.json"
    history = tmp_path / "history.json"
    fw = _firmware_fixture(secure_boot=False, testsigning=True, debug_boot=True,
                           hvci_enabled=False, run_as_ppl=0, vbs_enabled=False)
    files = _boot_files_fixture()
    files[1]["verified"] = False
    files[1]["signed"] = False
    files[1]["verify_kind"] = "error"
    files[1]["verify_error"] = "签名无效"
    data = bg.audit_boot(
        firmware=fw, boot_files=files, disks=[], volumes=[],
        baseline_path=baseline, history_path=history,
    )
    by_key = {item["name"]: item for item in data["items"]}
    assert by_key["UEFI Secure Boot"]["severity"] == "high"
    assert by_key["内核测试签名 (TestSigning)"]["severity"] == "high"
    assert by_key["内核调试启动"]["severity"] == "medium"
    sig_rows = [i for i in data["items"] if "boot_file_signature_invalid" in (i.get("codes") or [])]
    assert sig_rows and sig_rows[0]["severity"] == "critical"
    assert "bootmgfw.efi" in sig_rows[0]["name"]


def test_scan_category_boot_is_audit_only():
    from dreamav.scan import categories as cats

    meta = {item["id"]: item for item in cats.category_meta()}
    assert meta["boot"]["available"] is True
    assert meta["boot"]["audit_only"] is True
    resolved = cats.resolve("boot")
    assert resolved["ok"] and resolved["available"] and resolved["audit_only"]
    assert resolved["paths"] == []


def test_webapi_and_cli_expose_boot_guard_controls():
    from dreamav.gui_web import server

    for name in ("boot_audit", "boot_history", "r0_boot_guard_status",
                 "r0_set_boot_guard", "r0_clear_boot_guard",
                 "r0_boot_guard_events", "r0_clear_boot_guard_events"):
        assert name in server._ALLOWED, name
        assert hasattr(server.WebApi, name), name
    for name in ("r0_set_boot_guard", "r0_clear_boot_guard",
                 "r0_boot_guard_events", "r0_clear_boot_guard_events"):
        assert name in server._R0_WRITES
        assert name in server._ACCESS_PROTECTED
