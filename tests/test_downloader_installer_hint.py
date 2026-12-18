"""下载器型安装包静态线索：高特异组合、保守升级到可疑。"""
from __future__ import annotations

from dreamav.scan.downloader import evaluate_downloader


BAD = (
    b"URLDownloadToFileA http://45.13.22.77/payload.exe %APPDATA%\\svc.exe "
    b"powershell -enc AAAA cmd.exe /c start %TEMP%\\run.exe"
)
GOOD = (
    b"WinHttpOpen https://update.microsoft.com/windows/update.cab "
    b"%TEMP% installer.exe schtasks /create"
)


def test_downloader_payload_url_hits() -> None:
    hint = evaluate_downloader(BAD)
    assert hint.hit and hint.level == "suspicious"
    assert hint.score >= 4 and hint.signals


def test_signed_installer_is_skipped() -> None:
    assert evaluate_downloader(BAD, signed_ok=True).hit is False


def test_trusted_vendor_version_info_is_skipped() -> None:
    assert evaluate_downloader(BAD, version_info={"CompanyName": "Microsoft Corporation"}).hit is False


def test_official_update_domain_not_flagged() -> None:
    assert evaluate_downloader(GOOD).hit is False


def test_no_urls_no_hit() -> None:
    assert evaluate_downloader(b"ExtractTo %TEMP% then run setup.exe").hit is False
