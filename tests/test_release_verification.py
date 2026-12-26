"""内部验证发布包组装脚本：布局、资产校验、清理、BrewTotal、ZIP CRC 与失败路径。"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path

import pytest


def _module():
    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location("dreamav_verify_release", root / "packaging" / "verify_release.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    source = tmp_path / "source"
    main = tmp_path / "companions"
    app = tmp_path / "frozen-app"
    (source / "dreamav").mkdir(parents=True)
    (source / "dreamav" / "__init__.py").write_text('__version__ = "9.8.7"\n', encoding="utf-8")
    (source / "browser-extension").mkdir()
    (source / "browser-extension" / "manifest.json").write_text('{"version":"test"}', encoding="utf-8")
    (source / "driver").mkdir()
    (source / "driver" / "README.txt").write_text("driver source only", encoding="utf-8")
    (source / "packaging").mkdir()
    (source / "packaging" / "config.highrecall.json").write_text('{"models":{}}', encoding="utf-8")
    (main / "packaging").mkdir(parents=True)
    (main / "packaging" / "使用说明.txt").write_text("manual", encoding="utf-8")
    (main / "docs").mkdir()
    (main / "docs" / "guide.md").write_text("guide", encoding="utf-8")
    webhost = main / "csharp" / "dist" / "webhost-fd"
    (webhost / "runtimes").mkdir(parents=True)
    (webhost / "DreamAV.WebHost.exe").write_bytes(b"host-exe")
    (webhost / "DreamAV.WebHost.pdb").write_bytes(b"debug-symbols")
    (webhost / "runtimes" / "runtime.dll").write_bytes(b"runtime")
    for rel, data in {
        "DreamAV.exe": b"main-exe",
        "data/logs/old.log": b"smoke log", "data/cache/cached.bin": b"cache",
        "data/models/model.bin": b"model", "tools/anvil.dll": b"tool",
        "rust/dreamav-vaultctl/vaultctl.exe": b"vault",
        "_internal/dreamav/gui_web/webui/index.html": b"<html>",
        "_internal/dreamav/gui_web/webui/app.js": b"console.log(1)",
    }.items():
        path = app / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return source, main, app


def test_assemble_layout_clean_manifest_and_zip_crc(tmp_path: Path) -> None:
    module = _module()
    source, main, app = _fixture(tmp_path)
    out = tmp_path / "release"
    result = module.assemble_verification_release(
        app, out, source_root=source, companions_root=main, make_zip=True, now=1234.5)
    target = out / "DreamAV"
    assert result["format"] == "dreamav-internal-verification-release" and result["version"] == 1
    assert result["app_version"] == "9.8.7" and result["created_at"] == 1234.5
    assert result["signed"] is False and result["driver_binaries_included"] is False
    assert result["source_commit"] == ""
    for rel in ("使用说明.txt", "config.json", "docs/guide.md", "browser-extension/manifest.json",
                "driver/README.txt", "webhost/DreamAV.WebHost.exe", "webhost/runtimes/runtime.dll",
                "data/models/model.bin", "data/logs", "data/cache"):
        assert (target / rel).exists(), rel
    assert not (target / "data/logs/old.log").exists() and not (target / "data/cache/cached.bin").exists()
    assert not (target / "webhost/DreamAV.WebHost.pdb").exists()
    assert set(result["cleaned_runtime_files"]) == {"data/logs/old.log", "data/cache/cached.bin"}
    assert (target / "DreamAV.BrewTotal.exe").read_bytes() == b"main-exe"
    assert (target / "config.json").read_text(encoding="utf-8") == '{"models":{}}'
    assert result["layout"]["file_count"] == len([p for p in target.rglob("*") if p.is_file()])
    assert result["layout"]["total_bytes"] == sum(p.stat().st_size for p in target.rglob("*") if p.is_file())
    assert len(result["layout"]["tree_sha256"]) == 64
    assert len(result["webui_sha256"]["index"]) == 64
    manifest_file = out / "verification-manifest.json"
    assert manifest_file.is_file() and json.loads(manifest_file.read_text(encoding="utf-8"))["zip"]["crc_ok"] is True
    zip_info = result["zip"]
    zip_path = Path(zip_info["path"])
    assert zip_info["name"] == "DreamAV-9.8.7-verification-win64.zip"
    assert zip_info["size"] == zip_path.stat().st_size and zip_info["crc_ok"] is True
    assert zip_info["sha256"] == hashlib.sha256(zip_path.read_bytes()).hexdigest()
    with zipfile.ZipFile(zip_path) as zf:
        assert zf.testzip() is None and zip_info["entries"] == len(zf.infolist()) == result["layout"]["file_count"]
        names = set(zf.namelist())
        assert "DreamAV/DreamAV.BrewTotal.exe" in names and "DreamAV/config.json" in names
        assert "DreamAV/docs/guide.md" in names and "DreamAV/webhost/DreamAV.WebHost.exe" in names
        assert not any(name.endswith(".pdb") for name in names)
        assert "DreamAV/data/logs/old.log" not in names and "DreamAV/data/cache/cached.bin" not in names


def test_rejects_nonempty_output_missing_assets_and_supports_no_zip(tmp_path: Path) -> None:
    module = _module()
    source, main, app = _fixture(tmp_path)
    out = tmp_path / "release"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    with pytest.raises(module.ReleaseVerificationError, match="必须不存在或为空"):
        module.assemble_verification_release(app, out, source_root=source, companions_root=main)
    (out / "existing.txt").unlink()
    # no-zip 模式不生成 ZIP/manifest 中 zip 字段
    nozip = module.assemble_verification_release(
        app, out, source_root=source, companions_root=main, make_zip=False)
    assert "zip" not in nozip and not list(out.glob("*.zip"))
    assert (out / "verification-manifest.json").is_file()
    # 缺失冻结必需项
    (app / "DreamAV.exe").unlink()
    with pytest.raises(module.ReleaseVerificationError, match="DreamAV.exe"):
        module.assemble_verification_release(app, tmp_path / "out2", source_root=source, companions_root=main)
    # 恢复 app exe 后缺 companions 资产
    (app / "DreamAV.exe").write_bytes(b"main-exe")
    (main / "packaging" / "使用说明.txt").unlink()
    with pytest.raises(module.ReleaseVerificationError, match="使用说明"):
        module.assemble_verification_release(app, tmp_path / "out3", source_root=source, companions_root=main)
    # 缺 webhost
    (main / "packaging" / "使用说明.txt").write_text("manual", encoding="utf-8")
    (main / "csharp" / "dist" / "webhost-fd" / "DreamAV.WebHost.exe").unlink()
    with pytest.raises(module.ReleaseVerificationError, match="WebView2 宿主"):
        module.assemble_verification_release(app, tmp_path / "out4", source_root=source, companions_root=main)


def test_main_cli_returns_json_and_nonzero_on_error(tmp_path: Path, capsys) -> None:
    module = _module()
    source, main, app = _fixture(tmp_path)
    out = tmp_path / "cli-release"
    assert module.main(["--app", str(app), "--output-dir", str(out), "--source-root", str(source),
                        "--companions-root", str(main), "--no-zip"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["app_version"] == "9.8.7" and "zip" not in payload
    bad = module.main(["--app", str(tmp_path / "missing"), "--output-dir", str(tmp_path / "bad-output"),
                       "--source-root", str(source)])
    assert bad == 1 and '"ok": false' in capsys.readouterr().err


def test_optional_signing_metadata_and_thumbprint_validation(tmp_path: Path, monkeypatch) -> None:
    module = _module()
    source, main, app = _fixture(tmp_path)
    seen: list[tuple[str, str]] = []

    def fake_sign(target: Path, thumbprint: str):
        seen.append((str(target), thumbprint))
        return {"applied": True, "algorithm": "SHA256", "thumbprint": thumbprint.upper(),
                "verified_status": "Valid",
                "signed_files": [{"path": "DreamAV.exe", "status": "Valid", "sha256": "0" * 64}],
                "note": "mocked local certificate"}

    original_sign = module._sign_binaries
    monkeypatch.setattr(module, "_sign_binaries", fake_sign)
    thumb = "a" * 40
    result = module.assemble_verification_release(
        app, tmp_path / "signed", source_root=source, companions_root=main,
        make_zip=False, sign_thumbprint=thumb)
    assert result["signed"] is True and result["signature"]["thumbprint"] == thumb.upper()
    assert seen == [(str(tmp_path / "signed" / "DreamAV"), thumb)]
    assert "zip" not in result
    with pytest.raises(module.ReleaseVerificationError, match="40 位十六进制"):
        original_sign(app, "not-a-thumbprint")
