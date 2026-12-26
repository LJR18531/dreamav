"""打包体积优化的静态防回归（不启动真实 PyInstaller 构建）。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_full_spec_filters_compile_artifacts_and_ships_vault_backend() -> None:
    spec = (ROOT / "packaging" / "dreamav.spec").read_text(encoding="utf-8")
    assert '_BUNDLE_DROP_SUFFIXES = (".lib", ".h", ".hpp", ".pdb")' in spec
    assert "datas += [entry for entry in pkg_datas if _package_asset(pkg, entry)]" in spec
    assert "binaries += [entry for entry in pkg_binaries if _package_asset(pkg, entry)]" in spec
    # 实测冻结构建中仍被带入的 ONNX 训练/转换 Python 目录必须显式过滤。
    assert "onnxruntime/quantization/" in spec and "onnxruntime/transformers/" in spec
    assert "destination == prefix.rstrip(\"/\") or destination.startswith(prefix)" in spec
    # 当前 C# WebView2 宿主不依赖 pywebview/gevent/pythonnet；PIL/pytest 非运行时依赖。
    for name in ('"webview"', '"gevent"', '"pythonnet"', '"clr_loader"', '"clr"',
                 '"PIL"', '"pytest"', '"_pytest"'):
        assert name in spec
    assert "scipy.stats" in spec and "scipy.sparse" in spec
    assert "scipy.sparse.linalg" in spec and '"onnx"' in spec
    # 不能因为裁剪而整包排除 scipy（LightGBM 运行时依赖 scipy.sparse）。
    excludes_line = next(line for line in spec.splitlines() if "scipy" in line and "excludes" not in line)
    assert '"scipy"' not in excludes_line
    assert 'rust/dreamav-vaultctl' in spec and 'dreamav-vaultctl.exe' in spec


def test_scanonly_spec_filters_artifacts_before_analysis() -> None:
    spec = (ROOT / "packaging" / "dreamav_brewtotal_scanonly.spec").read_text(encoding="utf-8")
    assert '".lib", ".h", ".hpp", ".pdb"' in spec
    assert "datas += [entry for entry in pkg_datas" in spec
    assert "onnxruntime/quantization" in spec and "dest.startswith(prefix" in spec
    assert "scipy.stats" in spec and "scipy.sparse" in spec
    assert '"onnx"' in spec


def test_etw_release_profile_keeps_size_optimized_settings() -> None:
    cargo = (ROOT / "rust" / "dreamav-etw" / "Cargo.toml").read_text(encoding="utf-8")
    assert "[profile.release]" in cargo
    block = cargo.split("[profile.release]", 1)[1]
    for token in ('opt-level = 3', 'lto = "fat"', "codegen-units = 1",
                  'panic = "abort"', "strip = true"):
        assert token in block


def test_vault_backend_manifest_is_pinned_and_ignores_build_output() -> None:
    crate = ROOT / "rust" / "dreamav-vaultctl"
    cargo = (crate / "Cargo.toml").read_text(encoding="utf-8")
    assert "dreamav-vaultctl" in cargo and "aes-gcm" in cargo
    assert "zeroize" in cargo and "pbkdf2" not in cargo  # PBKDF2 自实现且有 RFC 向量测试
    source = (crate / "src" / "main.rs").read_text(encoding="utf-8")
    for marker in ("pbkdf2_sha256", "seal_reader", "open_reader", "run_seal_stdin",
                   "run_open_stdout", "CREATE"):
        if marker == "CREATE":
            assert ".create_new(true)" in source
        else:
            assert marker in source
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "/rust/dreamav-vaultctl/target/" in ignore
