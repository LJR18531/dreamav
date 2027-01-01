"""安装包外壳误报回归：官方 7-Zip 自解压安装包曾被树模型判恶意（0.973）。

这是用户实际报告（扫描 915 个文件、8 个"恶意"里 7 个是安装包）的核心误报类：
NSIS/Inno/7z SFX 安装器的外壳结构（自解压、覆盖层、提权 API）天然像恶意，
完整拆开且内层无恶意 / 内层只有可疑项未达恶意阈值时，外壳分不应定罪。
"""
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from dreamav.config import load_config
from dreamav.scan.engine import ScanEngine

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "tools" / "unpack_tools" / "_downloads" / "7z2606-x64.exe"


def _aux_config():
    cfg = load_config()
    cfg.set("models.tree_aux", "tree_v20_hdr.txt")
    cfg.set("models.tree_aux_meta", "tree_v20_hdr.meta.json")
    cfg.set("models.tree_aux_threshold", 0.85)
    return cfg


@pytest.mark.skipif(not SAMPLE.exists(), reason="7z SFX 样本不在仓库")
def test_7z_sfx_installer_is_not_convicted_by_shell_score() -> None:
    cfg = load_config()
    # 验证旧 use_cnn=True 行为；生产默认已切候选 A 显式引擎列表。
    cfg.set("engines.enabled", None)
    engine = ScanEngine(cfg, use_cnn=True)
    result = engine.scan_file(SAMPLE)
    assert result.verdict.value == "clean", result.reasons
    scan = (result.unpacked or {}).get("installer_scan") or {}
    if scan.get("scored", 0) > 0:
        assert any("外壳的加壳/覆盖层结构分不单独定罪" in reason for reason in result.reasons), result.reasons
    else:
        # 已知白哈希会短路，不再拆包；这同样是合法结果，不能把已知白样本
        # 再当成未知安装器强制拆一次。
        assert any("白名单" in reason for reason in result.reasons), result.reasons


@pytest.mark.skipif(not SAMPLE.exists(), reason="7z SFX 样本不在仓库")
def test_installer_shell_downgrade_with_highrecall_aux_config() -> None:
    """打包版默认开 aux 树（config.highrecall.json），外壳分更高，仍应被内层清白豁免。"""
    if not (ROOT / "data" / "models" / "tree_v20_hdr.txt").exists():
        pytest.skip("缺 aux 树模型")
    engine = ScanEngine(_aux_config(), use_cnn=True)
    result = engine.scan_file(SAMPLE)
    assert result.verdict.value == "clean", result.reasons


def test_installer_inner_malicious_still_escalates(tmp_path: Path) -> None:
    """内层有恶意载荷时不能被外壳豁免吞掉（用真实恶意 PE 构造 PyInstaller 包）。"""
    from tests.test_pyinstaller_installer import build_archive

    # 选一个「生产主树自己就能判恶意」的样本：内层默认不加载 aux 树，
    # 不能用只有 aux 才能抓到的漏检样本（如 AsyncRAT）来测升级路径。
    eval_csv = ROOT / "data" / "reports" / "manifest_eval_engine_mb2026_11.csv"
    manifest_csv = ROOT / "data" / "corpus" / "manifest_mb_v23.csv"
    if not eval_csv.exists() or not manifest_csv.exists():
        pytest.skip("缺 MalwareBazaar 评估清单")
    with manifest_csv.open(encoding="utf-8") as fh:
        locator_by_sha = {
            (row.get("sha256") or "").lower(): Path(row.get("locator") or "")
            for row in csv.DictReader(fh)
        }
    sample = None
    probe = ScanEngine(load_config(), engines=["tree", "cnn"], use_hashes=False)
    with eval_csv.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            locator = locator_by_sha.get((row.get("sha256") or "").lower())
            if (row.get("verdict") == "malicious" and locator is not None
                    and locator.is_file() and locator.stat().st_size < 3_000_000):
                # 评估清单是带 aux 树的结果；这里再确认生产主树自己就能判恶意，
                # 因为安装包内层默认不加载 aux。
                probed = probe.scan_file(locator)
                if probed.verdict.value == "malicious":
                    sample = locator
                    break
    if sample is None:
        pytest.skip("缺可用的恶意 PE 样本")

    stub = next((p for p in (ROOT / "data" / "raw" / "newclock_unpacked").glob("*.dll")), None)
    if stub is None:
        pytest.skip("缺白 PE stub")
    archive = build_archive([("tools/payload.exe", sample.read_bytes(), True, b"b")])
    installer = tmp_path / "mal_laced.exe"
    installer.write_bytes(stub.read_bytes() + archive[4096:])

    engine = ScanEngine(load_config(), use_cnn=True)
    result = engine.scan_file(installer)
    assert result.verdict.value == "malicious", result.reasons
    assert any("安装包内层" in reason for reason in result.reasons), result.reasons


def test_high_tree_malicious_installer_with_inner_suspicious_not_cleaned_as_clean_shell() -> None:
    """非 fast 完整拆壳：内层只是可疑（未达恶意）时，不能把外层高置信恶意安装器洗成 clean。

    回归样本来自 leakfree test：tree=0.9995，内层 1/1 PE 最高 0.68(suspicious)，
    旧 §6.7 因 inner_best=SUSPICIOUS 误判「内层无恶意」→ verdict=clean/score=0。
    """
    sample = ROOT / "data" / "dataset" / "train" / "black" / (
        "d90fc802442928843fb81116741880dad5d6b0b29067129e8c8c66bc0ceb7dcf.exe")
    if not sample.exists():
        pytest.skip("缺回归样本")
    cfg = load_config()
    cfg.set("models.tree", "leakfree_v1_tree.txt")
    cfg.set("models.tree_meta", "leakfree_v1_tree.meta.json")
    cfg.set("models.tree_aux", "")
    cfg.set("models.tree_aux_weight", 0.0)
    cfg.set("stack.enabled", False)
    cfg.set("sandbox.enabled", False)
    cfg.set("vision.enabled", False)
    cfg.set("cache.enabled", False)
    cfg.set("openset.escalate", False)
    engine = ScanEngine(
        cfg,
        engines=["tree", "packers", "enzyme", "yara", "knn", "openset",
                 "modern", "scripts", "receptor", "fpguard"],
        use_cnn=False,
    )
    result = engine.scan_file(sample)
    assert result.verdict.value == "malicious", result.reasons
    assert result.score >= 0.75, result.reasons
    assert not any("installer_clean_shell" == str(c.get("rule")) for c in result.counter_evidence), result.counter_evidence


MAL_INSTALLER = ROOT / "data" / "dataset" / "test" / "black" / (
    "a1840b15c1cb1a7da67a23c2f83ec9a6378a91813fe9a95ec5c2304142f236d4.kcbk-"
    "a1840b15c1cb1a7da67a23c2f83ec9a6378a91813fe9a95ec5c2304142f236d4")


def test_unsigned_dual_high_shell_installer_with_clean_inner_is_not_washed_clean() -> None:
    """未可信签名且外壳 tree≥0.95 + cnn≥0.40 时，内层干净也不能被 installer_clean_shell 清零。

    回归样本来自 test/black：外层 tree≈0.979 / cnn≈0.451，内层仅 1 个干净 PE，
    旧规则因 tree<0.98 被洗成 clean/score=0 漏检。合法 7z SFX 外壳 tree≈0.04/cnn≈0.05，
    不受该条件影响。
    """
    if not MAL_INSTALLER.exists():
        pytest.skip("缺恶意安装器回归样本")
    cfg = load_config()
    cfg.set("engines.enabled", None)
    cfg.set("cache.enabled", False)
    cfg.set("knn.enabled", False)
    engine = ScanEngine(cfg, use_cnn=True, use_yara=True, use_enzyme=True, use_tree=True)
    result = engine.scan_file(MAL_INSTALLER)
    assert result.verdict.value == "malicious", result.reasons
    assert result.score >= 0.75, result.reasons
    assert not any(c.get("stage") == "installer_clean_shell" for c in (result.counter_evidence or [])), result.counter_evidence
