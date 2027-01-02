"""BrewTotal 全本地引擎档（除云镜/云镜 Pro 外全开）接入与判定回归。"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.config import PROJECT_ROOT
from dreamav.protocol.brewtotal import DEEP_ENGINES, BrewTotalEngine
from dreamav.scan.verdict import Verdict

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MALWARE = Path(r"D:\downloads\GhostDownloader\Archives\adocjdahfuiheoidnfjs\applogrs.dll")


class _FakeIO:
    def __init__(self) -> None:
        self.notes: list[str] = []
        self.sent: list[dict] = []

    def note(self, message: str) -> None:
        self.notes.append(message)

    def send(self, payload: dict) -> None:
        self.sent.append(payload)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("brewtotal_all_engines")
    io = _FakeIO()
    srv = BrewTotalEngine(
        config_path=PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json",
        log_path=root / "brewtotal.log",
        stdio=io,
    )
    assert srv.initialize() is True
    return srv, io


def test_all_local_engines_wired_and_loaded(server) -> None:
    srv, io = server
    expected = {
        "tree", "cnn", "yara", "hashes", "packers", "enzyme",
        "knn", "openset", "modern", "scripts", "fpguard", "cobra", "vision",
    }
    assert set(DEEP_ENGINES) == expected
    assert "receptor" not in DEEP_ENGINES and "sandbox" not in DEEP_ENGINES
    assert set(srv.engine.enabled_engines) == expected
    assert srv.engine.sandbox_client is None

    # 真实加载状态：烛龙、烛鉴（含自有 SQLite 情报库）、视觉与 CNN 都必须在位。
    assert srv.engine.tree is not None
    assert srv.engine._cnn_wanted and srv.engine._cnn_present
    assert srv.engine.yara is not None and srv.engine.yara.available
    assert srv.engine.hashes is not None
    assert srv.engine.intel is not None and srv.engine.intel.available()
    counts = srv.engine.intel.status().get("counts") or {}
    assert counts.get("fingerprint_black", 0) > 0 and counts.get("risk_software", 0) >= 216
    assert srv.engine.peid is not None and srv.engine.peid.count > 0
    assert srv.engine.enzyme is not None
    assert srv.engine.knn is not None and srv.engine.openset is not None
    assert srv.engine.cobra is not None
    assert srv.engine._vision_wanted is True and srv.engine.vision is not None
    assert BrewTotalEngine._required_engine_problems(srv.engine) == []

    registry = {e["key"]: e for e in srv.engine.engines_registry.to_list()}
    assert registry["hashes"]["status"] == "ready" and registry["hashes"]["loaded"] is True
    assert registry["hashes"]["detail"].get("intel_available") is True
    assert "DreamAV HashPack v1" in str(registry["hashes"]["detail"].get("format"))
    assert registry["cobra"]["status"] == "ready" and registry["cobra"]["loaded"] is True
    assert registry["receptor"]["loaded"] is False

    assert io.sent and io.sent[0]["engine_status"]["code"] == "SUCCESS"
    ready = [n for n in io.notes if n.startswith("[ready]")]
    assert ready, io.notes
    assert "cobra:ready" in ready[-1] and "hashes:ready" in ready[-1]
    assert "cloudmirror=off" in ready[-1] and "receptor=off" in ready[-1]
    assert "engines=" in ready[-1] and "cobra" in ready[-1] and "vision" in ready[-1]


def test_required_engine_problems_detects_missing_cobra_and_intel() -> None:
    fake = SimpleNamespace(
        enabled_engines=set(DEEP_ENGINES) - {"cobra"},
        tree=object(), _cnn_wanted=True, _cnn_present=True,
        yara=SimpleNamespace(available=True), hashes=object(),
        intel=SimpleNamespace(available=lambda: True),
        peid=SimpleNamespace(count=1), enzyme=object(), knn=object(), openset=object(),
        cobra=None, _vision_wanted=True, vision=object(),
    )
    problems = BrewTotalEngine._required_engine_problems(fake)
    assert any("未生效引擎" in p and "cobra" in p for p in problems)
    assert any("cobra 未就绪" in p for p in problems)

    fake.intel = SimpleNamespace(available=lambda: False)
    assert any("intel 未就绪" in p for p in BrewTotalEngine._required_engine_problems(fake))


def test_verdict_logic_with_all_engines(server) -> None:
    srv, _io = server
    # EICAR：YARA 命中 + 烛龙 DNA 只抬到可疑（不得误判成 Malware）。
    eic = srv._scan_blob(EICAR, "eicar.com")["result"]
    assert eic.verdict is Verdict.SUSPICIOUS
    assert eic.cobra is not None
    assert srv._verdict_of(eic) == "Suspicious"
    assert srv._threat_name(eic, "eicar.com").startswith("Zhulong:")

    # 纯文本：保持未检出，不被烛龙/情报库误抬。
    txt = srv._scan_blob(b"hello world\n", "hello.txt")["result"]
    assert txt.verdict is Verdict.CLEAN
    assert srv._verdict_of(txt) == "Undetected"

    # 已知恶意样本：Malware 映射与置信度必须稳定。
    if not MALWARE.is_file():
        pytest.skip("缺少已知恶意样本 applogrs.dll")
    mal = srv._scan_blob(MALWARE.read_bytes(), MALWARE.name)["result"]
    assert mal.verdict is Verdict.MALICIOUS
    assert float(mal.score) >= 0.75
    assert "cobra" in (mal.engines or {})
    response, code, _msg = srv._build_response(
        "t-mal", str(MALWARE), MALWARE.name, None,
        {"result": mal, "kind": "file", "sha256_calculated": mal.sha256},
        MALWARE,
    )
    assert code == "SUCCESS"
    assert response["scan_result"]["verdict"] == "Malware"
    assert response["scan_result"]["confidence"] >= 75.0
    assert response["scan_result"]["threat_name"]