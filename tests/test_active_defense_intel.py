"""主动防御扩展情报 + 原创态势矩阵 + 烛鉴哈希引擎注册回归测试。"""

from __future__ import annotations

import pytest

from dreamav.intel.posture import build_defense_posture
from dreamav.intel.store import INTEL_DB, IntelStore

pytestmark = pytest.mark.skipif(not INTEL_DB.is_file(), reason="尚未生成 DreamAV 情报库")


def test_extended_intel_counts_and_risk_library() -> None:
    store = IntelStore(INTEL_DB)
    status = store.status()
    counts = status["counts"]
    # RiskSoftware_60 原始 16 行不能被同名折叠成 5 条；再加上 201 条弹窗/PUP 规则
    rs = status["summary"]["risk_software"]
    assert rs["by_class"]["RSK"] == 16
    assert rs["by_class"]["POPUP"] == 201
    assert counts["risk_software"] == 217
    hit = store.lookup_risk_software("PsExec")
    assert hit is not None and hit["clsname"] == "RSK"
    assert hit["count"] >= 3
    targets = {m["target"] for m in hit["matches"]}
    assert "PSEXESVC.exe" in targets
    assert all("\\" not in m["target"] for m in hit["matches"])  # 脱敏：不导出个人路径
    popup = store.lookup_risk_software("2345PCSafe")
    assert popup is not None and popup["clsname"] == "POPUP"

    # 行为规则 / 启动画像 / HIPS / 下载后缀 / 清理目录
    assert counts["behavior_rules"] > 1000
    assert counts["autorun_profiles"] > 1200
    assert counts["hips_rules"] == 186
    assert counts["hips_user_rules"] == 45
    b = store.lookup_behavior("ADV:Ransom/Genalocker.A")
    assert b and b["category"] == "Ransom" and b["policy_count"] > 0
    assert store.search_behavior("", category="Ransom", limit=5)
    hs = store.hips_summary()
    assert hs["by_category"]["registry"] == 84
    assert hs["by_category"]["file"] == 34
    assert hs["by_category"]["risk"] == 65
    assert hs["auto_allow_rows"] == 1041
    assert store.download_suffixes("WXWork.exe") == [".p2p"]
    qq_suffixes = store.download_suffixes("QQ.exe")
    assert ".part.temp" in qq_suffixes and ".tmp" in qq_suffixes and ".txdltemp" in qq_suffixes
    assert any(c["category"] == "browser" and c["item_count"] == 120 for c in store.clean_catalog())


def test_autorun_profiles_and_startup_enrichment() -> None:
    store = IntelStore(INTEL_DB)
    nut = store.lookup_autorun("Nutstore", r"C:\Program Files\Nutstore\Nutstore.exe",
                               r"C:\Program Files\Nutstore\Nutstore.exe")
    assert nut and nut["kind"] == "startup" and nut["suggest"] == 1
    assert "坚果云" in nut["description"]
    ctf = store.lookup_autorun("ctfmon", r"C:\Windows\System32\ctfmon.exe",
                               r"C:\Windows\System32\ctfmon.exe")
    assert ctf and ctf["suggest"] == 0 and "输入法" in ctf["description"]

    from dreamav.gui_web.ops import enrich_startup_items

    items = [
        {"id": "nut", "name": "Nutstore", "command": r'"C:\Program Files\Nutstore\Nutstore.exe"',
         "path": r"C:\Program Files\Nutstore\Nutstore.exe", "exists": True, "enabled": True,
         "source": "HKCU Run"},
        {"id": "ps", "name": "PsExec", "command": r"C:\Tools\PsExec.exe -accepteula",
         "path": r"C:\Tools\PsExec.exe", "exists": True, "enabled": True, "source": "HKLM Run"},
        {"id": "ctf", "name": "ctfmon", "command": r"C:\Windows\System32\ctfmon.exe",
         "path": r"C:\Windows\System32\ctfmon.exe", "exists": True, "enabled": True,
         "source": "HKLM Run"},
    ]
    out = {x["id"]: x for x in enrich_startup_items(items)}
    assert out["nut"]["intel_autorun"]["suggest"] == 1
    assert any(tag.startswith("建议关闭自启：") for tag in out["nut"]["risk_tags"])
    assert out["ctf"]["intel_autorun"]["suggest"] == 0
    assert any(tag.startswith("已知启动项：") for tag in out["ctf"]["risk_tags"])
    assert not any(tag.startswith("建议关闭自启：") for tag in out["ctf"]["risk_tags"])
    assert any(tag == "风险软件：PsExec" for tag in out["ps"]["risk_tags"])
    assert out["ps"]["intel_risk_software"]
    assert out["ps"]["risk_score"] > out["ctf"]["risk_score"]


def test_hashes_engine_registered_and_scores() -> None:
    from dreamav.config import load_config
    from dreamav.engines import (
        DEFAULT_ENGINES,
        ENGINE_ORDER,
        normalize_engine_selection,
    )
    from dreamav.rules.hashes import HashFilter
    from dreamav.scan.engine import ScanEngine
    from dreamav.scan.verdict import Verdict

    assert "hashes" in ENGINE_ORDER
    assert DEFAULT_ENGINES["hashes"].display == "烛鉴"
    assert normalize_engine_selection(["烛鉴"]) == ["hashes"]
    cfg = load_config()
    cfg.set("cache.enabled", False)
    eng = ScanEngine(cfg, engines=["hashes"])
    info = eng.describe()
    h = next(e for e in info["engines"] if e["key"] == "hashes")
    assert h["loaded"] is True and h["status"] == "ready"
    assert "HashPack v1" in h["detail"]["format"]
    assert h["detail"]["intel_available"] is True
    assert h["detail"]["behavior_rules"] > 1000
    assert "烛鉴" in info["engine_summary"]

    data = b"active-defense-hash-engine-test-payload"
    import hashlib
    digest = hashlib.sha256(data).hexdigest()
    eng.hashes = HashFilter([digest], [])
    result = eng.scan_bytes(data, "sample.bin")
    assert result.verdict is Verdict.MALICIOUS
    assert result.engines.get("hashes") == 1.0


def test_defense_posture_matrix() -> None:
    store = IntelStore(INTEL_DB)
    intel = store.status()
    idle = build_defense_posture({"running": False, "modules": {}, "r0": {}}, intel)
    assert idle["ok"] is True and 0 <= idle["score"] <= 100
    states = {d["id"]: d["state"] for d in idle["domains"]}
    assert states["pup_intel"] == "active"
    assert states["file"] in ("standby", "available")
    assert idle["innovations"] and idle["principles"] and "不包含" in idle["boundary"]

    guard = {
        "running": True,
        "watch": {"file": True, "autostart": True},
        "modules": {"file": True, "autostart": True, "services": True, "tasks": True,
                    "registry": True, "hardening": True, "process": True, "behavior": True,
                    "self": True},
        "defense_backend_effective": "r0",
        "r0": {"available": True, "driver_block": True, "driver_hash_block": True,
               "kernel_self_protection": True},
        "wfp": {"connected": True},
    }
    live = build_defense_posture(guard, intel)
    live_states = {d["id"]: d["state"] for d in live["domains"]}
    assert live_states["file"] == "active"
    assert live_states["persistence"] == "active"
    assert live_states["registry"] == "active"
    assert live_states["driver"] == "active"
    assert live_states["network"] == "active"
    assert live_states["self"] == "active"
    assert live["score"] > idle["score"]


def test_webapi_extended_lookup_and_posture() -> None:
    from dreamav.gui_web.api import WebApi

    api = WebApi()
    st = api.intel_status()
    assert st["ok"] is True
    assert st["summary"]["risk_software"]["by_class"]["POPUP"] == 201
    assert api.intel_lookup("behavior", "ADV:Ransom/Genalocker.A")["hit"]["category"] == "Ransom"
    auto = api.intel_lookup("autorun", "Nutstore")
    assert auto["ok"] is True and auto["hit"]["suggest"] == 1
    hips = api.intel_lookup("hips", "registry")
    assert hips["ok"] is True and len(hips["results"]) == 84
    assert api.intel_lookup("download", "WXWork.exe")["suffixes"] == [".p2p"]
    qq_api_suffixes = api.intel_lookup("download", "QQ.exe")["suffixes"]
    assert ".part.temp" in qq_api_suffixes and ".tmp" in qq_api_suffixes
    risk = api.intel_lookup("risk", "PsExec")
    assert risk["ok"] is True and risk["hit"]["count"] >= 3
    posture = api.defense_posture()
    assert posture["ok"] is True and len(posture["domains"]) >= 8