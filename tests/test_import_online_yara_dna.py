"""在线 YARA DNA 导入工具的字面量解析回归测试。"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path


def _load_tool():
    path = Path(__file__).resolve().parents[1] / "tools" / "import_online_yara_dna.py"
    spec = importlib.util.spec_from_file_location("dreamav_import_online_yara_dna_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_extract_hex_runs_accepts_concatenated_bytes() -> None:
    tool = _load_tool()
    raw = b"ABCDEFGHIJKL"
    assert tool._extract_hex_runs(raw.hex()) == [raw]
    assert tool._extract_hex_runs(f"{raw[:6].hex()} {raw[6:].hex()}") == [raw]
    # 通配符/跳转会把 hex 块切分为固定字节段，短于 DNA 窗口的段应丢弃。
    assert tool._extract_hex_runs("??04142434445464748494a4b4c") == []
    assert tool._extract_hex_runs(f"41424344 ?? {raw.hex()}") == [raw]
    assert tool._extract_hex_runs("41424344 ?? 45464748494a4b4c") == []


def test_extract_literal_patterns_keeps_concatenated_hex() -> None:
    tool = _load_tool()
    raw = b"ABCDEFGHIJKL"
    text = (
        "rule ConcatenatedHex {\n"
        "  strings:\n"
        f"    $a = {{ {raw.hex()} }}\n"
        "  condition:\n"
        "    $a\n"
        "}\n"
    )
    assert tool._extract_literal_patterns(text) == [raw]


def _make_rule(tool, rule_name: str, prefix: str, count: int = 5) -> str:
    literals: list[str] = []
    i = 0
    while len(literals) < count:
        candidate = f"{prefix}UniqueLiteral{i:04d}XYZ0123456789"
        if tool._hash_windows(candidate.encode("ascii")):
            literals.append(candidate)
        i += 1
    strings = "\n".join(f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals))
    return (
        f"rule {rule_name} {{\n  strings:\n{strings}\n  condition:\n"
        "    any of them\n}\n"
    )


def _write_unique_rule(tool, path: Path, prefix: str, count: int = 5) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        _make_rule(tool, f"test_{path.stem}", prefix, count), encoding="utf-8"
    )


def test_collect_new_yara_sources_maps_named_families(tmp_path: Path) -> None:
    tool = _load_tool()

    # Deadbits：同家族多文件合并，未映射的未具名规则跳过。
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/APT32_KerrDown.yara", "deadbits_a")
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/APT32_Ratsnif.yara", "deadbits_b")
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/UnnamedGeneric.yara", "deadbits_skip")
    # Tjnel：按文件名映射。
    _write_unique_rule(tool, tmp_path / "tjnel_repo/repo/trojans/konni.yara", "tjnel")
    # w33ts：只取 kworkerd.yar，跳过 goxlr 与测试夹具。
    _write_unique_rule(tool, tmp_path / "w33ts_rules/repo/rules/kworkerd.yar", "w33ts_kw")
    _write_unique_rule(tool, tmp_path / "w33ts_rules/repo/rules/goxlr.yar", "w33ts_skip")
    # PxlSecurity：Kylin 钓鱼套件。
    _write_unique_rule(
        tool,
        tmp_path / "pxlsecurity_ti/repo/kylin-phishing-kit/rules/kylin_phishing_kit.yar",
        "pxl_kylin",
    )
    # Cristianzsh：work/ 下具名家族。
    _write_unique_rule(
        tool,
        tmp_path / "cristianzsh_research/repo/work/rekoobe2026/rekoobe_variant.yar",
        "cristianzsh_rekoobe",
    )
    # Artful：三条 Lumma 链规则聚合为同一家族。
    _write_unique_rule(
        tool,
        tmp_path / "artful_lumma/repo/detections/yara/lumma_go.yar",
        "artful_lumma",
    )
    # BlueTeamCool：只收映射表中的活动目录。
    _write_unique_rule(
        tool,
        tmp_path / "blueteamcool_detections/repo/campaigns/prism-vertex-clickfix/rule.yar",
        "blueteam_prism",
    )
    _write_unique_rule(
        tool,
        tmp_path / "blueteamcool_detections/repo/campaigns/unmapped-campaign/rule.yar",
        "blueteam_skip",
    )
    # 必须保留 .git 标记，否则 _repo_base 会把 repo/ 下的唯一子目录当成仓库内容。
    for repo in (
        "deadbits_rules/repo",
        "tjnel_repo/repo",
        "w33ts_rules/repo",
        "pxlsecurity_ti/repo",
        "cristianzsh_research/repo",
        "artful_lumma/repo",
        "blueteamcool_detections/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    deadbits = groups["Deadbits.APT32"]
    assert deadbits["origin"] == "Deadbits"
    assert deadbits["files"] == {
        "rules/APT32_KerrDown.yara",
        "rules/APT32_Ratsnif.yara",
    }
    assert "Deadbits.UnnamedGeneric" not in groups
    assert groups["Tjnel.Konni"]["origin"] == "Tjnel"
    assert groups["w33ts.Kworkerd"]["origin"] == "w33ts"
    assert "w33ts.GoXLR" not in groups
    assert groups["PxlSecurity.KylinPhishingKit"]["origin"] == "PxlSecurity"
    assert groups["Cristianzsh.Rekoobe"]["origin"] == "Cristianzsh"
    assert groups["Artful.LummaStealer"]["origin"] == "Artful"
    assert groups["BlueTeamCool.PrismVertex"]["origin"] == "BlueTeamCool"
    assert "BlueTeamCool.UnmappedCampaign" not in groups

    for origin in ("Deadbits", "Tjnel", "w33ts", "PxlSecurity", "Cristianzsh", "Artful", "BlueTeamCool"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round20_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def write_rules(rel_path: str, rules: list[tuple[str, str]]) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(_make_rule(tool, name, prefix) for name, prefix in rules),
            encoding="utf-8",
        )

    _write_unique_rule(
        tool,
        tmp_path / "christian_rules/repo/rules/macos/macfinger-clickfix/macfinger_clickfix.yar",
        "christian",
    )
    _write_unique_rule(
        tool,
        tmp_path / "kirkderp_yara/repo/deadlock_ransomware/DeadLock_Ransomware.yar",
        "kirkderp",
    )
    _write_unique_rule(
        tool,
        tmp_path / "kirkderp_yara/repo/crystalx_go_rat/rule.yar",
        "kirkderp_skip",
    )
    _write_unique_rule(
        tool,
        tmp_path / "zomb_rules/repo/malware/malware-blackcat.yara",
        "zomb_blackcat",
    )
    _write_unique_rule(
        tool,
        tmp_path / "zomb_rules/repo/malware-generic.yara",
        "zomb_skip",
    )
    write_rules(
        "zomb_rules/repo/tools/tools-preload.yara",
        [("PRELOAD_0001_bdvl", "zomb_bdvl"), ("libprocesshider", "zomb_skip2")],
    )
    _write_unique_rule(
        tool,
        tmp_path / "esentire_rules/repo/Yara-rules/Amatera/MAL_Win_Amatera.yar",
        "esentire_a",
    )
    _write_unique_rule(
        tool,
        tmp_path / "esentire_rules/repo/Yara-rules/Amatera/Amatera.yar",
        "esentire_b",
    )
    _write_unique_rule(
        tool,
        tmp_path / "esentire_rules/repo/Yara-rules/OtherFamily/rule.yar",
        "esentire_skip",
    )
    write_rules(
        "nemesis_rules/repo/yara/nemesiis_autohunt.yar",
        [
            ("Autohunt_Loader_dfsvc", "nemesis_loader"),
            ("Autohunt_Worm_Unpacked", "nemesis_worm"),
            ("RNSMWARE_Locked_Ransomware", "nemesis_ransom"),
            ("Unmapped_Rule", "nemesis_skip"),
        ],
    )
    _write_unique_rule(
        tool,
        tmp_path / "meese_rules/repo/spamfather_2fa_office365_phishing.yar",
        "meese",
    )
    write_rules(
        "strutton_yara/repo/rules/cs_prepend_loader.yar",
        [("CobaltStrike_PrependLoader_x64", "strutton_cs"), ("Generic_Loader", "strutton_skip")],
    )
    write_rules(
        "clickfixnode_rules/repo/clickfix_node_rat.yar",
        [
            ("ClickFix_NodeRAT_Agent_JS", "clickfix_agent"),
            ("ClickFix_NodeRAT_HVNC_PE", "clickfix_hvnc"),
            ("ClickFix_VBNet_Dat_Loader", "clickfix_skip"),
        ],
    )
    write_rules(
        "cyfar_detections/repo/yara/rules.yar",
        [
            ("CYFAR_MALWARE_Boatnet_Unpacked_EtherHiding", "cyfar_boatnet"),
            ("CYFAR_MALWARE_TDGate_High_Confidence", "cyfar_tdgate_a"),
            ("CYFAR_HUNTING_TDGate_Build_Environment", "cyfar_tdgate_b"),
            ("CYFAR_MALWARE_OtherRule", "cyfar_skip"),
        ],
    )
    _write_unique_rule(
        tool,
        tmp_path
        / "rustynoob_yara/repo/Rules/Actor_APT_CN_APT41_MAL_LNX_ELF_Backdoor_Speculoos_strings_MAR25.yara",
        "rustynoob_speculoos",
    )
    _write_unique_rule(
        tool,
        tmp_path
        / "rustynoob_yara/repo/Rules/MAL_WIN_EXE_Ransomware_Medusa_RansomNoteStrings_Mar25.yara",
        "rustynoob_medusa",
    )
    _write_unique_rule(
        tool,
        tmp_path / "rustynoob_yara/repo/Rules/Actor_Other_MAL_Skip.yara",
        "rustynoob_skip",
    )
    for repo in (
        "christian_rules/repo",
        "kirkderp_yara/repo",
        "zomb_rules/repo",
        "esentire_rules/repo",
        "nemesis_rules/repo",
        "meese_rules/repo",
        "strutton_yara/repo",
        "clickfixnode_rules/repo",
        "cyfar_detections/repo",
        "rustynoob_yara/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)
    expected_files = {
        "Christian.Macfinger": {"rules/macos/macfinger-clickfix/macfinger_clickfix.yar"},
        "Kirkderp.DeadLock": {"deadlock_ransomware/DeadLock_Ransomware.yar"},
        "Zomb.BlackCat": {"malware/malware-blackcat.yara"},
        "Zomb.bdvl": {"tools/tools-preload.yara"},
        "ESentire.Amatera": {
            "Yara-rules/Amatera/MAL_Win_Amatera.yar",
            "Yara-rules/Amatera/Amatera.yar",
        },
        "Nemesis.Autohunt": {"yara/nemesiis_autohunt.yar"},
        "Nemesis.RNSMWARE": {"yara/nemesiis_autohunt.yar"},
        "Meese.Spamfather": {"spamfather_2fa_office365_phishing.yar"},
        "Strutton.CobaltStrike": {"rules/cs_prepend_loader.yar"},
        "ClickFixNode.NodeRAT": {"clickfix_node_rat.yar"},
        "Cyfar.Boatnet": {"yara/rules.yar"},
        "Cyfar.TDGate": {"yara/rules.yar"},
        "RustyNoob.Speculoos": {
            "Rules/Actor_APT_CN_APT41_MAL_LNX_ELF_Backdoor_Speculoos_strings_MAR25.yara"
        },
        "RustyNoob.Medusa": {
            "Rules/MAL_WIN_EXE_Ransomware_Medusa_RansomNoteStrings_Mar25.yara"
        },
    }
    for family, files in expected_files.items():
        assert family in groups, family
        assert groups[family]["files"] == files, family
    for skipped in (
        "Kirkderp.CrystalX",
        "Zomb.Generic",
        "ESentire.OtherFamily",
        "Cyfar.OtherRule",
        "RustyNoob.Skip",
    ):
        assert skipped not in groups
    assert "Strutton.Generic_Loader" not in groups
    assert "ClickFixNode.ClickFix_VBNet_Dat_Loader" not in groups
    assert "RustyNoob.Speculoos" in groups and groups["RustyNoob.Speculoos"]["tokens"]

    for origin in (
        "Christian",
        "Kirkderp",
        "Zomb",
        "ESentire",
        "Nemesis",
        "Meese",
        "Strutton",
        "ClickFixNode",
        "Cyfar",
        "RustyNoob",
    ):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round21_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def write_rules(rel_path: str, rules: list[tuple[str, str]]) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(_make_rule(tool, name, prefix) for name, prefix in rules),
            encoding="utf-8",
        )

    write_rules(
        "drainer_kits/repo/yara/angel_drainer.yar",
        [("DRAINER_AngelDrainer_Client_Config", "drainer_angel"), ("DRAINER_Generic_Skip", "drainer_skip")],
    )
    write_rules(
        "drainer_kits/repo/yara/ms_drainer.yar",
        [("DRAINER_MSDrainer_Server_Source", "drainer_ms_a"), ("DRAINER_MSDrainer_Client_ModalLoader", "drainer_ms_b")],
    )
    write_rules(
        "bunrunner_yara/repo/yara/bun_runner_stealer.yar",
        [
            ("Bun_Standalone_JS_Stealer_Runner", "bun_a"),
            ("Bun_Stealer_Telegram_DeadDrop", "bun_b"),
            ("Runner_Stealer_C2_2026_12", "bun_c"),
        ],
    )
    write_rules(
        "crispworker_yara/repo/detection/yara/crisp_worker_rig.yar",
        [
            ("MAL_WP_Backdoor_CrispWorkerRig_Markers_Sep26", "crisp_a"),
            ("MAL_WP_Backdoor_CrispWorkerRig_Decoder_Sep26", "crisp_b"),
            ("Unrelated_Rule", "crisp_skip"),
        ],
    )
    write_rules(
        "clickfixwp_yara/repo/regole.yar",
        [
            ("clickfix_wp_clicksync_plugin", "cfwp_a"),
            ("clickfix_stage2_dropper", "cfwp_b"),
            ("clickfix_stage2_wmiscpu", "cfwp_c"),
            ("clickfix_etherhiding_loader", "cfwp_skip"),
        ],
    )
    write_rules(
        "silentnet_yara/repo/yara/silentnet.yar",
        [
            ("SilentNet_Zig_Loader", "sn_a"),
            ("SilentNet_Stage2_Plain_Strings", "sn_b"),
            ("SilentNet_Known_Hashes", "sn_skip1"),
            ("EtherHiding_Plain_C2_Resolver", "sn_skip2"),
        ],
    )
    write_rules(
        "facfatura_yara/repo/yara/screenconnect_n3c7sj.yar",
        [
            ("MAL_ScreenConnect_FAC_FATURA_Instance_Dec26", "fac_mal"),
            ("SUSP_ScreenConnect_Client_Dec26", "fac_skip1"),
            ("SUSP_ScreenConnect_Cloud_Relay_Config_Dec26", "fac_skip2"),
        ],
    )
    write_rules(
        "it5101_yara/repo/yara/android_apks.yar",
        [
            ("nebulasdk_akrdinfo_family", "it_nebula"),
            ("netservice_dex", "it_net_a"),
            ("netservice_apk_container", "it_net_b"),
            ("domain_backup_updater_dex", "it_domain"),
            ("is_dex", "it_skip1"),
        ],
    )
    write_rules(
        "it5101_yara/repo/yara/wsydev_native.yar",
        [
            ("wsydev_go_unpacked_family", "it_wsy_a"),
            ("wsydev_devdata_unpacked", "it_wsy_b"),
            ("wsydev_native_upx_packed_samples", "it_skip2"),
            ("qw_superuser_su_daemon", "it_skip3"),
        ],
    )
    write_rules(
        "puttypatrol_yara/repo/IOCs/detect_malware.yar",
        [("Malware_PuTTY_Dropper_PowerFun", "putty")],
    )
    write_rules(
        "threatflux_yara/repo/src/malware/executables/dde_token_stealer.yar",
        [("DDE_Token_Stealer", "tf_dde"), ("Other_Rule", "tf_skip")],
    )
    write_rules(
        "threatflux_yara/repo/src/malware/executables/inno_setup_impersonator.yar",
        [("MAL_InnoSetup_Impersonator_Family", "tf_inno_skip")],
    )
    bit = tmp_path / "bitautopsy_yara/repo/Python_NET_RAT_Multistage_Artifacts/Python_NET_RAT_Multistage_Artifacts.yar"
    bit.parent.mkdir(parents=True, exist_ok=True)
    def make_literals(prefix: str) -> list[str]:
        out: list[str] = []
        seen_tokens: set[str] = set()
        i = 0
        base = 0 if prefix.startswith("BitAutoSpecific") else 500000
        while len(out) < 5:
            cand = f"{prefix}{base + i:06d}Q{i * 7919:06d}"
            hs = tool._hash_windows(cand.encode("ascii"))
            if hs and min(hs) not in seen_tokens:
                seen_tokens.add(min(hs))
                out.append(cand)
            i += 1
        return out

    spec = make_literals("BitAutoSpecificLiteral")
    generic = make_literals("BitAutoGenericSkipLiteral")
    body = "\n".join(
        [f'    $sfx_{i} = "{lit}"' for i, lit in enumerate(spec)]
        + [f'    $generic_{i} = "{lit}"' for i, lit in enumerate(generic)]
    )
    bit.write_text(
        f"rule Python_NET_RAT_Multistage_Artifacts {{\n  strings:\n{body}\n  condition:\n    any of them\n}}\n",
        encoding="utf-8",
    )
    _write_unique_rule(
        tool,
        tmp_path / "c3rb_signatures/repo/signatures/malware/risepro/risepro.yara-4.0.2.yara",
        "c3rb_risepro",
    )
    for repo in (
        "drainer_kits/repo",
        "bunrunner_yara/repo",
        "crispworker_yara/repo",
        "clickfixwp_yara/repo",
        "silentnet_yara/repo",
        "facfatura_yara/repo",
        "it5101_yara/repo",
        "puttypatrol_yara/repo",
        "threatflux_yara/repo",
        "bitautopsy_yara/repo",
        "c3rb_signatures/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    assert groups["DrainerKits.AngelDrainer"]["origin"] == "DrainerKits"
    assert "DRAINER_Generic_Skip" not in groups
    assert len(groups["DrainerKits.MSDrainer"]["tokens"]) >= 5
    assert groups["BunRunner.RunnerStealer"]["files"] == {"yara/bun_runner_stealer.yar"}
    assert len(groups["BunRunner.RunnerStealer"]["tokens"]) >= 5
    assert len(groups["CrispWorkerRig.WPBackdoor"]["tokens"]) >= 5
    assert "Unrelated_Rule" not in groups
    assert len(groups["ClickFixWP.ClickSync"]["tokens"]) >= 4
    assert len(groups["ClickFixWP.WMIscpu"]["tokens"]) >= 5
    assert "ClickFixWP.ClickFixEtherHiding" not in groups
    assert len(groups["SilentNet.Trojan"]["tokens"]) >= 5
    assert len(groups["FACFatura.ScreenConnect"]["tokens"]) >= 4
    for name in ("IT5101.NebulaSDK", "IT5101.NetService", "IT5101.DomainBackup", "IT5101.WsyDev"):
        assert name in groups, name
    assert "IT5101.WsyDev" in groups and len(groups["IT5101.NetService"]["tokens"]) >= 5
    assert len(groups["PuttyPatrol.PowerFun"]["tokens"]) >= 1
    assert groups["ThreatFlux.DDE"]["origin"] == "ThreatFlux"
    assert "ThreatFlux.InnoSetup" not in groups
    ba = groups["BitAutopsy.PythonNetRAT"]
    spec_tokens = {min(tool._hash_windows(lit.encode("ascii"))) for lit in spec}
    generic_tokens = {min(tool._hash_windows(lit.encode("ascii"))) for lit in generic}
    assert len(spec_tokens) == 5
    assert len(generic_tokens) == 5
    assert set(ba["tokens"]) == spec_tokens
    assert not (set(ba["tokens"]) & generic_tokens)
    assert "C3rb.RisePro" in groups and groups["C3rb.RisePro"]["origin"] == "C3rb"

    for origin in (
        "DrainerKits",
        "BunRunner",
        "CrispWorkerRig",
        "ClickFixWP",
        "SilentNet",
        "FACFatura",
        "IT5101",
        "PuttyPatrol",
        "ThreatFlux",
        "BitAutopsy",
        "C3rb",
    ):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round22_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def write_rules(rel_path: str, rules: list[tuple[str, str]]) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(_make_rule(tool, name, prefix) for name, prefix in rules),
            encoding="utf-8",
        )

    write_rules(
        "detectionlab_yara/repo/yara/bloatdrop.yar",
        [("BLOATDROP_Runtime_Config", "dl_bloatdrop")],
    )
    write_rules(
        "detectionlab_yara/repo/yara/other.yar",
        [("Unmapped_Other", "dl_skip")],
    )
    write_rules(
        "raimurokko_yara/repo/detection/yara/clickfix_campaign_2026_08_04.yar",
        [
            ("ClickFix_Campaign_Cloudflare_2026_08", "rm_clickfix"),
            ("Unrelated_Stage3", "rm_skip"),
        ],
    )
    write_rules(
        "raimurokko_yara/repo/detection/yara/yarahub/clickfix_campaign_2026_08_04.yar",
        [("ClickFix_Campaign_Cloudflare_2026_08", "rm_duplicate")],
    )
    write_rules(
        "packclient_yara/repo/detections/yara/packclient_core.yar",
        [
            ("PackClient_Core_Marker_Constellation_2026", "pc_core"),
            ("Unrelated_Core_Rule", "pc_skip"),
        ],
    )
    write_rules(
        "packclient_yara/repo/detections/yara/packclient_launcher.yar",
        [("PackClient_Launcher_Marker_Constellation_2026", "pc_launcher")],
    )
    write_rules(
        "android_yara/repo/rules/twinguard/twinguard.yar",
        [("TwinGuard_RAT_dex", "ay_twin")],
    )
    write_rules(
        "android_yara/repo/rules/coper-octo/coper-octo.yar",
        [("Octo_Coper_dex", "ay_octo_a"), ("Octo_Coper_payload", "ay_octo_b")],
    )
    write_rules(
        "android_yara/repo/rules/unknown-dir/unknown.yar",
        [("Unknown_Family", "ay_skip1")],
    )
    write_rules(
        "android_yara/repo/packs/android-all.yar",
        [("TwinGuard_RAT_dex", "ay_skip2")],
    )
    for repo in (
        "detectionlab_yara/repo",
        "raimurokko_yara/repo",
        "packclient_yara/repo",
        "android_yara/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    assert groups["DetectionLab.BLOATDROP"]["files"] == {"yara/bloatdrop.yar"}
    assert "DetectionLab.Unmapped_Other" not in groups
    rm = groups["Raimurokko.ClickFixCloudflare2026"]
    assert rm["files"] == {"detection/yara/clickfix_campaign_2026_08_04.yar"}
    assert len(rm["tokens"]) >= 5
    assert "Unrelated_Stage3" not in groups
    pc = groups["PackClient.ModularRAT"]
    assert pc["files"] == {
        "detections/yara/packclient_core.yar",
        "detections/yara/packclient_launcher.yar",
    }
    assert len(pc["tokens"]) >= 5
    assert "PackClient.Unrelated_Core_Rule" not in groups
    assert groups["AndroidYara.TwinGuard"]["files"] == {"rules/twinguard/twinguard.yar"}
    assert groups["AndroidYara.Octo"]["files"] == {"rules/coper-octo/coper-octo.yar"}
    assert len(groups["AndroidYara.Octo"]["tokens"]) >= 5
    assert "AndroidYara.UnknownFamily" not in groups

    for origin in ("DetectionLab", "Raimurokko", "PackClient", "AndroidYara"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round23_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def unique_literals(prefix: str, count: int = 5) -> list[str]:
        out: list[str] = []
        i = 0
        while len(out) < count:
            cand = (
                hashlib.sha256(f"{prefix}:{i}:a".encode("ascii")).hexdigest()
                + hashlib.sha256(f"{prefix}:{i}:b".encode("ascii")).hexdigest()
            )
            if tool._hash_windows(cand.encode("ascii")):
                out.append(cand)
            i += 1
        return out

    def make_unique_rule(name: str, prefix: str, extra: list[str] | None = None) -> str:
        literals = unique_literals(prefix)
        lines = [f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals)]
        lines += [f'    $x{idx} = "{lit}"' for idx, lit in enumerate(extra or [])]
        return (
            f"rule {name} {{\n  strings:\n" + "\n".join(lines) +
            "\n  condition:\n    any of them\n}\n"
        )

    def write_rules(rel_path: str, rules: list[tuple[str, str]]) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(make_unique_rule(name, prefix) for name, prefix in rules),
            encoding="utf-8",
        )

    # Orion：跨平台/日期变体归一化为同一家族，Tools/ 通用工具规则跳过。
    write_rules(
        "orion_yara/repo/Ransomware/RAN_ELF_Hive_March_2022_1.yar",
        [("RAN_ELF_Hive_March_2022_1", "orion_hive_a")],
    )
    write_rules(
        "orion_yara/repo/Ransomware/RAN_ESXI_Hive_Oct_2022_2.yar",
        [("RAN_ESXI_Hive_Oct_2022_2", "orion_hive_b")],
    )
    write_rules(
        "orion_yara/repo/Ransomware/RAN_Windows_Lockbit_Green_Jan_2023_1.yar",
        [("RAN_Windows_Lockbit_Green_Jan_2023_1", "orion_lockbit")],
    )
    write_rules(
        "orion_yara/repo/APT/APT23_USBFerry_Jan_2024.yar",
        [("APT23_USBFerry_Jan_2024", "orion_usbferry")],
    )
    write_rules(
        "orion_yara/repo/Tools/MAL_Tool_Generic.yar",
        [("MAL_Tool_Generic", "orion_tool_skip")],
    )

    # Magonia：eSXI_Ransomware 与 DarkSide_BlackMatter 合并，未映射规则跳过。
    write_rules(
        "magonia_content/repo/yara/linux-ransomware.yar",
        [
            ("eSXI_Ransomware", "mag_esxi"),
            ("DarkSide_BlackMatter", "mag_dark"),
            ("BlackBasta", "mag_bb"),
            ("GonnaCry", "mag_skip"),
        ],
    )

    # NaoSec：CotX 保留专有字面量，过滤 OpenSSL/zlib 与通用命令串。
    nao_path = tmp_path / "naosec_rules/repo/Malware/cotx.yar"
    nao_path.parent.mkdir(parents=True, exist_ok=True)
    nao_path.write_text(
        make_unique_rule(
            "cotx",
            "nao_keep",
            [
                "CONNECT %s:%d HTTP/1.0",
                "deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly",
            ],
        ),
        encoding="utf-8",
    )

    # GhostCring：过滤 .NET 通用 RSA XML 包装串，保留专有片段。
    gc_path = tmp_path / "ghostcring_toolkit/repo/detection/yara/cring.yar"
    gc_path.parent.mkdir(parents=True, exist_ok=True)
    gc_path.write_text(
        make_unique_rule(
            "cring",
            "gc_keep",
            [
                "<RSAKeyValue><Modulus>",
                "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>",
            ],
        ),
        encoding="utf-8",
    )

    for repo in (
        "orion_yara/repo",
        "magonia_content/repo",
        "naosec_rules/repo",
        "ghostcring_toolkit/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    hive = groups["Orion.Hive"]
    assert hive["origin"] == "Orion"
    assert hive["files"] == {
        "Ransomware/RAN_ELF_Hive_March_2022_1.yar",
        "Ransomware/RAN_ESXI_Hive_Oct_2022_2.yar",
    }
    assert len(hive["tokens"]) >= 10
    assert "Orion.Lockbit_Green" in groups
    assert "Orion.APT23_USBFerry" in groups
    assert not any("Tool_Generic" in name for name in groups)

    mag_merged = groups["Magonia.DarkSideBlackMatterESXi"]
    assert mag_merged["files"] == {"yara/linux-ransomware.yar"}
    assert len(mag_merged["tokens"]) >= 10
    assert len(groups["Magonia.BlackBasta"]["tokens"]) >= 5
    assert "Magonia.GonnaCry" not in groups

    def tokens_of(texts: list[str]) -> set[str]:
        out: set[str] = set()
        for text in texts:
            hs = tool._hash_windows(text.encode("ascii"))
            if hs:
                out.add(min(hs))
        return out

    nao = groups["NaoSec.CotX"]
    assert len(nao["tokens"]) == 5
    assert not (nao["tokens"] & tokens_of([
        "CONNECT %s:%d HTTP/1.0",
        "deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly",
    ]))

    gc = groups["GhostCring.Cring"]
    assert len(gc["tokens"]) == 5
    assert not (gc["tokens"] & tokens_of([
        "<RSAKeyValue><Modulus>",
        "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>",
    ]))

    for origin in ("Orion", "Magonia", "NaoSec", "GhostCring"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round24_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def unique_literals(prefix: str, count: int = 5) -> list[str]:
        out: list[str] = []
        i = 0
        while len(out) < count:
            cand = (
                hashlib.sha256(f"{prefix}:{i}:a".encode("ascii")).hexdigest()
                + hashlib.sha256(f"{prefix}:{i}:b".encode("ascii")).hexdigest()
            )
            if tool._hash_windows(cand.encode("ascii")):
                out.append(cand)
            i += 1
        return out

    def make_unique_rule(
        name: str, prefix: str, extra: list[str] | None = None, count: int = 5,
    ) -> str:
        literals = unique_literals(prefix, count)
        lines = [f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals)]
        lines += [f'    $x{idx} = "{lit}"' for idx, lit in enumerate(extra or [])]
        return (
            f"rule {name} {{\n  strings:\n" + "\n".join(lines) +
            "\n  condition:\n    any of them\n}\n"
        )

    def write_rule(rel_path: str, rule_text: str) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rule_text, encoding="utf-8")

    # RedKelpie：通用服务安装命令与 DInvoke 包装名被跳过，仅保留专有片段。
    write_rule(
        "redkelpie_yara/repo/yara/red_kelpie.yar",
        make_unique_rule(
            "red_kelpie", "rk_keep",
            [
                'sc stop %SERVICE_NAME%',
                'net start "%SERVICE_NAME%"',
                'set "WORK_DIR=',
                "mb_WriteProcessMemory",
                "get_CloseHandle",
            ],
        ),
    )
    # xStart：单规则聚合。
    write_rule(
        "xstart_yara/repo/yara/xstart.yar",
        make_unique_rule("xstart", "xs_keep"),
    )
    # iam-py-test：只取两个 specific 家族，跳过 generic 与合法工具。
    write_rule(
        "iam_py_test_rules/repo/rules/specific/web/betterjspop.yar",
        make_unique_rule("betterjspop", "iam_bjp"),
    )
    write_rule(
        "iam_py_test_rules/repo/rules/specific/windows/remcos iexplorer takeover.yar",
        make_unique_rule("remcos_ie", "iam_remcos"),
    )
    write_rule(
        "iam_py_test_rules/repo/rules/specific/windows/processhacker.yar",
        make_unique_rule("processhacker", "iam_skip_ph"),
    )
    write_rule(
        "iam_py_test_rules/repo/rules/generic/generic.yar",
        make_unique_rule("generic", "iam_skip_gen"),
    )
    # imp0rtp3：acmi 剔除浏览器 UA 后保留 4 片段；SoWaT 保留 5 片段。
    write_rule(
        "imp0rtp3_rules/repo/2021-06-08 acmi botnet/yar.yar",
        make_unique_rule(
            "acmi", "imp_acmi",
            ["Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36"],
            count=4,
        ),
    )
    write_rule(
        "imp0rtp3_rules/repo/2021-11-25 SoWaT/sowat.yar",
        make_unique_rule("sowat", "imp_sowat"),
    )
    # SignatureBase 补录文件：绕过 cert 子串误跳过与 gen_ 白名单缺口；
    # 未列入白名单的通用 gen_ 规则仍跳过。
    sb_yara = tmp_path / "signaturebase/repo/yara"
    for filename, prefix in (
        ("apt_grizzlybear_uscert.yar", "sb_grizzly"),
        ("apt_uscert_ta17-1117a.yar", "sb_uscert"),
        ("hktl_bruteratel_c4.yar", "sb_brc4"),
        ("gen_gen_cactustorch.yar", "sb_cactus"),
        ("gen_powershell_toolkit.yar", "sb_skip_toolkit"),
        ("expl_fake_cve.yar", "sb_skip_expl"),
    ):
        write_rule(
            f"signaturebase/repo/yara/{filename}",
            make_unique_rule(filename.replace(".", "_").replace("-", "_"), prefix),
        )
    assert sb_yara.is_dir()

    for repo in (
        "redkelpie_yara/repo",
        "xstart_yara/repo",
        "iam_py_test_rules/repo",
        "imp0rtp3_rules/repo",
        "signaturebase/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    def tokens_of(texts: list[str]) -> set[str]:
        out: set[str] = set()
        for text in texts:
            hs = tool._hash_windows(text.encode("ascii"))
            if hs:
                out.add(min(hs))
        return out

    rk = groups["PwC.RedKelpie"]
    assert rk["origin"] == "PwCRedKelpie"
    assert rk["files"] == {"yara/red_kelpie.yar"}
    assert len(rk["tokens"]) == 5
    assert not (rk["tokens"] & tokens_of([
        "sc stop %SERVICE_NAME%",
        'net start "%SERVICE_NAME%"',
        'set "WORK_DIR=',
        "mb_WriteProcessMemory",
        "get_CloseHandle",
    ]))

    assert groups["PwC.xStart"]["origin"] == "PwCxStart"
    assert len(groups["PwC.xStart"]["tokens"]) == 5
    assert groups["IamPyTest.BetterJsPop"]["origin"] == "IamPyTest"
    assert groups["IamPyTest.RemcosIETakeover"]["origin"] == "IamPyTest"
    assert not any("ProcessHacker" in name or "Generic" in name for name in groups)

    acmi = groups["Imp0rtp3.AcmiBotnet"]
    assert acmi["origin"] == "Imp0rtp3"
    assert len(acmi["tokens"]) == 4
    assert not (acmi["tokens"] & tokens_of([
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36",
    ]))
    assert groups["Imp0rtp3.SoWaT"]["origin"] == "Imp0rtp3"
    assert len(groups["Imp0rtp3.SoWaT"]["tokens"]) == 5

    assert groups["SignatureBase.apt.grizzlybear.uscert"]["origin"] == "SignatureBase"
    assert groups["SignatureBase.apt.uscert.ta17.1117a"]["origin"] == "SignatureBase"
    assert groups["SignatureBase.hktl.bruteratel.c4"]["origin"] == "SignatureBase"
    assert groups["SignatureBase.gen.gen.cactustorch"]["origin"] == "SignatureBase"
    assert "SignatureBase.gen.powershell.toolkit" not in groups
    assert not any("expl.fake.cve" in name for name in groups)

    for origin in ("PwCRedKelpie", "PwCxStart", "IamPyTest", "Imp0rtp3"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round25_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def unique_literals(prefix: str, count: int = 5) -> list[str]:
        out: list[str] = []
        i = 0
        while len(out) < count:
            cand = (
                hashlib.sha256(f"{prefix}:{i}:a".encode("ascii")).hexdigest()
                + hashlib.sha256(f"{prefix}:{i}:b".encode("ascii")).hexdigest()
            )
            if tool._hash_windows(cand.encode("ascii")):
                out.append(cand)
            i += 1
        return out

    def make_rule(
        name: str, prefix: str, extra: list[str] | None = None, count: int = 5,
    ) -> str:
        literals = unique_literals(prefix, count)
        lines = [f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals)]
        lines += [f'    $x{idx} = "{lit}"' for idx, lit in enumerate(extra or [])]
        return (
            f"rule {name} {{\n  strings:\n" + "\n".join(lines) +
            "\n  condition:\n    any of them\n}\n"
        )

    def write_rule(rel_path: str, rule_text: str) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rule_text, encoding="utf-8")

    # ThreatDefence：允许的框架聚合、通用 prompt 片段剔除、被排除框架不纳入。
    write_rule(
        "threatdefence_frameworks/repo/frameworks/artex/yara/artex.yar",
        make_rule(
            "artex", "td_artex",
            ["Reproduction Steps:", "<title>Cyber</title>", "--dangerously-skip-permissions"],
        ),
    )
    write_rule(
        "threatdefence_frameworks/repo/frameworks/h-pentest/yara/h-pentest.yar",
        make_rule("hp", "td_hp", count=4),
    )
    write_rule(
        "threatdefence_frameworks/repo/frameworks/shannon/yara/shannon.yar",
        make_rule("shannon", "td_skip_shannon"),
    )
    # Cyberpascal：同家族多目录聚合，仅取 MAL_ 规则，跳过 PUA 规则。
    write_rule(
        "cyberpascal_rules/repo/clang-musl-ddos-bot-arm7/a.yar",
        make_rule("MAL_Arm7", "cp_arm7", count=4)
        + make_rule("PUA_Skip", "cp_skip_pua"),
    )
    write_rule(
        "cyberpascal_rules/repo/clang-musl-ddos-bot-x86/b.yar",
        make_rule("MAL_X86", "cp_x86", count=3),
    )
    # Katyusha / SilverFox：聚合 + 通用字符串剔除。
    write_rule(
        "katyusha_writeup/repo/detection/katyusha_v32.yar",
        make_rule(
            "Katyusha", "kat",
            ["Sandboxie_SingleInstanceMutex_Control", "<Interval>PT10M</Interval>"],
        ),
    )
    write_rule(
        "lingxueji_silverfox/repo/rules/yara/silverfox_chain.yar",
        make_rule(
            "SilverFox", "sf",
            ["http://%s/%d.dll", "InetCpl.cpl,ClearMyTracksByProcess 255"],
        ),
    )
    # Malgamy：仅纳入 Nokoyawa，其他文件不纳入。
    write_rule(
        "malgamy_rules/repo/Nokoyawa.yara",
        make_rule("Nokoyawa_ransomware", "mal_noko", count=4),
    )
    write_rule(
        "malgamy_rules/repo/catB.yara",
        make_rule("detect_catB", "mal_skip_catb"),
    )

    for repo in (
        "threatdefence_frameworks/repo",
        "cyberpascal_rules/repo",
        "katyusha_writeup/repo",
        "lingxueji_silverfox/repo",
        "malgamy_rules/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    def tokens_of(texts: list[str]) -> set[str]:
        out: set[str] = set()
        for text in texts:
            hs = tool._hash_windows(text.encode("ascii"))
            if hs:
                out.add(min(hs))
        return out

    assert tool._threatdefence_family_name("agentic-bug-hunter") == (
        "ThreatDefence.AgenticBugHunter"
    )
    artex = groups["ThreatDefence.Artex"]
    assert artex["origin"] == "ThreatDefence"
    assert artex["files"] == {"frameworks/artex/yara/artex.yar"}
    assert len(artex["tokens"]) == 5
    assert not (artex["tokens"] & tokens_of([
        "Reproduction Steps:",
        "<title>Cyber</title>",
        "--dangerously-skip-permissions",
    ]))
    assert len(groups["ThreatDefence.HPentest"]["tokens"]) == 4
    assert not any("Shannon" in name for name in groups)

    cp = groups["Cyberpascal.ClangMuslDDoSBot"]
    assert cp["origin"] == "Cyberpascal1101"
    assert cp["files"] == {
        "clang-musl-ddos-bot-arm7/a.yar",
        "clang-musl-ddos-bot-x86/b.yar",
    }
    assert len(cp["tokens"]) == 7
    assert not any("Skip" in name for name in groups)

    kat = groups["GitBilelx.KatyushaV32"]
    assert kat["origin"] == "GitBilelx"
    assert len(kat["tokens"]) == 5
    assert not (kat["tokens"] & tokens_of([
        "Sandboxie_SingleInstanceMutex_Control",
        "<Interval>PT10M</Interval>",
    ]))

    sf = groups["Lingxueji.SilverFox"]
    assert sf["origin"] == "Lingxueji"
    assert len(sf["tokens"]) == 5
    assert not (sf["tokens"] & tokens_of([
        "http://%s/%d.dll",
        "InetCpl.cpl,ClearMyTracksByProcess 255",
    ]))

    noko = groups["Malgamy.Nokoyawa"]
    assert noko["origin"] == "Malgamy"
    assert len(noko["tokens"]) == 4
    assert not any("catB" in name for name in groups)

    for origin in ("ThreatDefence", "Cyberpascal1101", "GitBilelx", "Lingxueji", "Malgamy"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_collect_round26_yara_sources_maps_families(tmp_path: Path) -> None:
    tool = _load_tool()

    def unique_literals(prefix: str, count: int = 5) -> list[str]:
        out: list[str] = []
        i = 0
        while len(out) < count:
            cand = (
                hashlib.sha256(f"{prefix}:{i}:a".encode("ascii")).hexdigest()
                + hashlib.sha256(f"{prefix}:{i}:b".encode("ascii")).hexdigest()
            )
            if tool._hash_windows(cand.encode("ascii")):
                out.append(cand)
            i += 1
        return out

    def make_rule(
        name: str, prefix: str, extra: list[str] | None = None, count: int = 5,
    ) -> str:
        literals = unique_literals(prefix, count)
        lines = [f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals)]
        for idx, lit in enumerate(extra or []):
            esc = lit.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'    $x{idx} = "{esc}"')
        return (
            f"rule {name} {{\n  strings:\n" + "\n".join(lines) +
            "\n  condition:\n    any of them\n}\n"
        )

    def write_rule(rel_path: str, rule_text: str) -> None:
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rule_text, encoding="utf-8")

    # NightAsylum：Mimikatz 剔除通用报错/base64 PE 头，Rubeus 全量保留；SafetyKatz 跳过。
    write_rule(
        "nightasylum_hacktools/repo/Rules/HackTools/Detect_Mimikats.yar",
        make_rule(
            "Detect_Mimikatz", "na_mimi",
            [
                "dump credentials without",
                '$PEBytes32 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwc',
                '$PEBytes64 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwc',
            ],
        ),
    )
    write_rule(
        "nightasylum_hacktools/repo/Rules/HackTools/Detect_Rubeus.yar",
        make_rule("Detect_Rubeus", "na_rubeus", count=4),
    )
    write_rule(
        "nightasylum_hacktools/repo/Rules/HackTools/Detect_SafetyKatz.yar",
        make_rule("Detect_SafetyKatz", "na_skip_safetykatz"),
    )
    # NotAlexei：Poseidon 剔除通用 systemd/cron 模板；Akuma 保留；其他样本规则跳过。
    write_rule(
        "notalexei_samples/repo/samples/poseidon-daemon/poseidon_daemon.yar",
        make_rule(
            "Poseidon", "na_poseidon",
            [
                "Description=System Network Update Service",
                "@reboot %s >/dev/null 2>&1",
            ],
        ),
    )
    write_rule(
        "notalexei_samples/repo/samples/akuma-stealer/akuma_stealer.yar",
        make_rule("Akuma", "na_akuma", count=4),
    )
    write_rule(
        "notalexei_samples/repo/samples/media-player-loader/media_player_loader.yar",
        make_rule("media_skip", "na_skip_media"),
    )
    # israeledeaghe：仅取 Akira 与 WannaCry 两个具名家族文件。
    write_rule(
        "israeledeaghe_lab/repo/yara-rules/AkiraRansomware_2025.yar",
        make_rule("Akira", "isr_akira"),
    )
    write_rule(
        "israeledeaghe_lab/repo/yara-rules/WannaCry_Original_Dropper.yar",
        make_rule("WannaCry", "isr_wcry"),
    )
    write_rule(
        "israeledeaghe_lab/repo/yara-rules/AsyncRAT_057B.yar",
        make_rule("AsyncSkip", "isr_skip_async"),
    )
    # bxzong：仅取 atom_stealer.yar。
    write_rule(
        "bxzong_detection_rules/repo/yara/atom_stealer.yar",
        make_rule("Atom", "bx_atom"),
    )
    write_rule(
        "bxzong_detection_rules/repo/yara/njrat.yar",
        make_rule("NjSkip", "bx_skip_njrat"),
    )
    # h4dh3s：XLoader 发票活动规则文件整体聚合。
    write_rule(
        "h4dh3s_xloader/repo/detections/yara/detection_rules.yar",
        make_rule("XLoader", "h4_xloader", count=4),
    )

    for repo in (
        "nightasylum_hacktools/repo",
        "notalexei_samples/repo",
        "israeledeaghe_lab/repo",
        "bxzong_detection_rules/repo",
        "h4dh3s_xloader/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    def tokens_of(texts: list[str]) -> set[str]:
        out: set[str] = set()
        for text in texts:
            hs = tool._hash_windows(text.encode("ascii"))
            if hs:
                out.add(min(hs))
        return out

    mimi = groups["NightAsylum.Mimikatz"]
    assert mimi["origin"] == "NightAsylum"
    assert len(mimi["tokens"]) == 5
    assert not (mimi["tokens"] & tokens_of([
        "dump credentials without",
        '$PEBytes32 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwc',
        '$PEBytes64 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAEAAA4fug4AtAnNIbgBTM0hVGhpcyBwc',
    ]))
    rubeus = groups["NightAsylum.Rubeus"]
    assert rubeus["origin"] == "NightAsylum"
    assert len(rubeus["tokens"]) == 4
    assert not any("SafetyKatz" in name for name in groups)

    poseidon = groups["NotAlexei.PoseidonDaemon"]
    assert poseidon["origin"] == "NotAlexei"
    assert len(poseidon["tokens"]) == 5
    assert not (poseidon["tokens"] & tokens_of([
        "Description=System Network Update Service",
        "@reboot %s >/dev/null 2>&1",
    ]))
    assert groups["NotAlexei.AkumaStealer"]["origin"] == "NotAlexei"
    assert len(groups["NotAlexei.AkumaStealer"]["tokens"]) == 4
    assert not any("media" in name.lower() for name in groups)

    assert groups["Israeledeaghe.Akira"]["origin"] == "Israeledeaghe"
    assert groups["Israeledeaghe.WannaCry"]["origin"] == "Israeledeaghe"
    assert len(groups["Israeledeaghe.Akira"]["tokens"]) == 5
    assert len(groups["Israeledeaghe.WannaCry"]["tokens"]) == 5
    assert not any("Async" in name for name in groups)

    assert groups["Bxzong.AtomStealer"]["origin"] == "Bxzong"
    assert len(groups["Bxzong.AtomStealer"]["tokens"]) == 5
    assert not any("Nj" in name for name in groups)

    assert groups["H4dh3s.XLoader"]["origin"] == "H4dh3s"
    assert len(groups["H4dh3s.XLoader"]["tokens"]) == 4

    for origin in ("NightAsylum", "NotAlexei", "Israeledeaghe", "Bxzong", "H4dh3s"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_merge_seeds_preserves_other_origins(tmp_path: Path) -> None:
    tool = _load_tool()
    _write_unique_rule(tool, tmp_path / "rules/deadbits_rules/repo/rules/APT32_KerrDown.yara", "merge_deadbits")
    (tmp_path / "rules/deadbits_rules/repo/.git").mkdir()
    white = tmp_path / "white"
    white.mkdir()
    dna = tmp_path / "dna.json"
    dna.write_text(
        json.dumps(
            {
                "version": 1,
                "families": {
                    "OldSource.Keep": {
                        "note": "old seed",
                        "fragments": ["0000000000000001"],
                        "samples": [],
                        "kind": "seed",
                        "origin": "OldSource",
                    },
                    "Local.Keep": {
                        "note": "local",
                        "fragments": ["0000000000000002"],
                        "samples": [],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[1] / "tools" / "import_online_yara_dna.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--rules-root",
            str(tmp_path / "rules"),
            "--dna",
            str(dna),
            "--white",
            str(white),
            "--background",
            "0",
            "--merge-seeds",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    fams = json.loads(dna.read_text(encoding="utf-8"))["families"]
    assert "OldSource.Keep" in fams
    assert "Local.Keep" in fams
    assert "Deadbits.APT32" in fams
    assert fams["Deadbits.APT32"]["origin"] == "Deadbits"
