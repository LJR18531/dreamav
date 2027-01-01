from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEBUI = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEBUI / name).read_text(encoding="utf-8")


def test_index_contains_all_054_feature_surfaces() -> None:
    html = _read("index.html")
    # 工具箱：文件指纹校验入口与面板
    assert 'data-toolbox-target="fingerprint"' in html
    assert 'data-view="fingerprint"' in html
    for elem_id in ("enh-fp", "enh-fp-path", "enh-fp-drop", "enh-fp-run", "enh-fp-clear",
                    "enh-fp-expected", "enh-fp-result", "enh-fp-hint"):
        assert f'id="{elem_id}"' in html
    assert "文件指纹校验" in html and "SHA-512" in html
    # 启动项：状态快照栏
    for elem_id in ("enh-s-snapshot", "enh-s-snapshot-meta", "enh-s-snapshot-save",
                    "enh-s-snapshot-restore", "enh-s-snapshot-delete"):
        assert f'id="{elem_id}"' in html
    assert "备份当前状态" in html and "恢复…" in html and "删除快照" in html
    # 日志中心：筛选预设行
    for elem_id in ("log-preset-row", "log-preset-chips", "log-preset-save",
                    "log-preset-form", "log-preset-name", "log-preset-cancel"):
        assert f'id="{elem_id}"' in html
    assert "收藏当前筛选" in html and "筛选预设" in html


def test_app_registers_fingerprint_panel_and_drop_bridge() -> None:
    js = _read("app.js")
    assert "fingerprint: { title: '文件指纹校验', topbar: '工具箱 / 文件指纹校验' }" in js
    assert "fingerprint: 'toolbox'" in js
    assert "hostDropPaths," in js
    assert "window.DreamAVBridge = {" in js


def test_enhancements_wires_fingerprint_snapshot_and_copy_actions() -> None:
    js = _read("enhancements.js")
    # 文件指纹工具
    assert "callApi('file_fingerprint'" in js
    assert "function bindFingerprintEvents" in js
    assert "function handleFingerprintDrop" in js
    assert "Bridge.hostDropPaths" in js
    assert "data-enh-fp-copy" in js and "data-enh-fp-copy-path" in js
    assert "校验一致" in js and "校验不一致" in js
    assert "if (name === 'fingerprint')" in js
    # 启动项快照
    assert "callApi('startup_snapshot_status')" in js
    assert "callApi('startup_snapshot_save')" in js
    assert "callApi('startup_snapshot_restore', true, false)" in js
    assert "callApi('startup_snapshot_restore', false, true)" in js
    assert "callApi('startup_snapshot_delete')" in js
    assert "function startupSnapshotPreviewText" in js
    assert "当前启动项状态与快照一致，无需恢复" in js
    # 隔离区与网络外联复制
    assert "data-enh-q-copy" in js
    assert "已复制完整 SHA-256" in js
    assert "data-enh-net-act=\"copy\"" in js
    assert "function networkConnectionText" in js
    assert "已复制连接详情" in js


def test_log_center_presets_implementation() -> None:
    js = _read("log_center.js")
    assert "PRESET_KEY = 'dreamav.log.presets.v1'" in js
    assert "MAX_PRESETS = 8" in js
    assert "function loadLogPresets" in js
    assert "function applyLogPreset" in js
    assert "function submitPresetForm" in js
    assert "function renderPresetRow" in js
    assert "function bindPresetEvents" in js
    assert "data-log-preset-apply" in js and "data-log-preset-del" in js
    assert "logPresets = loadLogPresets();" in js
    assert "log-preset-save" in js and "log-preset-name" in js
    assert "state.lines = snapshot.lines" in js


def test_ux_css_covers_new_components() -> None:
    css = _read("ux.css")
    for token in (".enh-snapshot-bar", ".enh-snapshot-actions", ".enh-hash-copy",
                  ".enh-fp-card", ".enh-fp-drop", ".enh-fp-result", ".enh-fp-hash-row",
                  ".enh-fp-match.is-ok", ".enh-fp-match.is-danger",
                  ".log-preset-row", ".log-preset-item", ".log-preset-chip",
                  ".log-preset-form", ".log-preset-confirm"):
        assert token in css, token
    assert ".enh-fp-result[hidden]" in css and ".log-preset-form[hidden]" in css
    assert ".log-preset-save[hidden]" in css