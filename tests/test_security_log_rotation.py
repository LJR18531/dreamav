"""安全日志轮转：先轮转再写，export 仍能看到最新事件。"""
from __future__ import annotations

from pathlib import Path

from dreamav.report.security_log import SecurityEvent, SecurityLog


def test_security_log_rotation_keeps_recent(tmp_path: Path) -> None:
    path = tmp_path / "security.log"
    log = SecurityLog(path, max_bytes=600)
    for index in range(3):
        log.append(SecurityEvent(subject=f"old-{index}", action="触犯规则", result="已记录",
                                 details={"检测名": "x" * 40}))
    log.flush()
    for index in range(3):
        log.append(SecurityEvent(subject=f"new-{index}", action="触犯规则", result="已记录",
                                 details={"检测名": "y" * 40}))
    log.flush()
    backup = path.with_suffix(path.suffix + ".1")
    assert backup.exists(), "超过上限应轮转出 .1"
    assert path.exists()
    text = log.export(limit=10)
    assert "new-0" in text
    assert "old-0" not in text  # 最新文件只保留轮转后的批次
