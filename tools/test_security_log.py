"""安全日志格式测试：逐项对照火绒的日志排版。

不测"能不能写文件"，而是测**格式契约**：
1. 头部必须是 `【N】YYYY-MM-DD HH:MM:SS,类别,功能,主体动作，结果`
2. 详情是中文全角冒号的 `键：值` 行
3. 末尾有 `进程ID：` / `操作进程：` 和 80 个 `>` 的分隔线
4. 序号连续递增；导出时重新编号
5. 安全文件不产生事件（不能刷屏）
"""

from __future__ import annotations

import re
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.report.security_log import (  # noqa: E402
    CAT_VIRUS,
    FUNC_SCAN,
    SEPARATOR,
    SecurityEvent,
    SecurityLog,
    event_from_scan,
)
from dreamav.scan.verdict import ScanResult, Verdict  # noqa: E402

PASS: list[str] = []
FAIL: list[str] = []

HEAD_RE = re.compile(
    r"^【(\d+)】(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),([^,]+),([^,]+),(.+)，(\S+)$"
)


def check(name: str, ok: bool, detail: str = "") -> None:
    (PASS if ok else FAIL).append(name)
    print(f"  {'✓' if ok else '✗'} {name}{'' if ok else '  ← ' + detail}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="dreamav_seclog_"))
    try:
        log = SecurityLog(tmp / "security.log")
        log.load()

        mal = ScanResult(
            path=r"C:\Windows\Temp\evil.exe", sha256="a" * 64, size=12345,
            verdict=Verdict.MALICIOUS, score=0.9871,
            engines={"tree": 0.99, "cnn": 0.95}, detection="Neuron!Enzyme@UPX:Trojan.Generic",
            packer={"name": "UPX"}, neighbors={"mal_ratio": 1.0, "neighbor_families": ["SdBot", "dataset8"]},
        )
        clean = ScanResult(path=r"C:\Windows\System32\notepad.exe", sha256="b" * 64, size=100,
                           verdict=Verdict.CLEAN, score=0.001)

        check("安全文件不产生事件", event_from_scan(clean) is None)
        event = event_from_scan(mal)
        check("恶意文件产生事件", event is not None)
        assert event is not None
        check("类别为病毒防护", event.category == CAT_VIRUS)
        check("功能为扫描任务", event.function in (FUNC_SCAN, "文件监控"))

        text = event.to_text(1)
        first = text.splitlines()[0]
        m = HEAD_RE.match(first)
        check("头部匹配火绒格式", m is not None, first)
        if m:
            check("序号为 1", m.group(1) == "1")
            check("类别字段", m.group(3) == CAT_VIRUS)
            check("结果是「已发现（待处置）」", m.group(6) == "已发现（待处置）")
        lines = text.splitlines()
        check("详情用全角冒号", any("：" in ln for ln in lines[2:6]))
        check("含 进程ID", any(ln.startswith("进程ID：") for ln in lines))
        check("含 操作进程", any(ln.startswith("操作进程：") for ln in lines))
        check("末尾是 80 个 >", lines[-1] == SEPARATOR and len(lines[-1]) == 80, str(len(lines[-1])))
        check("含检测名", "检测名：" in text)
        check("含引擎分数", "引擎分数：" in text)
        check("含相似样本", "相似样本：" in text)

        # 写盘 + 序号连续
        for i in range(3):
            ev = event_from_scan(mal)
            assert ev is not None
            log.append(ev)
        log.flush()
        raw = (tmp / "security.log").read_text(encoding="utf-8")
        indices = [int(x) for x in re.findall(r"^【(\d+)】", raw, flags=re.M)]
        check("写入 3 条且序号连续", indices == [1, 2, 3], str(indices))

        # 导出重新编号
        exported = log.export(limit=2)
        exp_idx = [int(x) for x in re.findall(r"^【(\d+)】", exported, flags=re.M)]
        check("导出重新编号为 1..2", exp_idx == [1, 2], str(exp_idx))
        check("导出条数正确", exported.count(SEPARATOR) == 2, str(exported.count(SEPARATOR)))

        # 重新加载后继续递增（不能从 1 重来）
        log2 = SecurityLog(tmp / "security.log").load()
        ev = event_from_scan(mal)
        assert ev is not None
        idx = log2.append(ev)
        check("重启后序号继续递增", idx == 4, str(idx))

        print()
        print(f"[结果] 通过 {len(PASS)} / {len(PASS) + len(FAIL)}")
        for f in FAIL:
            print(f"  失败: {f}")
        return 0 if not FAIL else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
