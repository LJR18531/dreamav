"""在独立子进程里执行 Receptor 行为模拟。

为什么需要：Receptor 基于 unicorn 指令级模拟，个别样本/连续多次调用会触发
原生层崩溃（发布包里实测 0xC0000409 STATUS_STACK_BUFFER_OVERRUN），Python
的 try/except 接不住，会把整个扫描进程（GUI 一起）打死。子进程隔离后父进程
只看 exitcode/pipe，最坏情况是这条样本没有行为证据，扫描继续。
"""
from __future__ import annotations

from pathlib import Path


def run_worker(data_path: str, hint: str | None, seconds: float, name: str, conn,
               extra_budget: dict | None = None) -> None:  # pragma: no cover
    try:
        from .receptor import analyze

        budget = {"max_seconds": float(seconds)}
        if extra_budget:
            budget.update({k: v for k, v in extra_budget.items() if k != "max_seconds"})
        res = analyze(
            Path(data_path).read_bytes(),
            hint=hint,
            budget=budget,
            name=name,
        )
        payload = res.to_dict()
        payload["_score"] = float(res.score)
        conn.send(payload)
    except BaseException as exc:  # noqa: BLE001 - 子进程里任何异常都只回报，不拖累父进程
        try:
            conn.send({"error": f"{type(exc).__name__}: {exc}"})
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
