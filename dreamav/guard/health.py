"""主动防御防护体检：把 guard_status + 规则体检结果整理为逐项结论与可执行建议。

纯函数模块，不触碰系统接口，便于单元测试；由 WebApi.guard_status() 附加到返回值。
界面只展示逐项体检结果与处理建议，不使用分数或等级标签。
"""

from __future__ import annotations

from typing import Any

PRESET_LABELS = {
    "balanced": "标准防护",
    "strict": "严格防护",
    "monitor": "仅监控",
}


def evaluate_guard_health(payload: dict[str, Any] | None,
                          audit: dict[str, Any] | None = None) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    checks: list[dict[str, Any]] = []
    deduct = 0

    def add(cid: str, level: str, title: str, detail: str = "", hint: str = "",
            penalty: int = 0) -> None:
        nonlocal deduct
        checks.append({"id": cid, "level": level, "title": title,
                       "detail": detail, "hint": hint})
        if level in ("warn", "fail"):
            deduct += penalty or (7 if level == "warn" else 16)

    starting = bool(data.get("starting"))
    stopping = bool(data.get("stopping") or data.get("retry_stop"))
    running = bool(data.get("running")) and not starting and not stopping
    mode = str(data.get("mode") or "monitor").lower()
    backend = str(data.get("defense_backend") or "wesp").lower()
    preset = str(data.get("defense_preset") or "balanced").lower()
    preset_label = PRESET_LABELS.get(preset, preset)
    effective = str(data.get("defense_backend_effective") or "none").lower()
    admin = data.get("admin") if isinstance(data.get("admin"), dict) else {}
    elevated = bool(admin.get("elevated"))

    # 1) 运行状态
    if starting:
        add("guard_state", "info", "正在启动主动防御", "正在加载监控、规则与后端组件，请稍候。")
    elif stopping:
        add("guard_state", "warn", "主动防御正在停止", "后台监控或处置线程仍在清理，完成前请勿重复启动。",
            "等待状态恢复为「未启动」后再重新启动。", penalty=8)
    elif running:
        add("guard_state", "ok", "主动防御运行中",
            f"当前档位「{preset_label}」，规则与监控模块已加载。")
    else:
        add("guard_state", "warn", "主动防御未启动",
            "文件、进程、注册表实时监控与勒索诱饵尚未运行。",
            "在「概览」中点击「启动主动防御」，推荐「标准防护」或「严格防护」档位。",
            penalty=18)

    # 2) 权限
    if elevated:
        add("admin", "ok", "管理员权限正常", "高完整性进程处置、HKLM 自启动清理与驱动加载可用。")
    else:
        add("admin", "warn", "当前未以管理员身份运行",
            str(admin.get("note") or "部分系统防护项、HKLM 处置和驱动加载会被系统拒绝。"),
            "右键 DreamAV 选择「以管理员身份运行」，或按提示通过 UAC 提权。", penalty=7)

    # 3) 主动防御后端
    if backend == "wesp":
        os_unsupported = bool(data.get("wesp_os_below_windows_11")) or (
            data.get("wesp_os_supported") is False)
        if os_unsupported:
            add("backend", "warn", "当前系统低于 Windows 11，WESP 不可用",
                "WESP（Windows Endpoint Security Platform）仅支持 Windows 11 25H2/26H2 "
                "预览版（26200.9818 / 26300.9818 及以上构建）。",
                "请改用自研驱动（R0）后端，或仅使用 R3 用户态规则监控。", penalty=7)
        elif running and effective == "wesp":
            add("backend", "ok", "WESP 事件监控已连接",
                "由微软 Windows 事件提供程序提供文件/注册表等事件，稳定优先。")
        elif running:
            add("backend", "fail", "WESP 后端未连接",
                "已选择 WESP 事件监控后端，但当前没有检测到运行中的 WESP 监控。",
                "到「驱动后端」查看 WESP 状态，或切换到自研驱动（R0）后端。", penalty=14)
        else:
            add("backend", "info", "已选择 WESP 事件监控后端",
                "启动主动防御后会连接 WESP 事件源；适合稳定监控与告警。")
    else:
        r0 = data.get("r0") if isinstance(data.get("r0"), dict) else {}
        if r0.get("available"):
            version = str(r0.get("driver_version_text") or "—")
            mode_text = "阻止" if str(r0.get("mode") or "").lower() == "block" else "监测"
            detail = f"驱动版本 {version}，当前模式：{mode_text}。"
            if running and effective == "r0":
                add("backend", "ok", "自研驱动（R0）后端已生效", detail)
            else:
                add("backend", "ok", "自研驱动（R0）已加载", detail + "启动主动防御后使用。")
        elif running:
            add("backend", "warn", "自研驱动不可用，已回退用户态（R3）",
                str(r0.get("error") or "未检测到 R0 控制接口或驱动未加载。"),
                "到「驱动后端」查看驱动状态并按提示安装，或切换到 WESP 后端。", penalty=10)
        else:
            add("backend", "warn", "自研驱动（R0）不可用",
                str(r0.get("error") or "未检测到 R0 控制接口或驱动未加载。"),
                "启动前可在「驱动后端」安装驱动，或切换到 WESP 后端。", penalty=7)

    # 4) 运行模式
    if running:
        if mode == "protect":
            add("mode", "ok", "防护模式已开启",
                f"规则档位「{preset_label}」：命中后按策略隔离/回滚/阻断，或按询问处理。")
        else:
            add("mode", "warn", "当前为仅监控模式",
                "命中威胁只会记录与告警，不会隔离文件、回滚注册表或终止行为。",
                "如需自动处置，请停止主动防御后切换到「标准防护」或「严格防护」档位。",
                penalty=10)

    # 5) 内存防护与勒索诱饵
    if running:
        memory = data.get("memory") if isinstance(data.get("memory"), dict) else {}
        if memory.get("enabled"):
            sensitivity = {"low": "低", "medium": "中", "high": "高"}.get(
                str(memory.get("sensitivity") or "medium").lower(), "中")
            add("memory", "ok", "内存防护已启用",
                f"敏感度：{sensitivity}；可检测无文件攻击、反射加载与可疑内存注入。")
        else:
            add("memory", "warn", "内存防护未开启",
                "无文件攻击、PowerShell 反射加载与进程注入检测能力受限。",
                "在「病毒防御」页开启内存防护；敏感度建议保持「中」或「高」。", penalty=7)
        decoys = data.get("decoys") if isinstance(data.get("decoys"), dict) else {}
        if decoys.get("enabled"):
            count = int(decoys.get("count") or 0)
            add("decoys", "ok", "勒索诱饵已布置", f"当前布置 {count} 个诱饵文件，用于诱捕批量加密行为。")
        else:
            add("decoys", "info", "勒索诱饵未开启",
                "不影响基础防护；可在「驱动后端」中开启，增强对勒索软件批量加密的识别。")

    # 6) 规则体检
    if isinstance(audit, dict) and isinstance(audit.get("score"), (int, float)):
        score = int(audit["score"])
        findings = audit.get("findings") if isinstance(audit.get("findings"), list) else []
        problems = [item for item in findings
                    if isinstance(item, dict) and item.get("level") in ("risk", "warn")]
        if problems:
            first = problems[0]
            hint = str(first.get("hint") or "")
            level = "fail" if any(str(item.get("level")) == "risk" for item in problems) else "warn"
            add("rules", level, f"规则体检：{first.get('title') or '需要关注'}",
                str(audit.get("summary") or ""), hint, penalty=12 if level == "fail" else 7)
        else:
            add("rules", "ok", "规则体检通过",
                str(audit.get("summary") or "共 0 条规则，防护配置完整。"))
    elif audit is not None:
        add("rules", "info", "规则体检暂不可用", "未能读取规则统计信息，可稍后刷新重试。")

    score = max(0, min(100, 100 - deduct))
    if score >= 90:
        grade, grade_label = "excellent", "优秀"
    elif score >= 75:
        grade, grade_label = "good", "良好"
    elif score >= 60:
        grade, grade_label = "attention", "需关注"
    else:
        grade, grade_label = "risk", "风险"
    attention = [item for item in checks if item["level"] in ("warn", "fail")]
    if attention:
        names = "、".join(item["title"] for item in attention[:3])
        summary = f"发现 {len(attention)} 项需要关注：{names}" + ("。" if len(attention) <= 3 else " 等。")
    else:
        summary = f"防护配置完整，各项体检均正常。"
    return {
        # score / grade 仅保留给既有 API 与 CLI 兼容，界面不再展示评分。
        "score": score,
        "grade": grade,
        "grade_label": grade_label,
        "summary": summary,
        "checks": checks,
        "attention": len(attention),
    }