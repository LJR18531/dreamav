"""DreamAV 原创「主动防御态势矩阵」。

定位：不是复制火绒/360 的规则或驱动代码，而是把安全产品常见的防护域
（文件 / 注册表 / 进程 / 启动链 / 驱动 / 网络 / 自保护）映射到 DreamAV
自己的 R0 驱动、R3 主动防御与本地情报库上，输出可解释的「已生效 / 待启动 /
可用 / 缺口」态势，供界面和 CLI 自检使用。

数据来源：
- guard payload：``WebApi.guard_status()`` 的返回值（可为空，纯静态评估）；
- intel store：``dreamav/intel/store.py`` 的本地情报库（火绒库只读转换后的
  DreamAV 自有格式），只读取计数/分类，不携带任何第三方驱动源码。
"""

from __future__ import annotations

from typing import Any

_STATE_LABEL = {
    "active": "已生效",
    "standby": "待启动",
    "available": "可用未启用",
    "gap": "缺口",
}
_STATE_WEIGHT = {"active": 1.0, "available": 0.65, "standby": 0.35, "gap": 0.0}


def _intel_counts(store_payload: dict[str, Any] | None) -> dict[str, Any]:
    data = store_payload if isinstance(store_payload, dict) else {}
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    return {"available": bool(data.get("available", data.get("ok", False))),
            "counts": counts, "summary": summary}


def build_defense_posture(
    guard_payload: dict[str, Any] | None = None,
    intel_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """组合主动防御实际状态与情报库覆盖度，返回纯数据结果。"""
    guard = guard_payload if isinstance(guard_payload, dict) else {}
    intel = _intel_counts(intel_payload)
    counts = intel["counts"]
    summary = intel["summary"]

    running = bool(guard.get("running"))
    modules = guard.get("modules") if isinstance(guard.get("modules"), dict) else {}
    watch = guard.get("watch") if isinstance(guard.get("watch"), dict) else {}
    r0 = guard.get("r0") if isinstance(guard.get("r0"), dict) else {}
    effective = str(guard.get("defense_backend_effective") or "none").lower()
    r0_ready = bool(r0.get("available"))

    risk_total = int(counts.get("risk_software", 0) or 0)
    autorun_total = int(counts.get("autorun_profiles", 0) or 0)
    behavior_total = int(counts.get("behavior_rules", 0) or 0)
    hips_sys = int(counts.get("hips_rules", 0) or 0)
    blocked_drivers = int(counts.get("drivers", 0) or 0)
    black_fp = int(counts.get("fingerprint_black", 0) or 0)
    white_fp = int(counts.get("fingerprint_white", 0) or 0)

    def guard_on(*flags: Any) -> bool:
        return running and any(bool(x) for x in flags)

    domains: list[dict[str, Any]] = []

    def add_domain(domain_id: str, title: str, state: str, dreamav_impl: str,
                   evidence: str, action: str, borrowed: str = "") -> None:
        domains.append({
            "id": domain_id,
            "title": title,
            "state": state,
            "state_label": _STATE_LABEL.get(state, state),
            "dreamav_impl": dreamav_impl,
            "evidence": evidence,
            "action": "" if state == "active" else action,
            "borrowed": borrowed,
        })

    file_active = guard_on(watch.get("file"), modules.get("file"), effective not in ("", "none"))
    add_domain(
        "file", "落盘查杀与实时修复",
        "active" if file_active else ("standby" if guard else "available"),
        "实时文件扫描（WESP / DreamAV R0 事件）+ 烛龙感染型病毒清除副本；哈希/指纹引擎先判已知黑白样本",
        f"监控文件={bool(watch.get('file') or modules.get('file'))}；黑指纹 {black_fp:,} / 白指纹 {white_fp:,}",
        "启动主动防御并启用文件监控；在引擎开关勾选「烛鉴 哈希/指纹扫描」",
        "借鉴文件过滤/实时扫描分层思路；DreamAV 用自己的 R0/R3 事件与烛龙清毒实现",
    )

    persist_active = guard_on(watch.get("autostart"), modules.get("autostart"),
                              modules.get("services"), modules.get("tasks"))
    add_domain(
        "persistence", "启动链持久化防护（原创：情报画像联动）",
        "active" if persist_active else ("standby" if guard else "available"),
        "Run/服务/计划任务监控 + 启动项增强评分接入启动画像与风险软件/PUP 标签",
        f"启动画像 {autorun_total:,} 条；风险/PUP 软件 {risk_total} 条",
        "启动主动防御并启用启动项/服务/计划任务监控；在「启动项」查看情报标签",
        "借鉴启动项“建议关闭+说明”产品形态；画像库转为 DreamAV 自有表并只做风险加权，不自动禁用",
    )

    reg_active = guard_on(modules.get("registry"), modules.get("hardening"),
                          r0.get("kernel_self_protection") and r0_ready)
    add_domain(
        "registry", "注册表加固与持久化拦截",
        "active" if reg_active else ("standby" if guard else "available"),
        "内置注册表目标（Run/Winlogon/AppInit/LSA/IFEO/服务/计划任务等）+ R0 注册表回调保护",
        f"R0 已连接={r0_ready}；受保护键 {int(r0.get('protected_keys') or 0)}；HIPS 系统基线 {hips_sys} 条",
        "启动主动防御并开启注册表监控/系统加固；驱动后端选择 R0 或 WESP",
        "借鉴按文件/注册表/进程分域的 HIPS 模型；DreamAV 用自己的规则对象与回调协议实现",
    )

    behavior_active = guard_on(modules.get("process"), modules.get("behavior"),
                               effective not in ("", "none"))
    add_domain(
        "process", "进程行为与命令行规则",
        "active" if behavior_active else ("standby" if guard else "available"),
        "行为标签/命令行规则/父子进程链 + 云镜指令级模拟；行为族目录用于解释命中",
        f"行为规则目录 {behavior_total:,} 条（家族 {len((summary.get('behavior') or {}).get('categories') or {})} 个）",
        "启动主动防御并启用进程/行为规则；在规则中心查看命中与误报反馈",
        "借鉴行为规则族（Ransom/Backdoor/Trojan 等）分类方式；DreamAV 只读目录用于解释，不加载其策略表达式",
    )

    driver_active = bool(r0_ready and (r0.get("driver_block") or r0.get("driver_hash_block")))
    add_domain(
        "driver", "驱动加载与 BYOVD 拦截",
        "active" if driver_active else ("available" if r0_ready or blocked_drivers else "gap"),
        "DreamAVKernel 注册表回调在加载前拦截易受攻击驱动；SHA-256 名单 + 路径策略",
        f"驱动黑名单 {blocked_drivers} 条；R0 driver_block={bool(r0.get('driver_block'))} / hash_block={bool(r0.get('driver_hash_block'))}",
        "以管理员运行并连接 DreamAVKernel R0 驱动；在驱动后端开启驱动拦截",
        "借鉴“注册表 ImagePath 写入前拦截”的早期阻断位置；DreamAV 用自有内核协议独立实现",
    )

    wfp_state = guard.get("wfp") if isinstance(guard.get("wfp"), dict) else {}
    wfp_active = running and bool(wfp_state.get("connected") or wfp_state.get("running"))
    add_domain(
        "network", "网络外联与 WFP 阻断",
        "active" if wfp_active else ("standby" if guard else "available"),
        "DreamAVWfp 内核 WFP 驱动 + Guard 事件轮询；恶意域名/IP 库与低误报外联评分",
        f"恶意域名 {int(counts.get('domains', 0) or 0):,}；IP {int(counts.get('ips', 0) or 0):,}",
        "在「网络控制 / 驱动后端」确认 DreamAVWfp 已加载，并启动主动防御开启 WFP 遥测",
        "借鉴内核网络过滤与用户态规则协同；DreamAV 用自己的 WFP 驱动与事件协议实现",
    )

    self_active = guard_on(modules.get("self"), r0.get("kernel_self_protection"))
    add_domain(
        "self", "自我保护（进程/关键资产）",
        "active" if self_active else ("standby" if guard else "available"),
        "R3 自保护基线 + watchdog + R0 内核自保护与句柄保护",
        f"R0 内核自保护={bool(r0.get('kernel_self_protection'))}；进程 PPL={bool(r0.get('process_ppl'))}",
        "启动主动防御并开启自保护；以管理员运行以启用内核自保护",
        "借鉴“驱动保护自身与关键注册表键”的防篡改理念；DreamAV 用自有基线与句柄策略实现",
    )

    add_domain(
        "hips_templates", "HIPS 模板与用户规则参考",
        "available" if intel["available"] else "gap",
        "DreamAV 自有用户规则对象（保护文件/目录、注册表键、进程规则）；情报库提供只读策略目录",
        f"HIPS 用户规则摘要 {int(counts.get('hips_user_rules', 0) or 0)} 条；系统基线 {hips_sys} 条；自动放行样本 {int(counts.get('hips_user_auto', 0) or 0)} 行",
        "在「规则中心」创建自己的保护规则；不把第三方自动放行规则直接导入，避免削弱防护",
        "借鉴“用户自定义 HIPS 规则”的交互形态；仅提取脱敏标签/计数，不复制规则路径与条件",
    )

    add_domain(
        "pup_intel", "风险软件与弹窗/PUP 识别（原创：多条目保留）",
        "active" if intel["available"] and risk_total else "gap",
        "风险软件按 entry_key 保留全部记录（同名多程序不折叠），启动项/查询接口联动 RSK 与 POPUP",
        f"风险/PUP 共 {risk_total} 条（RSK {int((summary.get('risk_software') or {}).get('by_class', {}).get('RSK', 0))} / POPUP {int((summary.get('risk_software') or {}).get('by_class', {}).get('POPUP', 0))}）",
        "运行火绒只读转换脚本刷新情报库",
        "借鉴风险软件/弹窗广告软件分类；DreamAV 用自己的 entry_key 结构与匹配接口",
    )

    weights = [_STATE_WEIGHT.get(d["state"], 0.0) for d in domains]
    score = round(100.0 * sum(weights) / max(1, len(weights)))
    grade = ("A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D")
    return {
        "ok": True,
        "score": score,
        "grade": grade,
        "summary": {s: sum(1 for d in domains if d["state"] == s) for s in _STATE_LABEL},
        "running": running,
        "domains": domains,
        "counts": {
            "autorun_profiles": autorun_total,
            "behavior_rules": behavior_total,
            "hips_rules": hips_sys,
            "risk_software": risk_total,
            "blocked_drivers": blocked_drivers,
            "fingerprint_white": white_fp,
            "fingerprint_black": black_fp,
        },
        "innovations": [
            "启动项情报画像联动：已知画像说明、建议关闭加权、风险软件/PUP 命中标签",
            "行为规则目录按家族/子家族归一检索，供溯源与规则中心解释",
            "风险软件多条目保留：同名（如 PsExec）对应多条程序记录不再折叠成一条",
            "主动防御态势矩阵：把 R0/R3 实际运行状态与情报覆盖对齐，给出可执行缺口",
        ],
        "principles": [
            "借鉴内核回调/文件过滤/注册表拦截的防护位置，但只使用 DreamAV 自有驱动与协议",
            "借鉴用户态服务与内核驱动协同形态，DreamAV 使用 Guard R3 + DreamAVKernel R0 自有通讯",
            "借鉴 HIPS 分域与行为族分类，DreamAV 使用自有 RuleSet/REG_TARGETS 与只读情报目录",
            "所有第三方数据均只读转换为 DreamAV 自有 schema/TSV，不复制驱动二进制或专有规则表达式",
        ],
        "boundary": "本矩阵中的“借鉴”仅指公开资料与只读二进制/数据格式分析的架构思路，不包含也不执行任何第三方代码。",
    }