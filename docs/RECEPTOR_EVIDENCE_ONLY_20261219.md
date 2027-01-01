# 云镜（Receptor）只作证据、不再单独抬分（2026-12-19）

## 1. 问题

旧逻辑在 `dreamav/scan/engine.py` 的「6.46 Receptor 行为模拟」段：

```python
if r_score >= float(self.config.get("receptor.raise_threshold", 0.6)) and verdict is Verdict.CLEAN:
    score = max(score, self.config.suspicious_threshold)
    verdict = Verdict.SUSPICIOUS
    reasons.append(f"行为模拟: {cats}（评分 {r_score:.2f}）→ 抬到可疑")
```

门控是 `is_strong or is_review`：

- `is_review`（已经是 SUSPICIOUS 灰区）只是补行为证据，不会抬分（verdict 不是 CLEAN）；
- `is_strong`（PEiD 壳名含 `VMProtect / Themida / Enigma / WinLicense / Obsidium /
  CodeVirtualizer`）时不论判定都跑，**只要行为评分 ≥ 0.6，就把 CLEAN 直接抬成
  SUSPICIOUS**，不看树/CNN 分数、不看签名。

Receptor 只模拟入口点一小段指令（预算 1.2s）。保护器/安装器/正常软件的初始化代码
（`GetProcAddress` + `VirtualAlloc`、`CreateProcess`、`socket`…）本身就会命中
`packing_evasion` / `execution` 类别（`_score_packing_evasion` 单项最高 0.65），
叠一项就到 0.6 —— 于是「强壳 = 抬到可疑」，用户体感就是**云镜扫什么都会抬高**。

## 2. 改动

- `dreamav/scan/engine.py`：默认**只作证据**。`r_score >= raise_threshold` 时只在
  reasons 写 `行为模拟: …（评分 0.xx，仅作证据，不单独改变判定）`，`engines["receptor"]`
  与 `behavior_info` 照常记录，`score` / `verdict` 不动。只有显式配置
  `receptor.raise_verdict=true` 才执行旧抬分（保留给消融/回归）。
- `dreamav/config.py`：`receptor` 默认块新增 `"raise_verdict": False`；`config.json` 同步。
- 新增 `tests/test_receptor_evidence_only.py`：
  - 强壳门控放行 + 行为评分 0.93 时，默认 `verdict=CLEAN`、`score=0.0`、
    `engines["receptor"]=0.93`、reasons 含「仅作证据」，不含「抬到可疑」；
  - `receptor.raise_verdict=true` 时旧行为恢复（SUSPICIOUS / 0.35）；
  - `Config()` 默认 `receptor.raise_verdict is False`。

## 3. 实测（冻结 900 条样本里随机 150 良性 + 150 恶意，`receptor.analyze` 预算 1.2s）

| 标签 | n | 错误 | 评分 ≥0.6 | 评分 ≥0.5 | 中位 | p90 | 最大 |
|---|---|---|---|---|---|---|---|
| 良性 | 150 | 0 | 2（1.3%） | 4（2.7%） | 0.00 | 0.25 | 0.70 |
| 恶意 | 150 | 0 | 11（7.3%） | 13（8.7%） | 0.10 | 0.45 | 0.90 |

即行为评分本身对良性并不「普遍高」；真正放大误报的是旧抬分分支的 `is_strong` 门控：
只要文件被识别为强壳家族且行为分过 0.6（良性 1.3% 会到 0.6），就无视树/CNN 直接抬到
可疑。关掉默认抬分后，这部分不再影响判定（行为证据仍展示、`engines["receptor"]` 仍可查）。

## 4. 回归

`tests/test_receptor_evidence_only.py` + `tests/test_brewtotal_scanonly_config.py` +
`tests/test_brewtotal_deep.py` + `tests/test_engine_selection.py`：13 passed。