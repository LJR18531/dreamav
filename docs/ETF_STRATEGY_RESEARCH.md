# ETF 轮动：信号与回测研究层

状态：源码版研究工具（DreamAV 0.25.0）。不参与扫描/防护路径，不构成投资建议。

上游策略仓库：[wsrscx/etf-dual-momentum-core](https://github.com/wsrscx/etf-dual-momentum-core)。
本地固定快照位于 [`third_party/etf_dual_momentum_core`](../third_party/etf_dual_momentum_core/README.md)，
提交 `3d86b3972ba9bcc1f7f47bb2675ed1e170436d25`，MIT。上游 README 明确写着
“本策略疑似严重过拟合”，本目录的所有改动都不改变这个前提。

## 1. 这次改了什么

上游只做一件事：给定价格面板和最新报价，算 20/26 日加权斜率双动量，
过滤涨跌停后输出 Top 1。没有回测、没有成交延迟、没有成本，也没有换手控制。

DreamAV 在**不改上游快照**的前提下增加了研究层：

| 文件 | 作用 |
|---|---|
| `dreamav/etf/signal.py` | 参数化信号（周期/分数上下界可配）；有状态的 `hysteresis` 与 `min_hold`；默认参数与上游逐字段一致 |
| `dreamav/etf/backtest.py` | 日频回测：T+1 收盘成交、佣金/滑点、涨跌停拒单、现金收益、等权基准、指标与警告 |
| `dreamav/etf/data.py` | 价格面板/报价的严格本地读取（从原 `etf-signal` CLI 抽出） |
| `dreamav/cli/etf_backtest.py` | `dreamav etf-backtest` 命令 |
| `dreamav/cli/etf_signal.py` | 新增 `--holding` / `--held-days` / `--hysteresis` / `--min-hold`，仍保持默认输出与上游一致 |

默认 `hysteresis=0`、`min_hold=0` 时，`evaluate_signal` 的 `scores`、`ranked`、
`target` 与上游 `select_target` 相同；`tests/test_etf_backtest.py` 有逐字段对照。

## 2. 信号层：换手约束

`hysteresis=F`：当前持仓仍合格，且其快速动量分数不低于第一名的 `(1-F)` 倍时，
继续持有。`F=0.1` 表示允许持仓分数比第一名低 10% 以内不换仓。

`min_hold=N`：持仓不足 N 个交易日时，只要仍合格就不换仓。持仓一旦不再合格
（分数为 NaN、越界或涨跌停），立即卖出，不受最短持有保护。

两者都只影响“是否换仓”，不改变打分公式、标的池和涨跌停规则。`etf-signal`
输出新增 `reason`（`rank` / `hysteresis` / `min_hold` / `cash`）与 `retained`。

这两个参数本身也可能过拟合。它们应该用样本外数据检验换手下降是否值得，
不能因为某段回测收益更高就固定下来。

## 3. 回测语义

| 项目 | 当前实现 | 未建模 |
|---|---|---|
| 信号时点 | 评估日收盘后，只用该日及之前的价格 | 盘中信号 |
| 成交时点 | 默认下一交易日收盘（`next_close`） | 开盘/均价成交、排队 |
| 成本 | 佣金 `cost_bps` + 滑点 `slippage_bps`，双边计 | 最低佣金、印花税（ETF 通常无）、过户费 |
| 涨跌停 | 收盘价相对前收盘触及阈值即拒买/拒卖 | 盘中打开、封单量、ST/临时停牌 |
| 仓位 | 单标的满仓，不加杠杆、不做空 | 100 份整手、现金拖累 |
| 现金 | 年化 `cash_yield` 按 252 日复利 | 货币基金申赎、T+0/T+1 到账 |
| 估值 | 收盘价；停牌沿用最后收盘价 | 停牌无法卖出的排队 |
| 基准 | 起点等权买入持有，不计成本 | 再平衡、费用、指数 |

`same_close` 用当日收盘信号在当日收盘成交，现实中不可精确实现，只用于
量化“如果偷看一天”会把结果抬高多少。输出会带警告。

回测不强制在期末平仓；期末仍持仓时，`positions` 最后一项就是该代码。

## 4. 用法

```bat
:: 默认：T+1 收盘、3bp 佣金、5bp 滑点
.venv\Scripts\python.exe -m dreamav etf-backtest data\etf_panel.csv ^
  --start 2020-01-02 --end 2025-12-31 ^
  --equity-out runtime\etf_equity.csv --trades-out runtime\etf_trades.csv

:: 研究换手：保持分数在前一名 10% 以内不换仓，最少持有 5 日
.venv\Scripts\python.exe -m dreamav etf-backtest data\etf_panel.csv ^
  --hysteresis 0.1 --min-hold 5

:: 对照前视偏差（不要用于实盘判断）
.venv\Scripts\python.exe -m dreamav etf-backtest data\etf_panel.csv --execution same_close
```

输出为单行 JSON（`--pretty` 可缩进）。核心字段：

- `strategy`：周期、分数界、hysteresis、min_hold；
- `execution`：成交模式、成本、现金收益；
- `period`：起止日期与交易日数；
- `metrics`：`total_return`、`cagr`、`annual_volatility`、`sharpe`、`sortino`、
  `max_drawdown`、`calmar`、`win_rate`、`turnover`、`exposure`、`avg_holding_days`、
  `total_cost_bps` 等；
- `benchmark`：等权买入持有的同口径指标；
- `trades`：买入/卖出/被涨跌停拒绝的记录；
- `assumptions` / `warnings`：本次结果依赖的假设和已知缺陷。

`--start` 之前的行仍参与动量窗口计算，因此不要把 `--start` 当成“删掉历史”。
面板必须使用**同一复权口径**的价格；混用不复权价格会在分红/拆分日产生假跳空，
并可能误触涨跌停规则。

## 5. 为什么没有给业绩数字

仓库里只有 `third_party/.../examples/sample_panel.csv`：41 行、12 只标的、
合成价格。用它可以验证 CLI、T+1、成本、涨跌停和 CSV 输出，但不能估计收益。
在这个样本上跑出来的 CAGR/Sharpe 没有统计意义（样本太短、波动被合成得过于平滑），
文档和提交信息都不应引用。

要得到可讨论的结果，至少需要：

1. 12 只 ETF 的真实日线（建议后复权或前复权统一口径），覆盖多轮牛熊；
2. 用滚动窗口做样本外检验（walk-forward），而不是全样本调参；
3. 参数邻域敏感性：20/26、bounds、hysteresis 小幅变化时结果是否还成立；
4. 与等权基准、单只买入持有、现金三种对照；
5. 成本翻倍、成交推迟一天的压力测试。

在这些完成前，只能说“回测器能跑”，不能说“策略有效”。

## 6. 测试覆盖

`tests/test_etf_backtest.py` 覆盖：

- 默认信号与上游快照逐字段一致；
- hysteresis / min_hold 的保留与切换；
- 持仓不合格时不受 min_hold 保护；
- T+1 成交日、`same_close` 的乐观偏差；
- 成本降低权益但不改变成交笔数；
- 涨停拒买、跌停拒卖；
- 修改未来价格不影响截止日前的权益与成交（无前视）；
- 指标在样本不足时返回 `null`；
- 无候选时现金收益按日复利；
- 等权基准；
- CLI JSON / 权益 CSV / 非法参数。

`tests/test_cli_etf_signal.py` 继续覆盖历史 `--as-of`、显式报价、缺少当日收盘、
报价日期不匹配和冻结态不暴露命令。

## 7. 已知限制

- 未用真实数据验证，未做 walk-forward，未做参数敏感性；
- 未建模整手、最低佣金、盘口深度、停牌排队、税费；
- 涨跌停用收盘价近似，不能判断盘中是否可成交；
- 标的池固定为 12 只，存在选择偏差/幸存者偏差；
- 策略本身被上游标注为疑似严重过拟合；
- `same_close` 只用于对照，不是可执行模式。

这些限制会在 `warnings` 和本文档中保留，不用“机器质检通过”替代策略有效性验证。
