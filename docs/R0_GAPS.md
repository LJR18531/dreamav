# R0 文件防护：当前状态与未验证项

> 状态快照：2026-11-22。本文依据当前源码静态整理；本轮没有运行测试、构建、浏览器、驱动安装或加载命令。

## 结论

DreamAVKernel 提供注册表写前规则和进程创建回调；DreamAVFilter 在 `FILE_EXECUTE` PreCreate 上可向用户态 broker 请求同步判定。broker 将文件交给 `ScanEngine.scan_file`，门控默认关闭，错误处理遵循 fail-open，除非用户显式选择 fail-closed。

代码和界面都不构成真实加载或拦截证据。本机是否可安装、签名是否满足加载要求、端口往返、超时/断开行为、门控延迟、死锁和稳定性均未由本轮验证。

## 当前代码路径

| 范围 | 当前实现 | 未验证边界 |
| --- | --- | --- |
| 驱动策略 | 注册表与进程控制设备；minifilter 执行请求门控 | 没有本轮驱动构建或真机加载输出 |
| 文件判定 | `dreamav/r0/file_broker.py` 处理请求、校验文件身份与哈希、调用扫描引擎 | 没有真实过滤器端口往返 |
| 判定缓存 | 以设备/文件 ID/大小/mtime_ns 作为身份键，有限容量缓存；信任命中仍异步复扫 | TTL、性能与竞态未动态验证 |
| 路径处理 | 设备路径映射到盘符、卷 GUID 或 UNC；映射失败作为错误进入策略回包 | 无盘符卷、挂载点、UNC 的真实覆盖未验证 |
| 停止过程 | 先尝试关闭过滤器门控，再请求取消同步读取；停止失败保留可重试状态 | 取消同步读取与端口关闭竞态未运行验证 |
| WebView2 | 主动防御页提供 broker 状态、显式启动/停止、默认关闭的门控开关、事件与错误状态 | 本轮没有启动浏览器或验证交互 |
| 测试安装 | `driver/install-filter-test.ps1` 使用 primitive driver 包安装 API；卸载脚本定位 Driver Store 包并移除 | 脚本及 INF 没有在本轮执行，当前不视为安装闭环已验证 |

## 安全边界

- GUI 启动 broker 时显式传入 `gate=False`；启动本身不会启用执行门控。
- 没有 broker 连接时，过滤器不执行用户态门控请求；驱动策略初始化/断连会复位为关闭，不能据此声称已保护文件。
- broker 默认 fail-open；fail-closed 仅允许显式 CLI 选项，不是 GUI 默认策略。
- 门控只覆盖过滤器识别的用户态 `FILE_EXECUTE` 创建请求，不等于覆盖所有脚本读取、内存映射或文件使用场景。
- 当前没有恢复/临时放行/信任处置 UI；本面板只显示运行状态、策略、统计、事件和错误。
- 测试签名驱动仅用于隔离测试环境；没有 Microsoft 签名/WHQL，也未完成 Driver Verifier 或蓝屏恢复验证。

## 后续验证命令

以下命令只是后续测试机上的建议步骤，本轮没有运行，不能当成通过记录：

```powershell
.\driver\build-filter.ps1 -Configuration Debug
.\driver\install-filter-test.ps1 -Configuration Debug -Sign -TrustTestCertificate
# 需要显式加载时才追加 -Load；加载前必须在可回滚测试机配置 testsigning。
fltmc filters
python -m dreamav.r0 filter-probe
python -m dreamav.r0 file-broker --duration 10
python -m dreamav.r0 file-broker --gate --duration 10
.\driver\uninstall.ps1
```

在测试环境验证时，应分别检查 `fltmc filters`、状态端口、`data/logs/r0_files.jsonl`、干净文件、恶意样本、超时、broker 断开及卸载状态。没有相应命令输出和审计记录，不得写成“已加载”或“已拦截”。
