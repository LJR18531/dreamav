using DreamAV.Engine;
using DreamAV.Inference;
using DreamAV.Interface;
using DreamAV.LogSystem;

namespace DreamAV.Core;

/// <summary>
/// App 共享实例：整个进程唯一的引擎组合根。
///
/// 为什么需要它：特征提取器要复用、模型只加载一次、日志要统一出口。各处
/// 自行 new 会重复加载几百 KB 的模型并让缓存失效。这也是 NativeAOT 导出层
/// 能"一次初始化、多次调用"的前提。
/// </summary>
public sealed class DreamAvApp : IDisposable
{
    private static DreamAvApp? _instance;
    private static readonly object Gate = new();

    public static DreamAvApp Instance =>
        _instance ?? throw new InvalidOperationException("DreamAvApp 尚未初始化，请先调用 Initialize()");

    public ModelPack Models { get; }
    public ScanOptions Options { get; }
    public Logger Log { get; }
    public ScanEngine Engine { get; }
    public TabularTreeModel? Tree { get; }
    public string ProjectRoot { get; }

    private DreamAvApp(string projectRoot, ModelPack models, ScanOptions options, Logger log, TabularTreeModel? tree, ScanEngine engine)
    {
        ProjectRoot = projectRoot;
        Models = models;
        Options = options;
        Log = log;
        Tree = tree;
        Engine = engine;
    }

    /// <summary>按项目根目录初始化（幂等，重复调用返回同一实例）。</summary>
    public static DreamAvApp Initialize(string projectRoot, string? configPath = null, LogLevel logLevel = LogLevel.Warn)
    {
        lock (Gate)
        {
            if (_instance is not null) return _instance;

            var log = new Logger("core", logLevel, Path.Combine(projectRoot, "data", "reports", "dreamav.log"));
            var models = ModelPack.FromConfig(projectRoot);

            TabularTreeModel? tree = null;
            if (File.Exists(models.TreeModelPath))
            {
                tree = TabularTreeModel.Load(models.TreeModelPath);
                log.Info($"树模型已加载: {tree.Describe()}");
            }
            else
            {
                log.Warn($"树模型缺失: {models.TreeModelPath}（将退化为仅 CNN/规则判定）");
            }

            var options = ConfigLoader.LoadOptions(configPath ?? Path.Combine(projectRoot, "config.json"));
            options.Blacklist = ConfigLoader.LoadHashList(models.BlacklistPath);
            options.Whitelist = ConfigLoader.LoadHashList(models.WhitelistPath);

            // C# 侧暂未接入 CNN（需要 ONNX Runtime）；先用树模型 + 规则。
            var engine = new ScanEngine(options, tree, cnn: null, log);
            _instance = new DreamAvApp(projectRoot, models, options, log, tree, engine);
            return _instance;
        }
    }

    public static bool IsInitialized => _instance is not null;

    public void Dispose()
    {
        _instance = null;
    }

    public string Describe() =>
        $"DreamAV [{ProjectRoot}] 阈值 恶意{Options.MaliciousThreshold:F2}/可疑{Options.SuspiciousThreshold:F2} | {Engine.Describe()}";
}
