using DreamAV.Interface;

namespace DreamAV.Core;

/// <summary>
/// 统一入口：上层（CLI / 服务 / 导出层）只调这里，不直接碰 Engine。
///
/// 好处是「初始化 → 调用 → 清理」的生命周期只有一处，外部系统接入时
/// 不需要了解模型加载细节。
/// </summary>
public static class Entry
{
    /// <summary>初始化（幂等）。</summary>
    public static DreamAvApp Init(string projectRoot, string? configPath = null) =>
        DreamAvApp.Initialize(projectRoot, configPath);

    public static bool IsReady => DreamAvApp.IsInitialized;

    /// <summary>扫描单个文件。</summary>
    public static ScanResult Scan(string path)
    {
        EnsureReady();
        return DreamAvApp.Instance.Engine.ScanFile(path);
    }

    /// <summary>扫描目录（并发）。</summary>
    public static IReadOnlyList<ScanResult> ScanDirectory(string root, Action<ScanResult>? onResult = null)
    {
        EnsureReady();
        return DreamAvApp.Instance.Engine.ScanDirectory(root, onResult);
    }

    /// <summary>扫描内存中的字节（导出层用，避免路径与编码问题）。</summary>
    public static ScanResult ScanBytes(byte[] data, string label = "<memory>")
    {
        EnsureReady();
        return DreamAvApp.Instance.Engine.ScanBytes(data, label);
    }

    public static string Describe()
    {
        EnsureReady();
        return DreamAvApp.Instance.Describe();
    }

    private static void EnsureReady()
    {
        if (DreamAvApp.IsInitialized) return;
        throw new InvalidOperationException("引擎未初始化：请先调用 Entry.Init(项目根目录)");
    }
}
