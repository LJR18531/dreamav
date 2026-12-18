namespace DreamAV.Interface;

/// <summary>判定等级。注意 Error 不是 Clean —— 没扫成不能谎报成安全。</summary>
public enum Verdict
{
    Clean = 0,
    Suspicious = 1,
    Malicious = 2,
    Error = 3,
}

public static class VerdictExtensions
{
    public static string ToCode(this Verdict v) => v switch
    {
        Verdict.Clean => "clean",
        Verdict.Suspicious => "suspicious",
        Verdict.Malicious => "malicious",
        _ => "error",
    };

    public static string ToLabelZh(this Verdict v) => v switch
    {
        Verdict.Clean => "安全",
        Verdict.Suspicious => "可疑",
        Verdict.Malicious => "恶意",
        _ => "无法判定",
    };

    /// <summary>错误等级排序最高，避免被下游当成「最低风险」处理。</summary>
    public static int Rank(this Verdict v) => v switch
    {
        Verdict.Clean => 0,
        Verdict.Suspicious => 1,
        Verdict.Malicious => 2,
        _ => 3,
    };
}

/// <summary>各引擎的原始分数；null 表示该引擎未参与本次判定。</summary>
public sealed class EngineScores
{
    public double? Tree { get; init; }
    public double? Cnn { get; init; }
    public double? Yara { get; init; }
    public double? Hash { get; init; }
}

/// <summary>单次扫描的结果。字段与 Python 版 <c>ScanResult.to_dict()</c> 保持同名，便于互操作。</summary>
public sealed class ScanResult
{
    public required string Path { get; init; }
    public required string Sha256 { get; init; }
    public long Size { get; init; }
    public required Verdict Verdict { get; init; }
    public double Score { get; init; }
    public required EngineScores Engines { get; init; }
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();
    public IReadOnlyList<YaraHitDto> YaraHits { get; init; } = Array.Empty<YaraHitDto>();
    public string? Error { get; init; }
    public double ElapsedMs { get; init; }
    public bool Cached { get; init; }
    public bool IsPe { get; init; }
}

public sealed class YaraHitDto
{
    public required string Rule { get; init; }
    public string? Namespace { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    public string Severity { get; init; } = "medium";
    public int MatchedStrings { get; init; }
}

/// <summary>特征向量 + 人类可读证据因子。</summary>
public sealed class FeatureVector
{
    public required float[] Values { get; init; }
    public required IReadOnlyDictionary<string, object?> Factors { get; init; }
    public bool ValidPe { get; init; }
    public string? ParseError { get; init; }
    public int Dimension => Values.Length;
}

public sealed class SectionInfo
{
    public required string Name { get; init; }
    public double Entropy { get; init; }
    public long RawSize { get; init; }
    public long VirtualSize { get; init; }
    public bool Executable { get; init; }
    public bool Writable { get; init; }
    public bool PackerHint { get; init; }
}

/// <summary>
/// 扫描统计。用公开字段而不是属性：<see cref="System.Threading.Interlocked"/>
/// 需要 ref 引用，属性无法取地址。
/// </summary>
public sealed class ScanStats
{
    public int Scanned;
    public int Malicious;
    public int Suspicious;
    public int Clean;
    public int Errors;
    public int Cached;
}
