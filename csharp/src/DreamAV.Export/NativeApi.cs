using System.Globalization;
using System.Text;
using DreamAV.Core;
using DreamAV.Interface;

namespace DreamAV.Export;

/// <summary>C 风格的状态码（导出层与外部世界的唯一约定）。</summary>
public static class NativeStatus
{
    public const int Ok = 0;
    public const int NotInitialized = 1;
    public const int BadArgument = 2;
    public const int InternalError = 3;

    public const int Clean = 10;
    public const int Suspicious = 11;
    public const int Malicious = 12;
    public const int Error = 13;

    /// <summary>缓冲区不足时返回 -(BufferTooSmall - 所需长度)，长度取负避免与状态码冲突。</summary>
    public const int BufferTooSmall = 1000;

    public static int ForVerdict(Verdict verdict) => verdict switch
    {
        Verdict.Clean => Clean,
        Verdict.Suspicious => Suspicious,
        Verdict.Malicious => Malicious,
        _ => Error,
    };
}

/// <summary>
/// 接口导出层。
///
/// 这一层存在的意义：把「对象 + 依赖注入」的内部设计，收敛成
/// **纯静态函数 + 字符串/整数** 的 C 风格契约。Native 层只需要把这些函数
/// 用 <c>[UnmanagedCallersOnly]</c> 包一层，就能导出成 Cdecl 给 C/C++/Rust 调用。
///
/// 几条硬约束（都是 NativeAOT 下的实际限制）：
/// 1. **不能抛异常穿出边界** —— 全部 catch 并转成状态码；
/// 2. **不能把托管字符串指针直接交出去** —— 由调用方提供缓冲区；
/// 3. **不能用反射式 JSON** —— 这里手拼 JSON（字段少，且必须 AOT 安全）。
/// </summary>
public static class NativeApi
{
    [ThreadStatic]
    private static string? _lastError;

    public static string Version => "0.2.0-csharp";
    public static string? LastError => _lastError;

    /// <summary>初始化引擎（幂等）。返回状态码。</summary>
    public static int Init(string projectRoot)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(projectRoot))
            {
                _lastError = "项目根目录为空";
                return NativeStatus.BadArgument;
            }
            Entry.Init(projectRoot);
            _lastError = null;
            return NativeStatus.Ok;
        }
        catch (Exception ex)
        {
            _lastError = $"{ex.GetType().Name}: {ex.Message}";
            return NativeStatus.InternalError;
        }
    }

    /// <summary>
    /// 扫描单个文件，返回状态码；<paramref name="json"/> 为结果 JSON（失败时为空）。
    /// </summary>
    public static int ScanFile(string path, out string json)
    {
        json = string.Empty;
        try
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                _lastError = "路径为空";
                return NativeStatus.BadArgument;
            }
            if (!Entry.IsReady)
            {
                _lastError = "引擎未初始化";
                return NativeStatus.NotInitialized;
            }

            var result = Entry.Scan(path);
            json = ToJson(result);
            _lastError = null;
            return NativeStatus.ForVerdict(result.Verdict);
        }
        catch (Exception ex)
        {
            _lastError = $"{ex.GetType().Name}: {ex.Message}";
            return NativeStatus.InternalError;
        }
    }

    /// <summary>只取分数，避免调用方解析 JSON。</summary>
    public static int ScoreFile(string path, out double score, out string verdictCode)
    {
        score = 0;
        verdictCode = "error";
        try
        {
            if (!Entry.IsReady)
            {
                _lastError = "引擎未初始化";
                return NativeStatus.NotInitialized;
            }
            var result = Entry.Scan(path);
            score = result.Score;
            verdictCode = result.Verdict.ToCode();
            _lastError = null;
            return NativeStatus.ForVerdict(result.Verdict);
        }
        catch (Exception ex)
        {
            _lastError = $"{ex.GetType().Name}: {ex.Message}";
            return NativeStatus.InternalError;
        }
    }

    // ---------------------------------------------------------------- JSON
    private static string ToJson(ScanResult r)
    {
        var sb = new StringBuilder(512);
        sb.Append('{');
        AppendString(sb, "path", r.Path).Append(',');
        AppendString(sb, "sha256", r.Sha256).Append(',');
        sb.Append("\"size\":").Append(r.Size.ToString(CultureInfo.InvariantCulture)).Append(',');
        AppendString(sb, "verdict", r.Verdict.ToCode()).Append(',');
        AppendString(sb, "verdict_label", r.Verdict.ToLabelZh()).Append(',');
        sb.Append("\"score\":").Append(Num(r.Score)).Append(',');
        sb.Append("\"engines\":{");
        sb.Append("\"tree\":").Append(NumOrNull(r.Engines.Tree)).Append(',');
        sb.Append("\"cnn\":").Append(NumOrNull(r.Engines.Cnn)).Append(',');
        sb.Append("\"yara\":").Append(NumOrNull(r.Engines.Yara)).Append(',');
        sb.Append("\"hash\":").Append(NumOrNull(r.Engines.Hash));
        sb.Append("},");
        sb.Append("\"reasons\":[");
        for (var i = 0; i < r.Reasons.Count; i++)
        {
            if (i > 0) sb.Append(',');
            AppendEscaped(sb, r.Reasons[i]);
        }
        sb.Append("],");
        sb.Append("\"error\":");
        if (r.Error is null) sb.Append("null");
        else AppendEscaped(sb, r.Error);
        sb.Append(',');
        sb.Append("\"elapsed_ms\":").Append(Num(r.ElapsedMs));
        sb.Append('}');
        return sb.ToString();
    }

    private static StringBuilder AppendString(StringBuilder sb, string key, string value)
    {
        AppendEscaped(sb, key);
        sb.Append(':');
        AppendEscaped(sb, value);
        return sb;
    }

    private static void AppendEscaped(StringBuilder sb, string text)
    {
        sb.Append('"');
        foreach (var ch in text)
        {
            switch (ch)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case < ' ': sb.Append("\\u").Append(((int)ch).ToString("x4")); break;
                default: sb.Append(ch); break;
            }
        }
        sb.Append('"');
    }

    private static string Num(double value) => value.ToString("0.######", CultureInfo.InvariantCulture);

    private static string NumOrNull(double? value) =>
        value is null ? "null" : Num(value.Value);
}
