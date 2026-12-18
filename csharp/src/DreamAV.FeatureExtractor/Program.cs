using System.Text.Json;
using System.Text.Json.Serialization;
using DreamAV.Feature;

namespace DreamAV.FeatureExtractor;

/// <summary>
/// 特征提取开发者工具。
///
/// 用途有两个：
/// 1. 排查「为什么模型对这个文件的判断和预期不符」——直接看 1653 维原始值；
/// 2. 与 Python 训练端做逐维一致性校验（<c>tools/verify_parity.py</c> 会调用它）。
/// </summary>
public static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine(@"DreamAV 特征提取工具

用法:
  dreamav-features dump <文件> [--out 输出.json]      导出单个文件的 1653 维特征
  dreamav-features batch <目录或文件清单.txt> [--out 输出.jsonl]
                                                   批量导出（每行一个 JSON，用于双端比对）
  dreamav-features names [--out 输出.json]           导出特征名表

退出码: 0 成功 / 1 参数错误 / 2 有文件处理失败");
            return 0;
        }

        var extractor = new PeFeatureExtractor();
        try
        {
            switch (args[0])
            {
                case "dump":
                {
                    var path = args[1];
                    var payload = DumpFile(extractor, path);
                    var json = JsonSerializer.Serialize(payload, JsonOptions);
                    var outIndex = Array.IndexOf(args, "--out");
                    if (outIndex > 0 && outIndex + 1 < args.Length)
                    {
                        File.WriteAllText(args[outIndex + 1], json);
                        Console.Error.WriteLine($"[特征] -> {args[outIndex + 1]}");
                    }
                    else
                    {
                        Console.WriteLine(json);
                    }
                    return 0;
                }
                case "batch":
                {
                    var source = args[1];
                    IEnumerable<string> files = File.Exists(source)
                        ? File.ReadAllLines(source).Where(l => !string.IsNullOrWhiteSpace(l))
                        : Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories);
                    var outIndex = Array.IndexOf(args, "--out");
                    var target = outIndex > 0 && outIndex + 1 < args.Length ? args[outIndex + 1] : null;
                    using var writer = target is null ? null : new StreamWriter(target);
                    var failed = 0;
                    var count = 0;
                    foreach (var file in files)
                    {
                        try
                        {
                            var payload = DumpFile(extractor, file);
                            var line = JsonSerializer.Serialize(payload, JsonOptions);
                            if (writer is null) Console.WriteLine(line);
                            else writer.WriteLine(line);
                            count++;
                        }
                        catch (Exception ex)
                        {
                            failed++;
                            Console.Error.WriteLine($"[跳过] {file}: {ex.GetType().Name}");
                        }
                    }
                    Console.Error.WriteLine($"[批量] 完成 {count} 个，失败 {failed} 个");
                    return failed == 0 ? 0 : 2;
                }
                case "names":
                {
                    var json = JsonSerializer.Serialize(
                        new { featureSet = PeFeatureExtractor.FeatureSetName, dim = FeatureNames.Dimension, names = FeatureNames.All },
                        JsonOptions);
                    var outIndex = Array.IndexOf(args, "--out");
                    if (outIndex > 0 && outIndex + 1 < args.Length) File.WriteAllText(args[outIndex + 1], json);
                    else Console.WriteLine(json);
                    return 0;
                }
                case "imports":
                {
                    // 调试用：导出导入表，便于与 pefile 逐条比对
                    var bytes = File.ReadAllBytes(args[1]);
                    var pe = new PeImage(bytes);
                    Console.WriteLine($"# valid={pe.IsValid} is64={pe.Is64} error={pe.Error}");
                    foreach (var e in pe.Imports)
                        Console.WriteLine($"{e.Dll}\t{e.TotalCount}\t{string.Join(",", e.Functions)}");
                    return 0;
                }
                default:
                    Console.Error.WriteLine($"未知命令: {args[0]}");
                    return 1;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[错误] {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    private static object DumpFile(PeFeatureExtractor extractor, string path)
    {
        var bytes = File.ReadAllBytes(path);
        var vector = extractor.Extract(bytes);
        return new
        {
            path,
            size = bytes.Length,
            validPe = vector.ValidPe,
            parseError = vector.ParseError,
            dim = vector.Dimension,
            featureSet = PeFeatureExtractor.FeatureSetName,
            values = vector.Values,
            factors = SimplifiedFactors(vector.Factors),
        };
    }

    /// <summary>只保留标量/字符串因子，便于比对与阅读。</summary>
    private static Dictionary<string, object?> SimplifiedFactors(IReadOnlyDictionary<string, object?> factors)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var (key, value) in factors)
        {
            switch (value)
            {
                case null:
                    break;
                case string or bool or int or long or double or float:
                    result[key] = value;
                    break;
                case IEnumerable<string> strings:
                    result[key] = strings.ToArray();
                    break;
                case IEnumerable<DreamAV.Interface.SectionInfo> sections:
                    result[key] = sections.Select(s => new { s.Name, s.Entropy, s.RawSize, s.VirtualSize, s.Executable, s.Writable, s.PackerHint }).ToArray();
                    break;
            }
        }
        return result;
    }
}
