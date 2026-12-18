using System.Collections.Frozen;
using System.Text.Json;
using DreamAV.Interface;

namespace DreamAV.Core;

/// <summary>模型包：一个可替换的模型目录（对应 OverThink 模型族的加载入口）。</summary>
public sealed class ModelPack
{
    public required string Root { get; init; }
    public required string TreeModelPath { get; init; }
    public required string BlacklistPath { get; init; }
    public required string WhitelistPath { get; init; }
    public string? CnnModelPath { get; init; }
    public string? QuarantineRoot { get; init; }

    public static ModelPack FromConfig(string projectRoot, string? modelsDir = null)
    {
        var models = modelsDir ?? Path.Combine(projectRoot, "data", "models");
        return new ModelPack
        {
            Root = models,
            TreeModelPath = Path.Combine(models, "tree_model.json"),
            BlacklistPath = Path.Combine(models, "hash_blacklist.txt"),
            WhitelistPath = Path.Combine(models, "hash_whitelist.txt"),
            CnnModelPath = Path.Combine(models, "malconv.onnx"),
            QuarantineRoot = Path.Combine(projectRoot, "data", "quarantine"),
        };
    }
}

/// <summary>从 config.json 装配出运行参数（缺省值与 Python 端一致）。</summary>
public static class ConfigLoader
{
    public static ScanOptions LoadOptions(string? configPath)
    {
        var options = new ScanOptions();
        if (configPath is null || !File.Exists(configPath)) return options;

        using var doc = JsonDocument.Parse(File.ReadAllBytes(configPath));
        var root = doc.RootElement;

        if (TrySection(root, "verdict", out var verdict))
        {
            options.MaliciousThreshold = GetDouble(verdict, "malicious_threshold", options.MaliciousThreshold);
            options.SuspiciousThreshold = GetDouble(verdict, "suspicious_threshold", options.SuspiciousThreshold);
        }
        if (TrySection(root, "fusion", out var fusion))
        {
            options.TreeWeight = GetDouble(fusion, "tree_weight", options.TreeWeight);
            options.CnnWeight = GetDouble(fusion, "cnn_weight", options.CnnWeight);
            options.TreeShortCircuit = GetDouble(fusion, "tree_short_circuit", options.TreeShortCircuit);
            options.CnnShortCircuit = GetDouble(fusion, "cnn_short_circuit", options.CnnShortCircuit);
        }
        if (TrySection(root, "scan", out var scan))
        {
            options.Workers = (int)GetDouble(scan, "workers", options.Workers);
            options.MaxFileBytes = (int)GetDouble(scan, "max_file_bytes", options.MaxFileBytes);
            options.Recursive = GetBool(scan, "recursive", options.Recursive);
            if (scan.TryGetProperty("skip_over_bytes", out var skip) && skip.ValueKind == JsonValueKind.Number)
                options.SkipOverBytes = (long)skip.GetDouble();
        }
        return options;
    }

    public static FrozenSet<string> LoadHashList(string path)
    {
        if (!File.Exists(path)) return FrozenSet<string>.Empty;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var token = line.Split(' ', '\t')[0];
            if (token.Length == 64) set.Add(token.ToLowerInvariant());
        }
        return set.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    private static bool TrySection(JsonElement root, string name, out JsonElement section)
    {
        if (root.TryGetProperty(name, out section) && section.ValueKind == JsonValueKind.Object) return true;
        section = default;
        return false;
    }

    private static double GetDouble(JsonElement element, string name, double fallback) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetDouble()
            : fallback;

    private static bool GetBool(JsonElement element, string name, bool fallback) =>
        element.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : fallback;
}
