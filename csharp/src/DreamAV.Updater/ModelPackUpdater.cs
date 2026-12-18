using System.Security.Cryptography;
using System.Text.Json;
using DreamAV.LogSystem;

namespace DreamAV.Updater;

/// <summary>模型包清单（pack.json）。</summary>
public sealed record PackManifest
{
    public string Version { get; init; } = "0";
    public string BuiltAt { get; init; } = string.Empty;
    public string FeatureSet { get; init; } = string.Empty;
    public Dictionary<string, string> Files { get; init; } = new();
}

public sealed record VerifyIssue(string File, string Problem);

public sealed record VerifyResult(bool Ok, string Version, IReadOnlyList<VerifyIssue> Issues)
{
    public string Summary => Ok
        ? $"模型包完好（版本 {Version}）"
        : $"模型包校验失败：{string.Join("; ", Issues.Select(i => $"{i.File}: {i.Problem}"))}";
}

/// <summary>
/// 模型/规则包的本地更新器。
///
/// 明确不做的事：**不联网**。云端在需求里被排除，所以这里只处理
/// 「拿到一个新包目录之后」的三件事：校验完整性、热切换、出问题回滚。
///
/// 为什么需要它：模型是数据不是代码，替换模型不该重新编译程序；
/// 而模型坏了（截断/版本不匹配/特征集不符）会导致全盘静默误判，
/// 必须有校验与回滚。
/// </summary>
public sealed class ModelPackUpdater
{
    private const string ManifestName = "pack.json";
    private readonly Logger _log;

    public ModelPackUpdater(Logger? log = null) => _log = log ?? Logger.Null;

    public static string ManifestPath(string packRoot) => Path.Combine(packRoot, ManifestName);

    public static PackManifest? ReadManifest(string packRoot)
    {
        var path = ManifestPath(packRoot);
        if (!File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<PackManifest>(File.ReadAllText(path),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>校验包内每个文件的大小与 SHA256（清单里记录的值）。</summary>
    public VerifyResult Verify(string packRoot, string? expectedFeatureSet = null)
    {
        var manifest = ReadManifest(packRoot);
        if (manifest is null)
            return new VerifyResult(false, "unknown", new[] { new VerifyIssue(ManifestName, "缺失或无法解析") });

        var issues = new List<VerifyIssue>();
        if (expectedFeatureSet is not null && manifest.FeatureSet != expectedFeatureSet)
            issues.Add(new VerifyIssue(ManifestName,
                $"特征集不匹配：包内 {manifest.FeatureSet}，程序期望 {expectedFeatureSet}"));

        foreach (var (name, expected) in manifest.Files)
        {
            var file = Path.Combine(packRoot, name);
            if (!File.Exists(file))
            {
                issues.Add(new VerifyIssue(name, "文件缺失"));
                continue;
            }
            var actual = Sha256File(file);
            if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                issues.Add(new VerifyIssue(name, $"校验和不符（期望 {expected[..8]}… 实际 {actual[..8]}…）"));
        }

        _log.Info($"模型包校验：版本 {manifest.Version}，{manifest.Files.Count} 个文件，问题 {issues.Count} 个");
        return new VerifyResult(issues.Count == 0, manifest.Version, issues);
    }

    /// <summary>生成清单（发布模型包时用）。</summary>
    public static PackManifest CreateManifest(string packRoot, string version, string featureSet)
    {
        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in Directory.EnumerateFiles(packRoot))
        {
            var name = Path.GetFileName(path);
            if (string.Equals(name, ManifestName, StringComparison.OrdinalIgnoreCase)) continue;
            files[name] = Sha256File(path);
        }
        var manifest = new PackManifest
        {
            Version = version,
            BuiltAt = DateTimeOffset.Now.ToString("yyyy-MM-ddTHH:mm:sszzz"),
            FeatureSet = featureSet,
            Files = files,
        };
        File.WriteAllText(ManifestPath(packRoot), JsonSerializer.Serialize(manifest, new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }));
        return manifest;
    }

    /// <summary>
    /// 校验通过后替换目标模型目录，并把旧目录备份成 <c>&lt;target&gt;.bak-时间戳</c>。
    /// 返回备份路径；校验失败返回 null 且不动现有文件。
    /// </summary>
    public string? Apply(string stagingRoot, string targetRoot, string? expectedFeatureSet = null)
    {
        var verify = Verify(stagingRoot, expectedFeatureSet);
        if (!verify.Ok)
        {
            _log.Error($"拒绝替换模型包：{verify.Summary}");
            return null;
        }

        var backup = targetRoot.TrimEnd(Path.DirectorySeparatorChar) +
                     $".bak-{DateTime.Now:yyyyMMdd-HHmmss}";
        if (Directory.Exists(targetRoot))
        {
            CopyDirectory(targetRoot, backup);
            _log.Info($"已备份旧模型 -> {backup}");
        }

        Directory.CreateDirectory(targetRoot);
        foreach (var file in Directory.EnumerateFiles(stagingRoot))
            File.Copy(file, Path.Combine(targetRoot, Path.GetFileName(file)), overwrite: true);

        _log.Info($"模型包已更新到版本 {verify.Version}（{targetRoot}）");
        return backup;
    }

    /// <summary>从备份恢复。</summary>
    public bool Rollback(string backupDir, string targetRoot)
    {
        if (!Directory.Exists(backupDir))
        {
            _log.Error($"回滚失败：备份目录不存在 {backupDir}");
            return false;
        }
        Directory.CreateDirectory(targetRoot);
        foreach (var file in Directory.EnumerateFiles(backupDir))
            File.Copy(file, Path.Combine(targetRoot, Path.GetFileName(file)), overwrite: true);
        _log.Warn($"已回滚模型包：{backupDir} -> {targetRoot}");
        return true;
    }

    private static string Sha256File(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source))
            File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), overwrite: true);
    }
}
