using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using DreamAV.Feature;
using DreamAV.Interface;
using DreamAV.LogSystem;

namespace DreamAV.Engine;

/// <summary>
/// 扫描编排：把特征、模型、规则、融合串成一次完整判定。
///
/// 与 Python 版 <c>dreamav/scan/engine.py</c> 对齐的行为约定：
/// - <c>Error</c> 永远不等于 <c>Clean</c>（没扫成不能谎报安全）；
/// - 单环节失败不影响整次扫描，失败原因写入结果；
/// - 按 SHA256 缓存结果；
/// - 非 PE 文件跳过 PE 特征模型（零向量打分没有意义）。
///
/// C# 侧暂不包含 YARA：libyara 没有稳定的 Windows 托管绑定，硬接 P/Invoke
/// 的收益低于风险。规则层面由哈希名单 + 模型承担，YARA 仍在 Python 侧可用。
/// </summary>
public sealed class ScanEngine
{
    private readonly ScanOptions _options;
    private readonly PeFeatureExtractor _extractor = new();
    private readonly IModelScorer? _tree;
    private readonly IModelScorer? _cnn;
    private readonly Logger _log;
    private readonly ConcurrentDictionary<string, ScanResult> _cache = new();
    private readonly ScanStats _stats = new();

    public ScanEngine(ScanOptions options, IModelScorer? tree, IModelScorer? cnn, Logger? log = null)
    {
        _options = options;
        _tree = tree;
        _cnn = cnn;
        _log = log ?? Logger.Null;
    }

    public ScanStats Stats => _stats;
    public ScanOptions Options => _options;

    public string Describe()
    {
        var parts = new List<string>();
        parts.Add(_tree is null ? "树模型未加载" : $"树模型已加载（{_tree.Dimension} 维）");
        parts.Add(_cnn is null ? "CNN 未加载" : "CNN 已加载");
        parts.Add($"哈希名单 黑 {_options.Blacklist.Count} / 白 {_options.Whitelist.Count}");
        return string.Join(" | ", parts);
    }

    // ---------------------------------------------------------------- 单文件
    public ScanResult ScanFile(string path)
    {
        var sw = Stopwatch.StartNew();
        byte[] data;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return Error(path, string.Empty, 0, "文件不存在", sw);
            if (info.Length == 0)
                return Finish(path, Sha256(Array.Empty<byte>()), 0, Verdict.Clean, 0, new EngineScores(), new[] { "空文件" }, null, null, sw, false);
            if (_options.SkipOverBytes is { } skip && info.Length > skip)
                return Error(path, string.Empty, info.Length, $"文件超过跳过阈值 {skip} 字节", sw);

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var length = (int)Math.Min(info.Length, _options.MaxFileBytes);
            data = new byte[length];
            var read = 0;
            while (read < length)
            {
                var n = stream.Read(data, read, length - read);
                if (n <= 0) break;
                read += n;
            }
            if (read < length) Array.Resize(ref data, read);
        }
        catch (Exception ex)
        {
            return Error(path, string.Empty, 0, $"{ex.GetType().Name}: {ex.Message}", sw);
        }

        return ScanBytes(data, path, new FileInfo(path).Length, sw);
    }

    public ScanResult ScanBytes(byte[] data, string label)
    {
        return ScanBytes(data, label, data.Length, Stopwatch.StartNew());
    }

    private ScanResult ScanBytes(byte[] data, string label, long reportedSize, Stopwatch sw)
    {
        var sha = Sha256(data);
        if (_cache.TryGetValue(sha, out var cached))
        {
            Interlocked.Increment(ref _stats.Cached);
            return new ScanResult
            {
                Path = label,
                Sha256 = cached.Sha256,
                Size = cached.Size,
                Verdict = cached.Verdict,
                Score = cached.Score,
                Engines = cached.Engines,
                Reasons = cached.Reasons,
                Error = cached.Error,
                ElapsedMs = sw.Elapsed.TotalMilliseconds,
                Cached = true,
                IsPe = cached.IsPe,
            };
        }

        var engines = new EngineScores();
        var reasons = new List<string>();

        // ---- 1. 哈希名单 ----
        if (_options.Whitelist.Contains(sha))
        {
            reasons.Add("SHA256 命中本机白名单（受信任文件）");
            return Finish(label, sha, reportedSize, Verdict.Clean, 0, engines, reasons, null, null, sw, false);
        }
        if (_options.Blacklist.Contains(sha))
        {
            reasons.Add("SHA256 命中黑名单（已知恶意样本）");
            return Finish(label, sha, reportedSize, Verdict.Malicious, 1.0,
                new EngineScores { Hash = 1.0 }, reasons, null, null, sw, true);
        }

        // ---- 2. 特征 ----
        FeatureVector features;
        try
        {
            features = _extractor.Extract(data);
        }
        catch (Exception ex)
        {
            return Error(label, sha, reportedSize, $"特征提取失败: {ex.GetType().Name}: {ex.Message}", sw);
        }

        var isPe = features.ValidPe;
        if (!isPe)
        {
            reasons.Add("不是有效的 PE 文件（或结构严重畸形）");
            if (!string.IsNullOrEmpty(features.ParseError)) reasons.Add($"解析问题: {features.ParseError}");
        }

        // ---- 3. 树模型（仅 PE）----
        double? treeScore = null;
        if (_tree is not null)
        {
            if (isPe)
            {
                try
                {
                    treeScore = _tree.Score(features);
                    engines = new EngineScores { Tree = treeScore, Cnn = engines.Cnn };
                }
                catch (Exception ex)
                {
                    reasons.Add($"树模型推理失败（已跳过）: {ex.GetType().Name}");
                }
            }
            else
            {
                reasons.Add("非 PE 文件：跳过 PE 特征树模型，仅由字节 CNN 判定");
            }
        }

        // ---- 4. CNN ----
        double? cnnScore = null;
        if (_cnn is not null && data.Length > 0)
        {
            try
            {
                cnnScore = _cnn.Score(features);
                engines = new EngineScores { Tree = engines.Tree, Cnn = cnnScore };
            }
            catch (Exception ex)
            {
                reasons.Add($"CNN 推理失败（已跳过）: {ex.GetType().Name}");
            }
        }

        // ---- 5. 融合 ----
        var outcome = Fusion.Fuse(treeScore, cnnScore,
            _options.TreeWeight, _options.CnnWeight,
            _options.TreeShortCircuit, _options.CnnShortCircuit,
            _options.DisagreementThreshold);
        var score = outcome.Score;
        if (outcome.ShortCircuit is not null) reasons.Add($"{outcome.Note}（短路）");
        else if (!string.IsNullOrEmpty(outcome.Note)) reasons.Add(outcome.Note);

        var verdict = VerdictPolicy.Decide(score, _options.MaliciousThreshold, _options.SuspiciousThreshold);

        // ---- 6. 结构证据 ----
        if (verdict is Verdict.Malicious or Verdict.Suspicious)
            reasons.AddRange(StructuralReasons(features));

        return Finish(label, sha, reportedSize, verdict, score, engines, reasons, null, features, sw, isPe);
    }

    // ---------------------------------------------------------------- 批量
    public IReadOnlyList<ScanResult> ScanDirectory(string root, Action<ScanResult>? onResult = null)
    {
        var files = EnumerateFiles(root, _options.Recursive, _options.SkipOverBytes).ToList();
        _log.Info($"目录扫描 {root}：{files.Count} 个文件，{_options.EffectiveWorkers} 线程");

        var results = new ConcurrentBag<ScanResult>();
        var parallelOptions = new ParallelOptions { MaxDegreeOfParallelism = _options.EffectiveWorkers };
        Parallel.ForEach(files, parallelOptions, file =>
        {
            var result = ScanFile(file);
            results.Add(result);
            onResult?.Invoke(result);
        });
        return results.OrderBy(r => r.Score).ToList();
    }

    public static IEnumerable<string> EnumerateFiles(string root, bool recursive, long? skipOverBytes)
    {
        if (File.Exists(root))
        {
            yield return root;
            yield break;
        }
        if (!Directory.Exists(root)) yield break;

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = recursive,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
        };
        foreach (var file in Directory.EnumerateFiles(root, "*", options))
        {
            if (skipOverBytes is { } limit)
            {
                long length;
                try { length = new FileInfo(file).Length; }
                catch (IOException) { continue; }
                if (length > limit) continue;
            }
            yield return file;
        }
    }

    // ---------------------------------------------------------------- 证据
    private static IEnumerable<string> StructuralReasons(FeatureVector features)
    {
        var f = features.Factors;
        var result = new List<string>();

        if (f.TryGetValue("high_entropy_sections", out var high) && high is IEnumerable<string> highList)
            foreach (var name in highList.Take(3)) result.Add($"节区 {name} 熵值极高（疑似加壳或加密）");

        if (f.TryGetValue("packer_hint_sections", out var packers) && packers is IEnumerable<string> packerList)
            foreach (var name in packerList.Take(3)) result.Add($"节区名 {name} 命中已知加壳工具特征");

        if (f.TryGetValue("suspicious_apis", out var apis) && apis is IEnumerable<string> apiList)
        {
            var shown = apiList.Take(6).ToArray();
            if (shown.Length >= 3) result.Add("导入高危 API: " + string.Join("、", shown) + (shown.Length >= 6 ? "等" : ""));
            else if (shown.Length > 0) result.Add("导入高危 API: " + string.Join("、", shown));
        }

        if (f.TryGetValue("keywords", out var kws) && kws is IEnumerable<string> kwList)
        {
            var shown = kwList.Take(6).ToArray();
            if (shown.Length > 0) result.Add("字符串命中: " + string.Join("、", shown));
        }

        if (f.TryGetValue("has_overlay", out var overlay) && overlay is true
            && f.TryGetValue("overlay_size", out var size) && size is long overlaySize && overlaySize > 4096)
            result.Add($"PE 末尾有 {overlaySize} 字节附加数据（常见于捆绑载荷）");

        if (f.TryGetValue("num_imports", out var imports) && imports is int count && count == 0 && features.ValidPe)
            result.Add("导入表为空（常见于加壳或手工构造样本）");

        return result;
    }

    // ---------------------------------------------------------------- 收尾
    private ScanResult Error(string label, string sha, long size, string error, Stopwatch sw)
    {
        Interlocked.Increment(ref _stats.Errors);
        return new ScanResult
        {
            Path = label,
            Sha256 = sha,
            Size = size,
            Verdict = Verdict.Error,
            Score = 0,
            Engines = new EngineScores(),
            Reasons = new[] { error },
            Error = error,
            ElapsedMs = sw.Elapsed.TotalMilliseconds,
        };
    }

    private ScanResult Finish(
        string label, string sha, long size, Verdict verdict, double score,
        EngineScores engines, IReadOnlyList<string> reasons, YaraHitDto? _, FeatureVector? features,
        Stopwatch sw, bool isPe)
    {
        var deduped = reasons.Distinct().ToArray();
        var result = new ScanResult
        {
            Path = label,
            Sha256 = sha,
            Size = size,
            Verdict = verdict,
            Score = score,
            Engines = engines,
            Reasons = deduped,
            ElapsedMs = sw.Elapsed.TotalMilliseconds,
            IsPe = isPe,
        };
        _cache[sha] = result;
        Interlocked.Increment(ref _stats.Scanned);
        switch (verdict)
        {
            case Verdict.Malicious: Interlocked.Increment(ref _stats.Malicious); break;
            case Verdict.Suspicious: Interlocked.Increment(ref _stats.Suspicious); break;
            case Verdict.Clean: Interlocked.Increment(ref _stats.Clean); break;
            default: Interlocked.Increment(ref _stats.Errors); break;
        }
        return result;
    }

    private static string Sha256(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}
