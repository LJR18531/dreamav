using System.Text;
using System.Text.Json;
using DreamAV.Core;
using DreamAV.Engine;
using DreamAV.Interface;

namespace DreamAV.Cli;

/// <summary>
/// 命令行入口。
///
/// 输出约定（与 Python 版保持一致，便于脚本与沙箱调用）：
/// - 默认人类可读；
/// - <c>--json -</c> 时 stdout 只有纯 JSON，日志走 stderr；
/// - 退出码：0 完成 / 3 发现恶意 / 4 发现可疑 / 1 内部错误。
/// </summary>
public static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch (IOException) { }

        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            PrintHelp();
            return 0;
        }

        var projectRoot = FindProjectRoot();
        try
        {
            switch (args[0])
            {
                case "scan": return ScanCommand(args, projectRoot);
                case "status": return StatusCommand(projectRoot);
                case "quarantine": return QuarantineCommand(args, projectRoot);
                case "charwolf": return CharwolfCommand(args);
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

    private static void PrintHelp()
    {
        Console.WriteLine(@"DreamAV —— 机器学习杀毒扫描引擎（C# 运行时）

用法:
  dreamav scan <文件或目录> [选项]
  dreamav status
  dreamav charwolf <文件>
  dreamav quarantine list|restore <sha256> [--target 路径]|remove <sha256>

scan 选项:
  --json -            纯 JSON 输出到 stdout（对接外部程序）
  --workers N         并发线程数
  --quarantine        对判恶文件自动隔离
  --quiet             只输出告警
  --root <目录>        覆盖项目根目录（默认自动向上查找 data/models）

退出码: 0 完成 / 3 发现恶意 / 4 发现可疑 / 1 错误");
    }

    // ---------------------------------------------------------------- scan
    private static int ScanCommand(string[] args, string projectRoot)
    {
        // 解析出所有位置参数（路径），跳过选项及其取值
        var targets = new List<string>();
        for (var i = 1; i < args.Length; i++)
        {
            var a = args[i];
            if (a == "--json")
            {
                if (i + 1 < args.Length && args[i + 1] == "-") i++;
                continue;
            }
            if (a is "--quiet" or "--quarantine") continue;
            if (a is "--workers" or "--root")
            {
                i++;
                continue;
            }
            if (a.StartsWith("--", StringComparison.Ordinal)) continue;
            targets.Add(a);
        }

        if (targets.Count == 0)
        {
            Console.Error.WriteLine("用法: dreamav scan <文件或目录> [更多路径...]");
            return 1;
        }

        var jsonMode = args.Contains("--json");
        var quiet = args.Contains("--quiet");
        var autoQuarantine = args.Contains("--quarantine");
        var workers = GetIntOption(args, "--workers");
        var root = GetStringOption(args, "--root") ?? projectRoot;

        var app = DreamAvApp.Initialize(root);
        if (workers is > 0) app.Options.Workers = workers.Value;
        if (!quiet) Console.Error.WriteLine($"[引擎] {app.Engine.Describe()}");

        var results = new List<ScanResult>();
        var started = DateTime.Now;
        foreach (var target in targets)
        {
            if (File.Exists(target))
            {
                results.Add(app.Engine.ScanFile(target));
            }
            else if (Directory.Exists(target))
            {
                results.AddRange(app.Engine.ScanDirectory(target, r =>
                {
                    if (jsonMode) return;
                    if (!quiet && r.Verdict is Verdict.Malicious or Verdict.Suspicious) Console.WriteLine(Format(r));
                }));
            }
            else
            {
                Console.Error.WriteLine($"路径不存在: {target}");
            }
        }
        if (results.Count == 0)
        {
            Console.Error.WriteLine("没有可扫描的文件");
            return 1;
        }

        var elapsed = (DateTime.Now - started).TotalSeconds;

        if (jsonMode)
        {
            var payload = results.Select(ToJsonObject).ToArray();
            Console.WriteLine(JsonSerializer.Serialize(payload, JsonOptions));
        }
        else if (!quiet)
        {
            var summary = results.GroupBy(r => r.Verdict).ToDictionary(g => g.Key, g => g.Count());
            Console.WriteLine();
            Console.WriteLine($"扫描完成：{results.Count} 个文件，耗时 {elapsed:F1}s");
            Console.WriteLine($"  恶意 {summary.GetValueOrDefault(Verdict.Malicious)}  " +
                              $"可疑 {summary.GetValueOrDefault(Verdict.Suspicious)}  " +
                              $"安全 {summary.GetValueOrDefault(Verdict.Clean)}  " +
                              $"错误 {summary.GetValueOrDefault(Verdict.Error)}");
        }

        if (autoQuarantine)
        {
            var q = new Quarantine(app.Models.QuarantineRoot ?? Path.Combine(root, "data", "quarantine"));
            var count = 0;
            foreach (var r in results.Where(r => r.Verdict == Verdict.Malicious && File.Exists(r.Path)))
            {
                try
                {
                    q.Add(r.Path, r.Sha256, r.Verdict.ToCode(), r.Score, r.Reasons);
                    count++;
                }
                catch (IOException ex)
                {
                    Console.Error.WriteLine($"[隔离失败] {r.Path}: {ex.Message}");
                }
            }
            if (count > 0) Console.Error.WriteLine($"[隔离] 已隔离 {count} 个文件 -> {q.Root}");
        }

        if (results.Any(r => r.Verdict == Verdict.Malicious)) return 3;
        if (results.Any(r => r.Verdict == Verdict.Suspicious)) return 4;
        return 0;
    }

    private static object ToJsonObject(ScanResult r) => new Dictionary<string, object?>
    {
        ["path"] = r.Path,
        ["sha256"] = r.Sha256,
        ["size"] = r.Size,
        ["verdict"] = r.Verdict.ToCode(),
        ["verdict_label"] = r.Verdict.ToLabelZh(),
        ["score"] = Math.Round(r.Score, 6),
        ["engines"] = new Dictionary<string, double?>
        {
            ["tree"] = r.Engines.Tree is { } t ? Math.Round(t, 6) : null,
            ["cnn"] = r.Engines.Cnn is { } c ? Math.Round(c, 6) : null,
            ["yara"] = null,
            ["hash"] = r.Engines.Hash is { } h ? Math.Round(h, 6) : null,
        },
        ["reasons"] = r.Reasons,
        ["error"] = r.Error,
        ["elapsed_ms"] = Math.Round(r.ElapsedMs, 2),
        ["cached"] = r.Cached,
    };

    private static string Format(ScanResult r)
    {
        var sb = new StringBuilder();
        sb.Append('[').Append(r.Verdict.ToCode().ToUpperInvariant()).Append("] ")
          .Append(r.Score.ToString("F4")).Append("  ").Append(r.Path);
        foreach (var reason in r.Reasons.Take(3)) sb.Append("\n           · ").Append(reason);
        return sb.ToString();
    }

    // ---------------------------------------------------------------- charwolf
    private static int CharwolfCommand(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("用法: dreamav charwolf <文件>");
            return 1;
        }
        var path = args[1];
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"文件不存在: {path}");
            return 1;
        }
        var report = DreamAV.Charwolf.CharwolfScanner.ScanFile(path);
        Console.WriteLine($"字符狼：{path}");
        if (report.IsBinary)
        {
            Console.WriteLine("  二进制文件，跳过字符检测（该模块只针对文本）");
            return 0;
        }
        Console.WriteLine($"  可疑字符 {report.TotalSuspicious} 个，风险分 {report.RiskScore:F3}" +
                          $"（{(report.IsSuspicious ? "可疑" : "正常")}）");
        foreach (var f in report.Findings.Take(10))
        {
            Console.WriteLine($"  U+{f.CodePoint:X4} ×{f.Count}  [{f.Category}] {f.Description}");
        }
        return report.IsSuspicious ? 4 : 0;
    }

    // ---------------------------------------------------------------- status
    private static int StatusCommand(string projectRoot)
    {
        var app = DreamAvApp.Initialize(projectRoot);
        Console.WriteLine(app.Describe());
        Console.WriteLine($"  模型目录: {app.Models.Root}");
        Console.WriteLine($"  树模型  : {(app.Tree is null ? "缺失" : app.Tree.Describe())}");
        Console.WriteLine($"  配置阈值: 恶意 {app.Options.MaliciousThreshold:F2} / 可疑 {app.Options.SuspiciousThreshold:F2}");
        Console.WriteLine($"  并发线程: {app.Options.EffectiveWorkers}");
        return 0;
    }

    // ---------------------------------------------------------------- quarantine
    private static int QuarantineCommand(string[] args, string projectRoot)
    {
        var app = DreamAvApp.Initialize(projectRoot);
        var q = new Quarantine(app.Models.QuarantineRoot ?? Path.Combine(projectRoot, "data", "quarantine"));
        if (args.Length < 2)
        {
            Console.Error.WriteLine("用法: dreamav quarantine list|restore|remove");
            return 1;
        }
        switch (args[1])
        {
            case "list":
                var entries = q.List();
                Console.WriteLine($"隔离区: {q.Root}  共 {entries.Count} 条，占用 {q.TotalSize() / 1024.0:F0} KB");
                foreach (var e in entries)
                    Console.WriteLine($"  {e.Sha256[..16]}…  {e.Verdict,-10}  {e.QuarantinedAt}  {e.OriginalPath}");
                return 0;
            case "restore" when args.Length >= 3:
                Console.WriteLine($"已还原 -> {q.Restore(args[2], GetStringOption(args, "--target"))}");
                return 0;
            case "remove" when args.Length >= 3:
                Console.WriteLine(q.Remove(args[2]) ? "已删除" : "未找到条目");
                return 0;
            default:
                Console.Error.WriteLine("参数不足");
                return 1;
        }
    }

    // ---------------------------------------------------------------- helpers
    private static string? GetStringOption(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private static int? GetIntOption(string[] args, string name)
    {
        var value = GetStringOption(args, name);
        return value is not null && int.TryParse(value, out var parsed) ? parsed : null;
    }

    /// <summary>向上查找包含 data/models 的目录，作为项目根。</summary>
    private static string FindProjectRoot()
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            if (Directory.Exists(Path.Combine(dir, "data", "models"))) return dir;
            dir = Path.GetDirectoryName(dir);
        }
        return Directory.GetCurrentDirectory();
    }
}
