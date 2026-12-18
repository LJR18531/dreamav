using System.Net;
using System.Text;
using System.Text.Json;
using DreamAV.Core;
using DreamAV.Interface;

namespace DreamAV.OnlineService;

/// <summary>
/// 本地在线扫描服务。
///
/// 名字里的 "Online" 指的是「常驻服务」，**不是**联网云端——需求明确排除云端。
/// 只监听 127.0.0.1，提供完整判定（含证据链）供其它程序调用。
///
/// 端点：
///   GET  /v1/health            -> 引擎状态
///   POST /v1/scan-path?path=   -> 扫描本地路径，返回完整结果
///   POST /v1/scan-bytes        -> 请求体为文件字节，返回完整结果
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        var projectRoot = args.Length > 0 ? args[0] : FindProjectRoot();
        var port = args.Length > 1 && int.TryParse(args[1], out var p) ? p : 18082;

        try
        {
            Entry.Init(projectRoot);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[错误] 引擎初始化失败: {ex.Message}");
            return 1;
        }

        var prefix = $"http://127.0.0.1:{port}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        try
        {
            listener.Start();
        }
        catch (HttpListenerException ex)
        {
            Console.Error.WriteLine($"[错误] 无法监听 {prefix}: {ex.Message}");
            return 1;
        }

        Console.WriteLine($"[在线服务] {prefix}");
        Console.WriteLine($"[引擎] {Entry.Describe()}");
        Console.WriteLine("[提示] 仅监听本机回环，Ctrl+C 退出");

        var running = true;
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; running = false; };
        while (running)
        {
            HttpListenerContext context;
            try { context = listener.GetContext(); }
            catch (HttpListenerException) { break; }
            ThreadPool.QueueUserWorkItem(_ => Handle(context));
        }
        return 0;
    }

    private static void Handle(HttpListenerContext context)
    {
        try
        {
            var request = context.Request;
            var path = request.Url?.AbsolutePath ?? "/";

            if (path == "/v1/health")
            {
                WriteJson(context, 200, new { status = "ok", engine = Entry.Describe() });
                return;
            }

            if (path == "/v1/scan-path" && request.HttpMethod == "POST")
            {
                var target = request.QueryString["path"];
                if (string.IsNullOrEmpty(target))
                {
                    WriteJson(context, 400, new { error = "缺少 path 参数" });
                    return;
                }
                WriteJson(context, 200, ToJson(Entry.Scan(target)));
                return;
            }

            if (path == "/v1/scan-bytes" && request.HttpMethod == "POST")
            {
                using var memory = new MemoryStream();
                request.InputStream.CopyTo(memory);
                WriteJson(context, 200, ToJson(Entry.ScanBytes(memory.ToArray(), "<http>")));
                return;
            }

            WriteJson(context, 404, new { error = "未知端点", path });
        }
        catch (Exception ex)
        {
            try { WriteJson(context, 500, new { error = $"{ex.GetType().Name}: {ex.Message}" }); }
            catch (Exception) { }
        }
    }

    private static Dictionary<string, object?> ToJson(ScanResult r) => new()
    {
        ["path"] = r.Path,
        ["sha256"] = r.Sha256,
        ["size"] = r.Size,
        ["verdict"] = r.Verdict.ToCode(),
        ["verdict_label"] = r.Verdict.ToLabelZh(),
        ["score"] = Math.Round(r.Score, 6),
        ["engines"] = new Dictionary<string, double?>
        {
            ["tree"] = r.Engines.Tree,
            ["cnn"] = r.Engines.Cnn,
            ["hash"] = r.Engines.Hash,
        },
        ["reasons"] = r.Reasons,
        ["error"] = r.Error,
    };

    private static void WriteJson(HttpListenerContext context, int status, object payload)
    {
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.ContentLength64 = bytes.Length;
        context.Response.OutputStream.Write(bytes, 0, bytes.Length);
        context.Response.OutputStream.Close();
    }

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
