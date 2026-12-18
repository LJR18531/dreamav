using System.Net;
using System.Text;
using System.Text.Json;
using DreamAV.Core;
using DreamAV.Interface;

namespace DreamAV.InferenceService;

/// <summary>
/// 模型推理服务（本地）。
///
/// 与「云端」无关：只监听 127.0.0.1，用于让其它进程（可能是不同语言写的）
/// 通过 HTTP 拿到模型分数，而不必各自集成 C# 或调用原生 DLL。
///
/// 端点：
///   GET  /v1/health           -> {"status":"ok","engine":"..."}
///   POST /v1/score            -> 请求体是原始文件字节，返回 {"score":..,"verdict":".."}
///   POST /v1/score-path?path= -> 服务端读取本地路径并打分（同机使用）
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        var projectRoot = args.Length > 0 ? args[0] : FindProjectRoot();
        var port = args.Length > 1 && int.TryParse(args[1], out var p) ? p : 18081;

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
            Console.Error.WriteLine($"[错误] 无法监听 {prefix}: {ex.Message}（端口被占用或缺少权限）");
            return 1;
        }

        Console.WriteLine($"[推理服务] {prefix}");
        Console.WriteLine($"[引擎] {Entry.Describe()}");
        Console.WriteLine("[提示] 仅监听本机回环，Ctrl+C 退出");

        var running = true;
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; running = false; };

        while (running)
        {
            HttpListenerContext context;
            try
            {
                context = listener.GetContext();
            }
            catch (HttpListenerException)
            {
                break;
            }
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
                WriteJson(context, 200, new Dictionary<string, object?>
                {
                    ["status"] = "ok",
                    ["engine"] = Entry.Describe(),
                });
                return;
            }

            if (path == "/v1/score" && request.HttpMethod == "POST")
            {
                using var memory = new MemoryStream();
                request.InputStream.CopyTo(memory);
                var result = Entry.ScanBytes(memory.ToArray(), "<http>");
                WriteJson(context, 200, new Dictionary<string, object?>
                {
                    ["score"] = Math.Round(result.Score, 6),
                    ["verdict"] = result.Verdict.ToCode(),
                    ["engines"] = new Dictionary<string, double?> { ["tree"] = result.Engines.Tree },
                });
                return;
            }

            if (path == "/v1/score-path" && request.HttpMethod == "POST")
            {
                var target = request.QueryString["path"];
                if (string.IsNullOrEmpty(target))
                {
                    WriteJson(context, 400, new { error = "缺少 path 参数" });
                    return;
                }
                var result = Entry.Scan(target);
                WriteJson(context, 200, new Dictionary<string, object?>
                {
                    ["score"] = Math.Round(result.Score, 6),
                    ["verdict"] = result.Verdict.ToCode(),
                    ["engines"] = new Dictionary<string, double?> { ["tree"] = result.Engines.Tree },
                });
                return;
            }

            WriteJson(context, 404, new { error = "未知端点", path });
        }
        catch (Exception ex)
        {
            try { WriteJson(context, 500, new { error = $"{ex.GetType().Name}: {ex.Message}" }); }
            catch (Exception) { /* 连接已断，忽略 */ }
        }
    }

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
