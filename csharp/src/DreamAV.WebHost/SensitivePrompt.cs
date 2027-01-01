using System.Text;
using System.Text.Json;

namespace DreamAV.WebHost;

/// <summary>
/// 核心防护进程发起的敏感操作确认（`DreamAV.WebHost.exe --sensitive-confirm`）。
/// 只处理一次 stdin 里的 JSON 请求，把结果以 JSON 写到 stdout：
/// - password 模式：进入 Windows 隔离安全桌面，铺满当前屏幕的模糊暗化背景，
///   显示 DreamAV 自绘密码框收集 DreamAV 访问密码（不是 Windows 账户密码）；
/// - confirm 模式：在同一个独立安全桌面中显示 DreamAV 自绘确认框。
/// 不加载 WebView2、不连接本地 API，与普通网页 UI 隔离。
/// </summary>
internal static class SensitivePrompt
{
    public static int Run()
    {
        try
        {
            string input;
            using (var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8))
            {
                input = reader.ReadToEnd();
            }
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(input) ? "{}" : input);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                Write(new { ok = false, secure = false, cancelled = false, error = "确认请求格式错误" });
                return 2;
            }
            var mode = StringProperty(root, "mode") ?? "confirm";
            var title = StringProperty(root, "title") ?? "DreamAV 安全确认";
            var message = StringProperty(root, "message") ?? "确认执行该敏感操作？";
            var confirm = StringProperty(root, "confirm") ?? "确认";
            var danger = !root.TryGetProperty("danger", out var dangerEl)
                         || dangerEl.ValueKind != JsonValueKind.False;
            if (string.Equals(mode, "password", StringComparison.Ordinal))
            {
                var (value, secure) = SecurePrompt.PromptPasswordEx(title, message, confirm);
                if (value is null)
                {
                    Write(new
                    {
                        ok = false,
                        secure,
                        cancelled = true,
                        password = "",
                        error = secure ? "用户已取消确认" : "安全桌面不可用，已取消操作",
                    });
                    return 0;
                }
                Write(new { ok = true, secure, cancelled = false, password = value, error = "" });
                return 0;
            }
            var (accepted, confirmSecure) = SecurePrompt.ConfirmEx(title, message, confirm, danger);
            Write(new
            {
                ok = accepted && confirmSecure,
                secure = confirmSecure,
                cancelled = !accepted,
                password = "",
                error = !confirmSecure
                    ? "安全桌面不可用，已拒绝该操作"
                    : accepted ? "" : "用户已取消确认",
            });
            return 0;
        }
        catch (Exception ex)
        {
            try
            {
                Write(new
                {
                    ok = false,
                    secure = false,
                    cancelled = false,
                    error = $"{ex.GetType().Name}: {ex.Message}",
                });
            }
            catch
            {
                // 标准输出不可用时只能以非零退出码表示失败。
            }
            return 2;
        }
    }

    private static string? StringProperty(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private static void Write(object payload)
    {
        var json = JsonSerializer.Serialize(payload);
        var bytes = Encoding.UTF8.GetBytes(json);
        using var stdout = Console.OpenStandardOutput();
        stdout.Write(bytes, 0, bytes.Length);
        stdout.Flush();
    }
}