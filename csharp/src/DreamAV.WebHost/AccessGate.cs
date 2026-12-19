using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// 托盘退出等宿主侧关键操作的访问验证。
/// - windows_secure：由 Python 后端弹出微软 CredUI 安全桌面验证 Windows 凭据；
/// - app_password：在应用隔离桌面输入 DreamAV 访问密码，再交给后端校验。
/// </summary>
internal static class AccessGate
{
    private static readonly HttpClient Client = new(new HttpClientHandler { UseProxy = false })
    {
        Timeout = TimeSpan.FromSeconds(180),
    };
    private static Uri? _baseUri;
    private static string _origin = "";
    private static string _session = "";
    private static string _accessToken = "";

    public static void Configure(Uri launchUrl)
    {
        _baseUri = new Uri(launchUrl.GetLeftPart(UriPartial.Authority) + "/");
        _origin = launchUrl.GetLeftPart(UriPartial.Authority);
        var fragment = launchUrl.Fragment.TrimStart('#');
        foreach (var part in fragment.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var index = part.IndexOf('=');
            if (index > 0 && part[..index] == "r0-session")
            {
                _session = Uri.UnescapeDataString(part[(index + 1)..]);
                break;
            }
        }
    }

    private static JsonElement? Post(string name, params object?[] args)
    {
        if (_baseUri is null)
        {
            return null;
        }
        try
        {
            var payload = JsonSerializer.Serialize(new { args });
            using var request = new HttpRequestMessage(HttpMethod.Post,
                new Uri(_baseUri, "api/" + name));
            request.Headers.TryAddWithoutValidation("Origin", _origin);
            if (!string.IsNullOrEmpty(_session))
            {
                request.Headers.TryAddWithoutValidation("X-DreamAV-R0-Session", _session);
            }
            if (!string.IsNullOrEmpty(_accessToken))
            {
                request.Headers.TryAddWithoutValidation("X-DreamAV-Auth", _accessToken);
            }
            request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var response = Client.Send(request);
            var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
            return document.RootElement.Clone();
        }
        catch
        {
            return null;
        }
    }

    private static string? StringProperty(JsonElement element, string name)
    {
        return element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private static bool BoolProperty(JsonElement element, string name)
    {
        return element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.True;
    }

    private static void ShowError(string message)
    {
        SecurePrompt.Message(message, "DreamAV 访问验证", warning: true);
    }

    /// <summary>返回 true 表示已通过退出验证（或访问保护未启用且用户确认退出）。</summary>
    public static bool AuthorizeExit()
    {
        var status = Post("access_status");
        if (status is null)
        {
            ShowError("无法连接 DreamAV 本地服务，暂时不能确认退出验证。请稍后再试。");
            return false;
        }
        var root = status.Value;
        if (!BoolProperty(root, "enabled"))
        {
            return SecurePrompt.Confirm("退出 DreamAV",
                "退出后主动防御、后台监控和托盘图标都会停止。确认退出？", "退出", true);
        }
        var method = StringProperty(root, "method") ?? "windows_secure";
        if (method == "windows_secure")
        {
            var result = Post("access_verify_windows", "退出 DreamAV");
            if (result is null)
            {
                ShowError("无法启动 Windows 安全桌面验证。请从主界面退出或稍后再试。");
                return false;
            }
            var verified = result.Value;
            if (BoolProperty(verified, "ok"))
            {
                var token = StringProperty(verified, "token") ?? "";
                if (!string.IsNullOrEmpty(token))
                {
                    _accessToken = token;
                }
                return true;
            }
            if (!BoolProperty(verified, "cancelled"))
            {
                ShowError(StringProperty(verified, "error") ?? "Windows 安全验证未通过。");
            }
            return false;
        }
        if (method == "app_password")
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                var password = SecurePrompt.PromptPassword("退出 DreamAV",
                    "请输入 DreamAV 访问密码后退出。",
                    attempt == 0 ? "退出" : "重试验证");
                if (password is null)
                {
                    return false;
                }
                var result = Post("access_verify_password", password);
                if (result is null)
                {
                    ShowError("无法连接 DreamAV 本地服务，暂时不能验证访问密码。");
                    return false;
                }
                if (BoolProperty(result.Value, "ok"))
                {
                    var token = StringProperty(result.Value, "token") ?? "";
                    if (!string.IsNullOrEmpty(token))
                    {
                        _accessToken = token;
                    }
                    return true;
                }
                ShowError(StringProperty(result.Value, "error") ?? "访问密码不正确。");
            }
            return false;
        }
        ShowError("访问验证方式未知，已取消退出。");
        return false;
    }

    /// <summary>
    /// 在用户通过退出验证后通知本地后端“本次退出是用户确认的”。
    /// 后端只有收到该请求才会把宿主退出视为正常退出并停止主动防御；
    /// 任务管理器结束宿主进程、注入 ExitProcess(0) 都不会触发这里。
    /// </summary>
    public static bool RequestExit()
    {
        var result = Post("request_exit");
        return result is not null && BoolProperty(result.Value, "ok");
    }
}
