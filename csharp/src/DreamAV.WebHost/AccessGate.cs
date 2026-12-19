using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace DreamAV.WebHost;

/// <summary>
/// 访问保护验证（主界面与托盘退出共用）。
/// 验证时由 Windows 自带安全桌面（CredUIPromptForWindowsCredentialsW +
/// CREDUIWIN_SECURE_PROMPT）收集 DreamAV 自己的访问密码，再把密码交给本地后端
/// 校验加盐哈希；不要求也不接触 Windows 账户密码，也不自建临时黑屏桌面。
/// </summary>
internal static class AccessGate
{
    private static readonly HttpClient Client = new(new HttpClientHandler { UseProxy = false })
    {
        Timeout = TimeSpan.FromSeconds(310),
    };
    private static Uri? _baseUri;
    private static string _origin = "";
    private static string _session = "";
    private const string SessionEnvName = "DREAMAV_R0_SESSION";

    public sealed record VerifyResult(bool Ok, bool Cancelled, string Token, string Error);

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
        if (string.IsNullOrEmpty(_session))
        {
            // 会话令牌通过核心进程创建子进程时的环境变量传入，不放进命令行参数，
            // 避免被本机其它进程通过命令行枚举直接读取。
            _session = Environment.GetEnvironmentVariable(SessionEnvName) ?? "";
        }
    }

    /// <summary>返回带本地会话 fragment 的页面地址（仅保存在宿主内存与 WebView 地址中）。</summary>
    public static Uri NavigationUri(Uri baseOrLaunchUrl)
    {
        var basePart = baseOrLaunchUrl.GetLeftPart(UriPartial.Authority) + "/";
        if (string.IsNullOrEmpty(_session))
        {
            return new Uri(basePart);
        }
        return new Uri(basePart + "#r0-session=" + Uri.EscapeDataString(_session));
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

    /// <summary>
    /// 在 Windows 自带安全桌面内收集密码，并用本地后端校验 DreamAV 访问密码。
    /// 密码不正确时带着系统错误提示重试（最多 3 次）；用户取消返回 Cancelled。
    /// </summary>
    public static VerifyResult VerifyInteractive(
        string reason = "",
        string title = "需要验证",
        string promptMessage = "请输入 DreamAV 访问密码以继续。",
        string confirmText = "验证")
    {
        var previousError = "";
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var message = string.IsNullOrEmpty(previousError)
                ? promptMessage
                : $"{previousError}\n请重新输入 DreamAV 访问密码（不是 Windows 账户密码）。";
            if (attempt == 0 && !string.IsNullOrWhiteSpace(reason))
            {
                message = $"{message}\n{reason.Trim()}";
            }
            // 登录失败错误码让 Windows 自带安全桌面显示标准错误提示；
            // 实际密码仍由 DreamAV 本地后端校验，不验证 Windows 账户。
            var authError = attempt == 0 ? 0 : 1326;
            var password = SecurePrompt.PromptPassword(
                title, message, attempt == 0 ? confirmText : "重试验证", authError);
            if (password is null)
            {
                return new VerifyResult(false, true, "", "");
            }
            var result = Post("access_verify_password", password);
            if (result is null)
            {
                return new VerifyResult(false, false, "",
                    "无法连接 DreamAV 本地服务，暂时不能验证访问密码。");
            }
            var root = result.Value;
            if (BoolProperty(root, "ok"))
            {
                var token = StringProperty(root, "token") ?? "";
                if (string.IsNullOrEmpty(token))
                {
                    return new VerifyResult(false, false, "", "访问验证未返回有效令牌。");
                }
                return new VerifyResult(true, false, token, "");
            }
            previousError = StringProperty(root, "error") ?? "访问密码不正确。";
            if (BoolProperty(root, "locked"))
            {
                break;
            }
        }
        return new VerifyResult(false, false, "",
            string.IsNullOrEmpty(previousError) ? "访问验证未通过。" : previousError);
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
        // 无论哪种验证方式，都在 Windows 自带安全桌面内输入 DreamAV 自己的访问密码。
        var result = VerifyInteractive(
            "退出后主动防御、后台监控和托盘图标都会停止。",
            "退出 DreamAV",
            "请输入 DreamAV 访问密码确认退出。",
            "退出");
        if (result.Ok)
        {
            return true;
        }
        if (!result.Cancelled && !string.IsNullOrEmpty(result.Error))
        {
            ShowError(result.Error);
        }
        return false;
    }

    /// <summary>
    /// 请求核心防护进程确认退出；核心会独立弹出安全桌面确认/密码框，
    /// 界面进程仅负责发起请求，不能代替用户确认，也不能缓存令牌代确认。
    /// </summary>
    public static bool RequestExit(out bool cancelled, out string error)
    {
        cancelled = false;
        error = "";
        var result = Post("request_exit");
        if (result is null)
        {
            error = "无法向 DreamAV 核心服务提交退出确认，已取消退出。请确认程序仍在运行后重试。";
            return false;
        }
        var root = result.Value;
        if (BoolProperty(root, "ok"))
        {
            return true;
        }
        cancelled = BoolProperty(root, "cancelled");
        error = StringProperty(root, "error") ?? "退出确认未通过";
        return false;
    }

    public static bool RequestExit()
    {
        return RequestExit(out _, out _);
    }
}