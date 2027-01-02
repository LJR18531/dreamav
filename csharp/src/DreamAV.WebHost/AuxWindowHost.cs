using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// 独立功能窗口：设置、日志、信任区、隔离区。
/// 每个窗口复用同一个本地 Web 页面，通过 ?window=... 进入单页模式。
/// </summary>
internal static class AuxWindowHost
{
    private static readonly Dictionary<string, Form> Windows = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, WebView2> Views = new(StringComparer.OrdinalIgnoreCase);
    private static Task<CoreWebView2Environment>? _environment;
    private static bool _dark;

    private static readonly Dictionary<string, (string Title, int Width, int Height)> Definitions = new()
    {
        ["settings"] = ("DreamAV · 设置", 1040, 820),
        ["logs"] = ("DreamAV · 日志", 1080, 820),
        ["trust"] = ("DreamAV · 信任区", 1040, 780),
        ["quarantine"] = ("DreamAV · 隔离区", 1040, 780),
    };

    internal static Task<CoreWebView2Environment> GetEnvironmentAsync()
    {
        if (_environment is null || _environment.IsFaulted)
        {
            _environment = CoreWebView2Environment.CreateAsync(
                null, ResolveProfileDirectory(),
                new CoreWebView2EnvironmentOptions("--no-proxy-server --disable-gpu --disable-features=msWebOOUI,msPdfOOUI"));
        }
        return _environment;
    }

    private static string ResolveProfileDirectory()
    {
        // The executable may be in a read-only folder. WebView2 otherwise
        // creates its profile next to the executable, failing before navigation.
        // Honor the explicit override first so diagnostics/tests stay isolated.
        var candidates = new List<string>();
        var configured = Environment.GetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            candidates.Add(configured);
        }
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(local))
        {
            candidates.Add(Path.Combine(local, "DreamAV", "WebView2"));
        }
        candidates.Add(Path.Combine(Path.GetTempPath(), "DreamAV", "WebView2"));
        foreach (var raw in candidates)
        {
            try
            {
                var directory = Path.GetFullPath(raw);
                Directory.CreateDirectory(directory);
                var probe = Path.Combine(directory, $".write-probe-{Environment.ProcessId}-{Guid.NewGuid():N}");
                using (File.Create(probe))
                {
                }
                File.Delete(probe);
                return directory;
            }
            catch
            {
                // Try the next writable location.
            }
        }
        throw new IOException("无法创建可写的 WebView2 用户数据目录。");
    }

    public static void Configure(Uri baseUrl, Form owner, bool dark)
    {
        _dark = dark;
        owner.FormClosed += (_, _) => CloseAll();
    }

    public static void SetTheme(bool dark)
    {
        _dark = dark;
        foreach (var pair in Views)
        {
            if (pair.Value.IsDisposed || pair.Value.CoreWebView2 is null)
            {
                continue;
            }
            HostTheme.Apply(pair.Value.FindForm()!, pair.Value, dark);
        }
    }

    public static void Open(string kind, Uri baseUrl)
    {
        if (!Definitions.TryGetValue(kind, out var definition))
        {
            return;
        }
        if (Windows.TryGetValue(kind, out var existing) && !existing.IsDisposed)
        {
            existing.Activate();
            existing.WindowState = existing.WindowState == FormWindowState.Minimized
                ? FormWindowState.Normal
                : existing.WindowState;
            return;
        }

        var form = new Form
        {
            Text = definition.Title,
            Width = definition.Width,
            Height = definition.Height,
            MinimumSize = new Size(820, 600),
            StartPosition = FormStartPosition.CenterScreen,
            BackColor = _dark ? Color.FromArgb(11, 16, 23) : Color.White,
        };
        var webView = new WebView2 { Dock = DockStyle.Fill };
        form.Controls.Add(webView);
        Windows[kind] = form;
        Views[kind] = webView;
        form.FormClosed += (_, _) =>
        {
            Windows.Remove(kind);
            Views.Remove(kind);
        };
        form.Load += async (_, _) =>
        {
            try
            {
                var environment = await GetEnvironmentAsync();
                await webView.EnsureCoreWebView2Async(environment);
                webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
                webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
                webView.CoreWebView2.Settings.IsZoomControlEnabled = false;
                webView.CoreWebView2.Settings.IsWebMessageEnabled = true;
                HostTheme.Apply(form, webView, _dark);
                var builder = new UriBuilder(baseUrl) { Query = "window=" + Uri.EscapeDataString(kind) };
                webView.CoreWebView2.Navigate(builder.Uri.ToString());
            }
            catch (Exception ex)
            {
                form.Close();
                SecurePrompt.Message($"窗口初始化失败：{ex.Message}", "DreamAV", warning: true);
            }
        };
        form.Show();
    }

    public static void CloseAll()
    {
        foreach (var form in Windows.Values.ToList())
        {
            try
            {
                if (!form.IsDisposed)
                {
                    form.Close();
                }
            }
            catch
            {
                // 关闭窗口失败不阻断主程序退出。
            }
        }
        Windows.Clear();
        Views.Clear();
    }
}
