using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// WebView2 宿主：一个极薄的窗口壳，把本地 API 服务提供的页面装进原生 WebView2。
///
/// 为什么自己写宿主而不是用 pywebview：
/// pywebview 6.x + pythonnet 3.x 在 Windows 上会因序列化 window.native 而无限递归
/// （maximum recursion depth exceeded），窗口起不来。自建宿主只有几十行，
/// 且 WebView2 是微软官方控件，行为可预期。
///
/// 拖入文件的绝对路径：网页 JS 的 File 对象按 Chromium 标准不暴露路径，
/// 但 WebView2 有官方通道 —— 网页调用
/// <c>chrome.webview.postMessageWithAdditionalObjects(json, [File, ...])</c>，
/// 宿主在 <see cref="CoreWebView2.WebMessageReceived"/> 的
/// <c>AdditionalObjects</c> 里拿到 <see cref="CoreWebView2File"/>，其
/// <see cref="CoreWebView2File.Path"/> 就是真实绝对路径。宿主再把路径以
/// <c>PostWebMessageAsJson</c> 发回页面。
///
/// R3 弹窗：页面把 <c>{type:"dreamav.alert", level, ...}</c> 用
/// <c>chrome.webview.postMessage</c> 发来；低级别警告显示在屏幕右下角（不抢焦点），
/// 紧急事件显示在屏幕正中、红色标题，并可直接点处置按钮（回调页面执行 guard_decide）。
///
/// 用法：DreamAV.WebHost.exe http://127.0.0.1:PORT/
/// </summary>
internal static class Program
{
    private const string DropRequestType = "dreamav.drop.request";
    private const string DropResponseType = "dreamav.drop.response";
    private const string AlertType = "dreamav.alert";
    private const string ThemeType = "dreamav.theme";
    private const string ScanType = "dreamav.scan";
    private const string WindowType = "dreamav.window";
    private const string ConfirmType = "dreamav.confirm";
    private const string AccessVerifyType = "dreamav.access.verify";
    private const string AccessVerifyResultType = "dreamav.access.verify.result";
    private const string PickType = "dreamav.pick";
    private const string PickResultType = "dreamav.pick.result";
    private static Uri? _baseUrl;

    [STAThread]
    private static void Main(string[] args)
    {
        if (args.Length > 0 && string.Equals(args[0], "--toast", StringComparison.Ordinal))
        {
            // 命令行原生 Toast：供 Guard/高级防护/计划任务等后台进程调用，不启动窗口。
            // 参数：--toast <标题> [正文]
            var toastTitle = args.Length > 1 ? args[1] : "DreamAV 安全提醒";
            var toastMessage = args.Length > 2 ? args[2] : "";
            Environment.ExitCode = NativeToast.Show(toastTitle, toastMessage) ? 0 : 2;
            return;
        }
        if (args.Length > 0 && string.Equals(args[0], "--sensitive-confirm", StringComparison.Ordinal))
        {
            // 由核心防护进程拉起的独立安全桌面确认子进程；不初始化 WebView2/主窗口。
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            ApplicationConfiguration.Initialize();
            Environment.ExitCode = SensitivePrompt.Run();
            return;
        }
        ProcessHardening.Apply();
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        ApplicationConfiguration.Initialize();

        var url = args.Length > 0 && Uri.TryCreate(args[0], UriKind.Absolute, out var parsed)
            ? parsed
            : new Uri("http://127.0.0.1:18083/");
        AccessGate.Configure(url);
        // 页面需要 #r0-session fragment 才能调用本地 API；命令行只拿到不带的地址，
        // 真正的令牌由核心通过 DREAMAV_R0_SESSION 环境变量交给本进程。
        _baseUrl = AccessGate.NavigationUri(url);

        var dark = HostTheme.IsDark;
        var form = new Form
        {
            Text = "DreamAV",
            Icon = TrayIcon.CreateWindowIcon(),
            Width = 1360,
            Height = 880,
            MinimumSize = new Size(1100, 700),
            BackColor = dark ? Color.FromArgb(11, 16, 23) : Color.White,
            StartPosition = FormStartPosition.CenterScreen,
        };
        var check = Environment.GetEnvironmentVariable("DREAMAV_UI_CHECK") == "1";
        if (!check) WindowStateStore.Apply(form);
        AuxWindowHost.Configure(url, form, dark);

        var webView = new WebView2 { Dock = DockStyle.Fill };
        form.Controls.Add(webView);
        var loading = new Label {
            Dock = DockStyle.Fill, Text = "DreamAV  ·  正在打开本地扫描界面…",
            ForeColor = dark ? Color.White : Color.FromArgb(39, 65, 110),
            BackColor = form.BackColor, TextAlign = ContentAlignment.MiddleCenter,
        };
        form.Controls.Add(loading);
        loading.BringToFront();
        var closing = false;
        using var deadline = new System.Windows.Forms.Timer { Interval = 30000 };
        void Finish(int code)
        {
            if (closing || form.IsDisposed) return;
            closing = true;
            deadline.Stop();
            Environment.ExitCode = code;
            // Never hide a failed startup in the tray. A nonzero exit lets
            // the original backend open the local page in the default browser.
            form.BeginInvoke(new Action(form.Close));
        }
        deadline.Tick += (_, _) => Finish(2);
        using var showEvent = OpenShowEvent();
        using var activate = new System.Windows.Forms.Timer { Interval = 200 };
        int activations = 0;
        activate.Tick += (_, _) =>
        {
            if (!closing && showEvent?.WaitOne(0) == true)
            {
                TrayIcon.Show(form);
                activations++;
            }
        };
        if (showEvent is not null) activate.Start();
        TrayIcon.Install(form, webView);
        form.FormClosing += (_, e) =>
        {
            // 点关闭只收进托盘；真正退出由托盘菜单显式发起。
            if (!closing && !TrayIcon.ExitRequested && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                form.Hide();
                TrayIcon.NotifyBackground();
            }
        };
        form.FormClosed += (_, _) => { if (!check && !closing) WindowStateStore.Save(form); };

        form.Load += async (_, _) =>
        {
            try
            {
                deadline.Start();
                var environment = await AuxWindowHost.GetEnvironmentAsync();
                await webView.EnsureCoreWebView2Async(environment);
                if (closing || form.IsDisposed) return;

                webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
                webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
                webView.CoreWebView2.Settings.IsZoomControlEnabled = false;
                // 网页通过 chrome.webview.postMessage 与宿主通信（拖入路径 / R3 弹窗依赖它）。
                webView.CoreWebView2.Settings.IsWebMessageEnabled = true;
                webView.CoreWebView2.WebMessageReceived += (_, e) => OnWebMessageReceived(webView, form, e);
                webView.CoreWebView2.ProcessFailed += (_, failure) =>
                {
                    if (failure.ProcessFailedKind is CoreWebView2ProcessFailedKind.BrowserProcessExited
                        or CoreWebView2ProcessFailedKind.RenderProcessExited
                        or CoreWebView2ProcessFailedKind.RenderProcessUnresponsive) Finish(3);
                };
                if (check) await UiCheck.ObserveAsync(webView.CoreWebView2);
                webView.CoreWebView2.NavigationCompleted += async (_, nav) =>
                {
                    if (closing || form.IsDisposed) return;
                    if (!nav.IsSuccess || nav.HttpStatusCode >= 400) { Finish(4); return; }
                    try
                    {
                        var core = webView.CoreWebView2;
                        var rendered = await core.ExecuteScriptAsync("Boolean(window.DreamAVBridge && document.querySelector('.app') && getComputedStyle(document.querySelector('.app')).display !== 'block' && !document.documentElement.dataset.bootError)");
                        if (rendered != "true") { Finish(5); return; }
                        deadline.Stop();
                        loading.Hide();
                        if (check) Finish(await UiCheck.RunAsync(core, () => activations));
                    }
                    catch (Exception) { Finish(6); }
                };
                HostTheme.Apply(form, webView, HostTheme.IsDark);
                webView.CoreWebView2.Navigate(_baseUrl.ToString());
            }
            catch (Exception)
            {
                Finish(7);
            }
        };

        Application.Run(form);
    }

    private static EventWaitHandle? OpenShowEvent()
    {
        var name = Environment.GetEnvironmentVariable("DREAMAV_SHOW_EVENT");
        if (name is not (@"Local\DreamAV.Desktop.v1.Show" or @"Local\DreamAV.Desktop.v1.UiCheck.Show")) return null;
        try { return EventWaitHandle.OpenExisting(name); }
        catch (WaitHandleCannotBeOpenedException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// 处理网页发来的消息：拖入路径请求，或 R3 弹窗。
    /// </summary>
    private static void OnWebMessageReceived(WebView2 webView, Form owner, CoreWebView2WebMessageReceivedEventArgs e)
    {
        JsonDocument? document = null;
        try
        {
            document = JsonDocument.Parse(e.WebMessageAsJson);
            var root = document.RootElement;
            // 网页用 postMessage(JSON.stringify(...)) 发送时，WebMessageAsJson 是「JSON 字符串」，
            // 需要再解析一次才能拿到对象（之前只判断 Object 会静默丢弃所有消息）。
            if (root.ValueKind == JsonValueKind.String)
            {
                var text = root.GetString();
                if (string.IsNullOrWhiteSpace(text))
                {
                    return;
                }
                document.Dispose();
                document = JsonDocument.Parse(text);
                root = document.RootElement;
            }
            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }
            var type = root.TryGetProperty("type", out var typeElement)
                ? typeElement.GetString()
                : null;

            if (string.Equals(type, AlertType, StringComparison.Ordinal))
            {
                AlertWindows.Handle(webView, owner, root);
                return;
            }
            if (string.Equals(type, ThemeType, StringComparison.Ordinal))
            {
                var dark = root.TryGetProperty("dark", out var darkElement) &&
                           darkElement.ValueKind == JsonValueKind.True;
                HostTheme.Apply(owner, webView, dark);
                AuxWindowHost.SetTheme(dark);
                return;
            }
            if (string.Equals(type, ScanType, StringComparison.Ordinal))
            {
                var state = root.TryGetProperty("state", out var stateElement)
                    ? stateElement.GetString() ?? "idle"
                    : "idle";
                var percent = root.TryGetProperty("percent", out var percentElement) &&
                              percentElement.TryGetDouble(out var value) ? value : -1;
                TaskbarProgress.Set(owner, state, percent);
                // 窗口不在前台时才弹结果提示，避免用户正看着界面时重复打扰。
                if ((state == "done" || state == "error") && Form.ActiveForm != owner)
                {
                    var scanned = root.TryGetProperty("scanned", out var scannedElement) &&
                                  scannedElement.TryGetInt32(out var count) ? count : 0;
                    var threats = root.TryGetProperty("threats", out var threatsElement) &&
                                  threatsElement.TryGetInt32(out var bad) ? bad : 0;
                    if (state == "error")
                    {
                        AlertWindows.Notify(owner, "扫描出错", "打开主窗口查看错误原因。");
                    }
                    else if (threats > 0)
                    {
                        AlertWindows.Notify(owner, $"扫描完成：发现 {threats} 个威胁",
                            $"已扫描 {scanned} 个文件，打开主窗口查看详情。");
                    }
                }
                return;
            }
            if (string.Equals(type, ConfirmType, StringComparison.Ordinal))
            {
                var confirmRequestId = root.TryGetProperty("requestId", out var confirmRequestElement)
                    ? confirmRequestElement.GetString() ?? ""
                    : "";
                var title = root.TryGetProperty("title", out var titleElement)
                    ? titleElement.GetString() ?? "安全确认"
                    : "安全确认";
                var message = root.TryGetProperty("message", out var messageElement)
                    ? messageElement.GetString() ?? ""
                    : "";
                var confirmText = root.TryGetProperty("confirmText", out var confirmElement)
                    ? confirmElement.GetString() ?? "继续"
                    : "继续";
                var danger = !root.TryGetProperty("danger", out var dangerElement)
                    || dangerElement.ValueKind != JsonValueKind.False;
                var accepted = SecurePrompt.Confirm(title, message, confirmText, danger);
                var confirmResponse = JsonSerializer.Serialize(new
                {
                    type = ConfirmType + ".result",
                    requestId = confirmRequestId,
                    ok = accepted,
                });
                try
                {
                    webView.CoreWebView2.PostWebMessageAsJson(confirmResponse);
                }
                catch (InvalidOperationException)
                {
                    // 页面已关闭。
                }
                return;
            }
            if (string.Equals(type, AccessVerifyType, StringComparison.Ordinal))
            {
                var verifyId = root.TryGetProperty("requestId", out var requestElement)
                    ? requestElement.GetString() ?? ""
                    : "";
                var verifyReason = root.TryGetProperty("reason", out var reasonElement)
                    ? reasonElement.GetString() ?? ""
                    : "";
                // 独立安全桌面会阻塞等待用户输入，不能卡住 WebView2 的 UI 线程。
                Task.Run(() =>
                {
                    var result = AccessGate.VerifyInteractive(verifyReason);
                    var response = JsonSerializer.Serialize(new
                    {
                        type = AccessVerifyResultType,
                        requestId = verifyId,
                        ok = result.Ok,
                        cancelled = result.Cancelled,
                        token = result.Token,
                        error = result.Error,
                    });
                    try
                    {
                        owner.BeginInvoke(() =>
                        {
                            try
                            {
                                webView.CoreWebView2.PostWebMessageAsJson(response);
                            }
                            catch (InvalidOperationException)
                            {
                                // 页面已关闭。
                            }
                        });
                    }
                    catch (InvalidOperationException)
                    {
                        // 主窗口已关闭。
                    }
                });
                return;
            }
            if (string.Equals(type, WindowType, StringComparison.Ordinal))
            {
                var kind = root.TryGetProperty("window", out var windowElement)
                    ? windowElement.GetString() ?? ""
                    : "";
                if (_baseUrl is not null)
                {
                    AuxWindowHost.Open(kind, _baseUrl);
                }
                return;
            }
            if (string.Equals(type, PickType, StringComparison.Ordinal))
            {
                HandlePickRequest(webView, owner, root);
                return;
            }
            if (!string.Equals(type, DropRequestType, StringComparison.Ordinal))
            {
                return;
            }

            var requestId = root.TryGetProperty("requestId", out var idElement)
                ? idElement.GetString()
                : null;

            var paths = new List<string>();
            string? error = null;
            try
            {
                if (e.AdditionalObjects is not null)
                {
                    foreach (var item in e.AdditionalObjects)
                    {
                        // 只有 File 会被 WebView2 转成 CoreWebView2File；null 项直接跳过。
                        if (item is CoreWebView2File file && !string.IsNullOrWhiteSpace(file.Path))
                        {
                            paths.Add(file.Path);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }

            var response = JsonSerializer.Serialize(new
            {
                type = DropResponseType,
                requestId,
                paths,
                error,
            });
            try
            {
                webView.CoreWebView2.PostWebMessageAsJson(response);
            }
            catch (InvalidOperationException)
            {
                // 页面已跳转/关闭，忽略即可。
            }
        }
        catch (JsonException)
        {
            // 非法 JSON 静默忽略，不能影响宿主。
        }
        finally
        {
            document?.Dispose();
        }
    }

    /// <summary>
    /// 在降权的界面进程内显示系统文件/目录选择框，结果通过 WebMessage 返回页面；
    /// 核心 Python 进程因此不需要创建任何 GUI 窗口。
    /// </summary>
    private static void HandlePickRequest(WebView2 webView, Form owner, JsonElement root)
    {
        var requestId = root.TryGetProperty("requestId", out var idElement)
            ? idElement.GetString() ?? ""
            : "";
        var kind = root.TryGetProperty("kind", out var kindElement)
            ? kindElement.GetString() ?? "files"
            : "files";
        var multiple = root.TryGetProperty("multiple", out var multipleElement)
                       && multipleElement.ValueKind == JsonValueKind.True;
        var title = root.TryGetProperty("title", out var titleElement)
            ? titleElement.GetString() ?? ""
            : "";
        var filter = root.TryGetProperty("filter", out var filterElement)
            ? filterElement.GetString()
            : null;
        var folders = string.Equals(kind, "folders", StringComparison.OrdinalIgnoreCase);
        var paths = Array.Empty<string>();
        string? error = null;
        try
        {
            paths = NativePicker.Pick(owner.IsHandleCreated ? owner.Handle : IntPtr.Zero,
                folders, multiple, title, filter);
        }
        catch (Exception ex)
        {
            error = $"{ex.GetType().Name}: {ex.Message}";
        }
        var response = JsonSerializer.Serialize(new
        {
            type = PickResultType,
            requestId,
            ok = error is null,
            paths,
            error,
        });
        try
        {
            webView.CoreWebView2.PostWebMessageAsJson(response);
        }
        catch (InvalidOperationException)
        {
            // 页面已关闭。
        }
    }
}
