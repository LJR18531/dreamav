using System.Drawing;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace DreamAV.WebHost;

/// <summary>
/// 让原生窗口跟随网页主题：标题栏、窗口底色、WebView2 默认底色、R3 原生告警。
/// 网页在 applyTheme 里发 {type:"dreamav.theme", dark}；首次先按系统应用主题猜测，
/// 避免页面加载前出现一帧亮色标题栏。
/// </summary>
internal static class HostTheme
{
    public static bool IsDark { get; private set; } = DetectSystemDark();

    public static void Apply(Form form, WebView2 webView, bool dark)
    {
        IsDark = dark;
        var background = dark ? Color.FromArgb(11, 16, 23) : Color.White;
        form.BackColor = background;
        try
        {
            webView.DefaultBackgroundColor = background;
        }
        catch (InvalidOperationException)
        {
            // WebView2 尚未初始化时忽略；页面加载后会再次发主题消息。
        }
        ApplyTitleBar(form, dark);
        AlertWindows.SetDark(dark);
    }

    /// <summary>Windows 11/10 的深色标题栏（DwmSetWindowAttribute 20）。</summary>
    public static void ApplyTitleBar(Form form, bool dark)
    {
        if (!form.IsHandleCreated)
        {
            return;
        }
        try
        {
            var value = dark ? 1 : 0;
            _ = DwmSetWindowAttribute(form.Handle, 20, ref value, sizeof(int));
        }
        catch (DllNotFoundException)
        {
            // 极老系统没有 dwmapi，保持默认标题栏。
        }
        catch (EntryPointNotFoundException)
        {
            // 不支持该属性的系统忽略。
        }
    }

    public static bool DetectSystemDark()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            var value = key?.GetValue("AppsUseLightTheme");
            return value is int number && number == 0;
        }
        catch
        {
            return false;
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(
        IntPtr hwnd, int attribute, ref int value, int size);
}

/// <summary>记住主窗口大小/位置/最大化状态，下次直接恢复。</summary>
internal static class WindowStateStore
{
    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DreamAV", "window.json");

    public static void Apply(Form form)
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return;
            }
            using var document = JsonDocument.Parse(File.ReadAllText(FilePath));
            var root = document.RootElement;
            var width = root.TryGetProperty("width", out var w) ? w.GetInt32() : 0;
            var height = root.TryGetProperty("height", out var h) ? h.GetInt32() : 0;
            var left = root.TryGetProperty("left", out var l) ? l.GetInt32() : int.MinValue;
            var top = root.TryGetProperty("top", out var t) ? t.GetInt32() : int.MinValue;
            var maximized = root.TryGetProperty("maximized", out var m) &&
                            m.ValueKind == JsonValueKind.True;
            if (width < 900 || height < 600)
            {
                return;
            }
            var bounds = new Rectangle(left, top, width, height);
            var visible = Screen.AllScreens.Any((screen) =>
                screen.WorkingArea.IntersectsWith(bounds) &&
                bounds.Width >= 400 && bounds.Height >= 300);
            if (!visible)
            {
                return;
            }
            form.StartPosition = FormStartPosition.Manual;
            form.Bounds = bounds;
            if (maximized)
            {
                form.WindowState = FormWindowState.Maximized;
            }
        }
        catch
        {
            // 设置损坏时回到默认居中窗口。
        }
    }

    public static void Save(Form form)
    {
        try
        {
            var bounds = form.WindowState == FormWindowState.Normal
                ? form.Bounds
                : form.RestoreBounds;
            if (bounds.Width < 200 || bounds.Height < 200)
            {
                return;
            }
            var directory = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }
            var payload = JsonSerializer.Serialize(new
            {
                left = bounds.Left,
                top = bounds.Top,
                width = bounds.Width,
                height = bounds.Height,
                maximized = form.WindowState == FormWindowState.Maximized,
            });
            var temp = FilePath + ".tmp";
            File.WriteAllText(temp, payload);
            File.Move(temp, FilePath, true);
        }
        catch
        {
            // 窗口状态保存失败不影响使用。
        }
    }
}
