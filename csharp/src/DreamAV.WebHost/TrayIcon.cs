using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// 托盘图标：显示主窗口、快速扫描、退出。图标用代码画一个简化盾牌，不依赖外部资源。
/// 最小化仍走系统默认行为，托盘只提供快捷入口，不改变窗口生命周期。
/// </summary>
internal static class TrayIcon
{
    private static NotifyIcon? _icon;
    private static bool _installed;
    private static bool _backgroundNoticeShown;

    public static bool ExitRequested { get; private set; }

    public static void Install(Form form, WebView2 webView)
    {
        if (_installed)
        {
            return;
        }
        _installed = true;
        var menu = new ContextMenuStrip();
        var showItem = new ToolStripMenuItem("打开 DreamAV");
        showItem.Click += (_, _) => Show(form);
        var scanItem = new ToolStripMenuItem("快速扫描");
        scanItem.Click += (_, _) =>
        {
            Show(form);
            Execute(webView, "window.__dreamavQuickScan && window.__dreamavQuickScan();");
        };
        var exitItem = new ToolStripMenuItem("退出 DreamAV");
        exitItem.Click += (_, _) =>
        {
            if (!AccessGate.AuthorizeExit())
            {
                return;
            }
            if (!AccessGate.RequestExit())
            {
                SecurePrompt.Message(
                    "无法向 DreamAV 本地服务提交退出确认，已取消退出。\n请确认程序仍在运行后重试。",
                    "退出 DreamAV", warning: true);
                return;
            }
            ExitRequested = true;
            form.Close();
            Application.Exit();
        };
        menu.Items.Add(showItem);
        menu.Items.Add(scanItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _icon = new NotifyIcon
        {
            Icon = BuildIcon(),
            Text = "DreamAV",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _icon.DoubleClick += (_, _) => Show(form);
        form.FormClosed += (_, _) =>
        {
            if (_icon is not null)
            {
                _icon.Visible = false;
                _icon.Dispose();
                _icon = null;
            }
        };
    }

    public static void NotifyBackground()
    {
        if (_icon is null || _backgroundNoticeShown)
        {
            return;
        }
        _backgroundNoticeShown = true;
        _icon.BalloonTipTitle = "DreamAV 仍在后台运行";
        _icon.BalloonTipText = "防护和托盘图标继续运行。右键托盘图标可退出。";
        _icon.BalloonTipIcon = ToolTipIcon.Info;
        _icon.ShowBalloonTip(3500);
    }

    private static void Show(Form form)
    {
        if (form.WindowState == FormWindowState.Minimized)
        {
            form.WindowState = FormWindowState.Normal;
        }
        form.Show();
        form.Activate();
        form.BringToFront();
    }

    private static void Execute(WebView2 webView, string script)
    {
        try
        {
            _ = webView.CoreWebView2.ExecuteScriptAsync(script);
        }
        catch (InvalidOperationException)
        {
            // 页面尚未加载完成时忽略。
        }
    }

    private static Icon BuildIcon()
    {
        using var bitmap = new Bitmap(32, 32);
        using (var graphics = Graphics.FromImage(bitmap))
        {
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            graphics.Clear(Color.Transparent);
            using var brush = new LinearGradientBrush(
                new Rectangle(2, 2, 28, 28),
                Color.FromArgb(79, 70, 229),
                Color.FromArgb(129, 140, 248),
                45f);
            using var path = new GraphicsPath();
            path.AddPolygon(new[]
            {
                new PointF(16, 3),
                new PointF(27, 8),
                new PointF(27, 16),
                new PointF(16, 29),
                new PointF(5, 16),
                new PointF(5, 8),
            });
            graphics.FillPath(brush, path);
            using var pen = new Pen(Color.White, 2.2f);
            graphics.DrawLines(pen, new[]
            {
                new PointF(10, 15),
                new PointF(14, 19),
                new PointF(22, 11),
            });
        }
        var handle = bitmap.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(handle).Clone();
        }
        finally
        {
            _ = DestroyIcon(handle);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr handle);
}
