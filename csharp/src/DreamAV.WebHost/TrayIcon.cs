using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// 托盘图标与右键菜单入口：托盘图标使用 DreamAV 自有品牌标识（靛蓝-紫罗兰渐变圆角方形 +
/// 白色盾牌对勾），与 WebUI 左上角品牌标一致，多尺寸 ICO；右键弹出 DreamAV 自研自绘菜单
/// （TrayMenuForm），不再使用系统默认 ContextMenuStrip。
/// 最小化仍走系统默认行为，托盘只提供快捷入口，不改变窗口生命周期。
/// </summary>
internal static class TrayIcon
{
    private static NotifyIcon? _icon;
    private static TrayMenuForm? _menu;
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
        _icon = new NotifyIcon
        {
            Icon = BuildIcon(),
            Text = "DreamAV — 主动防御与病毒查杀",
            Visible = true,
        };
        _icon.MouseUp += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
            {
                ShowMenu(form, webView);
            }
        };
        _icon.DoubleClick += (_, _) => Show(form);
        form.FormClosed += (_, _) =>
        {
            _menu?.Close();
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
        _icon.BalloonTipText = "主动防御和右下角托盘图标继续运行。右键托盘图标可打开菜单或退出。";
        _icon.BalloonTipIcon = ToolTipIcon.Info;
        _icon.ShowBalloonTip(3500);
    }

    private static void ShowMenu(Form form, WebView2 webView)
    {
        if (_menu is { Visible: true })
        {
            _menu.Close();
            return;
        }
        _menu?.Dispose();
        var menu = new TrayMenuForm(
            openAction: () => Show(form),
            quickScanAction: () =>
            {
                Show(form);
                Execute(webView, "window.__dreamavQuickScan && window.__dreamavQuickScan();");
            },
            panelAction: (panel) =>
            {
                Show(form);
                var safe = panel.Replace("\\", "\\\\").Replace("'", "\\'");
                Execute(webView,
                    $"window.__dreamavOpenPanel && window.__dreamavOpenPanel('{safe}');");
            },
            exitAction: () =>
            {
                // 退出确认必须由核心防护进程独立弹安全桌面完成；界面进程只发起请求。
                if (!AccessGate.RequestExit(out var cancelled, out var error))
                {
                    if (!cancelled)
                    {
                        SecurePrompt.Message(
                            string.IsNullOrWhiteSpace(error)
                                ? "无法向 DreamAV 核心服务提交退出确认，已取消退出。"
                                : error,
                            "退出 DreamAV", warning: true);
                    }
                    return;
                }
                ExitRequested = true;
                form.Close();
                Application.Exit();
            });
        _menu = menu;
        menu.FormClosed += (_, _) =>
        {
            if (ReferenceEquals(_menu, menu))
            {
                _menu = null;
            }
        };
        menu.ShowNearCursor(Cursor.Position);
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

    // ------------------------------------------------------------ 图标绘制

    /// <summary>
    /// 绘制 DreamAV 品牌标识：靛蓝-紫罗兰渐变圆角方形 + 白色盾牌对勾（与 WebUI 品牌标一致），
    /// 归一化到 256 网格。小尺寸下加粗对勾并去掉高光细节，保证任务栏/托盘清晰可辨。
    /// </summary>
    internal static void DrawBrandMark(Graphics g, RectangleF rect, bool small = false)
    {
        if (rect.Width <= 0 || rect.Height <= 0)
        {
            return;
        }
        var state = g.Save();
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.TranslateTransform(rect.X, rect.Y);
        g.ScaleTransform(rect.Width / 256f, rect.Height / 256f);

        // 圆角方形品牌底板：靛蓝 → 紫罗兰，左上柔光 + 细内描边。
        const float radius = 58f;
        using var tile = new GraphicsPath();
        tile.AddArc(6f, 6f, radius * 2f, radius * 2f, 180f, 90f);
        tile.AddArc(250f - radius * 2f, 6f, radius * 2f, radius * 2f, 270f, 90f);
        tile.AddArc(250f - radius * 2f, 250f - radius * 2f, radius * 2f, radius * 2f, 0f, 90f);
        tile.AddArc(6f, 250f - radius * 2f, radius * 2f, radius * 2f, 90f, 90f);
        tile.CloseFigure();

        using (var fill = new LinearGradientBrush(
                   new RectangleF(0f, 0f, 256f, 256f),
                   Color.FromArgb(99, 102, 241), Color.FromArgb(109, 40, 217), 52f))
        {
            g.FillPath(fill, tile);
        }
        var tileClip = g.Save();
        g.SetClip(tile, CombineMode.Intersect);
        if (!small)
        {
            using var glowPath = new GraphicsPath();
            glowPath.AddEllipse(-38f, -62f, 236f, 196f);
            using var glow = new PathGradientBrush(glowPath)
            {
                CenterColor = Color.FromArgb(58, 255, 255, 255),
                SurroundColors = new[] { Color.FromArgb(0, 255, 255, 255) },
            };
            g.FillPath(glow, glowPath);
            using var coolPath = new GraphicsPath();
            coolPath.AddEllipse(150f, 152f, 150f, 150f);
            using var cool = new PathGradientBrush(coolPath)
            {
                CenterColor = Color.FromArgb(50, 56, 189, 248),
                SurroundColors = new[] { Color.FromArgb(0, 56, 189, 248) },
            };
            g.FillPath(cool, coolPath);
        }
        g.Restore(tileClip);

        // 白色盾牌 + 品牌靛蓝对勾。
        using var shield = new GraphicsPath();
        shield.AddLine(128f, 54f, 184f, 75f);
        shield.AddLine(184f, 75f, 184f, 136f);
        shield.AddBezier(184f, 136f, 184f, 168f, 161f, 193f, 128f, 207f);
        shield.AddBezier(128f, 207f, 95f, 193f, 72f, 168f, 72f, 136f);
        shield.AddLine(72f, 136f, 72f, 75f);
        shield.CloseFigure();

        using (var shieldFill = new LinearGradientBrush(
                   new RectangleF(72f, 54f, 112f, 153f),
                   Color.FromArgb(255, 255, 255), Color.FromArgb(235, 238, 255), 90f))
        {
            g.FillPath(shieldFill, shield);
        }

        using (var check = new Pen(Color.FromArgb(67, 56, 202), small ? 28f : 21f)
               {
                   StartCap = LineCap.Round,
                   EndCap = LineCap.Round,
                   LineJoin = LineJoin.Round,
               })
        {
            g.DrawLines(check, new[]
            {
                new PointF(96f, 132f),
                new PointF(119f, 155f),
                new PointF(166f, 103f),
            });
        }

        using (var edge = new Pen(Color.FromArgb(small ? 60 : 42, 39, 32, 120), small ? 4f : 3f)
               {
                   LineJoin = LineJoin.Round,
               })
        {
            g.DrawPath(edge, tile);
        }
        if (!small)
        {
            using var inner = new Pen(Color.FromArgb(36, 255, 255, 255), 3f);
            using var innerPath = new GraphicsPath();
            innerPath.AddArc(12f, 12f, radius * 2f - 12f, radius * 2f - 12f, 180f, 90f);
            innerPath.AddArc(244f - radius * 2f + 12f, 12f, radius * 2f - 12f, radius * 2f - 12f, 270f, 90f);
            innerPath.AddArc(244f - radius * 2f + 12f, 244f - radius * 2f + 12f, radius * 2f - 12f, radius * 2f - 12f, 0f, 90f);
            innerPath.AddArc(12f, 244f - radius * 2f + 12f, radius * 2f - 12f, radius * 2f - 12f, 90f, 90f);
            g.DrawPath(inner, innerPath);
        }
        g.Restore(state);
    }

    internal static Bitmap RenderIconBitmap(int size)
    {
        var bitmap = new Bitmap(size, size, PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bitmap);
        g.Clear(Color.Transparent);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.CompositingQuality = CompositingQuality.HighQuality;
        // 四周留 2% 呼吸空间，避免贴边。
        var pad = size * 0.02f;
        DrawBrandMark(g, new RectangleF(pad, pad, size - pad * 2, size - pad * 2), small: size <= 24);
        return bitmap;
    }

    private static byte[]? _iconBytes;
    private static readonly List<Stream> OpenIconStreams = new();

    private static Icon BuildIcon()
        => CreateIcon(SystemInformation.SmallIconSize);

    /// <summary>主窗口标题栏 / 任务栏使用的图标（选 64px 帧，高分屏更清晰）。</summary>
    internal static Icon CreateWindowIcon()
        => CreateIcon(new Size(64, 64));

    private static Icon CreateIcon(Size size)
    {
        _iconBytes ??= BuildIconBytes();
        var stream = new MemoryStream(_iconBytes, writable: false);
        OpenIconStreams.Add(stream);
        return new Icon(stream, size);
    }

    /// <summary>完整多尺寸 ICO 字节（16~256），也用于生成 ApplicationIcon 资源。</summary>
    internal static byte[] BuildIconBytes()
    {
        int[] sizes = { 16, 20, 24, 32, 40, 48, 64, 128, 256 };
        var frames = new List<byte[]>();
        var widths = new List<int>();
        foreach (var size in sizes)
        {
            using var bitmap = RenderIconBitmap(size);
            frames.Add(EncodeDib(bitmap));
            widths.Add(size);
        }
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((short)0);
            writer.Write((short)1);
            writer.Write((short)frames.Count);
            var offset = 6 + 16 * frames.Count;
            for (var i = 0; i < frames.Count; i++)
            {
                var size = widths[i];
                writer.Write((byte)(size >= 256 ? 0 : size));
                writer.Write((byte)(size >= 256 ? 0 : size));
                writer.Write((byte)0);
                writer.Write((byte)0);
                writer.Write((short)1);
                writer.Write((short)32);
                writer.Write(frames[i].Length);
                writer.Write(offset);
                offset += frames[i].Length;
            }
            foreach (var frame in frames)
            {
                writer.Write(frame);
            }
        }
        return stream.ToArray();
    }

    /// <summary>把 32bpp 位图编码成 ICO 内部的 BMP DIB（含 AND 掩码）。</summary>
    private static byte[] EncodeDib(Bitmap bitmap)
    {
        var w = bitmap.Width;
        var h = bitmap.Height;
        var pixels = new byte[w * h * 4];
        var data = bitmap.LockBits(new Rectangle(0, 0, w, h),
            ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var stride = data.Stride;
            for (var y = 0; y < h; y++)
            {
                Marshal.Copy(IntPtr.Add(data.Scan0, y * stride), pixels, y * w * 4, w * 4);
            }
        }
        finally
        {
            bitmap.UnlockBits(data);
        }
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms);
        // BITMAPINFOHEADER：高度为 XOR 位图 + AND 掩码的总高度。
        bw.Write(40);
        bw.Write(w);
        bw.Write(h * 2);
        bw.Write((short)1);
        bw.Write((short)32);
        bw.Write(0);
        bw.Write(0);
        bw.Write(0);
        bw.Write(0);
        bw.Write(0);
        bw.Write(0);
        // 像素自下而上，BGRA。
        for (var y = h - 1; y >= 0; y--)
        {
            bw.Write(pixels, y * w * 4, w * 4);
        }
        // AND 掩码：1 表示透明，行按 4 字节对齐。
        var maskStride = ((w + 31) / 32) * 4;
        var mask = new byte[maskStride * h];
        for (var y = 0; y < h; y++)
        {
            var srcY = h - 1 - y;
            for (var x = 0; x < w; x++)
            {
                if (pixels[(srcY * w + x) * 4 + 3] < 16)
                {
                    mask[y * maskStride + (x >> 3)] |= (byte)(0x80 >> (x & 7));
                }
            }
        }
        bw.Write(mask);
        bw.Flush();
        return ms.ToArray();
    }
}