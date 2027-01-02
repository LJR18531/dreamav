using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// 托盘图标与右键菜单入口：托盘图标使用 DreamAV 自有品牌标识（「星芒护盾」——靛蓝渐变圆角方形 +
/// 白色盾牌内嵌字母 D + 右上角四芒星），与 WebUI 左上角品牌标一致，多尺寸 ICO；右键弹出 DreamAV 自研自绘菜单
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

    internal static void Show(Form form)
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
    /// 绘制 DreamAV 品牌标识「星芒护盾」：靛蓝渐变圆角方形 + 白色盾牌 + 盾牌内嵌字母 D，
    /// 右上角点缀代表“Dream”的四芒星，与 WebUI 左上角品牌标一致。归一化到 256 网格。
    /// 小尺寸下保留厚实的 D 字孔洞并把星芒简化为光点，保证任务栏/托盘清晰可辨。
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

        // 圆角方形品牌底板：明亮靛蓝 → 深海靛蓝，左上柔光 + 细内描边。
        const float radius = 58f;
        using var tile = new GraphicsPath();
        tile.AddArc(6f, 6f, radius * 2f, radius * 2f, 180f, 90f);
        tile.AddArc(250f - radius * 2f, 6f, radius * 2f, radius * 2f, 270f, 90f);
        tile.AddArc(250f - radius * 2f, 250f - radius * 2f, radius * 2f, radius * 2f, 0f, 90f);
        tile.AddArc(6f, 250f - radius * 2f, radius * 2f, radius * 2f, 90f, 90f);
        tile.CloseFigure();

        using (var fill = new LinearGradientBrush(
                   new RectangleF(0f, 0f, 256f, 256f),
                   Color.FromArgb(100, 140, 255), Color.FromArgb(42, 86, 214), 52f))
        {
            g.FillPath(fill, tile);
        }
        var tileClip = g.Save();
        g.SetClip(tile, CombineMode.Intersect);
        if (!small)
        {
            using var glowPath = new GraphicsPath();
            glowPath.AddEllipse(-42f, -70f, 240f, 200f);
            using var glow = new PathGradientBrush(glowPath)
            {
                CenterColor = Color.FromArgb(58, 255, 255, 255),
                SurroundColors = new[] { Color.FromArgb(0, 255, 255, 255) },
            };
            g.FillPath(glow, glowPath);
            using var coolPath = new GraphicsPath();
            coolPath.AddEllipse(146f, 158f, 148f, 148f);
            using var cool = new PathGradientBrush(coolPath)
            {
                CenterColor = Color.FromArgb(46, 124, 192, 255),
                SurroundColors = new[] { Color.FromArgb(0, 124, 192, 255) },
            };
            g.FillPath(cool, coolPath);
        }
        g.Restore(tileClip);

        // 白色盾牌：更饱满的宽肩轮廓，整体放大并左移一点，为右上角星芒留出呼吸空间。
        using var shield = new GraphicsPath();
        shield.StartFigure();
        shield.AddBezier(112f, 40f, 132f, 52f, 158f, 60f, 178f, 62f);
        shield.AddBezier(178f, 62f, 186f, 63f, 192f, 68f, 192f, 76f);
        shield.AddLine(192f, 76f, 192f, 118f);
        shield.AddBezier(192f, 118f, 192f, 158f, 168f, 194f, 118f, 219f);
        shield.AddBezier(118f, 219f, 115f, 220.5f, 109f, 220.5f, 106f, 219f);
        shield.AddBezier(106f, 219f, 56f, 194f, 32f, 158f, 32f, 118f);
        shield.AddLine(32f, 118f, 32f, 76f);
        shield.AddBezier(32f, 76f, 32f, 68f, 38f, 63f, 46f, 62f);
        shield.AddBezier(46f, 62f, 66f, 60f, 92f, 52f, 112f, 40f);
        shield.CloseFigure();

        using (var shieldFill = new LinearGradientBrush(
                   new RectangleF(32f, 40f, 160f, 180f),
                   Color.FromArgb(255, 255, 255), Color.FromArgb(233, 241, 255), 90f))
        {
            g.FillPath(shieldFill, shield);
        }

        // 盾牌内的「D」：代表 DreamAV 的首字母，实心字身 + 镂空字腔，小尺寸下轮廓依然清楚。
        using (var dGlyph = new GraphicsPath(FillMode.Alternate))
        {
            dGlyph.StartFigure();
            dGlyph.AddLine(84f, 76f, 110f, 76f);
            dGlyph.AddBezier(110f, 76f, 138f, 76f, 161f, 98f, 161f, 127f);
            dGlyph.AddBezier(161f, 127f, 161f, 156f, 138f, 178f, 110f, 178f);
            dGlyph.AddLine(110f, 178f, 84f, 178f);
            dGlyph.AddBezier(84f, 178f, 79.6f, 178f, 76f, 174.4f, 76f, 170f);
            dGlyph.AddLine(76f, 170f, 76f, 84f);
            dGlyph.AddBezier(76f, 84f, 76f, 79.6f, 79.6f, 76f, 84f, 76f);
            dGlyph.CloseFigure();

            dGlyph.StartFigure();
            dGlyph.AddLine(101f, 101f, 110f, 101f);
            dGlyph.AddBezier(110f, 101f, 124.5f, 101f, 136f, 112.5f, 136f, 127f);
            dGlyph.AddBezier(136f, 127f, 136f, 141.5f, 124.5f, 153f, 110f, 153f);
            dGlyph.AddLine(110f, 153f, 101f, 153f);
            dGlyph.CloseFigure();

            using var dBrush = new SolidBrush(Color.FromArgb(43, 85, 214));
            g.FillPath(dBrush, dGlyph);
        }

        // 右上角星芒：代表 Dream 的灵感与警惕之光；小尺寸简化为光点。
        using (var starFill = new SolidBrush(Color.FromArgb(213, 231, 255)))
        {
            if (small)
            {
                g.FillEllipse(starFill, 200f, 34f, 24f, 24f);
            }
            else
            {
                using var star = new GraphicsPath();
                star.StartFigure();
                star.AddBezier(212f, 25f, 214.6f, 38.4f, 219.6f, 43.4f, 233f, 46f);
                star.AddBezier(233f, 46f, 219.6f, 48.6f, 214.6f, 53.6f, 212f, 67f);
                star.AddBezier(212f, 67f, 209.4f, 53.6f, 204.4f, 48.6f, 191f, 46f);
                star.AddBezier(191f, 46f, 204.4f, 43.4f, 209.4f, 38.4f, 212f, 25f);
                star.CloseFigure();
                g.FillPath(starFill, star);
            }
        }

        using (var edge = new Pen(Color.FromArgb(small ? 60 : 42, 24, 46, 112), small ? 4f : 3f)
               {
                   LineJoin = LineJoin.Round,
               })
        {
            g.DrawPath(edge, tile);
        }
        if (!small)
        {
            using var inner = new Pen(Color.FromArgb(38, 255, 255, 255), 3f);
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
