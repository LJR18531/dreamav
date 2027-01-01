using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace DreamAV.WebHost;

internal enum PromptButtonKind
{
    Primary,
    Danger,
    Secondary,
    Ghost,
}

internal enum PromptTone
{
    Accent,
    Info,
    Warning,
    Danger,
}

internal enum PromptIconKind
{
    ShieldCheck,
    Lock,
    Alert,
    Info,
}

/// <summary>原生弹窗（安全确认 / 访问验证 / R3 告警）共用的配色，跟随网页主题。</summary>
internal sealed class PromptColors
{
    public readonly bool Dark;

    public PromptColors(bool dark)
    {
        Dark = dark;
    }

    public Color Surface => Dark ? Color.FromArgb(20, 24, 33) : Color.White;
    public Color Surface2 => Dark ? Color.FromArgb(13, 16, 23) : Color.FromArgb(246, 248, 252);
    public Color Subtle => Dark ? Color.FromArgb(26, 31, 43) : Color.FromArgb(246, 248, 252);
    public Color SubtleHover => Dark ? Color.FromArgb(34, 41, 57) : Color.FromArgb(237, 241, 247);
    public Color KeyCap => Dark ? Color.FromArgb(30, 36, 49) : Color.FromArgb(237, 241, 247);
    public Color Line => Dark ? Color.FromArgb(44, 51, 67) : Color.FromArgb(223, 228, 237);
    public Color LineSoft => Dark ? Color.FromArgb(33, 39, 52) : Color.FromArgb(237, 241, 246);
    public Color Ink => Dark ? Color.FromArgb(242, 245, 251) : Color.FromArgb(17, 24, 39);
    public Color Ink2 => Dark ? Color.FromArgb(196, 204, 219) : Color.FromArgb(59, 70, 92);
    public Color Ink3 => Dark ? Color.FromArgb(152, 165, 188) : Color.FromArgb(95, 108, 133);
    public Color Accent => Dark ? Color.FromArgb(126, 157, 255) : Color.FromArgb(59, 109, 246);
    public Color AccentSolid => Color.FromArgb(59, 109, 246);
    public Color AccentLight => Color.FromArgb(84, 128, 250);
    public Color AccentHover => Color.FromArgb(74, 119, 242);
    public Color AccentPressed => Color.FromArgb(42, 87, 214);
    public Color AccentSoft => Dark ? Color.FromArgb(28, 38, 64) : Color.FromArgb(237, 243, 255);
    public Color AccentLine => Dark ? Color.FromArgb(48, 65, 112) : Color.FromArgb(200, 217, 255);
    public Color Danger => Dark ? Color.FromArgb(244, 124, 128) : Color.FromArgb(190, 49, 57);
    public Color DangerSolid => Color.FromArgb(203, 63, 71);
    public Color DangerLight => Color.FromArgb(230, 96, 101);
    public Color DangerHover => Color.FromArgb(185, 53, 61);
    public Color DangerPressed => Color.FromArgb(158, 44, 52);
    public Color DangerSoft => Dark ? Color.FromArgb(48, 25, 28) : Color.FromArgb(255, 241, 242);
    public Color DangerLine => Dark ? Color.FromArgb(96, 45, 50) : Color.FromArgb(250, 205, 208);
    public Color Warning => Dark ? Color.FromArgb(229, 174, 72) : Color.FromArgb(163, 98, 13);
    public Color WarningSolid => Color.FromArgb(180, 108, 14);
    public Color WarningLight => Color.FromArgb(226, 170, 78);
    public Color WarningSoft => Dark ? Color.FromArgb(42, 34, 21) : Color.FromArgb(255, 247, 233);
    public Color WarningLine => Dark ? Color.FromArgb(84, 68, 34) : Color.FromArgb(243, 214, 170);
    public Color InfoSolid => Color.FromArgb(59, 109, 246);
    public Color InfoLight => Color.FromArgb(100, 140, 250);
    public Color InfoSoft => Dark ? Color.FromArgb(24, 34, 58) : Color.FromArgb(237, 243, 255);
    public Color InfoLine => Dark ? Color.FromArgb(42, 62, 105) : Color.FromArgb(200, 217, 255);
    public Color InfoInk => Dark ? Color.FromArgb(150, 177, 255) : Color.FromArgb(42, 87, 214);
}

internal readonly struct PromptTonePalette
{
    public readonly Color Solid;
    public readonly Color Light;
    public readonly Color Hover;
    public readonly Color Pressed;
    public readonly Color Soft;
    public readonly Color Line;
    public readonly Color Ink;
    public readonly Color WashTop;
    public readonly Color Border;

    public PromptTonePalette(Color solid, Color light, Color hover, Color pressed, Color soft,
        Color line, Color ink, Color washTop, Color border)
    {
        Solid = solid;
        Light = light;
        Hover = hover;
        Pressed = pressed;
        Soft = soft;
        Line = line;
        Ink = ink;
        WashTop = washTop;
        Border = border;
    }
}

internal static class PromptTones
{
    public static PromptTonePalette Of(PromptColors c, PromptTone tone)
    {
        switch (tone)
        {
            case PromptTone.Danger:
                return new PromptTonePalette(
                    c.DangerSolid, c.DangerLight, c.DangerHover, c.DangerPressed,
                    c.DangerSoft, c.DangerLine, c.Danger,
                    c.Dark ? Color.FromArgb(48, 25, 28) : Color.FromArgb(255, 241, 242),
                    c.DangerLine);
            case PromptTone.Warning:
                return new PromptTonePalette(
                    c.WarningSolid, c.WarningLight, Color.FromArgb(160, 94, 12), Color.FromArgb(132, 76, 10),
                    c.WarningSoft, c.WarningLine, c.Warning,
                    c.Dark ? Color.FromArgb(40, 33, 20) : Color.FromArgb(255, 247, 233),
                    c.WarningLine);
            case PromptTone.Info:
                return new PromptTonePalette(
                    c.InfoSolid, c.InfoLight, Color.FromArgb(48, 94, 224), Color.FromArgb(40, 79, 190),
                    c.InfoSoft, c.InfoLine, c.InfoInk,
                    c.Dark ? Color.FromArgb(24, 34, 58) : Color.FromArgb(237, 243, 255),
                    c.InfoLine);
            default:
                return new PromptTonePalette(
                    c.AccentSolid, c.AccentLight, c.AccentHover, c.AccentPressed,
                    c.AccentSoft, c.AccentLine, c.Accent,
                    c.Dark ? Color.FromArgb(26, 35, 60) : Color.FromArgb(237, 243, 255),
                    c.Dark ? Color.FromArgb(47, 59, 85) : Color.FromArgb(217, 221, 243));
        }
    }
}

internal static class PromptScale
{
    public static float Get()
    {
        try
        {
            using var g = Graphics.FromHwnd(IntPtr.Zero);
            return Math.Clamp(g.DpiX / 96f, 1f, 3f);
        }
        catch
        {
            return 1f;
        }
    }
}

internal static class PromptDraw
{
    public static GraphicsPath Rounded(float x, float y, float width, float height, float radius)
    {
        var path = new GraphicsPath();
        if (width <= 0 || height <= 0)
        {
            return path;
        }
        var r = Math.Min(radius, Math.Min(width, height) / 2f);
        if (r <= 0.2f)
        {
            path.AddRectangle(new RectangleF(x, y, width, height));
            return path;
        }
        var d = r * 2f;
        path.AddArc(x, y, d, d, 180, 90);
        path.AddArc(x + width - d, y, d, d, 270, 90);
        path.AddArc(x + width - d, y + height - d, d, d, 0, 90);
        path.AddArc(x, y + height - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    public static GraphicsPath Rounded(RectangleF rect, float radius)
        => Rounded(rect.X, rect.Y, rect.Width, rect.Height, radius);

    public static void FillRounded(Graphics g, RectangleF rect, float radius, Color fill)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Rounded(rect, radius);
        using var brush = new SolidBrush(fill);
        g.FillPath(brush, path);
    }

    public static void FillRounded(Graphics g, RectangleF rect, float radius, Brush brush)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Rounded(rect, radius);
        g.FillPath(brush, path);
    }

    public static void StrokeRounded(Graphics g, RectangleF rect, float radius, Color color, float width = 1f)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Rounded(rect, radius);
        using var pen = new Pen(color, width) { Alignment = PenAlignment.Center };
        g.DrawPath(pen, path);
    }

    public static void FillRoundedGradient(Graphics g, RectangleF rect, float radius,
        Color start, Color end, float angle = 0f)
    {
        if (rect.Width <= 0.5f || rect.Height <= 0.5f)
        {
            return;
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Rounded(rect, radius);
        using var brush = new LinearGradientBrush(
            new RectangleF(rect.X - 1, rect.Y - 1, rect.Width + 2, rect.Height + 2), start, end, angle);
        g.FillPath(brush, path);
    }

    public static void FillCircle(Graphics g, float cx, float cy, float radius, Color fill)
    {
        if (radius <= 0 || fill.A == 0)
        {
            return;
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var brush = new SolidBrush(fill);
        g.FillEllipse(brush, cx - radius, cy - radius, radius * 2, radius * 2);
    }

    public static Color Alpha(Color color, int alpha)
        => Color.FromArgb(Math.Clamp(alpha, 0, 255), color.R, color.G, color.B);
}

/// <summary>自绘矢量图标（24 网格），避免依赖图标字体在不同系统上的粗细差异。</summary>
internal static class PromptIcons
{
    private static PointF P(RectangleF r, float x, float y)
        => new(r.X + r.Width * x / 24f, r.Y + r.Height * y / 24f);

    private static Pen MakePen(Color color, float stroke)
        => new(color, Math.Max(1f, stroke))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round,
        };

    public static void Draw(Graphics g, PromptIconKind kind, RectangleF rect, Color color, float stroke)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        switch (kind)
        {
            case PromptIconKind.Lock:
                DrawLock(g, rect, color, stroke);
                break;
            case PromptIconKind.Alert:
                DrawAlert(g, rect, color, stroke);
                break;
            case PromptIconKind.Info:
                DrawInfo(g, rect, color, stroke);
                break;
            default:
                DrawShieldCheck(g, rect, color, stroke);
                break;
        }
    }

    public static void DrawShieldCheck(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        using var shield = new GraphicsPath();
        shield.AddLine(P(r, 12f, 2.5f), P(r, 20f, 5.6f));
        shield.AddLine(P(r, 20f, 5.6f), P(r, 20f, 11.2f));
        shield.AddBezier(P(r, 20f, 11.2f), P(r, 20f, 16.4f), P(r, 16.6f, 20.4f), P(r, 12f, 21.7f));
        shield.AddBezier(P(r, 12f, 21.7f), P(r, 7.4f, 20.4f), P(r, 4f, 16.4f), P(r, 4f, 11.2f));
        shield.AddLine(P(r, 4f, 11.2f), P(r, 4f, 5.6f));
        shield.CloseFigure();
        g.DrawPath(pen, shield);
        g.DrawLines(pen, new[] { P(r, 8.3f, 12f), P(r, 11f, 14.7f), P(r, 15.9f, 9.4f) });
    }

    public static void DrawLock(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        var arc = new RectangleF(r.X + r.Width * 8.2f / 24f, r.Y + r.Height * 3.8f / 24f,
            r.Width * 7.6f / 24f, r.Height * 9.6f / 24f);
        g.DrawArc(pen, arc, 180f, 180f);
        g.DrawLine(pen, P(r, 8.2f, 8.6f), P(r, 8.2f, 10.8f));
        g.DrawLine(pen, P(r, 15.8f, 8.6f), P(r, 15.8f, 10.8f));
        var body = new RectangleF(r.X + r.Width * 5f / 24f, r.Y + r.Height * 10.2f / 24f,
            r.Width * 14f / 24f, r.Height * 10.3f / 24f);
        PromptDraw.StrokeRounded(g, body, r.Width * 2.4f / 24f, color, stroke);
        using var dot = new SolidBrush(color);
        var dotR = r.Width * 1.35f / 24f;
        var key = P(r, 12f, 14.2f);
        g.FillEllipse(dot, key.X - dotR, key.Y - dotR, dotR * 2, dotR * 2);
        using var keyPen = MakePen(color, stroke * 0.95f);
        g.DrawLine(keyPen, P(r, 12f, 15.5f), P(r, 12f, 17.7f));
    }

    public static void DrawAlert(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        using var tri = new GraphicsPath();
        tri.AddPolygon(new[] { P(r, 12f, 3.2f), P(r, 21.6f, 20f), P(r, 2.4f, 20f) });
        g.DrawPath(pen, tri);
        using var line = MakePen(color, stroke * 1.1f);
        g.DrawLine(line, P(r, 12f, 9f), P(r, 12f, 14f));
        using var dot = new SolidBrush(color);
        var dotR = r.Width * 1.25f / 24f;
        var p = P(r, 12f, 17.1f);
        g.FillEllipse(dot, p.X - dotR, p.Y - dotR, dotR * 2, dotR * 2);
    }

    public static void DrawInfo(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        var circle = new RectangleF(r.X + r.Width * 3.2f / 24f, r.Y + r.Height * 3.2f / 24f,
            r.Width * 17.6f / 24f, r.Height * 17.6f / 24f);
        g.DrawEllipse(pen, circle);
        g.DrawLine(pen, P(r, 12f, 10.8f), P(r, 12f, 16.8f));
        using var dot = new SolidBrush(color);
        var dotR = r.Width * 1.3f / 24f;
        var p = P(r, 12f, 7.6f);
        g.FillEllipse(dot, p.X - dotR, p.Y - dotR, dotR * 2, dotR * 2);
    }

    public static void DrawClose(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        g.DrawLine(pen, P(r, 6.2f, 6.2f), P(r, 17.8f, 17.8f));
        g.DrawLine(pen, P(r, 17.8f, 6.2f), P(r, 6.2f, 17.8f));
    }

    public static void DrawEye(Graphics g, RectangleF r, Color color, float stroke, bool crossed)
    {
        using var pen = MakePen(color, stroke);
        using var eye = new GraphicsPath();
        eye.AddBezier(P(r, 2.6f, 12f), P(r, 5f, 7.6f), P(r, 8.2f, 5.8f), P(r, 12f, 5.8f));
        eye.AddBezier(P(r, 12f, 5.8f), P(r, 15.8f, 5.8f), P(r, 19f, 7.6f), P(r, 21.4f, 12f));
        eye.AddBezier(P(r, 21.4f, 12f), P(r, 19f, 16.4f), P(r, 15.8f, 18.2f), P(r, 12f, 18.2f));
        eye.AddBezier(P(r, 12f, 18.2f), P(r, 8.2f, 18.2f), P(r, 5f, 16.4f), P(r, 2.6f, 12f));
        eye.CloseFigure();
        g.DrawPath(pen, eye);
        var c = P(r, 12f, 12f);
        var pr = r.Width * 2.5f / 24f;
        g.DrawEllipse(pen, c.X - pr, c.Y - pr, pr * 2, pr * 2);
        if (crossed)
        {
            g.DrawLine(pen, P(r, 4.4f, 4.4f), P(r, 19.6f, 19.6f));
        }
    }

    public static void DrawCheck(Graphics g, RectangleF r, Color color, float stroke)
    {
        using var pen = MakePen(color, stroke);
        g.DrawLines(pen, new[] { P(r, 5.2f, 12.6f), P(r, 10f, 17.2f), P(r, 18.8f, 7.2f) });
    }
}

/// <summary>GDI+ 文本排版：逐行包裹（中英文混排）、行距可控，比原生 Label 更接近网页排版。</summary>
internal static class PromptText
{
    public const string Family = "Microsoft YaHei UI";
    private const TextFormatFlags WrapFlags = TextFormatFlags.WordBreak | TextFormatFlags.NoPadding;

    private static readonly Bitmap MeasureBitmap = new(1, 1);
    private static readonly Graphics MeasureGraphics = Graphics.FromImage(MeasureBitmap);

    static PromptText()
    {
        MeasureGraphics.PageUnit = GraphicsUnit.Pixel;
        MeasureGraphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
    }

    public static Graphics Measurer => MeasureGraphics;

    public static Font CreateFont(float logicalPx, FontStyle style, float scale)
    {
        try
        {
            return new Font(Family, Math.Max(6f, logicalPx * scale), style, GraphicsUnit.Pixel);
        }
        catch
        {
            return new Font(SystemFonts.MessageBoxFont?.FontFamily ?? FontFamily.GenericSansSerif,
                Math.Max(6f, logicalPx * scale), style, GraphicsUnit.Pixel);
        }
    }

    public static float MeasureWidth(Graphics g, string? text, Font font)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0f;
        }
        return g.MeasureString(text, font, 100000, StringFormat.GenericTypographic).Width;
    }

    private static bool IsClosingPunctuation(char ch)
        => "，。、；：！？）》」』】”’…,.;:!?)]}".IndexOf(ch) >= 0;

    private static bool IsOpeningPunctuation(char ch)
        => "（《「『【“‘([{".IndexOf(ch) >= 0;

    private static List<string> Tokenize(string paragraph)
    {
        var tokens = new List<string>();
        var ascii = new StringBuilder();
        var pendingOpen = "";
        void FlushAscii()
        {
            if (ascii.Length > 0)
            {
                tokens.Add(pendingOpen + ascii);
                pendingOpen = "";
                ascii.Clear();
            }
        }
        foreach (var ch in paragraph)
        {
            if (ch == '\t')
            {
                FlushAscii();
                tokens.Add("    ");
                continue;
            }
            if (ch == ' ' || ch == '\u00A0')
            {
                FlushAscii();
                tokens.Add(" ");
                continue;
            }
            if (ch < 128)
            {
                ascii.Append(ch);
                continue;
            }
            FlushAscii();
            if (IsClosingPunctuation(ch) && tokens.Count > 0 && tokens[^1] != " ")
            {
                tokens[^1] += ch;
            }
            else if (IsOpeningPunctuation(ch))
            {
                pendingOpen += ch;
            }
            else
            {
                tokens.Add(pendingOpen + ch);
                pendingOpen = "";
            }
        }
        FlushAscii();
        if (pendingOpen.Length > 0)
        {
            tokens.Add(pendingOpen);
        }
        return tokens;
    }

    public static List<string> WrapLines(Graphics g, string? text, Font font, float maxWidth)
    {
        var lines = new List<string>();
        var source = (text ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        if (source.Length == 0)
        {
            return lines;
        }
        foreach (var paragraph in source.Split('\n'))
        {
            if (paragraph.Length == 0)
            {
                lines.Add(string.Empty);
                continue;
            }
            var current = new StringBuilder();
            foreach (var token in Tokenize(paragraph))
            {
                if (token == " " && current.Length == 0)
                {
                    continue;
                }
                var candidate = current.ToString() + token;
                if (current.Length == 0 || MeasureWidth(g, candidate, font) <= maxWidth)
                {
                    current.Append(token);
                    continue;
                }
                var line = current.ToString().TrimEnd();
                if (line.Length > 0)
                {
                    lines.Add(line);
                }
                current.Clear();
                if (token != " ")
                {
                    // 单个超长英文串按字符拆开，避免溢出卡片边界。
                    if (MeasureWidth(g, token, font) > maxWidth)
                    {
                        var piece = new StringBuilder();
                        foreach (var ch in token)
                        {
                            var next = piece.ToString() + ch;
                            if (piece.Length > 0 && MeasureWidth(g, next, font) > maxWidth)
                            {
                                lines.Add(piece.ToString());
                                piece.Clear();
                            }
                            piece.Append(ch);
                        }
                        current.Append(piece);
                    }
                    else
                    {
                        current.Append(token);
                    }
                }
            }
            var last = current.ToString().TrimEnd();
            if (last.Length > 0)
            {
                lines.Add(last);
            }
        }
        return lines;
    }

    public static float MeasureHeight(Graphics g, string? text, Font font, float maxWidth,
        float lineHeight, int maxLines = 0)
    {
        var lines = WrapLines(g, text, font, maxWidth);
        var count = maxLines > 0 ? Math.Min(lines.Count, maxLines) : lines.Count;
        return count * lineHeight;
    }

    /// <summary>绘制自动换行段落，返回实际占用的高度（物理像素）。</summary>
    public static float DrawBlock(Graphics g, string? text, Font font, Color color,
        float x, float y, float maxWidth, float lineHeight, int maxLines = 0)
    {
        var lines = WrapLines(g, text, font, maxWidth);
        if (lines.Count == 0)
        {
            return 0f;
        }
        var truncated = false;
        var count = lines.Count;
        if (maxLines > 0 && count > maxLines)
        {
            count = maxLines;
            truncated = true;
        }
        using var brush = new SolidBrush(color);
        var fmt = (StringFormat)StringFormat.GenericTypographic.Clone();
        fmt.FormatFlags |= StringFormatFlags.NoWrap;
        for (var i = 0; i < count; i++)
        {
            var line = lines[i];
            if (truncated && i == count - 1)
            {
                line = TrimWithEllipsis(g, line, font, maxWidth);
            }
            g.DrawString(line, font, brush, new PointF(x, y + i * lineHeight), fmt);
        }
        fmt.Dispose();
        return count * lineHeight;
    }

    private static string TrimWithEllipsis(Graphics g, string line, Font font, float maxWidth)
    {
        if (MeasureWidth(g, line + "…", font) <= maxWidth)
        {
            return line + "…";
        }
        var text = line;
        while (text.Length > 1)
        {
            text = text[..^1];
            if (MeasureWidth(g, text.TrimEnd() + "…", font) <= maxWidth)
            {
                return text.TrimEnd() + "…";
            }
        }
        return "…";
    }

    public static void DrawString(Graphics g, string? text, Font font, Color color,
        RectangleF bounds, StringAlignment horizontal = StringAlignment.Near,
        StringAlignment vertical = StringAlignment.Center, bool ellipsis = false)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }
        using var brush = new SolidBrush(color);
        var fmt = (StringFormat)StringFormat.GenericTypographic.Clone();
        fmt.Alignment = horizontal;
        fmt.LineAlignment = vertical;
        fmt.FormatFlags |= StringFormatFlags.NoWrap;
        if (ellipsis)
        {
            fmt.Trimming = StringTrimming.EllipsisCharacter;
        }
        g.DrawString(text, font, brush, bounds, fmt);
        fmt.Dispose();
    }
}

internal static class PromptChrome
{
    public static void SetupGraphics(Graphics g)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
    }

    public static void PaintTile(Graphics g, RectangleF rect, PromptColors c, PromptTonePalette p,
        PromptIconKind icon, float s, float pulse = -1f)
    {
        var radius = rect.Width * 0.3f;
        if (pulse >= 0f)
        {
            var extra = (16f + 12f * pulse) * s;
            var alpha = (int)Math.Round((c.Dark ? 46 : 20) + (c.Dark ? 34 : 18) * pulse);
            using var glow = PromptDraw.Rounded(rect.X - extra / 2f, rect.Y - extra / 2f,
                rect.Width + extra, rect.Height + extra, radius + extra / 2f);
            using var glowBrush = new SolidBrush(Color.FromArgb(Math.Clamp(alpha, 0, 255), p.Solid));
            g.FillPath(glowBrush, glow);
        }
        PromptDraw.FillRoundedGradient(g, rect, radius, p.Solid, p.Light, 55f);
        var inner = RectangleF.Inflate(rect, -1.2f * s, -1.2f * s);
        PromptDraw.StrokeRounded(g, inner, Math.Max(2f, radius - 1.2f * s),
            Color.FromArgb(52, 255, 255, 255), 1.1f * s);
        var iconRect = new RectangleF(rect.X + rect.Width * 0.25f, rect.Y + rect.Height * 0.25f,
            rect.Width * 0.5f, rect.Height * 0.5f);
        PromptIcons.Draw(g, icon, iconRect, Color.White, 1.9f * s);
    }

    public static void PaintBackdrop(Graphics g, PromptSurfaceForm form)
    {
        var s = form.Scale;
        var w = form.ClientSize.Width;
        var h = form.ClientSize.Height;
        var c = form.Colors;
        var p = form.Palette;
        g.Clear(c.Surface);

        var washHeight = Math.Min(h, 240f * s);
        using (var wash = new LinearGradientBrush(new RectangleF(-1, -1, w + 2, washHeight + 2),
                   p.WashTop, c.Surface, 90f))
        {
            g.FillRectangle(wash, 0, 0, w, washHeight);
        }
        // 右上角柔和光晕，避免纯白大平面显得空旷。
        PromptDraw.FillCircle(g, w - 44f * s, -24f * s, 176f * s,
            Color.FromArgb(c.Dark ? 44 : 17, p.Solid));
        PromptDraw.FillCircle(g, w - 168f * s, 28f * s, 86f * s,
            Color.FromArgb(c.Dark ? 30 : 11, p.Light));

        var barHeight = 5f * s;
        var bar = new RectangleF(0, 0, w, barHeight);
        using (var barBrush = new LinearGradientBrush(new RectangleF(0, 0, Math.Max(2, w), barHeight + 1),
                   p.Solid, p.Light, 0f))
        {
            g.FillRectangle(barBrush, bar);
        }
        if (form.Tone == PromptTone.Danger || form.Tone == PromptTone.Warning)
        {
            var state = g.Save();
            g.SetClip(bar);
            using var stripe = new Pen(Color.FromArgb(44, 255, 255, 255), 4.2f * s);
            for (var x = -14f * s; x < w + 24f * s; x += 13f * s)
            {
                g.DrawLine(stripe, x, barHeight + 2f * s, x + 9f * s, -3f * s);
            }
            g.Restore(state);
        }
    }

    public static void PaintBrand(Graphics g, PromptSurfaceForm form)
    {
        var s = form.Scale;
        var c = form.Colors;
        var logo = new RectangleF(form.Pad, 18f * s, 20f * s, 20f * s);
        TrayIcon.DrawBrandMark(g, logo);
        PromptText.DrawString(g, "DreamAV", form.BrandFont, c.Ink2,
            new RectangleF(form.Pad + 27f * s, 18f * s, 120f * s, 22f * s),
            StringAlignment.Near, StringAlignment.Center);
        if (form is PromptDialogForm { SecureDesktop: true } dialog)
        {
            var label = "安全桌面";
            var p = dialog.Palette;
            var textW = PromptText.MeasureWidth(g, label, dialog.KickerFont);
            var pillH = 24f * s;
            var pillW = (9f + 11f + 5f) * s + textW + 10f * s;
            var pill = new RectangleF(dialog.CloseRect.X - 8f * s - pillW,
                17f * s, pillW, pillH);
            PromptDraw.FillRounded(g, pill, pillH / 2f, p.Soft);
            PromptDraw.StrokeRounded(g, pill, pillH / 2f, p.Line, 1f * s);
            var lockRect = new RectangleF(pill.X + 9f * s, pill.Y + (pillH - 12f * s) / 2f,
                12f * s, 12f * s);
            PromptIcons.DrawLock(g, lockRect, p.Ink, 1.7f * s);
            PromptText.DrawString(g, label, dialog.KickerFont, p.Ink,
                new RectangleF(lockRect.Right + 5f * s, pill.Y, textW + 2f * s, pillH),
                StringAlignment.Near, StringAlignment.Center);
        }
    }

    public static void PaintIconAndHeading(Graphics g, PromptDialogForm form)
    {
        var s = form.Scale;
        var c = form.Colors;
        var p = form.Palette;
        var tile = new RectangleF(form.Pad, 56f * s, 54f * s, 54f * s);
        PaintTile(g, tile, c, p, form.Icon, s, form.PulseEnabled ? form.Pulse : -1f);

        var textLeft = form.Pad + 54f * s + 16f * s;
        // 顶部小标签（胶囊）
        var kicker = form.KickerText ?? string.Empty;
        if (kicker.Length > 0)
        {
            var kWidth = PromptText.MeasureWidth(g, kicker, form.KickerFont);
            var pillH = 23f * s;
            var pillW = (10f + 5f + 6f + kWidth + 11f) * s;
            var pill = new RectangleF(textLeft, tile.Y + 1f * s, pillW, pillH);
            PromptDraw.FillRounded(g, pill, pillH / 2f, p.Soft);
            PromptDraw.StrokeRounded(g, pill, pillH / 2f, p.Line, 1f * s);
            PromptDraw.FillCircle(g, pill.X + 12.5f * s, pill.Y + pillH / 2f, 2.6f * s, p.Solid);
            PromptText.DrawString(g, kicker, form.KickerFont, p.Ink,
                new RectangleF(pill.X + 20f * s, pill.Y, pillW - 26f * s, pillH),
                StringAlignment.Near, StringAlignment.Center);
        }
        // 标题
        var headingRect = new RectangleF(textLeft, 83f * s,
            Math.Max(40f * s, form.ClientSize.Width - textLeft - form.Pad), 34f * s);
        PromptText.DrawString(g, form.HeadingText, form.TitleFont, c.Ink,
            headingRect, StringAlignment.Near, StringAlignment.Center, ellipsis: true);
    }

    public static void PaintFooter(Graphics g, PromptDialogForm form)
    {
        var s = form.Scale;
        var c = form.Colors;
        var w = form.ClientSize.Width;
        var pad = form.Pad;
        if (form.FooterY > 0)
        {
            using var line = new Pen(c.LineSoft, 1f * s);
            g.DrawLine(line, pad, form.FooterY, w - pad, form.FooterY);
        }
        if (form.KeyHints.Length == 0 || form.HintRightLimit <= pad)
        {
            return;
        }
        var centerY = form.ButtonTop + 20f * s;
        var x = pad;
        var showAtLeastOne = false;
        foreach (var (key, label) in form.KeyHints)
        {
            var keyW = PromptText.MeasureWidth(g, key, form.KeyFont) + 13f * s;
            var labelW = PromptText.MeasureWidth(g, label, form.KeyLabelFont);
            var total = keyW + 6f * s + labelW;
            if (x + total > form.HintRightLimit)
            {
                break;
            }
            var cap = new RectangleF(x, centerY - 10f * s, keyW, 20f * s);
            PromptDraw.FillRounded(g, cap, 5f * s, c.KeyCap);
            PromptDraw.StrokeRounded(g, cap, 5f * s, c.Line, 1f * s);
            PromptText.DrawString(g, key, form.KeyFont, c.Ink3, cap,
                StringAlignment.Center, StringAlignment.Center);
            PromptText.DrawString(g, label, form.KeyLabelFont, c.Ink3,
                new RectangleF(x + keyW + 6f * s, centerY - 11f * s, labelW + 2f * s, 22f * s),
                StringAlignment.Near, StringAlignment.Center);
            x += total + 16f * s;
            showAtLeastOne = true;
        }
        _ = showAtLeastOne;
    }

    public static void PaintClose(Graphics g, PromptDialogForm form, bool hover)
    {
        if (!form.ShowClose)
        {
            return;
        }
        var s = form.Scale;
        var c = form.Colors;
        var rect = form.CloseRect;
        if (hover)
        {
            PromptDraw.FillRounded(g, RectangleF.Inflate(rect, -1f * s, -1f * s), 9f * s,
                form.Tone == PromptTone.Danger || form.Tone == PromptTone.Warning
                    ? PromptDraw.Alpha(form.Palette.Solid, c.Dark ? 44 : 20)
                    : c.SubtleHover);
        }
        var icon = new RectangleF(rect.X + 8.5f * s, rect.Y + 8.5f * s, 13f * s, 13f * s);
        PromptIcons.DrawClose(g, icon, hover ? c.Ink : c.Ink3, 1.7f * s);
    }
}

/// <summary>所有原生弹窗的基类：双缓冲、自绘、字体统一创建与释放。</summary>
internal abstract class PromptSurfaceForm : Form
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptColors Colors { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptTone Tone { get; protected set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptTonePalette Palette { get; protected set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public new float Scale { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float Pad => 28f * Scale;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font BrandFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font KickerFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font TitleFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font BodyFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font SmallFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font KeyFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font KeyLabelFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font ButtonFont { get; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Font ButtonBoldFont { get; }

    protected PromptSurfaceForm(PromptColors colors, PromptTone tone, float scale)
    {
        Colors = colors;
        Tone = tone;
        Palette = PromptTones.Of(colors, tone);
        Scale = scale;

        BrandFont = PromptText.CreateFont(13.4f, FontStyle.Bold, scale);
        KickerFont = PromptText.CreateFont(11.4f, FontStyle.Bold, scale);
        TitleFont = PromptText.CreateFont(21.5f, FontStyle.Bold, scale);
        BodyFont = PromptText.CreateFont(13.8f, FontStyle.Regular, scale);
        SmallFont = PromptText.CreateFont(11.4f, FontStyle.Regular, scale);
        KeyFont = PromptText.CreateFont(10.8f, FontStyle.Bold, scale);
        KeyLabelFont = PromptText.CreateFont(11.4f, FontStyle.Regular, scale);
        ButtonFont = PromptText.CreateFont(13.4f, FontStyle.Regular, scale);
        ButtonBoldFont = PromptText.CreateFont(13.4f, FontStyle.Bold, scale);

        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        DoubleBuffered = true;
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = colors.Surface;
        ShowInTaskbar = false;
    }

    protected override bool ShowWithoutActivation => false;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ClassStyle |= 0x00020000; // CS_DROPSHADOW
            return cp;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            BrandFont.Dispose();
            KickerFont.Dispose();
            TitleFont.Dispose();
            BodyFont.Dispose();
            SmallFont.Dispose();
            KeyFont.Dispose();
            KeyLabelFont.Dispose();
            ButtonFont.Dispose();
            ButtonBoldFont.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>安全确认 / 访问验证 / 普通提示共用的自绘对话框外壳。</summary>
internal class PromptDialogForm : PromptSurfaceForm
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public string KickerText { get; set; } = "";
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public string HeadingText { get; set; } = "";
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public string BodyText { get; set; } = "";
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public new PromptIconKind Icon { get; set; } = PromptIconKind.ShieldCheck;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool DrawBodyText { get; set; } = true;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float BodyTop { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float BodyLineHeight { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float BodyWidth { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float FooterY { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float ButtonTop { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float HintRightLimit { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public (string Key, string Label)[] KeyHints { get; set; } = Array.Empty<(string, string)>();
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public RectangleF CloseRect { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool ShowClose { get; set; } = true;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Action<Graphics>? PaintBodyExtra { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool PulseEnabled { get; set; }
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float Pulse { get; private set; }
    /// <summary>当前窗口是否运行在 DreamAV 独立安全桌面上；为 true 时品牌栏显示「安全桌面」锁标识。</summary>
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool SecureDesktop { get; set; }

    public event Action? CloseRequested;

    private bool _hoverClose;
    private bool _closeDown;
    private System.Windows.Forms.Timer? _pulseTimer;
    private long _pulseStart;

    public PromptDialogForm(PromptColors colors, PromptTone tone, float scale)
        : base(colors, tone, scale)
    {
        TopMost = true;
        BackColor = colors.Surface;
    }

    public void ApplyLogicalSize(int logicalWidth, int logicalHeight)
    {
        ClientSize = new Size(
            (int)Math.Round(logicalWidth * Scale),
            (int)Math.Round(logicalHeight * Scale));
        BodyWidth = ClientSize.Width - 2f * Pad;
        BodyLineHeight = 22.5f * Scale;
        CloseRect = new RectangleF(ClientSize.Width - Pad - 30f * Scale, 16f * Scale,
            30f * Scale, 30f * Scale);
    }

    public void RaiseClose()
    {
        CloseRequested?.Invoke();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (PulseEnabled)
        {
            _pulseStart = Environment.TickCount64;
            _pulseTimer = new System.Windows.Forms.Timer { Interval = 33 };
            _pulseTimer.Tick += (_, _) =>
            {
                var t = Environment.TickCount64 - _pulseStart;
                Pulse = (float)((Math.Sin(t * Math.PI * 2.0 / 1600.0) + 1.0) / 2.0);
                Invalidate(Rectangle.Round(new RectangleF(
                    Pad - 18f * Scale, 56f * Scale - 18f * Scale,
                    (54f + 36f) * Scale, (54f + 36f) * Scale)));
            };
            _pulseTimer.Start();
        }
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        if (_pulseTimer is not null)
        {
            _pulseTimer.Stop();
            _pulseTimer.Dispose();
            _pulseTimer = null;
        }
        base.OnFormClosed(e);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        // 全部在 OnPaint 里一次性绘制，避免闪烁。
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        PromptChrome.SetupGraphics(g);
        PromptChrome.PaintBackdrop(g, this);
        PromptChrome.PaintBrand(g, this);
        PromptChrome.PaintIconAndHeading(g, this);
        if (DrawBodyText && BodyText.Length > 0)
        {
            PromptText.DrawBlock(g, BodyText, BodyFont, Colors.Ink2, Pad, BodyTop, BodyWidth, BodyLineHeight);
        }
        PaintBodyExtra?.Invoke(g);
        PromptChrome.PaintFooter(g, this);
        PromptChrome.PaintClose(g, this, _hoverClose);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (ShowClose)
        {
            var hit = CloseRect.Contains(e.Location);
            if (hit != _hoverClose)
            {
                _hoverClose = hit;
                Cursor = hit ? Cursors.Hand : Cursors.Default;
                Invalidate(Rectangle.Round(RectangleF.Inflate(CloseRect, 6f * Scale, 6f * Scale)));
            }
            else if (hit)
            {
                Cursor = Cursors.Hand;
            }
        }
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        if (_hoverClose)
        {
            _hoverClose = false;
            Cursor = Cursors.Default;
            Invalidate(Rectangle.Round(RectangleF.Inflate(CloseRect, 6f * Scale, 6f * Scale)));
        }
        _closeDown = false;
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left)
        {
            return;
        }
        if (ShowClose && CloseRect.Contains(e.Location))
        {
            _closeDown = true;
            return;
        }
        WindowChrome.BeginDrag(this);
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (_closeDown && e.Button == MouseButtons.Left)
        {
            _closeDown = false;
            if (ShowClose && CloseRect.Contains(e.Location))
            {
                RaiseClose();
            }
        }
    }
}

/// <summary>圆角渐变按钮：主操作 / 危险操作 / 次要 / 幽灵，带悬停、按下与键盘焦点环。</summary>
internal sealed class PromptButton : Button
{
    private bool _hover;
    private bool _down;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptButtonKind Kind { get; set; } = PromptButtonKind.Secondary;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptColors Colors { get; set; } = new PromptColors(false);

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float UiScale { get; set; }

    public PromptButton()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseVisualStyleBackColor = false;
        Cursor = Cursors.Hand;
        Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Regular);
        TabStop = true;
    }

    private float S => UiScale > 0 ? UiScale : Math.Max(1f, DeviceDpi / 96f);

    protected override void OnMouseEnter(EventArgs e)
    {
        _hover = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        _hover = false;
        _down = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnMouseDown(MouseEventArgs mevent)
    {
        if (mevent.Button == MouseButtons.Left)
        {
            _down = true;
            Invalidate();
        }
        base.OnMouseDown(mevent);
    }

    protected override void OnMouseUp(MouseEventArgs mevent)
    {
        _down = false;
        Invalidate();
        base.OnMouseUp(mevent);
    }

    protected override void OnEnabledChanged(EventArgs e)
    {
        base.OnEnabledChanged(e);
        Invalidate();
    }

    protected override void OnGotFocus(EventArgs e)
    {
        base.OnGotFocus(e);
        Invalidate();
    }

    protected override void OnLostFocus(EventArgs e)
    {
        base.OnLostFocus(e);
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var c = Colors;
        var g = e.Graphics;
        var s = S;
        PromptChrome.SetupGraphics(g);
        var parentBack = Parent?.BackColor ?? c.Surface;
        if (parentBack.A < 255)
        {
            parentBack = c.Surface;
        }
        g.Clear(parentBack);

        var inset = 3f * s;
        var body = new RectangleF(inset, inset, Math.Max(1, Width - inset * 2), Math.Max(1, Height - inset * 2));
        var radius = 10.5f * s;

        Color text;
        var filled = true;
        Color gradStart = c.AccentSolid;
        Color gradEnd = c.AccentLight;
        Color solidFill = Color.Empty;
        Color border = Color.Empty;

        switch (Kind)
        {
            case PromptButtonKind.Primary:
                gradStart = _down ? c.AccentPressed : _hover ? c.AccentHover : c.AccentSolid;
                gradEnd = _down ? Color.FromArgb(54, 103, 234) : _hover ? Color.FromArgb(96, 140, 252) : c.AccentLight;
                text = Color.White;
                break;
            case PromptButtonKind.Danger:
                gradStart = _down ? c.DangerPressed : _hover ? c.DangerHover : c.DangerSolid;
                gradEnd = _down ? Color.FromArgb(220, 38, 38) : _hover ? Color.FromArgb(239, 68, 68) : Color.FromArgb(239, 68, 68);
                text = Color.White;
                break;
            case PromptButtonKind.Ghost:
                filled = _hover || _down;
                solidFill = c.Subtle;
                border = Color.Empty;
                text = _hover || _down ? c.Ink : c.Ink2;
                break;
            default:
                if (_hover || _down)
                {
                    solidFill = _down ? c.SubtleHover : c.Subtle;
                    border = c.Dark ? Color.FromArgb(71, 88, 112) : Color.FromArgb(203, 213, 225);
                }
                else
                {
                    solidFill = c.Dark ? Color.FromArgb(26, 31, 43) : Color.White;
                    border = c.Line;
                }
                text = _hover ? c.Ink : c.Ink2;
                break;
        }

        if (!Enabled)
        {
            filled = true;
            solidFill = c.Subtle;
            border = c.LineSoft;
            text = c.Ink3;
        }

        if (!Enabled)
        {
            PromptDraw.FillRounded(g, body, radius, solidFill);
            if (border != Color.Empty)
            {
                PromptDraw.StrokeRounded(g, body, radius, border, 1f * s);
            }
        }
        else if (Kind == PromptButtonKind.Ghost)
        {
            if (filled)
            {
                PromptDraw.FillRounded(g, body, radius, solidFill);
            }
        }
        else if (Kind == PromptButtonKind.Primary || Kind == PromptButtonKind.Danger)
        {
            PromptDraw.FillRoundedGradient(g, body, radius, gradStart, gradEnd, 60f);
            // 顶部高光与底部压暗，增加立体感
            var gloss = new RectangleF(body.X + radius * 0.9f, body.Y + 1.1f * s,
                Math.Max(1, body.Width - radius * 1.8f), 1f * s);
            using (var glossBrush = new SolidBrush(Color.FromArgb(64, 255, 255, 255)))
            {
                g.FillRectangle(glossBrush, gloss);
            }
        }
        else
        {
            PromptDraw.FillRounded(g, body, radius, solidFill);
            if (border != Color.Empty)
            {
                PromptDraw.StrokeRounded(g, body, radius, border, 1f * s);
            }
        }

        if (Focused && ShowFocusCues && Enabled)
        {
            var focusColor = Kind == PromptButtonKind.Danger ? c.DangerSolid
                : Kind == PromptButtonKind.Primary ? c.AccentSolid
                : (c.Dark ? c.Accent : c.AccentSolid);
            var ring = RectangleF.Inflate(body, 1.6f * s, 1.6f * s);
            PromptDraw.StrokeRounded(g, ring, radius + 1.6f * s, PromptDraw.Alpha(focusColor, 210), 1.8f * s);
        }

        var fmt = (StringFormat)StringFormat.GenericTypographic.Clone();
        fmt.Alignment = StringAlignment.Center;
        fmt.LineAlignment = StringAlignment.Center;
        fmt.FormatFlags |= StringFormatFlags.NoWrap;
        fmt.Trimming = StringTrimming.EllipsisCharacter;
        using var textBrush = new SolidBrush(text);
        g.DrawString(Text, Font, textBrush, body, fmt);
        fmt.Dispose();
    }
}

/// <summary>嵌在密码输入框里的“显示/隐藏密码”按钮。</summary>
internal sealed class PromptLink : Control
{
    private bool _hover;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptColors Colors { get; set; } = new PromptColors(false);

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float UiScale { get; set; } = 1f;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Crossed { get; set; }

    public PromptLink()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Cursor = Cursors.Hand;
        TabStop = false;
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        _hover = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        _hover = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        var s = UiScale;
        var c = Colors;
        PromptChrome.SetupGraphics(g);
        g.Clear(BackColor);
        var rect = new RectangleF(0, 0, Width, Height);
        if (_hover)
        {
            PromptDraw.FillRounded(g, rect, 8f * s, c.SubtleHover);
        }
        var icon = new RectangleF(10f * s, (Height - 15f * s) / 2f, 15f * s, 15f * s);
        PromptIcons.DrawEye(g, icon, c.Accent, 1.6f * s, Crossed);
        PromptText.DrawString(g, Text, Font, c.Accent,
            new RectangleF(icon.Right + 4f * s, 0, Width - icon.Right - 6f * s, Height),
            StringAlignment.Near, StringAlignment.Center);
    }
}

/// <summary>自绘圆角复选框（替代系统原生 CheckBox）。</summary>
internal sealed class PromptCheckBox : Control
{
    private bool _checked;
    private bool _hover;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public PromptColors Colors { get; set; } = new PromptColors(false);

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float UiScale { get; set; } = 1f;

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Checked
    {
        get => _checked;
        set
        {
            if (_checked == value)
            {
                return;
            }
            _checked = value;
            Invalidate();
        }
    }

    public PromptCheckBox()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        Cursor = Cursors.Hand;
        TabStop = false;
    }

    protected override void OnClick(EventArgs e)
    {
        Checked = !Checked;
        base.OnClick(e);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        _hover = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        _hover = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        var s = UiScale;
        var c = Colors;
        PromptChrome.SetupGraphics(g);
        g.Clear(BackColor);
        var box = new RectangleF(0, (Height - 18f * s) / 2f, 18f * s, 18f * s);
        if (_checked)
        {
            PromptDraw.FillRoundedGradient(g, box, 5.5f * s, c.AccentSolid, c.AccentLight, 55f);
            PromptIcons.DrawCheck(g, RectangleF.Inflate(box, -2.4f * s, -2.4f * s), Color.White, 2f * s);
        }
        else
        {
            PromptDraw.FillRounded(g, box, 5.5f * s,
                _hover ? c.SubtleHover : (c.Dark ? Color.FromArgb(26, 31, 43) : Color.White));
            PromptDraw.StrokeRounded(g, box, 5.5f * s,
                _hover ? c.Accent : (c.Dark ? c.Line : Color.FromArgb(190, 200, 213)), 1.3f * s);
        }
        PromptText.DrawString(g, Text, Font, _hover ? c.Ink : c.Ink2,
            new RectangleF(box.Right + 8f * s, 0, Width - box.Right - 8f * s, Height),
            StringAlignment.Near, StringAlignment.Center);
    }
}