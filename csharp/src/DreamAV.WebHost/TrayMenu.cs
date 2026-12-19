using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// DreamAV 自研托盘右键菜单：品牌头部 + 「打开主界面」按钮、圆角快捷卡片（2×2）、
/// 底部胶囊操作区，全部自绘并跟随深浅主题。视觉与 WebUI / 原生弹窗统一使用
/// 靛蓝-紫罗兰品牌色与冷灰表面，支持悬停/按下反馈、Esc 关闭与键盘切换。
/// </summary>
internal sealed class TrayMenuForm : Form
{
    private const int LogicalWidth = 340;
    private const int LogicalHeader = 98;
    private const int LogicalTile = 60;
    private const int LogicalTileGap = 10;
    private const int LogicalQuickPadX = 16;
    private const int LogicalQuickPadY = 14;
    private const int LogicalFooter = 62;

    private enum ItemKind
    {
        Enter,
        QuickScan,
        Quarantine,
        Trust,
        Log,
        Settings,
        About,
        Exit,
    }

    private sealed class MenuItem
    {
        public ItemKind Kind;
        public string Label = "";
        public RectangleF Rect;
        public Action OnClick = () => { };
    }

    private readonly PromptColors _c;
    private readonly float _s;
    private readonly int _headerH;
    private readonly int _quickH;
    private readonly int _footerH;
    private readonly Action<string> _panelAction;
    private readonly List<MenuItem> _items = new();
    private readonly Font _titleFont;
    private readonly Font _subFont;
    private readonly Font _enterFont;
    private readonly Font _tileFont;
    private readonly Font _footerFont;
    private readonly Font _dangerFont;
    private int _hover = -1;
    private int _pressed = -1;
    private long _shownAt;
    private bool _wasActive;

    public TrayMenuForm(Action openAction, Action quickScanAction,
        Action<string> panelAction, Action exitAction)
    {
        _panelAction = panelAction;
        _c = new PromptColors(HostTheme.IsDark);
        _s = PromptScale.Get();
        _headerH = (int)Math.Round(LogicalHeader * _s);
        _quickH = (int)Math.Round((LogicalQuickPadY * 2 + LogicalTile * 2 + LogicalTileGap) * _s);
        _footerH = (int)Math.Round(LogicalFooter * _s);

        AutoScaleMode = AutoScaleMode.None;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        KeyPreview = true;
        DoubleBuffered = true;
        BackColor = _c.Surface;
        Text = "DreamAV 托盘菜单";
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        ClientSize = new Size((int)Math.Round(LogicalWidth * _s), _headerH + _quickH + _footerH);
        WindowChrome.ApplyRounded(this, (int)Math.Round(18 * _s), _c.Line);

        _titleFont = PromptText.CreateFont(17.6f, FontStyle.Bold, _s);
        _subFont = PromptText.CreateFont(11.2f, FontStyle.Regular, _s);
        _enterFont = PromptText.CreateFont(12.4f, FontStyle.Bold, _s);
        _tileFont = PromptText.CreateFont(12.8f, FontStyle.Regular, _s);
        _footerFont = PromptText.CreateFont(11.7f, FontStyle.Regular, _s);
        _dangerFont = PromptText.CreateFont(11.7f, FontStyle.Bold, _s);

        BuildItems(openAction, quickScanAction, exitAction);
    }

    private void BuildItems(Action openAction, Action quickScanAction, Action exitAction)
    {
        _items.Add(new MenuItem
        {
            Kind = ItemKind.Enter,
            Label = "打开主界面",
            Rect = new RectangleF(
                (LogicalWidth - 16 - 92) * _s, 26 * _s, 92 * _s, 34 * _s),
            OnClick = openAction,
        });

        const float tileW = (LogicalWidth - LogicalQuickPadX * 2 - LogicalTileGap) / 2f;
        void AddTile(ItemKind kind, string label, int col, int row, Action action)
        {
            _items.Add(new MenuItem
            {
                Kind = kind,
                Label = label,
                Rect = new RectangleF(
                    (LogicalQuickPadX + col * (tileW + LogicalTileGap)) * _s,
                    (LogicalHeader + LogicalQuickPadY + row * (LogicalTile + LogicalTileGap)) * _s,
                    tileW * _s, LogicalTile * _s),
                OnClick = action,
            });
        }
        AddTile(ItemKind.QuickScan, "快速扫描", 0, 0, quickScanAction);
        AddTile(ItemKind.Quarantine, "隔离区", 1, 0, () => _panelAction("quarantine"));
        AddTile(ItemKind.Trust, "信任区", 0, 1, () => _panelAction("trust"));
        AddTile(ItemKind.Log, "安全日志", 1, 1, () => _panelAction("log"));

        var footerTop = LogicalHeader + LogicalQuickPadY * 2 + LogicalTile * 2 + LogicalTileGap;
        const float gap = 8f;
        var btnW = (LogicalWidth - LogicalQuickPadX * 2 - gap * 2) / 3f;
        void AddFooter(ItemKind kind, string label, int index, Action action)
        {
            _items.Add(new MenuItem
            {
                Kind = kind,
                Label = label,
                Rect = new RectangleF(
                    (LogicalQuickPadX + index * (btnW + gap)) * _s,
                    (footerTop + 13) * _s, btnW * _s, 36 * _s),
                OnClick = action,
            });
        }
        AddFooter(ItemKind.Settings, "安全设置", 0, () => _panelAction("guard"));
        AddFooter(ItemKind.About, "关于 DreamAV", 1, () => _panelAction("about"));
        AddFooter(ItemKind.Exit, "退出 DreamAV", 2, exitAction);
    }

    public void ShowNearCursor(Point cursor)
    {
        var screen = Screen.FromPoint(cursor);
        var wa = screen.WorkingArea;
        var pad = (int)Math.Round(8 * _s);
        var x = cursor.X - Width + (int)Math.Round(18 * _s);
        if (x + Width > wa.Right - pad)
        {
            x = wa.Right - Width - pad;
        }
        if (x < wa.Left + pad)
        {
            x = wa.Left + pad;
        }
        var y = cursor.Y - Height - (int)Math.Round(10 * _s);
        if (y + Height > wa.Bottom - pad)
        {
            y = wa.Bottom - Height - pad;
        }
        if (y < wa.Top + pad)
        {
            y = wa.Top + pad;
        }
        Location = new Point(x, y);
        _shownAt = Environment.TickCount64;
        _wasActive = false;
        WindowAnimations.FadeIn(this, 140, 6);
        Activate();
        SetForegroundWindow(Handle);
    }

    // ------------------------------------------------------------ 绘制

    private Color BrandIndigo => Color.FromArgb(79, 70, 229);
    private Color BrandIndigoLight => Color.FromArgb(99, 102, 241);
    private Color BrandViolet => Color.FromArgb(124, 58, 237);
    private Color BrandVioletLight => Color.FromArgb(139, 92, 246);
    private Color BrandInk => _c.Accent;
    private Color HoverFill => _c.AccentSoft;
    private Color PressedFill => _c.Dark ? Color.FromArgb(40, 53, 104) : Color.FromArgb(226, 231, 255);
    private Color TileFill => _c.Dark ? Color.FromArgb(22, 31, 48) : Color.FromArgb(247, 249, 252);
    private Color TilePressed => _c.Dark ? Color.FromArgb(25, 35, 56) : Color.FromArgb(235, 240, 250);
    private Color TileLine => _c.Dark ? Color.FromArgb(36, 50, 72) : Color.FromArgb(230, 235, 243);
    private Color HeaderTop => _c.Dark ? Color.FromArgb(24, 31, 61) : Color.FromArgb(240, 242, 255);
    private Color HeaderAccent => _c.Dark ? Color.FromArgb(43, 54, 112) : Color.FromArgb(223, 230, 255);
    private Color FooterFill => _c.Dark ? Color.FromArgb(22, 30, 46) : Color.FromArgb(247, 249, 252);
    private Color DangerInk => _c.Danger;
    private Color DangerHover => _c.DangerSoft;
    private Color GreenDot => _c.Dark ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74);

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        PromptChrome.SetupGraphics(g);
        var w = ClientSize.Width;
        var h = ClientSize.Height;
        g.Clear(_c.Surface);
        PaintHeader(g, w);
        PaintTiles(g);
        PaintFooter(g, w);
        // 顶部品牌渐变细条，与原生弹窗/通知统一。
        var barH = 3f * _s;
        using (var bar = new LinearGradientBrush(
                   new RectangleF(0, 0, Math.Max(2, w), barH + 1), BrandIndigoLight, BrandVioletLight, 0f))
        {
            g.FillRectangle(bar, 0, 0, w, barH);
        }
    }

    private void PaintHeader(Graphics g, int w)
    {
        var headerRect = new RectangleF(0, 0, w, _headerH);
        var state = g.Save();
        g.SetClip(headerRect);
        using (var wash = new LinearGradientBrush(
                   new RectangleF(0, -1, w + 1, _headerH + 2), HeaderTop, _c.Surface, 90f))
        {
            g.FillRectangle(wash, headerRect);
        }
        PromptDraw.FillCircle(g, w - 18 * _s, -4 * _s, 66 * _s,
            Color.FromArgb(_c.Dark ? 28 : 16, BrandIndigo));
        PromptDraw.FillCircle(g, w - 108 * _s, _headerH - 2 * _s, 36 * _s,
            Color.FromArgb(_c.Dark ? 18 : 11, BrandViolet));
        g.Restore(state);

        // 品牌标识与柔和底光
        var logo = new RectangleF(18 * _s, 24 * _s, 48 * _s, 48 * _s);
        PromptDraw.FillCircle(g, logo.X + logo.Width / 2f, logo.Y + logo.Height / 2f + 2 * _s,
            logo.Width * 0.47f, Color.FromArgb(_c.Dark ? 38 : 20, BrandIndigo));
        TrayIcon.DrawBrandMark(g, logo);

        PromptText.DrawString(g, "DreamAV", _titleFont, _c.Ink,
            new RectangleF(76 * _s, 20 * _s, 150 * _s, 27 * _s),
            StringAlignment.Near, StringAlignment.Center);
        var dotX = 78.6f * _s;
        var dotY = 61.4f * _s;
        PromptDraw.FillCircle(g, dotX, dotY, 6.2f * _s, Color.FromArgb(_c.Dark ? 42 : 30, GreenDot));
        PromptDraw.FillCircle(g, dotX, dotY, 3.2f * _s, GreenDot);
        PromptText.DrawString(g, "已保护您的计算机", _subFont, _c.Ink3,
            new RectangleF(88 * _s, 50 * _s, 132 * _s, 22 * _s),
            StringAlignment.Near, StringAlignment.Center);

        // 「打开主界面」渐变胶囊按钮
        var enterIndex = IndexOf(ItemKind.Enter);
        var enter = _items[enterIndex];
        var rect = enter.Rect;
        var hover = _hover == enterIndex;
        var pressed = _pressed == enterIndex && hover;
        using (var shadow = new SolidBrush(Color.FromArgb(_c.Dark ? 44 : 32, BrandIndigo)))
        {
            using var shadowPath = PromptDraw.Rounded(rect.X, rect.Y + 2.2f * _s, rect.Width, rect.Height,
                rect.Height / 2.2f);
            g.FillPath(shadow, shadowPath);
        }
        var from = pressed ? Color.FromArgb(67, 56, 202) : hover ? BrandIndigoLight : BrandIndigo;
        var to = pressed ? Color.FromArgb(109, 40, 217) : hover ? BrandVioletLight : BrandViolet;
        PromptDraw.FillRoundedGradient(g, rect, rect.Height / 2.2f, from, to, 35f);
        PromptDraw.StrokeRounded(g, RectangleF.Inflate(rect, -0.5f * _s, -0.5f * _s),
            rect.Height / 2.2f, Color.FromArgb(54, 255, 255, 255), 1f * _s);
        PromptText.DrawString(g, enter.Label, _enterFont, Color.White, rect,
            StringAlignment.Center, StringAlignment.Center);

        using var divider = new Pen(_c.LineSoft, 1f * _s);
        g.DrawLine(divider, 0, _headerH - 0.5f * _s, w, _headerH - 0.5f * _s);
    }

    private void PaintTiles(Graphics g)
    {
        for (var i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            if (item.Kind is not (ItemKind.QuickScan or ItemKind.Quarantine or ItemKind.Trust or ItemKind.Log))
            {
                continue;
            }
            var hover = _hover == i;
            var pressed = _pressed == i && hover;
            var rect = item.Rect;
            var radius = 13f * _s;
            var fill = pressed ? PressedFill : hover ? HoverFill : TileFill;
            PromptDraw.FillRounded(g, rect, radius, fill);
            PromptDraw.StrokeRounded(g, RectangleF.Inflate(rect, -0.5f * _s, -0.5f * _s), radius,
                hover || pressed ? _c.AccentLine : TileLine, 1f * _s);

            // 图标芯片：默认柔和靛蓝底，悬停/按下切换为品牌渐变 + 白色图标。
            var chipSize = 32f * _s;
            var chip = new RectangleF(rect.X + 12f * _s, rect.Y + (rect.Height - chipSize) / 2f,
                chipSize, chipSize);
            if (hover || pressed)
            {
                PromptDraw.FillRoundedGradient(g, chip, 10f * _s,
                    pressed ? Color.FromArgb(67, 56, 202) : BrandIndigoLight,
                    pressed ? Color.FromArgb(109, 40, 217) : BrandVioletLight, 45f);
            }
            else
            {
                PromptDraw.FillRounded(g, chip, 10f * _s,
                    _c.Dark ? Color.FromArgb(34, 44, 82) : Color.FromArgb(234, 238, 255));
            }
            var iconSize = 18f * _s;
            var iconRect = new RectangleF(chip.X + (chip.Width - iconSize) / 2f,
                chip.Y + (chip.Height - iconSize) / 2f, iconSize, iconSize);
            DrawGlyph(g, item.Kind, iconRect, hover || pressed ? Color.White : BrandInk, 1.65f * _s);

            var labelRect = new RectangleF(chip.Right + 9f * _s, rect.Y,
                rect.Right - chip.Right - 29f * _s, rect.Height);
            PromptText.DrawString(g, item.Label, _tileFont, hover ? _c.Ink : _c.Ink2,
                labelRect, StringAlignment.Near, StringAlignment.Center);

            // 右侧轻量箭头。
            var cx = rect.Right - 16f * _s;
            var cy = rect.Y + rect.Height / 2f;
            using var arrow = new Pen(hover ? BrandInk : _c.Dark ? Color.FromArgb(86, 102, 128) : Color.FromArgb(166, 177, 194),
                1.6f * _s)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round,
            };
            g.DrawLines(arrow, new[]
            {
                new PointF(cx - 2.2f * _s, cy - 4.2f * _s),
                new PointF(cx + 2.0f * _s, cy),
                new PointF(cx - 2.2f * _s, cy + 4.2f * _s),
            });
        }
    }

    private void PaintFooter(Graphics g, int w)
    {
        var top = (float)(_headerH + _quickH);
        using (var divider = new Pen(_c.LineSoft, 1f * _s))
        {
            g.DrawLine(divider, 0, top + 0.5f * _s, w, top + 0.5f * _s);
        }
        for (var i = 0; i < _items.Count; i++)
        {
            var item = _items[i];
            if (item.Kind is not (ItemKind.Settings or ItemKind.About or ItemKind.Exit))
            {
                continue;
            }
            var hover = _hover == i;
            var pressed = _pressed == i && hover;
            var isExit = item.Kind == ItemKind.Exit;
            var rect = item.Rect;
            var fill = isExit
                ? pressed ? Color.FromArgb(_c.Dark ? 74 : 34, _c.DangerSolid) : hover ? DangerHover : FooterFill
                : pressed ? PressedFill : hover ? HoverFill : FooterFill;
            PromptDraw.FillRounded(g, rect, 10f * _s, fill);
            PromptDraw.StrokeRounded(g, RectangleF.Inflate(rect, -0.5f * _s, -0.5f * _s), 10f * _s,
                isExit && hover ? _c.DangerLine : _c.LineSoft, 1f * _s);
            var color = isExit ? DangerInk : hover ? _c.Ink : _c.Ink2;
            PromptText.DrawString(g, item.Label, isExit ? _dangerFont : _footerFont, color, rect,
                StringAlignment.Center, StringAlignment.Center);
        }
    }

    private static PointF P(RectangleF r, float x, float y)
        => new(r.X + r.Width * x / 24f, r.Y + r.Height * y / 24f);

    private static Pen GlyphPen(Color color, float stroke)
        => new(color, Math.Max(1f, stroke))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round,
        };

    private static void DrawGlyph(Graphics g, ItemKind kind, RectangleF r, Color color, float stroke)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (kind == ItemKind.Trust)
        {
            PromptIcons.DrawShieldCheck(g, r, color, stroke);
            return;
        }
        using var pen = GlyphPen(color, stroke);
        switch (kind)
        {
            case ItemKind.QuickScan:
                g.DrawPolygon(pen, new[]
                {
                    P(r, 13.2f, 2.5f), P(r, 4.6f, 13.4f), P(r, 11.1f, 13.4f),
                    P(r, 10.4f, 21.5f), P(r, 19.4f, 9.6f), P(r, 12.9f, 9.6f),
                });
                break;
            case ItemKind.Quarantine:
                // 带盖收纳箱：隔离区
                g.DrawLines(pen, new[]
                {
                    P(r, 4f, 5.2f), P(r, 20f, 5.2f), P(r, 20f, 8.8f),
                    P(r, 4f, 8.8f), P(r, 4f, 5.2f),
                });
                g.DrawLines(pen, new[]
                {
                    P(r, 5.8f, 8.8f), P(r, 6.6f, 19.6f), P(r, 17.4f, 19.6f),
                    P(r, 18.2f, 8.8f),
                });
                g.DrawLine(pen, P(r, 10f, 13f), P(r, 14f, 13f));
                break;
            case ItemKind.Log:
                g.DrawLines(pen, new[]
                {
                    P(r, 5.6f, 3.6f), P(r, 14.6f, 3.6f), P(r, 18.6f, 7.6f),
                    P(r, 18.6f, 20.4f), P(r, 5.6f, 20.4f), P(r, 5.6f, 3.6f),
                });
                g.DrawLines(pen, new[] { P(r, 14.6f, 3.6f), P(r, 14.6f, 7.6f), P(r, 18.6f, 7.6f) });
                g.DrawLine(pen, P(r, 8.6f, 11.4f), P(r, 15.4f, 11.4f));
                g.DrawLine(pen, P(r, 8.6f, 14.6f), P(r, 15.4f, 14.6f));
                g.DrawLine(pen, P(r, 8.6f, 17.6f), P(r, 12.6f, 17.6f));
                break;
        }
    }

    // ------------------------------------------------------------ 交互

    private int IndexOf(ItemKind kind)
    {
        for (var i = 0; i < _items.Count; i++)
        {
            if (_items[i].Kind == kind)
            {
                return i;
            }
        }
        return -1;
    }

    private int HitTest(Point p)
    {
        for (var i = 0; i < _items.Count; i++)
        {
            if (_items[i].Rect.Contains(p))
            {
                return i;
            }
        }
        return -1;
    }

    private void SetHover(int index)
    {
        if (_hover == index)
        {
            return;
        }
        _hover = index;
        Cursor = index >= 0 ? Cursors.Hand : Cursors.Default;
        Invalidate();
    }

    private void ActivateItem(int index)
    {
        if (index < 0 || index >= _items.Count)
        {
            return;
        }
        var action = _items[index].OnClick;
        Close();
        try
        {
            action();
        }
        catch
        {
            // 菜单动作失败不应影响托盘常驻。
        }
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        SetHover(HitTest(e.Location));
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        _pressed = -1;
        SetHover(-1);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left)
        {
            return;
        }
        _pressed = HitTest(e.Location);
        Invalidate();
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (e.Button != MouseButtons.Left)
        {
            return;
        }
        var hit = HitTest(e.Location);
        var pressed = _pressed;
        _pressed = -1;
        Invalidate();
        if (hit >= 0 && hit == pressed)
        {
            ActivateItem(hit);
        }
    }

    protected override void OnMouseWheel(MouseEventArgs e)
    {
        base.OnMouseWheel(e);
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyCode == Keys.Escape)
        {
            e.Handled = true;
            Close();
            return;
        }
        if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space)
        {
            e.Handled = true;
            var target = _hover >= 0 ? _hover : IndexOf(ItemKind.Enter);
            ActivateItem(target);
            return;
        }
        var forward = e.KeyCode is Keys.Tab or Keys.Down or Keys.Right
            ? true
            : e.KeyCode is Keys.Up or Keys.Left
                ? false
                : (bool?)null;
        if (forward is null || _items.Count == 0)
        {
            return;
        }
        e.Handled = true;
        var shift = e.KeyCode == Keys.Tab && e.Shift;
        var delta = forward.Value ^ shift ? 1 : -1;
        var next = _hover < 0
            ? (delta > 0 ? 0 : _items.Count - 1)
            : (_hover + delta + _items.Count) % _items.Count;
        SetHover(next);
    }

    protected override void OnActivated(EventArgs e)
    {
        base.OnActivated(e);
        _wasActive = true;
    }

    protected override void OnDeactivate(EventArgs e)
    {
        base.OnDeactivate(e);
        if (!IsDisposed && Visible &&
            (_wasActive || Environment.TickCount64 - _shownAt > 160))
        {
            Close();
        }
    }

    protected override bool ShowWithoutActivation => false;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _titleFont.Dispose();
            _subFont.Dispose();
            _enterFont.Dispose();
            _tileFont.Dispose();
            _footerFont.Dispose();
            _dangerFont.Dispose();
        }
        base.Dispose(disposing);
    }

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}