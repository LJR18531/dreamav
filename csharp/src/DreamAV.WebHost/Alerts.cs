using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Media;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// R3 原生弹窗：
/// - 低级别警告 → 屏幕右下角、无焦点小窗，8 秒自动消失；
/// - 紧急事件 / 待处置询问 → 屏幕正中、红色主题的置顶对话框，可直接选择处置动作。
/// 处置按钮通过 ExecuteScript 回调页面里的 window.__dreamavGuardDecide。
/// </summary>
internal static class AlertWindows
{
    private static ToastForm? _toast;
    private static PromptDialogForm? _urgent;
    private static bool _dark = HostTheme.IsDark;

    public static void SetDark(bool dark)
    {
        _dark = dark;
    }

    public static void Notify(Form owner, string title, string message)
    {
        // 优先走 Windows 原生 Toast（操作中心可见、不抢焦点）；系统不支持或发送失败才回退自绘小窗。
        if (NativeToast.Show(title, message))
        {
            return;
        }
        ShowToast(owner, title, message);
    }

    public static void Handle(WebView2 webView, Form owner, JsonElement root)
    {
        var level = (GetString(root, "level") ?? "warning").Equals("urgent", StringComparison.OrdinalIgnoreCase)
            ? "urgent"
            : "warning";
        var title = Trim(GetString(root, "title"), 120);
        if (string.IsNullOrWhiteSpace(title))
        {
            title = "DreamAV 主动防御";
        }
        var message = Trim(GetString(root, "message"), 1200);
        var promptId = GetString(root, "promptId") ?? "";
        var actions = new List<(string Action, string Label)>();
        if (root.TryGetProperty("actions", out var actionsElement) &&
            actionsElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in actionsElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                var action = GetString(item, "action");
                if (string.IsNullOrWhiteSpace(action))
                {
                    continue;
                }
                var label = Trim(GetString(item, "label"), 24);
                actions.Add((action, string.IsNullOrWhiteSpace(label) ? action : label));
                if (actions.Count >= 4)
                {
                    break;
                }
            }
        }

        if (level == "urgent")
        {
            ShowUrgent(webView, owner, title, message, promptId, actions);
        }
        else
        {
            Notify(owner, title, message);
        }
    }

    private static bool IsDangerAction(string action)
    {
        var name = (action ?? string.Empty).ToLowerInvariant();
        return name.Contains("block") || name.Contains("quarantine") || name.Contains("deny") ||
               name.Contains("kill") || name.Contains("terminate") || name.Contains("delete") ||
               name.Contains("remove") || name.Contains("disable");
    }

    private static void ShowToast(Form owner, string title, string message)
    {
        _toast?.Close();
        var c = new PromptColors(_dark);
        var s = PromptScale.Get();

        var toast = new ToastForm(c, s, title, message);
        var closing = false;
        void CloseToast()
        {
            if (closing)
            {
                return;
            }
            closing = true;
            WindowAnimations.FadeOut(toast, toast.Close);
        }
        toast.CloseAction = CloseToast;
        toast.ActivateAction = () =>
        {
            FocusOwner(owner);
            CloseToast();
        };

        var working = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
        toast.Location = new Point(working.Right - toast.Width - 16, working.Bottom - toast.Height - 16);

        const int lifetimeMs = 8000;
        var started = Environment.TickCount64;
        var timer = new System.Windows.Forms.Timer { Interval = 50 };
        timer.Tick += (_, _) =>
        {
            var elapsed = Environment.TickCount64 - started;
            if (elapsed >= lifetimeMs)
            {
                timer.Stop();
                CloseToast();
                return;
            }
            toast.SetProgress(1d - (double)elapsed / lifetimeMs);
        };
        toast.FormClosed += (_, _) =>
        {
            timer.Stop();
            timer.Dispose();
            if (ReferenceEquals(_toast, toast))
            {
                _toast = null;
            }
        };
        timer.Start();
        _toast = toast;
        // 不设置 owner：主窗口最小化时提示仍要出现在桌面右下角。
        WindowAnimations.SlideFadeIn(toast, 240, 14);
    }

    private static void ShowUrgent(WebView2 webView, Form owner, string title, string message,
        string promptId, List<(string Action, string Label)> actions)
    {
        _urgent?.Close();
        _toast?.Close();

        var c = new PromptColors(_dark);
        var s = PromptScale.Get();
        var mg = PromptText.Measurer;
        const int logicalWidth = 620;
        var tone = PromptTone.Danger;
        var palette = PromptTones.Of(c, tone);
        var bodyText = string.IsNullOrWhiteSpace(message) ? "发现需要立即处理的安全事件。" : message;

        var dialog = new PromptDialogForm(c, tone, s)
        {
            KickerText = "紧急提醒 · 需要你处置",
            HeadingText = string.IsNullOrWhiteSpace(title) ? "DreamAV 主动防御" : title.Trim(),
            Icon = PromptIconKind.Alert,
            DrawBodyText = false,
            PulseEnabled = true,
        };
        var pad = dialog.Pad;
        var widthPx = logicalWidth * s;
        var bodyWidth = widthPx - pad * 2f;
        var bodyTop = 132f * s;
        var messageLineHeight = 23f * s;
        var messageWidth = bodyWidth - 38f * s;
        var messageLines = PromptText.WrapLines(mg, bodyText, dialog.BodyFont, messageWidth);
        var messageHeight = messageLines.Count * messageLineHeight;
        var cardHeight = messageHeight + 32f * s;
        var cardRect = new RectangleF(pad, bodyTop, bodyWidth, cardHeight);
        var cardBottom = cardRect.Bottom;

        var gap = 8f * s;
        var groupGap = 16f * s;
        float MeasureButton(string label, float min)
            => Math.Max(min * s, PromptText.MeasureWidth(mg, label, dialog.ButtonFont) + 44f * s);

        var actionSpecs = new List<(string Action, string Label, float Width, PromptButtonKind Kind)>();
        foreach (var (action, label) in actions)
        {
            actionSpecs.Add((action, label, MeasureButton(label, 108f),
                IsDangerAction(action) ? PromptButtonKind.Danger : PromptButtonKind.Primary));
        }
        var detailsW = MeasureButton("查看详情", 92f);
        var closeW = MeasureButton("关闭", 84f);
        var checkboxW = string.IsNullOrWhiteSpace(promptId) ? 0f : 96f * s;

        var actionsTotal = 0f;
        for (var i = 0; i < actionSpecs.Count; i++)
        {
            actionsTotal += actionSpecs[i].Width + (i > 0 ? gap : 0f);
        }
        var clusterWidth = detailsW + gap + closeW +
                           (actionSpecs.Count > 0 ? groupGap + actionsTotal : 0f);
        var singleRow = pad + checkboxW + (checkboxW > 0 ? 16f * s : 0f) + clusterWidth <= widthPx - pad;

        var buttonTop = 0f;
        var footerY = 0f;
        var actionsRowTop = 0f;
        float detailsX, closeX;
        var actionX = new float[actionSpecs.Count];
        float checkboxX, checkboxY;
        var heightLogical = 0;

        if (singleRow)
        {
            footerY = cardBottom + 20f * s;
            buttonTop = footerY + 16f * s;
            heightLogical = (int)Math.Ceiling((buttonTop + 40f * s + 22f * s) / s);
            var clusterX = widthPx - pad - clusterWidth;
            detailsX = clusterX;
            closeX = detailsX + detailsW + gap;
            var ax = closeX + closeW + (actionSpecs.Count > 0 ? groupGap : 0f);
            for (var i = 0; i < actionSpecs.Count; i++)
            {
                actionX[i] = ax;
                ax += actionSpecs[i].Width + gap;
            }
            checkboxX = pad;
            checkboxY = buttonTop + 5f * s;
        }
        else
        {
            actionsRowTop = cardBottom + 18f * s;
            var ax = widthPx - pad - actionsTotal;
            for (var i = 0; i < actionSpecs.Count; i++)
            {
                actionX[i] = ax;
                ax += actionSpecs[i].Width + gap;
            }
            checkboxX = pad;
            checkboxY = actionsRowTop + 5f * s;
            footerY = actionsRowTop + 40f * s + 18f * s;
            buttonTop = footerY + 16f * s;
            heightLogical = (int)Math.Ceiling((buttonTop + 40f * s + 22f * s) / s);
            closeX = widthPx - pad - closeW;
            detailsX = closeX - gap - detailsW;
        }

        dialog.ApplyLogicalSize(logicalWidth, heightLogical);
        dialog.BodyTop = bodyTop;
        dialog.BodyLineHeight = messageLineHeight;
        dialog.BodyWidth = dialog.ClientSize.Width - pad * 2f;
        dialog.FooterY = footerY;
        dialog.ButtonTop = buttonTop;
        if (checkboxW <= 0 && singleRow)
        {
            dialog.KeyHints = new[] { ("Esc", "关闭") };
            dialog.HintRightLimit = detailsX - 14f * s;
        }

        dialog.PaintBodyExtra = g =>
        {
            PromptDraw.FillRounded(g, cardRect, 14f * s, c.DangerSoft);
            var stripe = new RectangleF(cardRect.X, cardRect.Y + 13f * s, 3.5f * s,
                Math.Max(4f, cardRect.Height - 26f * s));
            PromptDraw.FillRoundedGradient(g, stripe, 1.75f * s, c.DangerSolid, c.DangerLight, 90f);
            PromptDraw.StrokeRounded(g, cardRect, 14f * s, c.DangerLine, 1f * s);
            PromptText.DrawBlock(g, bodyText, dialog.BodyFont, c.Ink,
                cardRect.X + 20f * s, cardRect.Y + 16f * s, cardRect.Width - 38f * s, messageLineHeight);
        };

        PromptButton MakeButton(string text, PromptButtonKind kind, float x, float width, float top)
        {
            var font = PromptText.CreateFont(13.4f, FontStyle.Regular, s);
            return new PromptButton
            {
                Text = text,
                Kind = kind,
                Colors = c,
                UiScale = s,
                Font = font,
                Bounds = new Rectangle(
                    (int)Math.Round(x - 3f * s),
                    (int)Math.Round(top - 3f * s),
                    (int)Math.Round(width + 6f * s),
                    (int)Math.Round(46f * s)),
            };
        }

        PromptCheckBox? rememberBox = null;
        if (checkboxW > 0)
        {
            rememberBox = new PromptCheckBox
            {
                Colors = c,
                UiScale = s,
                Font = PromptText.CreateFont(12.4f, FontStyle.Regular, s),
                BackColor = c.Surface,
                Text = "记住选择",
                Bounds = new Rectangle(
                    (int)Math.Round(checkboxX),
                    (int)Math.Round(checkboxY),
                    (int)Math.Round(checkboxW),
                    (int)Math.Round(30f * s)),
            };
            dialog.Controls.Add(rememberBox);
        }

        var closeButton = MakeButton("关闭", PromptButtonKind.Secondary, closeX, closeW, buttonTop);
        closeButton.Click += (_, _) => dialog.Close();
        dialog.Controls.Add(closeButton);

        var detailsButton = MakeButton("查看详情", PromptButtonKind.Ghost, detailsX, detailsW, buttonTop);
        detailsButton.Click += (_, _) =>
        {
            FocusOwner(owner);
            Execute(webView, "window.__dreamavOpenGuard && window.__dreamavOpenGuard();");
            dialog.Close();
        };
        dialog.Controls.Add(detailsButton);

        for (var i = 0; i < actionSpecs.Count; i++)
        {
            var spec = actionSpecs[i];
            var top = singleRow ? buttonTop : actionsRowTop;
            var button = MakeButton(spec.Label, spec.Kind, actionX[i], spec.Width, top);
            var captured = spec.Action;
            button.Click += (_, _) =>
            {
                if (!string.IsNullOrWhiteSpace(promptId))
                {
                    var remember = rememberBox?.Checked == true;
                    var script = "window.__dreamavGuardDecide && window.__dreamavGuardDecide(" +
                                 JsonSerializer.Serialize(promptId) + ", " +
                                 JsonSerializer.Serialize(captured) + ", " +
                                 (remember ? "true" : "false") + ");";
                    Execute(webView, script);
                }
                FocusOwner(owner);
                dialog.Close();
            };
            dialog.Controls.Add(button);
        }

        dialog.CancelButton = closeButton;
        dialog.CloseRequested += () => dialog.Close();

        WindowChrome.ApplyRounded(dialog, (int)Math.Round(12f * s), palette.Border);
        var working = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
        dialog.StartPosition = FormStartPosition.Manual;
        dialog.Location = new Point(
            working.Left + Math.Max(0, (working.Width - dialog.Width) / 2),
            working.Top + Math.Max(0, (working.Height - dialog.Height) / 2));
        _urgent = dialog;
        dialog.FormClosed += (_, _) =>
        {
            if (ReferenceEquals(_urgent, dialog))
            {
                _urgent = null;
            }
        };
        dialog.ShowInTaskbar = true;
        dialog.Shown += (_, _) => closeButton.Focus();
        WindowAnimations.FadeIn(dialog, 200, 10);
        dialog.Activate();
        SystemSounds.Exclamation.Play();
    }

    private static void FocusOwner(Form owner)
    {
        if (owner.WindowState == FormWindowState.Minimized)
        {
            owner.WindowState = FormWindowState.Normal;
        }
        owner.Activate();
        owner.BringToFront();
    }

    private static void Execute(WebView2 webView, string script)
    {
        try
        {
            if (webView?.CoreWebView2 is null)
            {
                return;
            }
            _ = webView.CoreWebView2.ExecuteScriptAsync(script);
        }
        catch (InvalidOperationException)
        {
            // 页面已关闭时忽略。
        }
    }

    private static string? GetString(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.String)
        {
            return null;
        }
        return element.GetString();
    }

    private static string Trim(string? value, int max)
    {
        var text = (value ?? "").Trim();
        return text.Length <= max ? text : text[..(max - 1)] + "…";
    }

    /// <summary>DreamAV 自研竖版通知卡片：靛蓝-紫罗兰品牌视觉、居中大图标 + 标题/正文 + 底部操作按钮与倒计时。</summary>
    private sealed class ToastForm : Form
    {
        private readonly PromptColors _c;
        private readonly PromptTonePalette _p;
        private readonly float _s;
        private readonly Font _brandFont;
        private readonly Font _kickerFont;
        private readonly Font _titleFont;
        private readonly Font _bodyFont;
        private readonly Font _hintFont;
        private readonly Font _buttonFont;
        private readonly string _title;
        private readonly string _body;
        private readonly List<string> _titleLines;
        private readonly List<string> _bodyLines;
        private readonly bool _bodyTruncated;
        private readonly RectangleF _tileRect;
        private readonly RectangleF _closeRect;
        private readonly RectangleF _kickerRect;
        private readonly RectangleF _titleRect;
        private readonly RectangleF _dividerRect;
        private readonly RectangleF _bodyRect;
        private readonly RectangleF _buttonRect;
        private readonly RectangleF _hintRect;
        private readonly float _titleLineHeight;
        private readonly float _bodyLineHeight;
        private double _progress = 1.0;
        private int _remainingSeconds = 8;
        private bool _hoverClose;
        private bool _closeDown;
        private bool _hoverAction;
        private bool _actionDown;

        public Action? CloseAction;
        public Action? ActivateAction;

        public ToastForm(PromptColors colors, float scale, string title, string message)
        {
            _c = colors;
            _p = PromptTones.Of(colors, PromptTone.Accent);
            _s = scale;
            _title = string.IsNullOrWhiteSpace(title) ? "DreamAV 主动防御提醒" : title.Trim();
            _body = Trim(message, 260);

            _brandFont = PromptText.CreateFont(11.8f, FontStyle.Bold, scale);
            _kickerFont = PromptText.CreateFont(10.8f, FontStyle.Bold, scale);
            _titleFont = PromptText.CreateFont(19.5f, FontStyle.Bold, scale);
            _bodyFont = PromptText.CreateFont(12.8f, FontStyle.Regular, scale);
            _hintFont = PromptText.CreateFont(10.6f, FontStyle.Regular, scale);
            _buttonFont = PromptText.CreateFont(13.6f, FontStyle.Bold, scale);

            const int logicalWidth = 340;
            var widthPx = logicalWidth * scale;
            var pad = 24f * scale;
            var contentW = widthPx - pad * 2f;

            _closeRect = new RectangleF(widthPx - 14f * scale - 28f * scale, 13f * scale,
                28f * scale, 28f * scale);
            _tileRect = new RectangleF((widthPx - 66f * scale) / 2f, 62f * scale,
                66f * scale, 66f * scale);

            var mg = PromptText.Measurer;
            _titleLines = PromptText.WrapLines(mg, _title, _titleFont, contentW);
            if (_titleLines.Count == 0)
            {
                _titleLines.Add(_title);
            }
            if (_titleLines.Count > 3)
            {
                _titleLines.RemoveRange(3, _titleLines.Count - 3);
            }
            _titleLineHeight = 27.5f * scale;
            var titleTop = 178f * scale;
            _titleRect = new RectangleF(pad, titleTop, contentW,
                _titleLines.Count * _titleLineHeight);

            _kickerRect = new RectangleF(pad, 143f * scale, contentW, 24f * scale);

            var dividerY = _titleRect.Bottom + 15f * scale;
            _dividerRect = new RectangleF((widthPx - 38f * scale) / 2f, dividerY,
                38f * scale, 3f * scale);

            _bodyLineHeight = 21.5f * scale;
            _bodyLines = _body.Length == 0
                ? new List<string>()
                : PromptText.WrapLines(mg, _body, _bodyFont, contentW);
            _bodyTruncated = _bodyLines.Count > 6;
            if (_bodyTruncated)
            {
                _bodyLines.RemoveRange(6, _bodyLines.Count - 6);
            }
            var bodyTop = _dividerRect.Bottom + 14f * scale;
            _bodyRect = new RectangleF(pad, bodyTop, contentW,
                _bodyLines.Count * _bodyLineHeight);

            var buttonH = 46f * scale;
            var hintH = 15f * scale;
            var naturalHeight = _bodyRect.Bottom + 18f * scale + buttonH + 9f * scale +
                                hintH + 22f * scale;
            var heightPx = Math.Max(472f * scale, naturalHeight);
            var hintY = heightPx - 4f * scale - 14f * scale - hintH;
            var buttonTop = hintY - 9f * scale - buttonH;
            _buttonRect = new RectangleF(pad, buttonTop, contentW, buttonH);
            _hintRect = new RectangleF(pad, hintY, contentW, hintH);

            Text = "DreamAV 主动防御";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            BackColor = _c.Surface;
            ClientSize = new Size((int)Math.Round(widthPx), (int)Math.Round(heightPx));
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            DoubleBuffered = true;
            WindowChrome.ApplyRounded(this, (int)Math.Round(14f * scale), _p.Border);
        }

        public void SetProgress(double progress)
        {
            var next = Math.Clamp(progress, 0d, 1d);
            var seconds = Math.Max(0, (int)Math.Ceiling(next * 8d));
            var changed = Math.Abs(next - _progress) >= 0.0005;
            var secondsChanged = seconds != _remainingSeconds;
            if (!changed && !secondsChanged)
            {
                return;
            }
            _progress = next;
            _remainingSeconds = seconds;
            Invalidate(new Rectangle(0, Height - (int)Math.Ceiling(4f * _s), Width,
                (int)Math.Ceiling(4f * _s)));
            if (secondsChanged)
            {
                Invalidate(Rectangle.Round(RectangleF.Inflate(_hintRect, 4f * _s, 4f * _s)));
            }
        }

        protected override bool ShowWithoutActivation => true;

        protected override CreateParams CreateParams
        {
            get
            {
                var parameters = base.CreateParams;
                parameters.ExStyle |= 0x08000000; // WS_EX_NOACTIVATE
                parameters.ClassStyle |= 0x00020000; // CS_DROPSHADOW
                return parameters;
            }
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            // 自绘背景，减少闪烁。
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var s = _s;
            var c = _c;
            var p = _p;
            var w = ClientSize.Width;
            var h = ClientSize.Height;
            PromptChrome.SetupGraphics(g);
            g.Clear(c.Surface);

            var washHeight = Math.Min(h, 330f * s);
            using (var wash = new LinearGradientBrush(new RectangleF(-1, -1, w + 2, washHeight + 2),
                       p.WashTop, c.Surface, 90f))
            {
                g.FillRectangle(wash, 0, 0, w, washHeight);
            }
            // 品牌靛蓝柔光晕 + 顶部渐变细条，形成 DreamAV 统一的居中层次。
            PromptDraw.FillCircle(g, w / 2f, 96f * s, 126f * s,
                Color.FromArgb(c.Dark ? 34 : 15, p.Solid));
            PromptDraw.FillCircle(g, w / 2f, 96f * s, 84f * s,
                Color.FromArgb(c.Dark ? 32 : 20, p.Light));

            var barHeight = 4f * s;
            var bar = new RectangleF(0, 0, w, barHeight);
            using (var barBrush = new LinearGradientBrush(
                       new RectangleF(0, 0, Math.Max(2, w), barHeight + 1),
                       p.Solid, p.Light, 0f))
            {
                g.FillRectangle(barBrush, bar);
            }

            // 品牌栏：DreamAV 自有品牌标 + 关闭按钮
            var logo = new RectangleF(24f * s, 15.5f * s, 20f * s, 20f * s);
            TrayIcon.DrawBrandMark(g, logo);
            PromptText.DrawString(g, "DreamAV", _brandFont, c.Ink2,
                new RectangleF(logo.Right + 7f * s, 14f * s, 78f * s, 24f * s),
                StringAlignment.Near, StringAlignment.Center);
            var brandW = PromptText.MeasureWidth(g, "DreamAV", _brandFont);
            PromptText.DrawString(g, "· 主动防御", _hintFont, c.Ink3,
                new RectangleF(logo.Right + 7f * s + brandW + 4f * s, 15f * s, 86f * s, 22f * s),
                StringAlignment.Near, StringAlignment.Center);

            if (_hoverClose)
            {
                PromptDraw.FillRounded(g, RectangleF.Inflate(_closeRect, -1f * s, -1f * s),
                    9f * s, PromptDraw.Alpha(p.Solid, c.Dark ? 46 : 20));
            }
            PromptIcons.DrawClose(g,
                new RectangleF(_closeRect.X + 8.5f * s, _closeRect.Y + 8.5f * s, 13f * s, 13f * s),
                _hoverClose ? c.Ink : c.Ink3, 1.7f * s);

            // 大图标与胶囊提示
            PromptChrome.PaintTile(g, _tileRect, c, p, PromptIconKind.Alert, s);
            const string kicker = "安全提醒 · 请留意";
            var kickerW = PromptText.MeasureWidth(g, kicker, _kickerFont);
            var pillW = (10f + 5f + 6f + kickerW + 11f) * s;
            var pill = new RectangleF((w - pillW) / 2f, _kickerRect.Y, pillW, _kickerRect.Height);
            PromptDraw.FillRounded(g, pill, pill.Height / 2f, p.Soft);
            PromptDraw.StrokeRounded(g, pill, pill.Height / 2f, p.Line, 1f * s);
            PromptDraw.FillCircle(g, pill.X + 12.5f * s, pill.Y + pill.Height / 2f,
                2.6f * s, p.Solid);
            PromptText.DrawString(g, kicker, _kickerFont, p.Ink,
                new RectangleF(pill.X + 20f * s, pill.Y, pill.Width - 24f * s, pill.Height),
                StringAlignment.Near, StringAlignment.Center);

            // 居中大标题
            for (var i = 0; i < _titleLines.Count; i++)
            {
                PromptText.DrawString(g, _titleLines[i], _titleFont, c.Ink,
                    new RectangleF(_titleRect.X, _titleRect.Y + i * _titleLineHeight,
                        _titleRect.Width, _titleLineHeight),
                    StringAlignment.Center, StringAlignment.Center);
            }

            PromptDraw.FillRounded(g, _dividerRect, _dividerRect.Height / 2f,
                PromptDraw.Alpha(p.Solid, c.Dark ? 96 : 62));

            // 居中正文（最多 6 行，末行省略）
            if (_bodyLines.Count > 0)
            {
                for (var i = 0; i < _bodyLines.Count; i++)
                {
                    var line = _bodyLines[i];
                    if (_bodyTruncated && i == _bodyLines.Count - 1)
                    {
                        line = Ellipsize(g, line, _bodyFont, _bodyRect.Width);
                    }
                    PromptText.DrawString(g, line, _bodyFont, c.Ink2,
                        new RectangleF(_bodyRect.X, _bodyRect.Y + i * _bodyLineHeight,
                            _bodyRect.Width, _bodyLineHeight),
                        StringAlignment.Center, StringAlignment.Center);
                }
            }

            // 底部主按钮（悬停/按下状态）
            var pressed = _actionDown && _hoverAction;
            var hovered = _hoverAction && !_actionDown;
            var button = _buttonRect;
            if (pressed)
            {
                button.Y += 1f * s;
            }
            PromptDraw.FillRounded(g, new RectangleF(_buttonRect.X, _buttonRect.Y + 3f * s,
                _buttonRect.Width, _buttonRect.Height), 13f * s,
                Color.FromArgb(c.Dark ? 44 : 24, p.Solid));
            var from = pressed ? p.Pressed : hovered ? p.Hover : p.Solid;
            var to = pressed ? p.Hover : hovered ? p.Solid : p.Light;
            PromptDraw.FillRoundedGradient(g, button, 13f * s, from, to, 0f);
            PromptDraw.StrokeRounded(g, RectangleF.Inflate(button, -1f * s, -1f * s),
                12f * s, Color.FromArgb(46, 255, 255, 255), 1.1f * s);
            PromptText.DrawString(g, "查看详情", _buttonFont, Color.White, button,
                StringAlignment.Center, StringAlignment.Center);

            var hintText = _remainingSeconds > 0
                ? $"{_remainingSeconds} 秒后自动收起"
                : "即将自动收起";
            PromptText.DrawString(g, hintText, _hintFont, c.Ink3, _hintRect,
                StringAlignment.Center, StringAlignment.Center);

            // 底部倒计时进度条
            var progressH = 4f * s;
            var track = new RectangleF(0, h - progressH, w, progressH);
            using (var trackBrush = new SolidBrush(c.LineSoft))
            {
                g.FillRectangle(trackBrush, track);
            }
            var progressWidth = (float)Math.Clamp(_progress, 0d, 1d) * w;
            if (progressWidth > 0.5f)
            {
                using var barBrush = new LinearGradientBrush(
                    new RectangleF(0, h - progressH, Math.Max(2f, w), progressH + 1),
                    p.Solid, p.Light, 0f);
                g.FillRectangle(barBrush, 0, h - progressH, progressWidth, progressH);
            }
        }

        private static string Ellipsize(Graphics g, string line, Font font, float maxWidth)
        {
            var text = line.TrimEnd();
            if (PromptText.MeasureWidth(g, text + "…", font) <= maxWidth)
            {
                return text + "…";
            }
            while (text.Length > 1)
            {
                text = text[..^1];
                if (PromptText.MeasureWidth(g, text.TrimEnd() + "…", font) <= maxWidth)
                {
                    return text.TrimEnd() + "…";
                }
            }
            return "…";
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            var hoverClose = _closeRect.Contains(e.Location);
            var hoverAction = _buttonRect.Contains(e.Location);
            if (hoverClose != _hoverClose || hoverAction != _hoverAction)
            {
                _hoverClose = hoverClose;
                _hoverAction = hoverAction;
                Invalidate(Rectangle.Round(RectangleF.Inflate(_closeRect, 6f * _s, 6f * _s)));
                Invalidate(Rectangle.Round(RectangleF.Inflate(_buttonRect, 8f * _s, 10f * _s)));
            }
            Cursor = hoverClose || hoverAction ? Cursors.Hand : Cursors.Default;
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _closeDown = false;
            _actionDown = false;
            if (_hoverClose || _hoverAction)
            {
                _hoverClose = false;
                _hoverAction = false;
                Cursor = Cursors.Default;
                Invalidate(Rectangle.Round(RectangleF.Inflate(_closeRect, 6f * _s, 6f * _s)));
                Invalidate(Rectangle.Round(RectangleF.Inflate(_buttonRect, 8f * _s, 10f * _s)));
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left)
            {
                _closeDown = _closeRect.Contains(e.Location);
                _actionDown = _buttonRect.Contains(e.Location);
                if (_actionDown)
                {
                    Invalidate(Rectangle.Round(RectangleF.Inflate(_buttonRect, 8f * _s, 10f * _s)));
                }
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (e.Button != MouseButtons.Left)
            {
                return;
            }
            var wasClose = _closeDown;
            var wasAction = _actionDown;
            _closeDown = false;
            _actionDown = false;
            Invalidate(Rectangle.Round(RectangleF.Inflate(_buttonRect, 8f * _s, 10f * _s)));
            if (wasClose && _closeRect.Contains(e.Location))
            {
                CloseAction?.Invoke();
                return;
            }
            if (_closeRect.Contains(e.Location))
            {
                return;
            }
            if (wasAction && _buttonRect.Contains(e.Location))
            {
                ActivateAction?.Invoke();
                return;
            }
            if (!_buttonRect.Contains(e.Location))
            {
                ActivateAction?.Invoke();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _brandFont.Dispose();
                _kickerFont.Dispose();
                _titleFont.Dispose();
                _bodyFont.Dispose();
                _hintFont.Dispose();
                _buttonFont.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}