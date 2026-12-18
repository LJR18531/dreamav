using System.ComponentModel;
using System.Drawing;
using System.Media;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace DreamAV.WebHost;

/// <summary>
/// R3 弹窗：
/// - 低级别警告 → 屏幕右下角、无焦点小窗，8 秒自动消失；
/// - 紧急事件 / 待处置询问 → 屏幕正中、红色标题的置顶对话框，可直接选择处置动作。
/// 处置按钮通过 ExecuteScript 回调页面里的 window.__dreamavGuardDecide。
/// </summary>
internal static class AlertWindows
{
    private const string IconWarning = "\uE7BA";

    private static ToastForm? _toast;
    private static UrgentForm? _urgent;
    private static bool _dark = HostTheme.IsDark;

    public static void SetDark(bool dark)
    {
        _dark = dark;
    }

    public static void Notify(Form owner, string title, string message)
    {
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
            ShowToast(owner, title, message);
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
        var toast = new ToastForm { BackColor = c.Surface, BorderColor = c.Line };
        var kickerFont = new Font("Microsoft YaHei UI", 8F, FontStyle.Bold);
        var titleFont = new Font("Microsoft YaHei UI", 10.5F, FontStyle.Bold);
        var bodyFont = new Font("Microsoft YaHei UI", 9F);
        const int width = 416;
        const int textLeft = 62;
        const int textWidth = width - textLeft - 42;
        var titleSize = TextRenderer.MeasureText(title, titleFont, new Size(textWidth, 0),
            TextFormatFlags.WordBreak);
        var body = Trim(message, 220);
        var bodySize = TextRenderer.MeasureText(body, bodyFont, new Size(textWidth, 0),
            TextFormatFlags.WordBreak);
        var bodyHeight = Math.Min(bodySize.Height, 96);
        var height = Math.Max(80, 28 + titleSize.Height + 3 + bodyHeight + 16);

        var accent = new Panel
        {
            Dock = DockStyle.Left,
            Width = 5,
            BackColor = c.WarningSolid,
        };
        var badge = new PromptBadge
        {
            Bounds = new Rectangle(16, 16, 34, 34),
            BackColor = c.Surface,
            FillColor = c.WarningSoft,
            GlyphColor = c.Warning,
            Glyph = IconWarning,
        };
        var kickerLabel = new Label
        {
            Text = "主动防御提醒",
            Font = kickerFont,
            AutoSize = false,
            Bounds = new Rectangle(textLeft, 12, textWidth, 14),
            ForeColor = c.Warning,
            BackColor = c.Surface,
        };
        var titleLabel = new Label
        {
            Text = title,
            Font = titleFont,
            AutoSize = false,
            Bounds = new Rectangle(textLeft, 27, textWidth, titleSize.Height),
            ForeColor = c.Ink,
            BackColor = c.Surface,
        };
        var bodyLabel = new Label
        {
            Text = body,
            Font = bodyFont,
            AutoSize = false,
            Bounds = new Rectangle(textLeft, 27 + titleSize.Height + 3, textWidth, bodyHeight),
            ForeColor = c.Ink2,
            BackColor = c.Surface,
        };
        var close = new PromptButton
        {
            Text = "×",
            Colors = c,
            Kind = PromptButtonKind.Ghost,
            Font = new Font("Segoe UI", 11F, FontStyle.Regular),
            Bounds = new Rectangle(width - 16 - 28 - 5, 10, 28, 28),
            TabStop = false,
        };
        var timerBar = new Panel
        {
            Height = 3,
            Width = width - 5,
            Left = 5,
            Top = height - 3,
            BackColor = c.WarningSolid,
        };

        var toastClosing = false;
        void CloseToast()
        {
            if (toastClosing) return;
            toastClosing = true;
            WindowAnimations.FadeOut(toast, toast.Close);
        }
        close.Click += (_, _) => CloseToast();

        toast.Controls.Add(timerBar);
        toast.Controls.Add(accent);
        toast.Controls.Add(badge);
        toast.Controls.Add(kickerLabel);
        toast.Controls.Add(titleLabel);
        toast.Controls.Add(bodyLabel);
        toast.Controls.Add(close);
        toast.Size = new Size(width, height);
        WindowChrome.ApplyRounded(toast, 14, c.Line);

        var working = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
        toast.Location = new Point(working.Right - toast.Width - 16, working.Bottom - toast.Height - 16);
        toast.Click += (_, _) => FocusOwner(owner);
        badge.Click += (_, _) => FocusOwner(owner);
        kickerLabel.Click += (_, _) => FocusOwner(owner);
        titleLabel.Click += (_, _) => FocusOwner(owner);
        bodyLabel.Click += (_, _) => FocusOwner(owner);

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
            var remaining = 1d - (double)elapsed / lifetimeMs;
            timerBar.Width = Math.Max(0, (int)Math.Round((width - 5) * remaining));
        };
        toast.FormClosed += (_, _) => timer.Dispose();
        timer.Start();
        _toast = toast;
        // 不设置 owner：主窗口最小化时提示仍要出现在桌面右下角。
        WindowAnimations.SlideFadeIn(toast, 220, 12);
    }

    private static void ShowUrgent(WebView2 webView, Form owner, string title, string message,
        string promptId, List<(string Action, string Label)> actions)
    {
        _urgent?.Close();
        _toast?.Close();
        var c = new PromptColors(_dark);
        var dialog = new UrgentForm { BackColor = c.Surface };
        const int width = 600;
        const int pad = 26;
        const int cardWidth = width - pad * 2;
        const int cardInner = cardWidth - 28;

        var kickerFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold);
        var titleFont = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
        var messageFont = new Font("Microsoft YaHei UI", 10F);
        var bodyText = string.IsNullOrWhiteSpace(message) ? "发现需要立即处理的安全事件。" : message;
        var messageSize = TextRenderer.MeasureText(bodyText, messageFont,
            new Size(cardInner, 0), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
        var messageHeight = Math.Clamp(messageSize.Height + 4, 30, 240);
        var cardHeight = messageHeight + 28;
        var clientHeight = 88 + cardHeight + 18 + 64;

        var accent = new PromptAccentBar
        {
            StartColor = c.DangerSolid,
            EndColor = Color.FromArgb(249, 115, 22),
        };
        var badge = new PromptBadge
        {
            Bounds = new Rectangle(pad, 24, 46, 46),
            BackColor = c.Surface,
            FillColor = c.DangerSoft,
            GlyphColor = c.Danger,
            Glyph = IconWarning,
        };
        var kickerLabel = new Label
        {
            Text = "紧急提醒 · 需要你处置",
            AutoSize = true,
            Font = kickerFont,
            ForeColor = c.Danger,
            Location = new Point(86, 23),
            BackColor = c.Surface,
        };
        var titleLabel = new Label
        {
            Text = title,
            Bounds = new Rectangle(86, 40, width - 86 - 64, 30),
            Font = titleFont,
            ForeColor = c.Ink,
            AutoEllipsis = true,
            UseMnemonic = false,
            BackColor = c.Surface,
        };
        var close = new PromptButton
        {
            Text = "×",
            Colors = c,
            Kind = PromptButtonKind.Ghost,
            Font = new Font("Segoe UI", 11F, FontStyle.Regular),
            Bounds = new Rectangle(width - 14 - 30, 14, 30, 30),
            TabStop = false,
        };
        close.Click += (_, _) => dialog.Close();

        var messageCard = new PromptCard
        {
            Bounds = new Rectangle(pad, 88, cardWidth, cardHeight),
            BackColor = c.Surface,
            FillColor = c.DangerSoft,
            BorderColor = c.DangerLine,
            Radius = 12,
        };
        var messageLabel = new Label
        {
            Text = bodyText,
            AutoSize = false,
            Font = messageFont,
            ForeColor = c.Ink2,
            BackColor = c.DangerSoft,
            Bounds = new Rectangle(14, 14, cardInner, messageHeight),
            UseMnemonic = false,
        };
        messageCard.Controls.Add(messageLabel);

        var buttonPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 64,
            BackColor = c.Surface2,
        };
        var flow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            BackColor = c.Surface2,
            Padding = new Padding(18, 13, 18, 13),
        };
        var divider = new Panel
        {
            Dock = DockStyle.Top,
            Height = 1,
            BackColor = c.LineSoft,
        };

        var closeButton = new PromptButton
        {
            Text = "关闭",
            Colors = c,
            Kind = PromptButtonKind.Secondary,
            Width = 88,
            Height = 36,
            Margin = new Padding(6, 0, 0, 0),
        };
        closeButton.Click += (_, _) => dialog.Close();
        flow.Controls.Add(closeButton);
        var detailsButton = new PromptButton
        {
            Text = "查看详情",
            Colors = c,
            Kind = PromptButtonKind.Secondary,
            Width = 100,
            Height = 36,
            Margin = new Padding(6, 0, 0, 0),
        };
        detailsButton.Click += (_, _) =>
        {
            FocusOwner(owner);
            Execute(webView, "window.__dreamavOpenGuard && window.__dreamavOpenGuard();");
            dialog.Close();
        };
        flow.Controls.Add(detailsButton);

        CheckBox? rememberBox = null;
        if (!string.IsNullOrWhiteSpace(promptId))
        {
            rememberBox = new CheckBox
            {
                Text = "记住选择",
                AutoSize = true,
                Margin = new Padding(8, 9, 10, 0),
                ForeColor = c.Ink2,
                BackColor = c.Surface2,
            };
            flow.Controls.Add(rememberBox);
        }

        foreach (var (action, label) in Enumerable.Reverse(actions))
        {
            var button = new PromptButton
            {
                Text = label,
                Colors = c,
                Kind = IsDangerAction(action) ? PromptButtonKind.Danger : PromptButtonKind.Primary,
                Width = 112,
                Height = 36,
                Margin = new Padding(8, 0, 0, 0),
            };
            var captured = action;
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
            flow.Controls.Add(button);
        }
        buttonPanel.Controls.Add(flow);
        buttonPanel.Controls.Add(divider);

        dialog.Controls.Add(messageCard);
        dialog.Controls.Add(buttonPanel);
        dialog.Controls.Add(accent);
        dialog.Controls.Add(badge);
        dialog.Controls.Add(kickerLabel);
        dialog.Controls.Add(titleLabel);
        dialog.Controls.Add(close);
        dialog.ClientSize = new Size(width, clientHeight);
        WindowChrome.ApplyRounded(dialog, 16,
            _dark ? Color.FromArgb(45, 58, 76) : Color.FromArgb(226, 232, 240));
        WindowChrome.EnableDrag(dialog, dialog);
        WindowChrome.EnableDrag(badge, dialog);
        WindowChrome.EnableDrag(kickerLabel, dialog);
        WindowChrome.EnableDrag(titleLabel, dialog);
        WindowChrome.EnableDrag(messageCard, dialog);

        var working = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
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
        WindowAnimations.FadeIn(dialog, 200, 10);
        HostTheme.ApplyTitleBar(dialog, _dark);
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

    /// <summary>右下角提示：置顶、不抢焦点、点击回到主窗口。</summary>
    private sealed class ToastForm : Form
    {
        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public Color BorderColor { get; set; } = Color.FromArgb(226, 232, 240);

        public ToastForm()
        {
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            BackColor = Color.White;
            Margin = Padding.Empty;
            Padding = Padding.Empty;
        }

        protected override bool ShowWithoutActivation => true;

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using var pen = new Pen(BorderColor);
            e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }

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
    }

    /// <summary>屏幕正中紧急弹窗：红色强调条、置顶、固定大小。</summary>
    private sealed class UrgentForm : Form
    {
        protected override CreateParams CreateParams
        {
            get
            {
                var parameters = base.CreateParams;
                parameters.ClassStyle |= 0x00020000; // CS_DROPSHADOW
                return parameters;
            }
        }

        public UrgentForm()
        {
            Text = "DreamAV 紧急提醒";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = true;
            TopMost = true;
            MaximizeBox = false;
            MinimizeBox = false;
            BackColor = Color.FromArgb(254, 242, 242);
        }
    }
}