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

    private static void ShowToast(Form owner, string title, string message)
    {
        _toast?.Close();
        var toast = new ToastForm();
        toast.BackColor = _dark ? Color.FromArgb(21, 29, 41) : Color.White;
        var titleFont = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold);
        var bodyFont = new Font("Microsoft YaHei UI", 9F);
        const int width = 400;
        const int textWidth = 316;
        var titleSize = TextRenderer.MeasureText(title, titleFont, new Size(textWidth, 0),
            TextFormatFlags.WordBreak);
        var body = Trim(message, 220);
        var bodySize = TextRenderer.MeasureText(body, bodyFont, new Size(textWidth, 0),
            TextFormatFlags.WordBreak);
        var bodyHeight = Math.Min(bodySize.Height, 96);
        var height = 20 + titleSize.Height + 6 + bodyHeight + 16;

        var accent = new Panel
        {
            Dock = DockStyle.Left,
            Width = 6,
            BackColor = _dark ? Color.FromArgb(245, 158, 11) : Color.FromArgb(217, 119, 6),
        };
        var icon = new Label
        {
            Text = "!",
            Bounds = new Rectangle(18, 16, 24, 24),
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font("Segoe UI", 12F, FontStyle.Bold),
            ForeColor = Color.White,
            BackColor = _dark ? Color.FromArgb(245, 158, 11) : Color.FromArgb(217, 119, 6),
        };
        var close = new Button
        {
            Text = "×",
            FlatStyle = FlatStyle.Flat,
            Bounds = new Rectangle(width - 34, 8, 26, 26),
            ForeColor = _dark ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139),
            BackColor = Color.Transparent,
            TabStop = false,
        };
        close.FlatAppearance.BorderSize = 0;
        var toastClosing = false;
        void CloseToast()
        {
            if (toastClosing) return;
            toastClosing = true;
            WindowAnimations.FadeOut(toast, toast.Close);
        }
        close.Click += (_, _) => CloseToast();
        var titleLabel = new Label
        {
            Text = title,
            Font = titleFont,
            AutoSize = false,
            Bounds = new Rectangle(50, 14, textWidth, titleSize.Height),
            ForeColor = _dark ? Color.FromArgb(232, 238, 247) : Color.FromArgb(32, 32, 32),
        };
        var bodyLabel = new Label
        {
            Text = body,
            Font = bodyFont,
            AutoSize = false,
            Bounds = new Rectangle(50, 14 + titleSize.Height + 6, textWidth, bodyHeight),
            ForeColor = _dark ? Color.FromArgb(194, 204, 218) : Color.FromArgb(70, 70, 70),
        };
        toast.Controls.Add(accent);
        toast.Controls.Add(icon);
        toast.Controls.Add(close);
        toast.Controls.Add(titleLabel);
        toast.Controls.Add(bodyLabel);
        toast.Size = new Size(width, height);
        WindowChrome.ApplyRounded(toast, 14,
            _dark ? Color.FromArgb(45, 58, 76) : Color.FromArgb(226, 232, 240));

        var working = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
        toast.Location = new Point(working.Right - toast.Width - 16, working.Bottom - toast.Height - 16);
        toast.Click += (_, _) => FocusOwner(owner);
        titleLabel.Click += (_, _) => FocusOwner(owner);
        bodyLabel.Click += (_, _) => FocusOwner(owner);

        var timer = new System.Windows.Forms.Timer { Interval = 8000 };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            CloseToast();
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
        var dialog = new UrgentForm();
        dialog.BackColor = _dark ? Color.FromArgb(20, 27, 38) : Color.White;
        const int width = 580;
        const int textWidth = 528;

        var header = new Panel
        {
            Dock = DockStyle.Top,
            Height = 68,
            BackColor = _dark ? Color.FromArgb(30, 41, 56) : Color.FromArgb(15, 23, 42),
        };
        var headerText = new Label
        {
            Text = "安全提醒  ·  " + title,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(22, 0, 22, 0),
            Font = new Font("Microsoft YaHei UI", 12F, FontStyle.Bold),
            ForeColor = Color.White,
        };
        header.Controls.Add(headerText);
        var headerClose = new Button
        {
            Text = "×",
            Width = 34,
            Height = 34,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.Transparent,
            ForeColor = Color.FromArgb(203, 213, 225),
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            TabStop = false,
        };
        headerClose.FlatAppearance.BorderSize = 0;
        headerClose.Location = new Point(width - 48, 17);
        headerClose.Click += (_, _) => dialog.Close();
        header.Controls.Add(headerClose);
        headerClose.BringToFront();
        WindowChrome.EnableDrag(header, dialog);
        WindowChrome.EnableDrag(headerText, dialog);

        var messageFont = new Font("Microsoft YaHei UI", 9.5F);
        var messageLabel = new Label
        {
            Text = string.IsNullOrWhiteSpace(message) ? "发现需要立即处理的安全事件。" : message,
            AutoSize = false,
            Font = messageFont,
            ForeColor = _dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(30, 41, 59),
            Bounds = new Rectangle(26, 84, textWidth, 90),
        };
        var messageSize = TextRenderer.MeasureText(messageLabel.Text, messageFont,
            new Size(textWidth, 0), TextFormatFlags.WordBreak);
        var messageHeight = Math.Min(Math.Max(messageSize.Height, 44), 240);
        messageLabel.Height = messageHeight;

        var buttonPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 62,
            BackColor = _dark ? Color.FromArgb(15, 23, 42) : Color.FromArgb(248, 250, 252),
            Padding = new Padding(18, 12, 18, 12),
        };
        var flow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            BackColor = Color.Transparent,
        };
        var closeButton = new Button
        {
            Text = "关闭",
            Width = 86,
            Height = 34,
            FlatStyle = FlatStyle.Flat,
            BackColor = _dark ? Color.FromArgb(51, 65, 85) : Color.White,
            ForeColor = _dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(51, 65, 85),
        };
        closeButton.FlatAppearance.BorderColor = _dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
        closeButton.FlatAppearance.BorderSize = 1;
        closeButton.Click += (_, _) => dialog.Close();
        flow.Controls.Add(closeButton);
        var detailsButton = new Button
        {
            Text = "查看详情",
            Width = 104,
            Height = 34,
            FlatStyle = FlatStyle.Flat,
            BackColor = _dark ? Color.FromArgb(51, 65, 85) : Color.White,
            ForeColor = _dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(51, 65, 85),
        };
        detailsButton.FlatAppearance.BorderColor = _dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
        detailsButton.FlatAppearance.BorderSize = 1;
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
                Margin = new Padding(0, 8, 12, 0),
                ForeColor = _dark ? Color.FromArgb(254, 226, 226) : Color.FromArgb(80, 20, 20),
            };
            flow.Controls.Add(rememberBox);
        }

        foreach (var (action, label) in Enumerable.Reverse(actions))
        {
            var button = new Button
            {
                Text = label,
                Width = 116,
                Height = 34,
                FlatStyle = FlatStyle.Flat,
                BackColor = _dark ? Color.FromArgb(79, 70, 229) : Color.FromArgb(67, 56, 202),
                ForeColor = Color.White,
                Margin = new Padding(0, 0, 8, 0),
            };
            button.FlatAppearance.BorderSize = 0;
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

        dialog.Controls.Add(messageLabel);
        dialog.Controls.Add(buttonPanel);
        dialog.Controls.Add(header);
        dialog.ClientSize = new Size(width, 84 + messageHeight + 24 + 62);
        WindowChrome.ApplyRounded(dialog, 16,
            _dark ? Color.FromArgb(45, 58, 76) : Color.FromArgb(226, 232, 240));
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
            using var pen = new Pen(Color.FromArgb(226, 232, 240));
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

    /// <summary>屏幕正中紧急弹窗：红色标题、置顶、固定大小。</summary>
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
