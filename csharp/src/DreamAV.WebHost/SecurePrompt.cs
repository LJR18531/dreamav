using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// 独立安全桌面确认框：切换到临时桌面后再显示确认窗口，避免普通窗口被误点。
/// 这是应用自己的安全桌面，不等同于 Windows UAC 的 Winlogon 安全桌面。
/// </summary>
internal static class SecurePrompt
{
    private const uint GenericAll = 0x10000000;
    private const int DesktopSwitchDesktop = 0x0100;
    private const string IconWarning = "\uE7BA";
    private const string IconLock = "\uE72E";
    private const string IconInfo = "\uE946";

    public static bool Confirm(string title, string message,
                               string confirmText = "继续", bool danger = true)
    {
        var result = false;
        var thread = new Thread(() => result = ShowOnSecureDesktop(title, message, confirmText, danger))
        {
            IsBackground = true,
            Name = "DreamAV-SecurePrompt",
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        return result;
    }

    /// <summary>在普通桌面显示统一样式的提示 / 错误窗口（替代系统 MessageBox）。</summary>
    public static void Message(string message, string title = "DreamAV", bool warning = true)
    {
        void Show()
        {
            using var form = BuildMessageForm(title, message, warning);
            form.TopMost = true;
            form.ShowDialog();
        }

        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
        {
            Show();
            return;
        }
        var thread = new Thread(Show) { IsBackground = true, Name = "DreamAV-MessagePrompt" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
    }

    /// <summary>
    /// 在应用隔离桌面输入 DreamAV 访问密码（app_password 模式）。
    /// windows_secure 模式由 Python 调用微软 CredUI 安全桌面，不走这里。
    /// </summary>
    public static string? PromptPassword(string title, string message, string confirmText = "验证")
    {
        string? result = null;
        var thread = new Thread(() => result = ShowPasswordOnSecureDesktop(title, message, confirmText))
        {
            IsBackground = true,
            Name = "DreamAV-PasswordPrompt",
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        return result;
    }

    private static string? ShowPasswordOnSecureDesktop(string title, string message, string confirmText)
    {
        var desktopName = "DreamAV-Secure-" + Guid.NewGuid().ToString("N");
        var desktop = CreateDesktopW(desktopName, IntPtr.Zero, IntPtr.Zero, 0,
                                     GenericAll, IntPtr.Zero);
        if (desktop == IntPtr.Zero)
        {
            return ShowNormalPassword(title, message, confirmText);
        }

        var original = GetThreadDesktop(GetCurrentThreadId());
        try
        {
            if (!SetThreadDesktop(desktop) || !SwitchDesktop(desktop))
            {
                return ShowNormalPassword(title, message, confirmText);
            }
            using var form = BuildPasswordForm(title, message, confirmText);
            return form.ShowDialog() == DialogResult.OK ? form.Tag as string : null;
        }
        catch
        {
            return ShowNormalPassword(title, message, confirmText);
        }
        finally
        {
            try
            {
                if (original != IntPtr.Zero)
                {
                    SetThreadDesktop(original);
                    SwitchDesktop(original);
                }
            }
            finally
            {
                CloseDesktop(desktop);
            }
        }
    }

    private static string? ShowNormalPassword(string title, string message, string confirmText)
    {
        using var form = BuildPasswordForm(title, message, confirmText);
        form.TopMost = true;
        return form.ShowDialog() == DialogResult.OK ? form.Tag as string : null;
    }

    private static int MeasureBodyHeight(string text, Font font, int innerWidth, int maxHeight)
    {
        var sample = string.IsNullOrEmpty(text) ? " " : text;
        var size = TextRenderer.MeasureText(sample, font, new Size(innerWidth, 0),
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
        return Math.Clamp(size.Height + 4, 22, maxHeight);
    }

    private static Form CreateShell(PromptColors c, int width, int height, string text)
    {
        return new Form
        {
            Text = text,
            FormBorderStyle = FormBorderStyle.None,
            StartPosition = FormStartPosition.CenterScreen,
            ClientSize = new Size(width, height),
            BackColor = c.Surface,
            ShowInTaskbar = false,
            TopMost = true,
        };
    }

    private static Label MakeKicker(string text, Font font, Color color, Point location)
    {
        return new Label
        {
            Text = text,
            AutoSize = true,
            Font = font,
            ForeColor = color,
            Location = location,
        };
    }

    private static Form BuildForm(string title, string message, string confirmText, bool danger)
    {
        var c = new PromptColors(HostTheme.IsDark);
        const int width = 580;
        const int pad = 26;
        const int cardWidth = width - pad * 2;
        const int cardInner = cardWidth - 30;

        var titleFont = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
        var kickerFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold);
        var bodyFont = new Font("Microsoft YaHei UI", 10F);
        var hintFont = new Font("Microsoft YaHei UI", 8.5F);
        var headingText = string.IsNullOrWhiteSpace(title) ? "请确认" : title.Trim();
        var bodyText = (message ?? string.Empty).Trim();

        var bodyHeight = MeasureBodyHeight(bodyText, bodyFont, cardInner, 264);
        var cardHeight = bodyHeight + 26;
        var footerY = 90 + cardHeight + 18;
        var height = Math.Max(footerY + 38 + 20, 238);
        footerY = height - 58;

        var form = CreateShell(c, width, height, "DreamAV 安全确认");
        var accent = new PromptAccentBar
        {
            StartColor = danger ? c.DangerSolid : c.AccentSolid,
            EndColor = danger ? Color.FromArgb(249, 115, 22) : Color.FromArgb(124, 140, 248),
        };
        var badge = new PromptBadge
        {
            Bounds = new Rectangle(pad, 26, 46, 46),
            BackColor = c.Surface,
            FillColor = danger ? c.DangerSoft : c.AccentSoft,
            GlyphColor = danger ? c.Danger : c.Accent,
            Glyph = danger ? IconWarning : IconLock,
        };
        var kicker = MakeKicker(danger ? "安全确认 · 需要你确认" : "操作确认", kickerFont,
            danger ? c.Danger : c.Accent, new Point(88, 25));
        var heading = new Label
        {
            Text = headingText,
            Bounds = new Rectangle(86, 43, width - 86 - 22, 30),
            Font = titleFont,
            ForeColor = c.Ink,
            AutoEllipsis = true,
            UseMnemonic = false,
        };
        var card = new PromptCard
        {
            Bounds = new Rectangle(pad, 90, cardWidth, cardHeight),
            BackColor = c.Surface,
            FillColor = c.Subtle,
            BorderColor = c.LineSoft,
            Radius = 12,
        };
        var bodyLabel = new Label
        {
            Text = bodyText,
            Bounds = new Rectangle(15, 13, cardInner, bodyHeight),
            Font = bodyFont,
            ForeColor = c.Ink2,
            BackColor = c.Subtle,
            UseMnemonic = false,
        };
        card.Controls.Add(bodyLabel);

        var hint = new Label
        {
            Text = "Enter 确认 · Esc 取消",
            AutoSize = true,
            Font = hintFont,
            ForeColor = c.Ink3,
            Location = new Point(pad, footerY + 11),
        };
        var cancel = new PromptButton
        {
            Text = "取消",
            DialogResult = DialogResult.Cancel,
            Colors = c,
            Kind = PromptButtonKind.Secondary,
            Bounds = new Rectangle(width - pad - 112 - 8 - 92, footerY, 92, 38),
        };
        var confirm = new PromptButton
        {
            Text = string.IsNullOrWhiteSpace(confirmText) ? "继续" : confirmText,
            DialogResult = DialogResult.OK,
            Colors = c,
            Kind = danger ? PromptButtonKind.Danger : PromptButtonKind.Primary,
            Bounds = new Rectangle(width - pad - 112, footerY, 112, 38),
        };

        form.Controls.Add(accent);
        form.Controls.Add(badge);
        form.Controls.Add(kicker);
        form.Controls.Add(heading);
        form.Controls.Add(card);
        form.Controls.Add(hint);
        form.Controls.Add(cancel);
        form.Controls.Add(confirm);
        form.AcceptButton = confirm;
        form.CancelButton = cancel;
        form.Shown += (_, _) => confirm.Focus();
        WindowChrome.EnableDrag(form, form);
        WindowChrome.EnableDrag(badge, form);
        WindowChrome.EnableDrag(heading, form);
        WindowAnimations.FadeInOnShown(form, 180);
        WindowChrome.ApplyRounded(form, 16,
            c.Dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(203, 213, 225));
        return form;
    }

    private static Form BuildPasswordForm(string title, string message, string confirmText)
    {
        var c = new PromptColors(HostTheme.IsDark);
        const int width = 580;
        const int pad = 26;
        const int cardWidth = width - pad * 2;
        const int cardInner = cardWidth - 30;

        var titleFont = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
        var kickerFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold);
        var bodyFont = new Font("Microsoft YaHei UI", 10F);
        var hintFont = new Font("Microsoft YaHei UI", 8.5F);
        var headingText = string.IsNullOrWhiteSpace(title) ? "需要验证" : title.Trim();
        var bodyText = (message ?? string.Empty).Trim();

        var bodyHeight = MeasureBodyHeight(bodyText, bodyFont, cardInner, 180);
        var cardHeight = bodyHeight + 26;
        var shellY = 90 + cardHeight + 16;
        const int shellHeight = 48;
        var metaY = shellY + shellHeight + 9;
        var footerY = Math.Max(metaY + 30, 0);
        var height = footerY + 38 + 20;

        var form = CreateShell(c, width, height, "DreamAV 访问验证");
        var accent = new PromptAccentBar
        {
            StartColor = c.AccentSolid,
            EndColor = Color.FromArgb(124, 140, 248),
        };
        var badge = new PromptBadge
        {
            Bounds = new Rectangle(pad, 26, 46, 46),
            BackColor = c.Surface,
            FillColor = c.AccentSoft,
            GlyphColor = c.Accent,
            Glyph = IconLock,
        };
        var kickerText = MakeKicker("访问保护 · 需要验证", kickerFont, c.Accent, new Point(88, 25));
        var heading = new Label
        {
            Text = headingText,
            Bounds = new Rectangle(86, 43, width - 86 - 22, 30),
            Font = titleFont,
            ForeColor = c.Ink,
            AutoEllipsis = true,
            UseMnemonic = false,
        };
        var card = new PromptCard
        {
            Bounds = new Rectangle(pad, 90, cardWidth, cardHeight),
            BackColor = c.Surface,
            FillColor = c.Subtle,
            BorderColor = c.LineSoft,
            Radius = 12,
        };
        var body = new Label
        {
            Text = bodyText,
            Bounds = new Rectangle(15, 13, cardInner, bodyHeight),
            Font = bodyFont,
            ForeColor = c.Ink2,
            BackColor = c.Subtle,
            UseMnemonic = false,
        };
        card.Controls.Add(body);

        var shell = new PromptCard
        {
            Bounds = new Rectangle(pad, shellY, cardWidth, shellHeight),
            BackColor = c.Surface,
            FillColor = c.Subtle,
            BorderColor = c.Line,
            Radius = 10,
            BorderWidth = 1.4f,
        };
        var input = new TextBox
        {
            UseSystemPasswordChar = true,
            BorderStyle = BorderStyle.None,
            BackColor = c.Subtle,
            ForeColor = c.Ink,
            Font = new Font("Microsoft YaHei UI", 11.5F),
            Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top,
        };
        var inputHeight = input.PreferredHeight;
        input.Bounds = new Rectangle(15, (shellHeight - inputHeight) / 2, cardWidth - 30, inputHeight);
        input.GotFocus += (_, _) =>
        {
            shell.BorderColor = c.Accent;
        };
        input.LostFocus += (_, _) =>
        {
            shell.BorderColor = c.Line;
        };
        shell.Controls.Add(input);

        var hint = new Label
        {
            Text = "验证通过后继续；取消不会退出。",
            AutoSize = true,
            Font = hintFont,
            ForeColor = c.Ink3,
            Location = new Point(pad, metaY + 2),
        };
        var toggle = new LinkLabel
        {
            Text = "显示密码",
            AutoSize = true,
            Font = hintFont,
            LinkColor = c.Accent,
            ActiveLinkColor = c.AccentHover,
            VisitedLinkColor = c.Accent,
            LinkBehavior = LinkBehavior.HoverUnderline,
            BackColor = c.Surface,
        };
        toggle.Location = new Point(width - pad - toggle.PreferredWidth, metaY);
        toggle.LinkClicked += (_, _) =>
        {
            input.UseSystemPasswordChar = !input.UseSystemPasswordChar;
            toggle.Text = input.UseSystemPasswordChar ? "显示密码" : "隐藏密码";
            toggle.Location = new Point(width - pad - toggle.PreferredWidth, metaY);
            input.Focus();
        };

        var cancel = new PromptButton
        {
            Text = "取消",
            DialogResult = DialogResult.Cancel,
            Colors = c,
            Kind = PromptButtonKind.Secondary,
            Bounds = new Rectangle(width - pad - 112 - 8 - 92, footerY, 92, 38),
        };
        var confirm = new PromptButton
        {
            Text = string.IsNullOrWhiteSpace(confirmText) ? "验证" : confirmText,
            Colors = c,
            Kind = PromptButtonKind.Primary,
            Bounds = new Rectangle(width - pad - 112, footerY, 112, 38),
            Enabled = false,
        };
        confirm.Click += (_, _) =>
        {
            if (string.IsNullOrEmpty(input.Text))
            {
                return;
            }
            form.Tag = input.Text;
            form.DialogResult = DialogResult.OK;
            form.Close();
        };
        input.TextChanged += (_, _) => confirm.Enabled = input.TextLength > 0;

        form.Controls.Add(accent);
        form.Controls.Add(badge);
        form.Controls.Add(kickerText);
        form.Controls.Add(heading);
        form.Controls.Add(card);
        form.Controls.Add(shell);
        form.Controls.Add(hint);
        form.Controls.Add(toggle);
        form.Controls.Add(cancel);
        form.Controls.Add(confirm);
        form.AcceptButton = confirm;
        form.CancelButton = cancel;
        form.Shown += (_, _) => input.Focus();
        WindowChrome.EnableDrag(form, form);
        WindowChrome.EnableDrag(badge, form);
        WindowChrome.EnableDrag(heading, form);
        WindowAnimations.FadeInOnShown(form, 180);
        WindowChrome.ApplyRounded(form, 16,
            c.Dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(203, 213, 225));
        return form;
    }

    private static Form BuildMessageForm(string title, string message, bool warning)
    {
        var c = new PromptColors(HostTheme.IsDark);
        const int width = 560;
        const int pad = 26;
        const int cardWidth = width - pad * 2;
        const int cardInner = cardWidth - 30;

        var titleFont = new Font("Microsoft YaHei UI", 15F, FontStyle.Bold);
        var kickerFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold);
        var bodyFont = new Font("Microsoft YaHei UI", 10F);
        var headingText = string.IsNullOrWhiteSpace(title) ? "DreamAV" : title.Trim();
        var bodyText = (message ?? string.Empty).Trim();

        var bodyHeight = MeasureBodyHeight(bodyText, bodyFont, cardInner, 260);
        var cardHeight = bodyHeight + 26;
        var footerY = 90 + cardHeight + 18;
        var height = footerY + 38 + 20;

        var form = CreateShell(c, width, height, "DreamAV");
        var accent = new PromptAccentBar
        {
            StartColor = warning ? c.WarningSolid : c.AccentSolid,
            EndColor = warning ? Color.FromArgb(249, 115, 22) : Color.FromArgb(124, 140, 248),
        };
        var badge = new PromptBadge
        {
            Bounds = new Rectangle(pad, 26, 46, 46),
            BackColor = c.Surface,
            FillColor = warning ? c.WarningSoft : c.AccentSoft,
            GlyphColor = warning ? c.Warning : c.Accent,
            Glyph = warning ? IconWarning : IconInfo,
        };
        var kicker = MakeKicker(warning ? "DreamAV · 提醒" : "DreamAV · 提示", kickerFont,
            warning ? c.Warning : c.Accent, new Point(88, 25));
        var heading = new Label
        {
            Text = headingText,
            Bounds = new Rectangle(86, 43, width - 86 - 22, 30),
            Font = titleFont,
            ForeColor = c.Ink,
            AutoEllipsis = true,
            UseMnemonic = false,
        };
        var card = new PromptCard
        {
            Bounds = new Rectangle(pad, 90, cardWidth, cardHeight),
            BackColor = c.Surface,
            FillColor = c.Subtle,
            BorderColor = c.LineSoft,
            Radius = 12,
        };
        var bodyLabel = new Label
        {
            Text = bodyText,
            Bounds = new Rectangle(15, 13, cardInner, bodyHeight),
            Font = bodyFont,
            ForeColor = c.Ink2,
            BackColor = c.Subtle,
            UseMnemonic = false,
        };
        card.Controls.Add(bodyLabel);
        var ok = new PromptButton
        {
            Text = "知道了",
            DialogResult = DialogResult.OK,
            Colors = c,
            Kind = PromptButtonKind.Primary,
            Bounds = new Rectangle(width - pad - 112, footerY, 112, 38),
        };

        form.Controls.Add(accent);
        form.Controls.Add(badge);
        form.Controls.Add(kicker);
        form.Controls.Add(heading);
        form.Controls.Add(card);
        form.Controls.Add(ok);
        form.AcceptButton = ok;
        form.CancelButton = ok;
        form.Shown += (_, _) => ok.Focus();
        WindowChrome.EnableDrag(form, form);
        WindowChrome.EnableDrag(badge, form);
        WindowChrome.EnableDrag(heading, form);
        WindowAnimations.FadeInOnShown(form, 180);
        WindowChrome.ApplyRounded(form, 16,
            c.Dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(203, 213, 225));
        return form;
    }

    private static bool ShowOnSecureDesktop(string title, string message,
                                            string confirmText, bool danger)
    {
        var desktopName = "DreamAV-Secure-" + Guid.NewGuid().ToString("N");
        var desktop = CreateDesktopW(desktopName, IntPtr.Zero, IntPtr.Zero, 0,
                                     GenericAll, IntPtr.Zero);
        if (desktop == IntPtr.Zero)
        {
            return ShowNormal(title, message, confirmText, danger);
        }

        var original = GetThreadDesktop(GetCurrentThreadId());
        try
        {
            if (!SetThreadDesktop(desktop) || !SwitchDesktop(desktop))
            {
                return ShowNormal(title, message, confirmText, danger);
            }
            using var form = BuildForm(title, message, confirmText, danger);
            return form.ShowDialog() == DialogResult.OK;
        }
        catch
        {
            return ShowNormal(title, message, confirmText, danger);
        }
        finally
        {
            try
            {
                if (original != IntPtr.Zero)
                {
                    SetThreadDesktop(original);
                    SwitchDesktop(original);
                }
            }
            finally
            {
                CloseDesktop(desktop);
            }
        }
    }

    private static bool ShowNormal(string title, string message, string confirmText, bool danger)
    {
        using var form = BuildForm(title, message, confirmText, danger);
        form.TopMost = true;
        return form.ShowDialog() == DialogResult.OK;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string lpszDesktop, IntPtr lpszDevice,
                                                IntPtr pDevmode, int dwFlags,
                                                uint dwDesiredAccess, IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetThreadDesktop(IntPtr hDesktop);

    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(int dwThreadId);

    [DllImport("kernel32.dll")]
    private static extern int GetCurrentThreadId();
}