using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// DreamAV 原生提示框与独立安全桌面。
///
/// 安全桌面使用 Windows 桌面隔离机制（CreateDesktopW + SwitchDesktop）切到独立桌面，
/// 并在其上铺满当前屏幕的「模糊 + 暗化」全景背景，避免自建桌面只剩黑屏；中央显示
/// DreamAV 自绘的密码输入框 / 确认框，用户输入的是 DreamAV 自己的访问密码（由本地
/// 后端校验哈希，不询问也不验证 Windows 账户密码）。不使用 Windows 凭据 UI，
/// 也不向 Winlogon 桌面注入第三方窗口。
/// </summary>
internal static class SecurePrompt
{
    private const uint GenericAll = 0x10000000;
    private const int DialogLogicalWidth = 600;

    public static bool Confirm(string title, string message,
                               string confirmText = "继续", bool danger = true)
    {
        return ConfirmEx(title, message, confirmText, danger).Accepted;
    }

    /// <summary>在独立安全桌面显示 DreamAV 自绘确认框；返回是否确认以及是否确实进入安全桌面。</summary>
    public static (bool Accepted, bool Secure) ConfirmEx(string title, string message,
                               string confirmText = "继续", bool danger = true)
    {
        var result = (Accepted: false, Secure: false);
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
    /// 在 Windows 隔离安全桌面中显示 DreamAV 自绘密码框，收集的是 DreamAV 自己的访问密码
    /// （由本地后端校验加盐哈希，不询问也不验证 Windows 账户密码）。
    /// 安全桌面背景是当前屏幕的模糊暗化全景画面，不再出现黑屏。返回 null 表示取消。
    /// </summary>
    public static string? PromptPassword(string title, string message, string confirmText = "验证")
    {
        return PromptPasswordEx(title, message, confirmText).Value;
    }

    /// <summary>收集 DreamAV 访问密码；返回密码与是否确实运行在独立安全桌面。</summary>
    public static (string? Value, bool Secure) PromptPasswordEx(
        string title, string message, string confirmText = "验证")
    {
        var result = (Value: (string?)null, Secure: false);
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

    /// <summary>创建并切换到 Windows 隔离桌面；失败时恢复原线程桌面并清理新桌面。</summary>
    private static bool TryEnterSecureDesktop(out IntPtr desktop, out IntPtr original, out string desktopName)
    {
        desktop = IntPtr.Zero;
        original = IntPtr.Zero;
        desktopName = "DreamAV-Secure-" + Guid.NewGuid().ToString("N");
        var created = CreateDesktopW(desktopName, IntPtr.Zero, IntPtr.Zero, 0,
                                     GenericAll, IntPtr.Zero);
        if (created == IntPtr.Zero)
        {
            return false;
        }
        original = GetThreadDesktop(GetCurrentThreadId());
        if (!SetThreadDesktop(created))
        {
            CloseDesktop(created);
            return false;
        }
        if (!SwitchDesktop(created))
        {
            if (original != IntPtr.Zero)
            {
                SetThreadDesktop(original);
            }
            CloseDesktop(created);
            return false;
        }
        desktop = created;
        return true;
    }

    private static void LeaveSecureDesktop(IntPtr desktop, IntPtr original, SecureBackdropForm? backdrop)
    {
        try
        {
            if (backdrop != null)
            {
                if (!backdrop.IsDisposed)
                {
                    backdrop.Close();
                    backdrop.Dispose();
                }
            }
            Application.DoEvents();
        }
        catch
        {
            // 恢复原桌面优先于窗口清理异常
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
                if (desktop != IntPtr.Zero)
                {
                    CloseDesktop(desktop);
                }
            }
        }
    }

    private static (string? Value, bool Secure) ShowPasswordOnSecureDesktop(
        string title, string message, string confirmText)
    {
        var backdropImage = CaptureSecureBackdrop();
        if (!TryEnterSecureDesktop(out var desktop, out var original, out _))
        {
            backdropImage?.Dispose();
            return (ShowNormalPassword(title, message, confirmText), false);
        }

        var backdrop = new SecureBackdropForm(backdropImage);
        try
        {
            backdrop.Show();
            backdrop.Refresh();
            Application.DoEvents();
            using var form = BuildPasswordForm(title, message, confirmText);
            if (form is PromptDialogForm passwordDialog)
            {
                passwordDialog.SecureDesktop = true;
                passwordDialog.KickerText = "安全桌面 · 访问密码验证";
            }
            form.Shown += (_, _) => form.Activate();
            var accepted = form.ShowDialog(backdrop) == DialogResult.OK;
            return (accepted ? form.Tag as string : null, true);
        }
        catch
        {
            return (null, true);
        }
        finally
        {
            LeaveSecureDesktop(desktop, original, backdrop);
        }
    }

    private static (bool Accepted, bool Secure) ShowOnSecureDesktop(
        string title, string message, string confirmText, bool danger)
    {
        var backdropImage = CaptureSecureBackdrop();
        if (!TryEnterSecureDesktop(out var desktop, out var original, out _))
        {
            backdropImage?.Dispose();
            return (ShowNormal(title, message, confirmText, danger), false);
        }

        var backdrop = new SecureBackdropForm(backdropImage);
        try
        {
            backdrop.Show();
            backdrop.Refresh();
            Application.DoEvents();
            using var form = BuildForm(title, message, confirmText, danger);
            if (form is PromptDialogForm secureDialog)
            {
                secureDialog.SecureDesktop = true;
                secureDialog.KickerText = danger ? "安全桌面确认 · 请确认操作" : "安全桌面确认 · 请确认";
            }
            form.Shown += (_, _) => form.Activate();
            var accepted = form.ShowDialog(backdrop) == DialogResult.OK;
            return (accepted, true);
        }
        catch
        {
            return (false, true);
        }
        finally
        {
            LeaveSecureDesktop(desktop, original, backdrop);
        }
    }

    private static string? ShowNormalPassword(string title, string message, string confirmText)
    {
        using var form = BuildPasswordForm(title, message, confirmText);
        form.TopMost = true;
        return form.ShowDialog() == DialogResult.OK ? form.Tag as string : null;
    }

    private static PromptButton MakeButton(PromptDialogForm form, string text, PromptButtonKind kind,
        float x, float width, float top, float s)
    {
        var font = PromptText.CreateFont(13.4f,
            kind == PromptButtonKind.Primary || kind == PromptButtonKind.Danger
                ? FontStyle.Regular
                : FontStyle.Regular, s);
        return new PromptButton
        {
            Text = text,
            Kind = kind,
            Colors = form.Colors,
            UiScale = s,
            Font = font,
            Bounds = new Rectangle(
                (int)Math.Round(x - 3f * s),
                (int)Math.Round(top - 3f * s),
                (int)Math.Round(width + 6f * s),
                (int)Math.Round(46f * s)),
        };
    }

    private static float ButtonWidth(Graphics mg, string text, Font font, float minWidth, float s)
        => Math.Max(minWidth * s, PromptText.MeasureWidth(mg, text, font) + 46f * s);

    private static void FinishCommonForm(PromptDialogForm form, PromptTone tone, float s)
    {
        WindowChrome.ApplyRounded(form, (int)Math.Round(12f * s),
            PromptTones.Of(form.Colors, tone).Border);
        WindowAnimations.FadeInOnShown(form, 170);
    }

    private static Form BuildStandardDialog(string title, string message, string kicker,
        string confirmText, PromptTone tone, PromptIconKind icon, bool dangerButton, bool dualButtons)
    {
        var c = new PromptColors(HostTheme.IsDark);
        var s = PromptScale.Get();
        var mg = PromptText.Measurer;
        var confirmLabel = string.IsNullOrWhiteSpace(confirmText) ? "继续" : confirmText.Trim();
        var heading = string.IsNullOrWhiteSpace(title) ? "请确认" : title.Trim();
        var body = (message ?? string.Empty).Trim();

        var form = new PromptDialogForm(c, tone, s)
        {
            KickerText = kicker,
            HeadingText = heading,
            BodyText = body,
            Icon = icon,
        };
        var pad = form.Pad;
        var widthPx = DialogLogicalWidth * s;
        var bodyWidth = widthPx - pad * 2f;
        var bodyTop = 132f * s;
        var lineHeight = 22.5f * s;
        var lines = PromptText.WrapLines(mg, body, form.BodyFont, bodyWidth);
        var bodyHeight = lines.Count * lineHeight;
        var footerY = bodyTop + bodyHeight + 20f * s;
        var buttonTop = footerY + 16f * s;
        var heightLogical = (int)Math.Ceiling((buttonTop + 40f * s + 22f * s) / s);

        form.ApplyLogicalSize(DialogLogicalWidth, heightLogical);
        form.BodyTop = bodyTop;
        form.BodyLineHeight = lineHeight;
        form.BodyWidth = form.ClientSize.Width - pad * 2f;
        form.FooterY = footerY;
        form.ButtonTop = buttonTop;

        var clientW = form.ClientSize.Width;
        var primaryW = ButtonWidth(mg, confirmLabel, form.ButtonFont, 108f, s);
        var primaryX = clientW - pad - primaryW;
        var confirm = MakeButton(form, confirmLabel, dangerButton ? PromptButtonKind.Danger : PromptButtonKind.Primary,
            primaryX, primaryW, buttonTop, s);
        confirm.DialogResult = DialogResult.OK;
        form.Controls.Add(confirm);
        form.AcceptButton = confirm;
        form.KeyHints = new[] { ("Enter", confirmLabel) };

        if (dualButtons)
        {
            var cancelW = ButtonWidth(mg, "取消", form.ButtonFont, 88f, s);
            var cancelX = primaryX - 10f * s - cancelW;
            var cancel = MakeButton(form, "取消", PromptButtonKind.Secondary, cancelX, cancelW, buttonTop, s);
            cancel.DialogResult = DialogResult.Cancel;
            form.Controls.Add(cancel);
            form.CancelButton = cancel;
            form.KeyHints = new[] { ("Esc", "取消"), ("Enter", confirmLabel) };
            form.HintRightLimit = cancelX - 14f * s;
        }
        else
        {
            form.CancelButton = confirm;
            form.HintRightLimit = primaryX - 14f * s;
        }

        form.CloseRequested += () =>
        {
            form.DialogResult = dualButtons ? DialogResult.Cancel : DialogResult.OK;
            form.Close();
        };
        form.Shown += (_, _) => confirm.Focus();
        FinishCommonForm(form, tone, s);
        return form;
    }

    private static Form BuildForm(string title, string message, string confirmText, bool danger)
    {
        return BuildStandardDialog(
            title,
            message,
            danger ? "安全确认 · 请确认操作" : "操作确认 · 请确认",
            confirmText,
            danger ? PromptTone.Danger : PromptTone.Accent,
            danger ? PromptIconKind.Alert : PromptIconKind.ShieldCheck,
            danger,
            dualButtons: true);
    }

    private static Form BuildMessageForm(string title, string message, bool warning)
    {
        return BuildStandardDialog(
            title,
            message,
            warning ? "DreamAV · 安全提醒" : "DreamAV · 提示",
            "知道了",
            warning ? PromptTone.Warning : PromptTone.Info,
            warning ? PromptIconKind.Alert : PromptIconKind.Info,
            dangerButton: false,
            dualButtons: false);
    }

    private static Form BuildPasswordForm(string title, string message, string confirmText)
    {
        var c = new PromptColors(HostTheme.IsDark);
        var s = PromptScale.Get();
        var mg = PromptText.Measurer;
        var heading = string.IsNullOrWhiteSpace(title) ? "需要验证" : title.Trim();
        var body = (message ?? string.Empty).Trim();
        var confirmLabel = string.IsNullOrWhiteSpace(confirmText) ? "验证" : confirmText.Trim();

        var tone = PromptTone.Accent;
        var form = new PromptDialogForm(c, tone, s)
        {
            KickerText = "访问保护 · 身份验证",
            HeadingText = heading,
            BodyText = body,
            Icon = PromptIconKind.Lock,
        };
        var pad = form.Pad;
        var widthPx = DialogLogicalWidth * s;
        var bodyWidth = widthPx - pad * 2f;
        var bodyTop = 132f * s;
        var lineHeight = 22.5f * s;
        var lines = PromptText.WrapLines(mg, body, form.BodyFont, bodyWidth);
        var bodyHeight = lines.Count * lineHeight;
        var fieldTop = bodyTop + bodyHeight + 16f * s;
        var fieldHeight = 52f * s;
        var fieldRect = new RectangleF(pad, fieldTop, widthPx - pad * 2f, fieldHeight);
        var hintTop = fieldRect.Bottom + 11f * s;
        var footerY = hintTop + 16f * s + 22f * s;
        var buttonTop = footerY + 16f * s;
        var heightLogical = (int)Math.Ceiling((buttonTop + 40f * s + 22f * s) / s);

        form.ApplyLogicalSize(DialogLogicalWidth, heightLogical);
        form.BodyTop = bodyTop;
        form.BodyLineHeight = lineHeight;
        form.BodyWidth = form.ClientSize.Width - pad * 2f;
        form.FooterY = footerY;
        form.ButtonTop = buttonTop;

        var fieldFocused = false;
        var capsOn = false;
        var lineFont = PromptText.CreateFont(15.2f, FontStyle.Regular, s);
        void InvalidateFieldArea()
        {
            form.Invalidate(Rectangle.Round(new RectangleF(fieldRect.X - 8f * s, fieldRect.Y - 8f * s,
                fieldRect.Width + 16f * s, fieldRect.Height + 16f * s + 24f * s)));
        }

        TextBox? inputRef = null;
        form.PaintBodyExtra = g =>
        {
            var radius = 13f * s;
            if (fieldFocused)
            {
                var halo = RectangleF.Inflate(fieldRect, 3.5f * s, 3.5f * s);
                PromptDraw.FillRounded(g, halo, radius + 3.5f * s,
                    PromptDraw.Alpha(c.Accent, c.Dark ? 50 : 26));
                PromptDraw.FillRounded(g, fieldRect, radius, c.Subtle);
                PromptDraw.StrokeRounded(g, fieldRect, radius, c.Accent, 1.7f * s);
            }
            else
            {
                PromptDraw.FillRounded(g, fieldRect, radius, c.Subtle);
                PromptDraw.StrokeRounded(g, fieldRect, radius, c.Line, 1.2f * s);
            }
            var centerY = fieldRect.Y + fieldRect.Height / 2f;
            PromptIcons.Draw(g, PromptIconKind.Lock,
                new RectangleF(fieldRect.X + 16f * s, centerY - 9.5f * s, 19f * s, 19f * s),
                fieldFocused ? c.Accent : c.Ink3, 1.8f * s);
            string hint;
            var hintColor = c.Ink3;
            if (capsOn)
            {
                hint = "大写锁定已开启 · 验证通过后继续";
                hintColor = c.Warning;
            }
            else if (inputRef is null || inputRef.TextLength == 0)
            {
                hint = "输入 DreamAV 访问密码后按 Enter；右侧可切换显示。";
            }
            else
            {
                hint = "验证通过后继续；取消不会退出。";
            }
            PromptText.DrawString(g, hint, form.SmallFont, hintColor,
                new RectangleF(pad + 2f * s, hintTop, fieldRect.Width - 4f * s, 16f * s),
                StringAlignment.Near, StringAlignment.Center);
        };

        var clientW = form.ClientSize.Width;
        var primaryW = ButtonWidth(mg, confirmLabel, form.ButtonFont, 108f, s);
        var primaryX = clientW - pad - primaryW;
        var cancelW = ButtonWidth(mg, "取消", form.ButtonFont, 88f, s);
        var cancelX = primaryX - 10f * s - cancelW;
        form.HintRightLimit = cancelX - 14f * s;

        var cancel = MakeButton(form, "取消", PromptButtonKind.Secondary, cancelX, cancelW, buttonTop, s);
        cancel.DialogResult = DialogResult.Cancel;
        var confirm = MakeButton(form, confirmLabel, PromptButtonKind.Primary, primaryX, primaryW, buttonTop, s);
        confirm.Enabled = false;

        var input = new TextBox
        {
            UseSystemPasswordChar = true,
            BorderStyle = BorderStyle.None,
            BackColor = c.Subtle,
            ForeColor = c.Ink,
            Font = lineFont,
            ShortcutsEnabled = true,
            AccessibleName = "DreamAV 访问密码",
            TabIndex = 0,
        };
        inputRef = input;
        var inputHeight = input.PreferredHeight;
        var inputX = (int)Math.Round(fieldRect.X + 46f * s);
        var inputW = Math.Max(40, (int)Math.Round(fieldRect.Width - 46f * s - 90f * s));
        var inputY = (int)Math.Round(fieldRect.Y + (fieldRect.Height - inputHeight) / 2f);
        input.Bounds = new Rectangle(inputX, inputY, inputW, inputHeight);

        var reveal = new PromptLink
        {
            Colors = c,
            UiScale = s,
            Font = PromptText.CreateFont(11.8f, FontStyle.Regular, s),
            BackColor = c.Subtle,
            Text = "显示",
            Bounds = new Rectangle(
                (int)Math.Round(fieldRect.Right - 6f * s - 78f * s),
                (int)Math.Round(fieldRect.Y + (fieldRect.Height - 30f * s) / 2f),
                (int)Math.Round(76f * s),
                (int)Math.Round(30f * s)),
            TabIndex = 1,
        };

        void UpdateCaps()
        {
            var on = Control.IsKeyLocked(Keys.CapsLock);
            if (on == capsOn)
            {
                return;
            }
            capsOn = on;
            InvalidateFieldArea();
        }

        input.GotFocus += (_, _) =>
        {
            fieldFocused = true;
            InvalidateFieldArea();
        };
        input.LostFocus += (_, _) =>
        {
            fieldFocused = false;
            InvalidateFieldArea();
        };
        input.KeyDown += (_, _) => UpdateCaps();
        input.KeyUp += (_, _) => UpdateCaps();
        input.TextChanged += (_, _) =>
        {
            confirm.Enabled = input.TextLength > 0;
            InvalidateFieldArea();
        };
        reveal.Click += (_, _) =>
        {
            input.UseSystemPasswordChar = !input.UseSystemPasswordChar;
            reveal.Text = input.UseSystemPasswordChar ? "显示" : "隐藏";
            reveal.Crossed = !input.UseSystemPasswordChar;
            reveal.Invalidate();
            input.Focus();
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

        form.Controls.Add(input);
        form.Controls.Add(reveal);
        form.Controls.Add(cancel);
        form.Controls.Add(confirm);
        form.AcceptButton = confirm;
        form.CancelButton = cancel;
        form.KeyHints = new[] { ("Esc", "取消"), ("Enter", confirmLabel) };
        form.CloseRequested += () =>
        {
            form.DialogResult = DialogResult.Cancel;
            form.Close();
        };
        form.Shown += (_, _) => input.Focus();
        form.Activated += (_, _) => UpdateCaps();
        FinishCommonForm(form, tone, s);
        return form;
    }

    private static bool ShowNormal(string title, string message, string confirmText, bool danger)
    {
        using var form = BuildForm(title, message, confirmText, danger);
        form.TopMost = true;
        return form.ShowDialog() == DialogResult.OK;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string lpszDesktop, IntPtr lpszDevice, IntPtr pDevmode,
        uint dwFlags, uint dwDesiredAccess, IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetThreadDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(uint dwThreadId);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    /// <summary>
    /// 在切换桌面前抓取当前屏幕，缩小做强模糊后铺回安全桌面，并压暗成深色毛玻璃背景；
    /// 这样独立安全桌面不会只剩黑屏。抓屏失败时由 SecureBackdropForm 绘制深色渐变兜底。
    /// </summary>
    private static Bitmap? CaptureSecureBackdrop()
    {
        try
        {
            var bounds = SystemInformation.VirtualScreen;
            if (bounds.Width < 64 || bounds.Height < 64)
            {
                return null;
            }
            using var shot = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppPArgb);
            using (var g = Graphics.FromImage(shot))
            {
                g.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
            }
            var sw = Math.Max(12, bounds.Width / 28);
            var sh = Math.Max(12, bounds.Height / 28);
            using var small = new Bitmap(sw, sh, PixelFormat.Format32bppPArgb);
            using (var g = Graphics.FromImage(small))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBilinear;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(shot, new Rectangle(0, 0, sw, sh));
            }
            var result = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppPArgb);
            using (var g = Graphics.FromImage(result))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(small, new Rectangle(0, 0, bounds.Width, bounds.Height));
                using var veil = new LinearGradientBrush(
                    new Rectangle(0, 0, bounds.Width, bounds.Height),
                    Color.FromArgb(192, 12, 17, 38),
                    Color.FromArgb(216, 7, 10, 23),
                    130f);
                g.FillRectangle(veil, 0, 0, bounds.Width, bounds.Height);
            }
            return result;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>安全桌面全屏背景窗口：承接模糊暗化画面与底部安全说明，所有输入都落到上层的 DreamAV 自绘对话框。</summary>
    private sealed class SecureBackdropForm : Form
    {
        private readonly Bitmap? _background;

        public SecureBackdropForm(Bitmap? background)
        {
            _background = background;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            AutoScaleMode = AutoScaleMode.None;
            DoubleBuffered = true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer, true);
            BackColor = Color.FromArgb(9, 12, 24);
            Bounds = SystemInformation.VirtualScreen;
            Text = "DreamAV 安全桌面";
            TopMost = true;
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            // OnPaint 负责整幅背景，避免双缓冲下先刷底色造成闪烁。
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var rect = ClientRectangle;
            if (rect.Width <= 0 || rect.Height <= 0)
            {
                return;
            }
            if (_background != null)
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(_background, rect);
            }
            else
            {
                using var fallback = new LinearGradientBrush(rect,
                    Color.FromArgb(24, 31, 62), Color.FromArgb(8, 11, 25), 132f);
                g.FillRectangle(fallback, rect);
            }

            // 四周轻微暗角，让中央 DreamAV 验证窗口更聚焦。
            using (var edge = new LinearGradientBrush(rect,
                       Color.FromArgb(90, 2, 4, 12), Color.FromArgb(0, 2, 4, 12), 90f))
            {
                g.FillRectangle(edge, 0, 0, rect.Width, Math.Min(rect.Height / 6, 160));
                g.FillRectangle(edge, 0, rect.Height - Math.Min(rect.Height / 6, 160),
                    rect.Width, Math.Min(rect.Height / 6, 160));
            }

            using var captionFont = PromptText.CreateFont(10.5f, FontStyle.Regular, 1f);
            using var captionBrush = new SolidBrush(Color.FromArgb(166, 226, 232, 255));
            using var format = new StringFormat
            {
                Alignment = StringAlignment.Center,
                LineAlignment = StringAlignment.Far,
            };
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
            var caption = "DreamAV 安全桌面  ·  背景已模糊暗化  ·  仅 DreamAV 自绘验证窗口可接收输入";
            var captionRect = new RectangleF(24f, rect.Height - 68f, rect.Width - 48f, 40f);
            g.DrawString(caption, captionFont, captionBrush, captionRect, format);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _background?.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}