using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// DreamAV 原生提示框与 Windows 安全桌面验证。
///
/// 安全桌面不再自建临时桌面（自建桌面只有黑屏，且不是 Windows 的 Winlogon 安全桌面）：
/// 访问验证调用 Windows 自带的 <c>CredUIPromptForWindowsCredentialsW</c> 并传入
/// <c>CREDUIWIN_SECURE_PROMPT</c>，由系统把凭据界面切到 Windows 安全桌面显示；
/// 用户输入的密码再交回 DreamAV 校验自己的访问密码哈希，不要求 Windows 账户密码。
/// 普通确认框仍在当前桌面以 DreamAV 顶层自绘窗口显示，不再切换黑屏。
/// </summary>
internal static class SecurePrompt
{
    private const uint CredUiWinGeneric = 0x00000001;
    private const uint CredUiWinSecurePrompt = 0x00001000;
    private const uint CredPackProtectedCredentials = 0x00000001;
    private const uint CredPackGenericCredentials = 0x00000004;
    private const int ErrorSuccess = 0;
    private const int ErrorCancelled = 1223;
    private const int DialogLogicalWidth = 600;

    public static bool Confirm(string title, string message,
                               string confirmText = "继续", bool danger = true)
    {
        return ConfirmEx(title, message, confirmText, danger).Accepted;
    }

    /// <summary>DreamAV 顶层确认框；返回是否确认。不再切换自建桌面。</summary>
    public static (bool Accepted, bool Secure) ConfirmEx(string title, string message,
                               string confirmText = "继续", bool danger = true)
    {
        return (ShowNormal(title, message, confirmText, danger), false);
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
    /// 在 Windows 自带安全桌面中收集密码（由本地后端校验 DreamAV 自己的密码哈希）。
    /// 优先调用 <c>CredUIPromptForWindowsCredentialsW(CREDUIWIN_GENERIC | CREDUIWIN_SECURE_PROMPT)</c>；
    /// 系统安全桌面不可用时退回当前桌面的应用内密码框，并返回 Secure=false。
    /// 返回 null 表示用户取消。
    /// </summary>
    public static string? PromptPassword(string title, string message, string confirmText = "验证",
                                         int authError = 0)
    {
        return PromptPasswordEx(title, message, confirmText, authError).Value;
    }

    /// <summary>收集 DreamAV 访问密码；返回值与是否确实由 Windows 安全桌面收集。</summary>
    public static (string? Value, bool Secure) PromptPasswordEx(
        string title, string message, string confirmText = "验证", int authError = 0)
    {
        if (OperatingSystem.IsWindows())
        {
            var (handled, value) = TryWindowsSecurePrompt(title, message, authError);
            if (handled)
            {
                return (value, true);
            }
        }
        return (ShowNormalPassword(title, message, confirmText), false);
    }

    private static string Clip(string? text, int maxChars)
    {
        var value = (text ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        return value.Length <= maxChars ? value : value[..maxChars];
    }

    /// <summary>
    /// 调用 Windows 自带的安全桌面凭据界面收集 DreamAV 密码。
    /// Handled=true 表示系统界面已处理（包括用户取消）；Handled=false 表示系统安全桌面不可用。
    /// </summary>
    private static (bool Handled, string? Value) TryWindowsSecurePrompt(string title, string message, int authError)
    {
        var caption = Clip(title, 120);
        if (caption.Length == 0)
        {
            caption = "DreamAV 访问验证";
        }
        var text = Clip(message, 900);
        if (text.Length == 0)
        {
            text = "请输入 DreamAV 访问密码（不是 Windows 账户密码）。";
        }

        var info = new CredUiInfo
        {
            cbSize = Marshal.SizeOf<CredUiInfo>(),
            hwndParent = IntPtr.Zero,
            pszMessageText = text,
            pszCaptionText = caption,
            hbmBanner = IntPtr.Zero,
        };

        var packedUser = IntPtr.Zero;
        var outBuffer = IntPtr.Zero;
        try
        {
            var inSize = 0u;
            uint outBufferSize = 0;
            var inBuffer = PackUserName("DreamAV", out inSize);
            packedUser = inBuffer;
            var status = ShowCredUi(ref info, authError, inBuffer, inSize, out outBuffer, out outBufferSize);
            if (status != ErrorSuccess && status != ErrorCancelled && inBuffer != IntPtr.Zero)
            {
                // 个别系统不接受预填凭据缓冲；退回空输入，仍由 Windows 安全桌面收集密码。
                if (outBuffer != IntPtr.Zero)
                {
                    CredFree(outBuffer);
                    outBuffer = IntPtr.Zero;
                }
                status = ShowCredUi(ref info, authError, IntPtr.Zero, 0, out outBuffer, out outBufferSize);
            }
            if (status == ErrorCancelled)
            {
                return (true, null);
            }
            if (status == ErrorSuccess && outBuffer != IntPtr.Zero)
            {
                var password = UnpackPassword(outBuffer, outBufferSize);
                return (true, password ?? string.Empty);
            }
            return (false, null);
        }
        catch
        {
            return (false, null);
        }
        finally
        {
            if (outBuffer != IntPtr.Zero)
            {
                CredFree(outBuffer);
            }
            if (packedUser != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(packedUser);
            }
        }
    }

    private static uint ShowCredUi(ref CredUiInfo info, int authError, IntPtr inBuffer, uint inSize,
                                   out IntPtr outBuffer, out uint outSize)
    {
        uint authPackage = 0;
        var save = false;
        outBuffer = IntPtr.Zero;
        outSize = 0;
        var flags = CredUiWinGeneric | CredUiWinSecurePrompt;
        return CredUIPromptForWindowsCredentialsW(
            ref info,
            (uint)Math.Max(0, authError),
            ref authPackage,
            inBuffer,
            inSize,
            out outBuffer,
            out outSize,
            ref save,
            flags);
    }

    private static IntPtr PackUserName(string userName, out uint packedSize)
    {
        packedSize = 0;
        var flags = CredPackGenericCredentials;
        CredPackAuthenticationBufferW(flags, userName, "", IntPtr.Zero, ref packedSize);
        if (packedSize == 0)
        {
            flags = 0;
            CredPackAuthenticationBufferW(flags, userName, "", IntPtr.Zero, ref packedSize);
        }
        if (packedSize == 0)
        {
            return IntPtr.Zero;
        }
        var buffer = Marshal.AllocHGlobal((int)packedSize);
        if (CredPackAuthenticationBufferW(flags, userName, "", buffer, ref packedSize))
        {
            return buffer;
        }
        Marshal.FreeHGlobal(buffer);
        packedSize = 0;
        return IntPtr.Zero;
    }

    private static string? UnpackPassword(IntPtr buffer, uint size)
    {
        // Windows 不同版本返回的凭据缓冲可能带保护标志或通用标志，依次尝试。
        foreach (var flags in new[] { 0u, CredPackProtectedCredentials, CredPackGenericCredentials })
        {
            const int capacity = 1024;
            var user = new char[capacity];
            var domain = new char[capacity];
            var password = new char[capacity];
            var userLen = (uint)capacity;
            var domainLen = (uint)capacity;
            var passwordLen = (uint)capacity;
            try
            {
                var ok = CredUnPackAuthenticationBufferW(flags, buffer, size,
                    user, ref userLen, domain, ref domainLen, password, ref passwordLen);
                if (ok)
                {
                    var length = (int)Math.Min(passwordLen, (uint)capacity);
                    if (length > 0 && password[length - 1] == '\0')
                    {
                        length--;
                    }
                    return new string(password, 0, length);
                }
            }
            finally
            {
                Array.Clear(user, 0, user.Length);
                Array.Clear(domain, 0, domain.Length);
                Array.Clear(password, 0, password.Length);
            }
        }
        return null;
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

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CredUiInfo
    {
        public int cbSize;
        public IntPtr hwndParent;
        public string pszMessageText;
        public string pszCaptionText;
        public IntPtr hbmBanner;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint CredUIPromptForWindowsCredentialsW(
        ref CredUiInfo pUiInfo,
        uint dwAuthError,
        ref uint pulAuthPackage,
        IntPtr pvInAuthBuffer,
        uint ulInAuthBufferSize,
        out IntPtr ppvOutAuthBuffer,
        out uint pulOutAuthBufferSize,
        ref bool pfSave,
        uint dwFlags);

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredPackAuthenticationBufferW(
        uint dwFlags,
        string pszUserName,
        string pszPassword,
        IntPtr pPackedCredentials,
        ref uint pcbPackedCredentials);

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredUnPackAuthenticationBufferW(
        uint dwFlags,
        IntPtr pAuthBuffer,
        uint cbAuthBuffer,
        [Out] char[] pszUserName,
        ref uint pcchMaxUserName,
        [Out] char[] pszDomainName,
        ref uint pcchMaxDomainName,
        [Out] char[] pszPassword,
        ref uint pcchMaxPassword);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);
}