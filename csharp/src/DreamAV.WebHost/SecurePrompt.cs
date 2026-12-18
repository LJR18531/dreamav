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

    private static Form BuildForm(string title, string message, string confirmText, bool danger)
    {
        var dark = HostTheme.IsDark;
        var form = new Form
        {
            Text = "DreamAV 安全确认",
            FormBorderStyle = FormBorderStyle.None,
            StartPosition = FormStartPosition.CenterScreen,
            ClientSize = new Size(540, 286),
            BackColor = dark ? Color.FromArgb(15, 23, 42) : Color.White,
            ShowInTaskbar = false,
            TopMost = true,
        };
        var accent = new Panel
        {
            Dock = DockStyle.Top,
            Height = 5,
            BackColor = danger ? Color.FromArgb(239, 68, 68) : Color.FromArgb(79, 70, 229),
        };
        var heading = new Label
        {
            Text = "安全确认",
            Bounds = new Rectangle(26, 24, 400, 28),
            Font = new Font("Microsoft YaHei UI", 15F, FontStyle.Bold),
            ForeColor = dark ? Color.White : Color.FromArgb(15, 23, 42),
        };
        var titleLabel = new Label
        {
            Text = title,
            Bounds = new Rectangle(26, 60, 488, 28),
            Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold),
            ForeColor = dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(30, 41, 59),
        };
        var body = new Label
        {
            Text = message,
            Bounds = new Rectangle(26, 96, 488, 104),
            Font = new Font("Microsoft YaHei UI", 9.5F),
            ForeColor = dark ? Color.FromArgb(148, 163, 184) : Color.FromArgb(71, 85, 105),
        };
        var cancel = new Button
        {
            Text = "取消",
            DialogResult = DialogResult.Cancel,
            Bounds = new Rectangle(316, 224, 92, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = dark ? Color.FromArgb(30, 41, 59) : Color.FromArgb(241, 245, 249),
            ForeColor = dark ? Color.FromArgb(226, 232, 240) : Color.FromArgb(51, 65, 85),
        };
        cancel.FlatAppearance.BorderColor = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
        var confirm = new Button
        {
            Text = confirmText,
            DialogResult = DialogResult.OK,
            Bounds = new Rectangle(416, 224, 98, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = danger ? Color.FromArgb(220, 38, 38) : Color.FromArgb(79, 70, 229),
            ForeColor = Color.White,
        };
        confirm.FlatAppearance.BorderSize = 0;
        form.Controls.Add(accent);
        form.Controls.Add(heading);
        form.Controls.Add(titleLabel);
        form.Controls.Add(body);
        form.Controls.Add(cancel);
        form.Controls.Add(confirm);
        form.AcceptButton = confirm;
        form.CancelButton = cancel;
        WindowAnimations.FadeInOnShown(form, 180);
        WindowChrome.ApplyRounded(form, 16,
            dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(203, 213, 225));
        return form;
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
