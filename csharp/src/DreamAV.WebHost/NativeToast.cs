using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace DreamAV.WebHost;

/// <summary>
/// Windows 原生 Toast：使用 Windows.UI.Notifications 与独立 AppUserModelID。
/// 首次发送时在开始菜单创建带 AppUserModelID 的 DreamAV 快捷方式（Win32 桌面应用
/// 接收 Toast 的必要注册步骤），之后由系统操作中心统一展示，不再使用自绘小窗。
/// </summary>
internal static class NativeToast
{
    public const string AppId = "DreamAV.Desktop";
    private const string ShortcutName = "DreamAV.lnk";
    private static readonly object Gate = new();
    private static bool _registered;

    public static bool Show(string title, string message, bool silent = false)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            return false;
        }
        try
        {
            lock (Gate)
            {
                if (!_registered)
                {
                    RegisterShortcut();
                    _registered = true;
                }
                var xml = BuildXml(title, message, silent);
                var document = new XmlDocument();
                document.LoadXml(xml);
                var toast = new ToastNotification(document);
                ToastNotificationManager.CreateToastNotifier(AppId).Show(toast);
            }
            return true;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"NativeToast.Show failed: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    private static string BuildXml(string title, string message, bool silent)
    {
        var safeTitle = string.IsNullOrWhiteSpace(title) ? "DreamAV 安全提醒" : title.Trim();
        var safeMessage = string.IsNullOrWhiteSpace(message) ? "DreamAV 检测到需要关注的安全事件。" : message.Trim();
        var escapedTitle = SecurityElementEscape(safeTitle);
        var escapedMessage = SecurityElementEscape(safeMessage);
        var audio = silent ? "<audio silent=\"true\"/>" : "";
        return "<toast duration=\"short\">" +
               "<visual><binding template=\"ToastGeneric\">" +
               $"<text>{escapedTitle}</text>" +
               $"<text>{escapedMessage}</text>" +
               "<text placement=\"attribution\">DreamAV 安全中心</text>" +
               "</binding></visual>" +
               audio +
               "</toast>";
    }

    private static string SecurityElementEscape(string value)
    {
        return value.Replace("&", "&amp;")
                    .Replace("<", "&lt;")
                    .Replace(">", "&gt;")
                    .Replace("\"", "&quot;")
                    .Replace("'", "&apos;");
    }

    private static void RegisterShortcut()
    {
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        if (string.IsNullOrWhiteSpace(programs))
        {
            throw new InvalidOperationException("无法定位开始菜单 Programs 目录");
        }
        var exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            throw new InvalidOperationException("无法定位 DreamAV.WebHost 可执行文件");
        }
        Directory.CreateDirectory(programs);
        var shortcutPath = Path.Combine(programs, ShortcutName);
        var link = (IShellLinkW)new ShellLink();
        link.SetPath(exe);
        link.SetIconLocation(exe, 0);
        link.SetDescription("DreamAV 安全中心");
        link.SetArguments("");
        var key = new PropertyKey(AppUserModelIdFormatId, 5);
        var value = PropVariant.FromString(AppId);
        try
        {
            var store = (IPropertyStore)link;
            store.SetValue(ref key, ref value);
            store.Commit();
        }
        finally
        {
            value.Clear();
        }
        ((IPersistFile)link).Save(shortcutPath, true);
    }

    private static readonly Guid AppUserModelIdFormatId = new("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");

    [StructLayout(LayoutKind.Sequential)]
    private struct PropertyKey
    {
        public Guid FormatId;
        public uint PropertyId;

        public PropertyKey(Guid formatId, uint propertyId)
        {
            FormatId = formatId;
            PropertyId = propertyId;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PropVariant
    {
        public ushort VarType;
        public ushort Reserved1;
        public ushort Reserved2;
        public ushort Reserved3;
        public IntPtr Pointer;
        public IntPtr Pointer2;

        public static PropVariant FromString(string value) => new()
        {
            VarType = 31, // VT_LPWSTR
            Pointer = Marshal.StringToCoTaskMemUni(value),
        };

        public void Clear()
        {
            if (Pointer != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(Pointer);
                Pointer = IntPtr.Zero;
            }
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink
    {
    }

    [ComImport]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath,
            out int iIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore
    {
        void GetCount(out uint cProps);
        void GetAt(uint iProp, out PropertyKey pkey);
        void GetValue(ref PropertyKey key, out PropVariant pv);
        void SetValue(ref PropertyKey key, ref PropVariant pv);
        void Commit();
    }
}