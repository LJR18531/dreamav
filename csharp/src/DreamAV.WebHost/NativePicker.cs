using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DreamAV.WebHost;

/// <summary>
/// 在非核心界面进程里调起系统文件/目录选择框（Vista+ IFileOpenDialog，支持多选）。
/// 这样核心 Python 进程无需创建任何窗口或消息循环，避免被 SetWinEventHook 注入。
/// </summary>
internal static class NativePicker
{
    private const uint FosPickFolders = 0x00000020;
    private const uint FosForceFileSystem = 0x00000040;
    private const uint FosAllowMultiSelect = 0x00000200;
    private const uint FosPathMustExist = 0x00000800;
    private const uint FosFileMustExist = 0x00001000;
    private const uint SigdnFileSysPath = 0x80058000;
    private const int ErrorCancelled = unchecked((int)0x800704C7);
    private const uint CoInitApartmentThreaded = 0x2;
    private const int GwlStyle = -16;
    private const long WsThickFrame = 0x00040000L;
    private const long WsMinimizeBox = 0x00020000L;
    private const long WsMaximizeBox = 0x00010000L;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private delegate bool EnumThreadWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll")]
    private static extern bool EnumThreadWindows(uint dwThreadId, EnumThreadWindowsProc lpfn, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
    private static extern IntPtr GetWindowLong32(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern IntPtr SetWindowLongPtr64(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongW")]
    private static extern IntPtr SetWindowLong32(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter,
        int x, int y, int cx, int cy, uint uFlags);

    [DllImport("ole32.dll")]
    private static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

    [DllImport("ole32.dll")]
    private static extern void CoUninitialize();

    [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")]
    private class FileOpenDialogRcw
    {
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FilterSpec
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        [MarshalAs(UnmanagedType.LPWStr)] public string Spec;
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport, Guid("B63EA76D-1F85-456F-A19C-48159EFA858B"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemArray
    {
        void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppvOut);
        void GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);
        void GetPropertyDescriptionList(IntPtr keyType, ref Guid riid, out IntPtr ppv);
        void GetAttributes(int attribFlags, uint sfgaoMask, out uint psfgaoAttribs);
        void GetCount(out uint pdwNumItems);
        void GetItemAt(uint dwIndex, out IShellItem ppsi);
        void EnumItems(out IntPtr ppenumShellItems);
    }

    [ComImport, Guid("D57C7288-D4AD-4768-BE02-9D969532D960"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog
    {
        [PreserveSig] int Show(IntPtr hwndOwner);
        void SetFileTypes(uint cFileTypes, [MarshalAs(UnmanagedType.LPArray)] FilterSpec[] rgFilterSpec);
        void SetFileTypeIndex(uint iFileType);
        void GetFileTypeIndex(out uint piFileType);
        void Advise(IntPtr pfde, out uint pdwCookie);
        void Unadvise(uint dwCookie);
        void SetOptions(uint fos);
        uint GetOptions();
        void SetDefaultFolder(IShellItem psi);
        void SetFolder(IShellItem psi);
        void GetFolder(out IShellItem ppsi);
        void GetCurrentSelection(out IShellItem ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
        void GetResult(out IShellItem ppsi);
        void AddPlace(IShellItem psi, int fdap);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string pszDefaultExtension);
        void Close(int hr);
        void SetClientGuid(ref Guid guid);
        void ClearClientData();
        void SetFilter(IntPtr pFilter);
        void GetResults(out IShellItemArray ppenum);
        void GetSelectedItems(out IShellItemArray ppsai);
    }

    private static IntPtr GetWindowLongPtrValue(IntPtr hWnd, int nIndex)
    {
        return IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, nIndex) : GetWindowLong32(hWnd, nIndex);
    }

    private static void SetWindowLongPtrValue(IntPtr hWnd, int nIndex, IntPtr value)
    {
        if (IntPtr.Size == 8) SetWindowLongPtr64(hWnd, nIndex, value);
        else SetWindowLong32(hWnd, nIndex, value);
    }

    /// <summary>为系统文件选择框补上最大化按钮与可拖拽缩放边框（高分辨率屏幕便于操作）。</summary>
    private static void EnableMaximizeAndResize(IntPtr hWnd)
    {
        try
        {
            var style = GetWindowLongPtrValue(hWnd, GwlStyle).ToInt64();
            style |= WsThickFrame | WsMinimizeBox | WsMaximizeBox;
            SetWindowLongPtrValue(hWnd, GwlStyle, new IntPtr(style));
            SetWindowPos(hWnd, IntPtr.Zero, 0, 0, 0, 0,
                SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
        }
        catch
        {
            // 样式增强失败时保持系统默认行为，不影响文件选择。
        }
    }

    private static void WatchDialogWindow(uint threadId, string? title, int[] stop)
    {
        var watcher = new Thread(() =>
        {
            try
            {
                var expected = (title ?? string.Empty).Trim();
                for (var attempt = 0; attempt < 300 && Volatile.Read(ref stop[0]) == 0; attempt++)
                {
                    IntPtr found = IntPtr.Zero;
                    EnumThreadWindows(threadId, (hwnd, _) =>
                    {
                        if (!IsWindowVisible(hwnd)) return true;
                        var cls = new StringBuilder(64);
                        if (GetClassName(hwnd, cls, cls.Capacity) <= 0 || cls.ToString() != "#32770") return true;
                        if (expected.Length > 0)
                        {
                            var text = new StringBuilder(256);
                            GetWindowText(hwnd, text, text.Capacity);
                            var actual = text.ToString();
                            if (actual.Length > 0 && !actual.Contains(expected, StringComparison.OrdinalIgnoreCase)
                                && !expected.Contains(actual, StringComparison.OrdinalIgnoreCase))
                            {
                                return true;
                            }
                        }
                        found = hwnd;
                        return false;
                    }, IntPtr.Zero);
                    if (found != IntPtr.Zero)
                    {
                        EnableMaximizeAndResize(found);
                        return;
                    }
                    Thread.Sleep(20);
                }
            }
            catch
            {
                // 后台样式增强线程的任何异常都不应影响主流程。
            }
        })
        {
            IsBackground = true,
            Name = "dreamav-picker-style",
        };
        watcher.Start();
    }

    public static string[] Pick(IntPtr owner, bool folders, bool multiple, string title, string? filter)
    {
        var comReady = false;
        var hrInit = CoInitializeEx(IntPtr.Zero, CoInitApartmentThreaded);
        if (hrInit >= 0)
        {
            comReady = true;
        }
        try
        {
            var dialog = (IFileOpenDialog)new FileOpenDialogRcw();
            try
            {
                var options = dialog.GetOptions();
                options |= FosForceFileSystem | FosPathMustExist;
                if (folders)
                {
                    options |= FosPickFolders;
                }
                else
                {
                    options |= FosFileMustExist;
                }
                if (multiple)
                {
                    options |= FosAllowMultiSelect;
                }
                else
                {
                    options &= ~FosAllowMultiSelect;
                }
                dialog.SetOptions(options);
                if (!string.IsNullOrWhiteSpace(title))
                {
                    try
                    {
                        dialog.SetTitle(title);
                    }
                    catch
                    {
                        // 标题设置失败不影响选择。
                    }
                }
                var specs = ParseFilter(filter);
                if (specs.Length > 0 && !folders)
                {
                    try
                    {
                        dialog.SetFileTypes((uint)specs.Length, specs);
                    }
                    catch
                    {
                        // 过滤器格式异常时退回全部文件。
                    }
                }

                var pickerThread = GetCurrentThreadId();
                var stopWatcher = new int[1];
                WatchDialogWindow(pickerThread, title, stopWatcher);
                var hr = dialog.Show(owner);
                Volatile.Write(ref stopWatcher[0], 1);
                if (hr == ErrorCancelled)
                {
                    return Array.Empty<string>();
                }
                if (hr < 0)
                {
                    Marshal.ThrowExceptionForHR(hr);
                }
                dialog.GetResults(out var items);
                try
                {
                    items.GetCount(out var count);
                    var paths = new List<string>((int)Math.Min(count, 64u));
                    for (uint index = 0; index < count; index++)
                    {
                        items.GetItemAt(index, out var item);
                        try
                        {
                            item.GetDisplayName(SigdnFileSysPath, out var path);
                            if (!string.IsNullOrWhiteSpace(path))
                            {
                                paths.Add(path);
                            }
                        }
                        finally
                        {
                            if (item is not null)
                            {
                                Marshal.ReleaseComObject(item);
                            }
                        }
                    }
                    return paths.ToArray();
                }
                finally
                {
                    if (items is not null)
                    {
                        Marshal.ReleaseComObject(items);
                    }
                }
            }
            finally
            {
                if (dialog is not null)
                {
                    Marshal.ReleaseComObject(dialog);
                }
            }
        }
        finally
        {
            if (comReady)
            {
                CoUninitialize();
            }
        }
    }

    private static FilterSpec[] ParseFilter(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return Array.Empty<FilterSpec>();
        }
        var parts = filter.Split('|');
        var specs = new List<FilterSpec>();
        for (var index = 0; index + 1 < parts.Length; index += 2)
        {
            var name = parts[index].Trim();
            var spec = parts[index + 1].Trim();
            if (name.Length > 0 && spec.Length > 0)
            {
                specs.Add(new FilterSpec { Name = name, Spec = spec });
            }
        }
        return specs.ToArray();
    }
}