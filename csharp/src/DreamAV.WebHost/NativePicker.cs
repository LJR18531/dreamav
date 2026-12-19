using System.Runtime.InteropServices;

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

                var hr = dialog.Show(owner);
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