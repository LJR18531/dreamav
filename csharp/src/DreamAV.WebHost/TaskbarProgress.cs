using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DreamAV.WebHost;

/// <summary>
/// Windows 任务栏进度（ITaskbarList3）。页面通过 dreamav.scan 消息同步扫描进度，
/// 最小化/被其他窗口挡住时也能看到绿色/黄色/红色进度条。
/// </summary>
internal static class TaskbarProgress
{
    private static ITaskbarList3? _taskbar;
    private static bool _ready;

    public static void Set(Form form, string state, double percent)
    {
        if (!form.IsHandleCreated)
        {
            return;
        }
        try
        {
            if (_taskbar is null)
            {
                _taskbar = (ITaskbarList3)new TaskbarList();
                _taskbar.HrInit();
                _ready = true;
            }
            if (!_ready)
            {
                return;
            }
            var hwnd = form.Handle;
            switch (state)
            {
                case "running":
                    _taskbar.SetProgressState(hwnd, percent < 0 ? TBPF_INDETERMINATE : TBPF_NORMAL);
                    if (percent >= 0)
                    {
                        var value = (ulong)Math.Clamp((int)Math.Round(percent * 1000), 0, 1000);
                        _taskbar.SetProgressValue(hwnd, value, 1000);
                    }
                    break;
                case "paused":
                    _taskbar.SetProgressState(hwnd, TBPF_PAUSED);
                    break;
                case "error":
                    _taskbar.SetProgressState(hwnd, TBPF_ERROR);
                    break;
                default: // done / idle
                    _taskbar.SetProgressState(hwnd, TBPF_NOPROGRESS);
                    break;
            }
        }
        catch
        {
            // 任务栏扩展不可用时忽略；不影响主功能。
        }
    }

    private const int TBPF_NOPROGRESS = 0x0;
    private const int TBPF_INDETERMINATE = 0x1;
    private const int TBPF_NORMAL = 0x2;
    private const int TBPF_ERROR = 0x4;
    private const int TBPF_PAUSED = 0x8;

    [ComImport]
    [Guid("56FDF344-FD6D-11d0-958A-006097C9A090")]
    private class TaskbarList
    {
    }

    [ComImport]
    [Guid("ea1afb91-9e28-4b86-90e9-9e9f8a5eefaf")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ITaskbarList3
    {
        // ITaskbarList
        void HrInit();
        void AddTab(IntPtr hwnd);
        void DeleteTab(IntPtr hwnd);
        void ActivateTab(IntPtr hwnd);
        void SetActiveAlt(IntPtr hwnd);

        // ITaskbarList2
        void MarkFullscreenWindow(IntPtr hwnd,
            [MarshalAs(UnmanagedType.Bool)] bool fullscreen);

        // ITaskbarList3（只声明本类用到的方法；vtable 顺序必须保持）
        void SetProgressValue(IntPtr hwnd, ulong completed, ulong total);
        void SetProgressState(IntPtr hwnd, int state);
    }
}
