using System.Runtime.InteropServices;

namespace DreamAV.WebHost;

/// <summary>
/// 宿主进程启动加固：在加载 WebView2 与业务代码前禁用扩展点注入，并设置错误模式。
/// 配合 Python 核心用 explorer 普通用户令牌启动本进程，降低界面进程被注入后的能力。
/// </summary>
internal static class ProcessHardening
{
    private const int ProcessExtensionPointDisablePolicy = 6;
    private const uint SemFailCriticalErrors = 0x0001;
    private const uint SemNoGpFaultErrorBox = 0x0002;
    private const uint SemNoOpenFileErrorBox = 0x8000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessMitigationExtensionPointDisablePolicy
    {
        public uint Flags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(
        int mitigationPolicy, ref ProcessMitigationExtensionPointDisablePolicy lpBuffer, IntPtr dwLength);

    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint uMode);

    public static void Apply()
    {
        try
        {
            var policy = new ProcessMitigationExtensionPointDisablePolicy { Flags = 1 };
            _ = SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy, ref policy,
                (IntPtr)Marshal.SizeOf<ProcessMitigationExtensionPointDisablePolicy>());
        }
        catch
        {
            // 旧系统不支持该缓解策略时保持可用，不阻断启动。
        }
        try
        {
            _ = SetErrorMode(SemFailCriticalErrors | SemNoGpFaultErrorBox | SemNoOpenFileErrorBox);
        }
        catch
        {
            // 忽略：不影响主流程。
        }
    }
}