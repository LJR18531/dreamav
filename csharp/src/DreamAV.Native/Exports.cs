using System.Runtime.InteropServices;
using System.Text;
using DreamAV.Export;

namespace DreamAV.Native;

/// <summary>
/// Cdecl 导出层（NativeAOT）。
///
/// 这一层刻意做得极薄：只负责「指针 ↔ 托管字符串」的编组与异常兜底，
/// 业务逻辑全在 <see cref="NativeApi"/>。理由：
/// 1. ABI 边界上的代码最难调试，越薄越好；
/// 2. 托管侧可以单独写单元测试，不必每次都跑 AOT 编译。
///
/// 约定（与 dreamav.h 一致）：
/// - 所有字符串均为 UTF-8、以 NUL 结尾；
/// - 返回值 >= 0 为状态码（0 成功 / 10 安全 / 11 可疑 / 12 恶意 / 13 无法判定）；
/// - 返回值 < 0 为错误，或 -(1000 + 所需字节数) 表示缓冲区不足；
/// - 调用方提供缓冲区，本层不返回需要 free 的指针（除 dreamav_version）。
/// </summary>
public static class Exports
{
    private static readonly nint VersionPtr = Marshal.StringToCoTaskMemUTF8(NativeApi.Version);

    /// <summary>库版本（静态字符串，无需释放）。</summary>
    [UnmanagedCallersOnly(EntryPoint = "dreamav_version")]
    public static nint Version() => VersionPtr;

    /// <summary>初始化引擎，需在其它调用之前执行一次。</summary>
    [UnmanagedCallersOnly(EntryPoint = "dreamav_init")]
    public static int Init(nint utf8Root)
    {
        try
        {
            var root = Marshal.PtrToStringUTF8(utf8Root);
            return root is null ? NativeStatus.BadArgument : NativeApi.Init(root);
        }
        catch
        {
            return NativeStatus.InternalError;
        }
    }

    /// <summary>
    /// 扫描文件。结果 JSON 写入调用方缓冲区，返回判定状态码。
    /// 缓冲区不足时返回 -(1000 + 所需字节数)，调用方据此扩容重试。
    /// </summary>
    [UnmanagedCallersOnly(EntryPoint = "dreamav_scan")]
    public static int Scan(nint utf8Path, nint buffer, int capacity)
    {
        try
        {
            var path = Marshal.PtrToStringUTF8(utf8Path);
            if (path is null) return NativeStatus.BadArgument;

            var code = NativeApi.ScanFile(path, out var json);
            var bytes = Encoding.UTF8.GetBytes(json);
            var required = bytes.Length + 1;

            if (buffer == 0 || capacity < required)
                return -(NativeStatus.BufferTooSmall + required);

            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            Marshal.WriteByte(buffer, bytes.Length, 0);
            return code;
        }
        catch
        {
            return NativeStatus.InternalError;
        }
    }

    /// <summary>只取分数与判定字符串，避免调用方解析 JSON。</summary>
    [UnmanagedCallersOnly(EntryPoint = "dreamav_score")]
    public static unsafe int Score(nint utf8Path, double* score, nint verdictBuffer, int verdictCapacity)
    {
        try
        {
            var path = Marshal.PtrToStringUTF8(utf8Path);
            if (path is null || score is null) return NativeStatus.BadArgument;

            var code = NativeApi.ScoreFile(path, out var value, out var verdictCode);
            *score = value;

            var bytes = Encoding.UTF8.GetBytes(verdictCode);
            var required = bytes.Length + 1;
            if (verdictBuffer == 0 || verdictCapacity < required)
                return -(NativeStatus.BufferTooSmall + required);

            Marshal.Copy(bytes, 0, verdictBuffer, bytes.Length);
            Marshal.WriteByte(verdictBuffer, bytes.Length, 0);
            return code;
        }
        catch
        {
            return NativeStatus.InternalError;
        }
    }

    /// <summary>取最近一次错误信息（线程内）。</summary>
    [UnmanagedCallersOnly(EntryPoint = "dreamav_last_error")]
    public static int LastError(nint buffer, int capacity)
    {
        try
        {
            var message = NativeApi.LastError ?? string.Empty;
            var bytes = Encoding.UTF8.GetBytes(message);
            var required = bytes.Length + 1;
            if (buffer == 0 || capacity < required)
                return -(NativeStatus.BufferTooSmall + required);

            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            Marshal.WriteByte(buffer, bytes.Length, 0);
            return NativeStatus.Ok;
        }
        catch
        {
            return NativeStatus.InternalError;
        }
    }
}
