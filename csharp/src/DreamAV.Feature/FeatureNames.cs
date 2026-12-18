namespace DreamAV.Feature;

/// <summary>
/// 特征名表：与 Python 训练端 <c>feature_names()</c> 逐项、逐序一致。
///
/// 这里刻意"抄一遍"而不是从模型文件里读名字：名字顺序就是向量语义，
/// 一旦与 Python 端不同，推理结果会全错却不会报错。两边各自生成同一份名字，
/// 再用 <see cref="PeFeatureExtractor.Dimension"/> 与模型维度对账，是最稳的做法。
/// </summary>
public static class FeatureNames
{
    public const int SectionsMax = 12;
    public const int SectionFeatures = 14;
    public const int LibDim = 256;
    public const int FuncDim = 512;
    public const int ByteHistDim = 256;
    public const int ByteEntDim = 256;
    public const int SuspiciousApiDim = 64;
    public const int GeneralDim = 16;
    public const int HeaderDim = 32;
    public const int ImportsAggDim = 20;
    public const int ExportsDim = 16;
    public const int StringsDim = 9;
    public const int KeywordDim = 48;

    public const int Dimension =
        GeneralDim + HeaderDim + SectionsMax * SectionFeatures + LibDim + FuncDim
        + ImportsAggDim + SuspiciousApiDim + ExportsDim + StringsDim + KeywordDim
        + ByteHistDim + ByteEntDim; // 1653

    /// <summary>高危 API 表（与 Python 端一致，取前 64 个）。</summary>
    public static readonly string[] SuspiciousApis =
    {
        "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory", "ReadProcessMemory",
        "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
        "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "GetThreadContext",
        "NtUnmapViewOfSection", "NtMapViewOfSection", "ZwUnmapViewOfSection",
        "MapViewOfFile", "UnmapViewOfFile", "HeapCreate", "HeapAlloc",
        "OpenProcess", "Process32First", "Process32Next", "CreateToolhelp32Snapshot",
        "TerminateProcess", "SetWindowsHookExA", "SetWindowsHookExW", "SetWindowsHookEx",
        "GetAsyncKeyState", "GetKeyboardState", "keybd_event", "mouse_event", "SendInput",
        "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueA",
        "LookupPrivilegeValueW", "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
        "NtQueryInformationProcess", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "CreateServiceA", "CreateServiceW", "OpenSCManagerA", "OpenSCManagerW",
        "StartServiceA", "StartServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW",
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
        "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
        "WinHttpOpen", "HttpSendRequestA", "HttpSendRequestW", "WinExec", "ShellExecuteA",
        "ShellExecuteW", "CreateProcessA",
    };

    public static readonly string[] Keywords =
    {
        "cmd.exe", "powershell", "WScript.Shell", "Shell.Application",
        "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "URLDownloadToFile",
        "http://", "https://", "ftp://", "\\\\", "\\\\.",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "CurrentVersion\\Explorer",
        "AppInit_DLLs", "Winlogon", "svchost", "lsass", "explorer.exe",
        "base64", "AES", "RSA", "bitcoin", "ransom", "decrypt", "encrypt",
        "password", "passwd", "login", "User-Agent", "Mozilla", ".onion",
        "Tor", "botnet", "keylog", "screenshot", "GetAsyncKeyState", "SetWindowsHookEx",
        "IsDebuggerPresent", "VBox", "VMware", "Sandboxie", "wine",
        "inject", "shellcode", "GetProcAddress", "LoadLibrary",
    };

    private static readonly string[] GeneralNames =
    {
        "file_size_log", "file_entropy", "entropy_head_1k", "entropy_tail_1k",
        "num_sections", "code_ratio", "initdata_ratio", "uninitdata_ratio",
        "overlay_size_log", "overlay_entropy", "has_overlay", "image_to_file_ratio",
        "headers_ratio", "timestamp_raw", "timestamp_is_zero", "timestamp_is_future",
    };

    private static readonly string[] HeaderNames =
    {
        "is_pe64", "machine", "characteristics_popcount", "has_reloc",
        "has_debug", "has_tls", "has_resource", "has_security_dir",
        "security_size_log", "subsystem", "dll_characteristics_popcount",
        "entrypoint_ratio", "image_base_log", "section_alignment", "file_alignment",
        "os_version_major", "os_version_minor", "image_version_major",
        "image_version_minor", "subsystem_version_major", "subsystem_version_minor",
        "linker_version_major", "linker_version_minor", "stack_reserve_log",
        "heap_reserve_log", "checksum_valid", "rich_header", "pdb_present",
        "is_dotnet", "num_rva_and_sizes", "valid_file_alignment", "parse_error",
    };

    private static readonly string[] SectionNames =
    {
        "present", "name_hash", "virtual_size_log", "raw_size_log",
        "raw_to_virtual", "entropy", "characteristics", "is_readable",
        "is_writable", "is_executable", "is_code", "is_initialized",
        "pad_ratio", "packer_hint",
    };

    private static readonly string[] ImportsAggNames =
    {
        "num_dlls_log", "num_funcs_log", "funcs_per_dll_max", "funcs_per_dll_mean",
        "funcs_per_dll_min", "num_ordinal_imports_log", "num_import_descriptors",
        "has_kernel32", "has_ntdll", "has_advapi32", "has_wininet", "has_ws2_32",
        "has_crypt32", "has_user32", "has_shell32", "has_urlmon", "has_ole32",
        "has_psapi", "has_dbgtool", "has_winhttp",
    };

    private static readonly string[] ExportsNames =
    {
        "has_exports", "num_exports_log", "num_names_log", "num_ordinal_only_log",
        "name_entropy", "forwarder_log", "is_dll", "export_name_max_len",
        "export_name_mean_len", "no_name_ratio", "has_export_dir",
        "num_functions_log", "num_ordinals_log", "ordinal_span_log",
        "export_dir_size_log", "is_export_obfuscated",
    };

    private static readonly string[] StringsNames =
    {
        "ascii_count_log", "wide_count_log", "string_mean_len", "string_max_len",
        "strings_per_kb", "url_count", "ip_count", "email_count", "reg_key_count",
    };

    private static readonly Lazy<string[]> _all = new(BuildAll);

    public static IReadOnlyList<string> All => _all.Value;

    private static string[] BuildAll()
    {
        var list = new List<string>(Dimension);
        foreach (var n in GeneralNames) list.Add($"general/{n}");
        foreach (var n in HeaderNames) list.Add($"header/{n}");
        // 顺序必须与 Python 一致：外层节区索引、内层属性
        for (var i = 0; i < SectionsMax; i++)
            for (var j = 0; j < SectionFeatures; j++)
                list.Add($"sections/{i}/{SectionNames[j]}");
        for (var i = 0; i < LibDim; i++) list.Add($"imports_libs/{i}");
        for (var i = 0; i < FuncDim; i++) list.Add($"imports_funcs/{i}");
        foreach (var n in ImportsAggNames) list.Add($"imports_agg/{n}");
        foreach (var n in SuspiciousApis) list.Add($"suspicious_api/{n}");
        foreach (var n in ExportsNames) list.Add($"exports/{n}");
        foreach (var n in StringsNames) list.Add($"strings/{n}");
        foreach (var n in Keywords) list.Add($"keyword/{n}");
        for (var i = 0; i < ByteHistDim; i++) list.Add($"byte_hist/{i}");
        for (var i = 0; i < ByteEntDim; i++) list.Add($"byte_entropy/{i}");

        if (list.Count != Dimension)
            throw new InvalidOperationException($"特征名数量 {list.Count} 与常量 {Dimension} 不一致");
        return list.ToArray();
    }
}
