using System.Text.RegularExpressions;
using DreamAV.Interface;

namespace DreamAV.Feature;

/// <summary>
/// 1653 维 PE 静态特征提取器（C# 端）。
///
/// 必须与 Python <c>dreamav/features/pe_features.py</c> 逐维一致：训练用的是
/// Python 抽出来的向量，运行时若任何一维语义不同，模型会静默给出错误分数。
/// 因此两边的分组、顺序、算法细节（熵的量化方式、众数半字节、log1p 的应用
/// 时机、哈希桶算法）都严格对齐，并用 <c>tools/verify_parity.py</c> 交叉验证。
/// </summary>
public sealed class PeFeatureExtractor
{
    public const string FeatureSetName = "dreamav-pe-v4-sha256";

    private static readonly int[] SuspiciousIndex = BuildSuspiciousIndex();
    private static readonly byte[][] KeywordBytes = FeatureNames.Keywords
        .Select(k => Latin1LowerBytes(k))
        .ToArray();

    private static readonly Regex IpRegex = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);
    private static readonly Regex EmailRegex = new(@"[\w.+-]+@[\w-]+\.[\w.]+", RegexOptions.Compiled);

    private const int MaxStringSample = 4 << 20;   // 4 MB
    private const int MaxByteSample = 1 << 20;     // 1 MB
    private const int MaxStringsScanned = 20000;

    public int Dimension => FeatureNames.Dimension;

    public static IReadOnlyList<string> Names => FeatureNames.All;

    private static int[] BuildSuspiciousIndex()
    {
        var map = new int[65536];
        Array.Fill(map, -1);
        for (var i = 0; i < FeatureNames.SuspiciousApis.Length; i++)
            map[HashKey(FeatureNames.SuspiciousApis[i])] = i;
        return map;
    }

    /// <summary>把 API 名压成 16 位键，用于 O(1) 查表（只做索引，不参与特征值）。</summary>
    private static int HashKey(string text) => (int)((uint)StableHash.Of(text.ToLowerInvariant(), 65536));

    // ---------------------------------------------------------------- 主入口
    public FeatureVector Extract(byte[] data)
    {
        var values = new float[FeatureNames.Dimension];
        var factors = new Dictionary<string, object?>(StringComparer.Ordinal);
        var pos = 0;

        void Add(double v) => values[pos++] = (float)v;

        var total = data.Length;
        factors["file_size"] = total;
        var validPe = PeImage.LooksLikePe(data);
        factors["valid_pe"] = validPe;

        // ---------- general 前 4 项 ----------
        Add(ByteMath.Log1p(total));
        var fileEntropy = ByteMath.Entropy(data.AsSpan(0, Math.Min(MaxStringSample, total)));
        Add(fileEntropy);
        Add(ByteMath.Entropy(data.AsSpan(0, Math.Min(1024, total))));
        Add(ByteMath.Entropy(data.AsSpan(Math.Max(0, total - 1024))));
        factors["file_entropy"] = Math.Round(fileEntropy, 3);

        PeImage? pe = null;
        if (validPe)
        {
            pe = new PeImage(data);
            if (!pe.IsValid)
            {
                factors["error"] = pe.Error;
                pe = null;
            }
        }

        if (pe is null)
        {
            for (var i = 0; i < 12; i++) Add(0.0);              // general 余下 12 项
            FillHeader(factors, Add, zero: true);
            FillSectionsZero(Add);
            FillImportsZero(Add);
            FillExportsZero(Add);
        }
        else
        {
            FillPe(pe, data, total, factors, Add);
        }

        FillStrings(data, factors, Add);
        FillByteStats(data, Add);

        if (pos != FeatureNames.Dimension)
            throw new InvalidOperationException($"特征维度写入 {pos} 维，期望 {FeatureNames.Dimension} 维");

        return new FeatureVector
        {
            Values = values,
            Factors = factors,
            ValidPe = pe is not null,
            ParseError = factors.TryGetValue("error", out var err) ? err?.ToString() : null,
        };
    }

    // ---------------------------------------------------------------- PE 分支
    private void FillPe(PeImage pe, byte[] data, int total, Dictionary<string, object?> factors, Action<double> add)
    {
        var overlay = pe.OverlayStart(total);
        var overlaySize = overlay is null ? 0 : Math.Max(0, total - overlay.Value);

        add(pe.Sections.Count);
        add(ByteMath.SafeDiv(pe.SizeOfCode, total));
        add(ByteMath.SafeDiv(pe.SizeOfInitializedData, total));
        add(ByteMath.SafeDiv(pe.SizeOfUninitializedData, total));
        add(ByteMath.Log1p(overlaySize));
        add(overlay is null ? 0.0 : ByteMath.Entropy(data.AsSpan(overlay.Value)));
        add(overlaySize > 0 ? 1.0 : 0.0);
        add(ByteMath.SafeDiv(pe.SizeOfImage, total));
        add(ByteMath.SafeDiv(pe.SizeOfHeaders, total));
        add(pe.TimeDateStamp);
        add(pe.TimeDateStamp == 0 ? 1.0 : 0.0);
        add(pe.TimeDateStamp > 1893456000u ? 1.0 : 0.0);

        factors["num_sections"] = pe.Sections.Count;
        factors["has_overlay"] = overlaySize > 0;
        factors["overlay_size"] = overlaySize;
        factors["timestamp"] = pe.TimeDateStamp;

        FillHeader(factors, add, zero: false, pe);
        FillSections(pe, factors, add);
        FillImports(pe, factors, add);
        FillExports(pe, data, factors, add);
    }

    private static readonly string[] HeaderOrder =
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

    private static void FillHeader(Dictionary<string, object?> factors, Action<double> add, bool zero, PeImage? pe = null)
    {
        if (zero || pe is null)
        {
            for (var i = 0; i < HeaderOrder.Length - 1; i++) add(0.0);
            add(1.0); // parse_error
            return;
        }

        var fileAlignment = pe.FileAlignment;
        add(pe.Is64 ? 1.0 : 0.0);
        add(pe.Machine);
        add(ByteMath.PopCount(pe.Characteristics));
        add(pe.BaseRelocDirSize > 0 ? 1.0 : 0.0);
        add(pe.DebugDirSize > 0 ? 1.0 : 0.0);
        add(pe.TlsDirSize > 0 ? 1.0 : 0.0);
        add(pe.ResourceDirSize > 0 ? 1.0 : 0.0);
        add(pe.SecurityDirSize > 0 ? 1.0 : 0.0);
        add(ByteMath.Log1p(pe.SecurityDirSize));
        add(pe.Subsystem);
        add(ByteMath.PopCount(pe.DllCharacteristics));
        add(ByteMath.SafeDiv(pe.AddressOfEntryPoint, Math.Max(1, pe.SizeOfImage)));
        add(ByteMath.Log1p(pe.ImageBase));
        add(pe.SectionAlignment);
        add(fileAlignment);
        add(pe.MajorOperatingSystemVersion);
        add(pe.MinorOperatingSystemVersion);
        add(pe.MajorImageVersion);
        add(pe.MinorImageVersion);
        add(pe.MajorSubsystemVersion);
        add(pe.MinorSubsystemVersion);
        add(pe.MajorLinkerVersion);
        add(pe.MinorLinkerVersion);
        add(ByteMath.Log1p(pe.SizeOfStackReserve));
        add(ByteMath.Log1p(pe.SizeOfHeapReserve));
        add(pe.ChecksumValid ? 1.0 : 0.0);
        add(pe.HasRichHeader ? 1.0 : 0.0);
        add(string.IsNullOrEmpty(pe.PdbFileName) ? 0.0 : 1.0);
        add(pe.CorDirSize > 0 ? 1.0 : 0.0);
        add(pe.NumberOfRvaAndSizes);
        add(fileAlignment is 0x200 or 0x400 or 0x800 or 0x1000 ? 1.0 : 0.0);
        add(factors.ContainsKey("error") ? 1.0 : 0.0);

        factors["is_pe64"] = pe.Is64;
        factors["is_dotnet"] = pe.CorDirSize > 0;
        factors["is_signed"] = pe.SecurityDirSize > 0;
        factors["has_debug"] = pe.DebugDirSize > 0;
        factors["has_tls"] = pe.TlsDirSize > 0;
        factors["has_resource"] = pe.ResourceDirSize > 0;
        factors["rich_header"] = pe.HasRichHeader;
        factors["pdb_path"] = pe.PdbFileName;
        factors["checksum_valid"] = pe.ChecksumValid;
    }

    private const int SectionFeatCount = 14;

    private static void FillSectionsZero(Action<double> add)
    {
        for (var i = 0; i < FeatureNames.SectionsMax * SectionFeatCount; i++) add(0.0);
    }

    private static void FillSections(PeImage pe, Dictionary<string, object?> factors, Action<double> add)
    {
        var sectionInfos = new List<SectionInfo>();
        var highEntropy = new List<string>();

        for (var i = 0; i < FeatureNames.SectionsMax; i++)
        {
            if (i < pe.Sections.Count)
            {
                var s = pe.Sections[i];
                var chars = s.Characteristics;
                var virt = s.VirtualSize;
                var rawSize = s.RawSize;
                var lowerName = LowerAsciiBytes(s.NameBytes);

                add(1.0);
                add(StableHash.Of(Latin1(s.NameBytes).ToLowerInvariant(), 1 << 16) / 65535.0);
                add(ByteMath.Log1p(virt));
                add(ByteMath.Log1p(rawSize));
                add(ByteMath.SafeDiv(rawSize, Math.Max(1, virt)));
                add(s.Entropy);
                add(chars);
                add((chars & 0x40000000) != 0 ? 1.0 : 0.0);
                add((chars & 0x80000000) != 0 ? 1.0 : 0.0);
                add((chars & 0x20000000) != 0 ? 1.0 : 0.0);
                add((chars & 0x00000020) != 0 ? 1.0 : 0.0);
                add((chars & 0x00000040) != 0 ? 1.0 : 0.0);
                add(ByteMath.SafeDiv(Math.Max(0, virt - rawSize), Math.Max(1, virt)));
                var packer = PeImage.PackerHints.Any(h => Contains(lowerName, h)) ? 1.0 : 0.0;
                add(packer);

                var label = string.IsNullOrEmpty(s.Name) ? $"sec{i}" : s.Name;
                sectionInfos.Add(new SectionInfo
                {
                    Name = label,
                    Entropy = Math.Round(s.Entropy, 3),
                    RawSize = rawSize,
                    VirtualSize = virt,
                    Executable = (chars & 0x20000000) != 0,
                    Writable = (chars & 0x80000000) != 0,
                    PackerHint = packer > 0,
                });
                if (s.Entropy > 7.2 && rawSize > 512) highEntropy.Add(label);
            }
            else
            {
                for (var j = 0; j < SectionFeatCount; j++) add(0.0);
            }
        }

        factors["sections"] = sectionInfos;
        factors["high_entropy_sections"] = highEntropy;
        factors["section_entropy_max"] = sectionInfos.Count == 0 ? 0.0 : sectionInfos.Max(s => s.Entropy);
        factors["packer_hint_sections"] = sectionInfos.Where(s => s.PackerHint).Select(s => s.Name).ToList();
    }

    private static void FillImportsZero(Action<double> add)
    {
        for (var i = 0; i < FeatureNames.LibDim; i++) add(0.0);
        for (var i = 0; i < FeatureNames.FuncDim; i++) add(0.0);
        for (var i = 0; i < FeatureNames.ImportsAggDim; i++) add(0.0);
        for (var i = 0; i < FeatureNames.SuspiciousApiDim; i++) add(0.0);
    }

    private static void FillImports(PeImage pe, Dictionary<string, object?> factors, Action<double> add)
    {
        var libVec = new double[FeatureNames.LibDim];
        var funcVec = new double[FeatureNames.FuncDim];
        var dllNames = new List<string>();
        var hits = new SortedSet<string>(StringComparer.Ordinal);
        var perDll = new List<int>();
        var totalFuncs = 0;
        var ordinalImports = 0;

        foreach (var entry in pe.Imports)
        {
            if (!string.IsNullOrEmpty(entry.Dll))
            {
                dllNames.Add(entry.Dll);
                libVec[StableHash.Of(entry.Dll, FeatureNames.LibDim)] += 1.0;
            }
            perDll.Add(entry.TotalCount);
            totalFuncs += entry.TotalCount;
            ordinalImports += entry.OrdinalCount;
            foreach (var fn in entry.Functions)
            {
                if (string.IsNullOrEmpty(fn)) continue;
                var lower = fn.ToLowerInvariant();
                funcVec[StableHash.Of(lower, FeatureNames.FuncDim)] += 1.0;
                var key = HashKey(lower);
                var idx = SuspiciousIndex[key];
                if (idx >= 0 && string.Equals(FeatureNames.SuspiciousApis[idx], fn, StringComparison.OrdinalIgnoreCase))
                    hits.Add(FeatureNames.SuspiciousApis[idx]);
            }
        }

        if (totalFuncs > 0)
        {
            for (var i = 0; i < libVec.Length; i++) libVec[i] = Math.Log(1.0 + libVec[i]);
            for (var i = 0; i < funcVec.Length; i++) funcVec[i] = Math.Log(1.0 + funcVec[i]);
        }

        foreach (var v in libVec) add(v);
        foreach (var v in funcVec) add(v);

        var counts = perDll.Count > 0 ? perDll : new List<int> { 0 };
        add(ByteMath.Log1p(dllNames.Count));
        add(ByteMath.Log1p(totalFuncs));
        add(counts.Max());
        add(counts.Average());
        add(counts.Min());
        add(ByteMath.Log1p(ordinalImports));
        add(dllNames.Count);

        var dllSet = new HashSet<string>(dllNames, StringComparer.Ordinal);
        foreach (var dll in new[]
                 {
                     "kernel32.dll", "ntdll.dll", "advapi32.dll", "wininet.dll", "ws2_32.dll",
                     "crypt32.dll", "user32.dll", "shell32.dll", "urlmon.dll", "ole32.dll",
                     "psapi.dll", "dbghelp.dll", "winhttp.dll",
                 })
            add(dllSet.Contains(dll) ? 1.0 : 0.0);

        for (var i = 0; i < FeatureNames.SuspiciousApiDim; i++)
            add(hits.Contains(FeatureNames.SuspiciousApis[i]) ? 1.0 : 0.0);

        factors["num_dlls"] = dllNames.Count;
        factors["num_imports"] = totalFuncs;
        factors["suspicious_apis"] = hits.ToList();
        factors["ordinal_imports"] = ordinalImports;
        factors["dll_names"] = dllNames.Take(40).ToList();
        if (dllNames.Count == 0 && totalFuncs == 0) factors["no_imports"] = true;
    }

    private static void FillExportsZero(Action<double> add)
    {
        for (var i = 0; i < FeatureNames.ExportsDim; i++) add(0.0);
    }

    private static void FillExports(PeImage pe, byte[] data, Dictionary<string, object?> factors, Action<double> add)
    {
        var exports = pe.Exports;
        var names = exports.Names;
        var nameEntropy = 0.0;
        if (names.Count > 0)
        {
            var joined = new byte[names.Sum(n => n.Length)];
            var offset = 0;
            foreach (var n in names)
            {
                foreach (var ch in n) joined[offset++] = (byte)ch; // latin-1
            }
            nameEntropy = ByteMath.Entropy(joined);
        }

        var lengths = names.Count > 0 ? names.Select(n => n.Length).ToList() : new List<int> { 0 };
        var span = exports.Ordinals.Count > 0 ? exports.Ordinals.Max() - exports.Ordinals.Min() : 0;

        add(exports.NumFunctions > 0 ? 1.0 : 0.0);
        add(ByteMath.Log1p(exports.NumFunctions));
        add(ByteMath.Log1p(names.Count));
        add(ByteMath.Log1p(exports.NoName));
        add(nameEntropy);
        add(ByteMath.Log1p(exports.Forwarders));
        add((pe.Characteristics & 0x2000) != 0 ? 1.0 : 0.0);
        add(lengths.Max());
        add(lengths.Average());
        add(ByteMath.SafeDiv(exports.NoName, Math.Max(1, exports.NumFunctions)));
        add(exports.DirectorySize > 0 ? 1.0 : 0.0);
        add(ByteMath.Log1p(exports.NumFunctions));
        add(ByteMath.Log1p(exports.Ordinals.Distinct().Count()));
        add(ByteMath.Log1p(span));
        add(ByteMath.Log1p(exports.DirectorySize));
        add(names.Count > 20 && nameEntropy > 4.6 ? 1.0 : 0.0);

        factors["num_exports"] = exports.NumFunctions;
        factors["export_names"] = names.Take(20).ToList();
    }

    // ---------------------------------------------------------------- 字符串
    private static void FillStrings(byte[] data, Dictionary<string, object?> factors, Action<double> add)
    {
        var sample = data.AsSpan(0, Math.Min(MaxStringSample, data.Length));
        var (asciiCount, wideCount, meanLen, maxLen, asciiStrings) = ScanStrings(sample);
        var kb = Math.Max(1.0, sample.Length / 1024.0);

        add(ByteMath.Log1p(asciiCount));
        add(ByteMath.Log1p(wideCount));
        add(meanLen);
        add(maxLen);
        add((asciiCount + wideCount) / kb);

        var urls = 0;
        var ips = 0;
        var emails = 0;
        var regs = 0;
        var hasCurrentVersion = Contains(sample, "CurrentVersion"u8);

        // 注意：统计 URL/IP/邮箱时只扫描 ASCII 字符串。Python 端用的是
        // extract_ascii_strings 的结果，广字符（UTF-16）串不算——否则 UTF-16
        // 里的 "http://" 会被重复计入，造成双端不一致。
        var scanned = 0;
        foreach (var s in asciiStrings)
        {
            if (scanned++ >= MaxStringsScanned) break;
            if (s.StartsWith("http://", StringComparison.Ordinal)
                || s.StartsWith("https://", StringComparison.Ordinal)
                || s.StartsWith("ftp://", StringComparison.Ordinal)) urls++;
            if (IpRegex.IsMatch(s)) ips++;
            if (EmailRegex.IsMatch(s)) emails++;
            if (hasCurrentVersion && s.Contains("CurrentVersion", StringComparison.Ordinal)) regs++;
        }

        add(ByteMath.Log1p(urls));
        add(ByteMath.Log1p(ips));
        add(ByteMath.Log1p(emails));
        add(ByteMath.Log1p(regs));

        // 关键词：在「全部小写化后的样本」里做子串查找，与 Python 的
        // sample.lower() + kw.lower().encode() 一致
        var lowered = new byte[sample.Length];
        for (var i = 0; i < sample.Length; i++)
        {
            var b = sample[i];
            lowered[i] = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
        }
        var keywordHits = new List<string>();
        for (var i = 0; i < KeywordBytes.Length; i++)
        {
            var found = Contains(lowered, KeywordBytes[i]);
            add(found ? 1.0 : 0.0);
            if (found) keywordHits.Add(FeatureNames.Keywords[i]);
        }

        factors["num_strings"] = asciiCount + wideCount;
        factors["urls"] = urls;
        factors["keywords"] = keywordHits;
    }

    private static (int asciiCount, int wideCount, double meanLen, double maxLen, List<string> asciiStrings) ScanStrings(ReadOnlySpan<byte> data)
    {
        var asciiCount = 0;
        var wideCount = 0;
        long totalLen = 0;
        var maxLen = 0;
        var asciiStrings = new List<string>();

        // ASCII：连续可打印字符，长度 >= 4（等价于正则 [\x20-\x7e]{4,}）
        var i = 0;
        while (i < data.Length)
        {
            if (!IsPrintable(data[i])) { i++; continue; }
            var start = i;
            while (i < data.Length && IsPrintable(data[i])) i++;
            var len = i - start;
            if (len >= 4)
            {
                asciiCount++;
                totalLen += len;
                if (len > maxLen) maxLen = len;
                if (asciiStrings.Count < MaxStringsScanned)
                    asciiStrings.Add(PeImage.Latin1(data.Slice(start, len)));
            }
        }

        // UTF-16LE：可打印字符 + 0x00，字符数 >= 4（等价于 (?:[\x20-\x7e]\x00){4,}）
        i = 0;
        while (i + 1 < data.Length)
        {
            if (!IsPrintable(data[i]) || data[i + 1] != 0) { i++; continue; }
            var chars = 0;
            while (i + 1 < data.Length && IsPrintable(data[i]) && data[i + 1] == 0)
            {
                chars++;
                i += 2;
            }
            if (chars >= 4)
            {
                wideCount++;
                totalLen += chars;
                if (chars > maxLen) maxLen = chars;
            }
        }

        var count = asciiCount + wideCount;
        var meanLen = count == 0 ? 0.0 : (double)totalLen / count;
        return (asciiCount, wideCount, meanLen, maxLen, asciiStrings);
    }

    // ---------------------------------------------------------------- 字节统计
    private static void FillByteStats(byte[] data, Action<double> add)
    {
        var sample = data.AsSpan(0, Math.Min(MaxByteSample, data.Length));
        Span<float> hist = stackalloc float[FeatureNames.ByteHistDim];
        Span<float> grid = stackalloc float[FeatureNames.ByteEntDim];
        ByteMath.ByteHistogram(sample, hist);
        ByteMath.ByteEntropyGrid(sample, grid);
        foreach (var v in hist) add(v);
        foreach (var v in grid) add(v);
    }

    // ---------------------------------------------------------------- helpers
    private static bool IsPrintable(byte b) => b >= 0x20 && b <= 0x7e;

    private static bool Contains(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        if (needle.IsEmpty) return true;
        if (haystack.Length < needle.Length) return false;
        return haystack.IndexOf(needle) >= 0;
    }

    private static string Latin1(ReadOnlySpan<byte> bytes) => PeImage.Latin1(bytes);

    private static byte[] LowerAsciiBytes(ReadOnlySpan<byte> bytes)
    {
        var result = new byte[bytes.Length];
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            result[i] = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
        }
        return result;
    }

    private static byte[] Latin1LowerBytes(string text)
    {
        var result = new byte[text.Length];
        for (var i = 0; i < text.Length; i++)
        {
            var c = char.ToLowerInvariant(text[i]);
            result[i] = c <= 0xFF ? (byte)c : (byte)'?';
        }
        return result;
    }
}
