using System.Reflection.PortableExecutable;

namespace DreamAV.Feature;

/// <summary>一个节区的原始信息。</summary>
public sealed record RawSection(
    string Name,
    byte[] NameBytes,
    int VirtualAddress,
    int VirtualSize,
    int RawSize,
    int PointerToRawData,
    uint Characteristics,
    double Entropy);

/// <summary>导入表的一项（一个 DLL 及其函数名）。</summary>
public sealed record ImportEntry(string Dll, IReadOnlyList<string> Functions, int OrdinalCount)
{
    public int FunctionCount => Functions.Count;

    /// <summary>与 Python 的 len(entry.imports) 等价：具名 + 按序号。</summary>
    public int TotalCount => Functions.Count + OrdinalCount;
}

/// <summary>导出表解析结果（语义与 Python 端 <c>parse_export_table</c> 完全一致）。</summary>
public sealed class ExportTable
{
    public int NumFunctions { get; set; }
    public int NumNames { get; set; }
    public List<string> Names { get; } = new();
    public int NoName { get; set; }
    public int Forwarders { get; set; }
    public List<int> Ordinals { get; } = new();
    public int DirectorySize { get; set; }
}

/// <summary>
/// PE 解析层：只做读取与规范化，不做任何判定。
///
/// 为什么导入表/导出表自己解析而不用 <see cref="PEReader"/> 的高级 API：
/// 高级 API 的语义（哪些条目算一个符号、转发怎么表示）是 .NET 的内部约定，
/// 而 Python 训练端用的是另一套。要让两端特征逐位一致，只能按 PE 规范自己解析，
/// 并把同一套规则分别写在两边。
/// </summary>
public sealed class PeImage
{
    public static readonly byte[][] PackerHints =
    {
        "upx"u8.ToArray(), "aspack"u8.ToArray(), "asprotect"u8.ToArray(), "themida"u8.ToArray(),
        "vmp"u8.ToArray(), "enigma"u8.ToArray(), "petite"u8.ToArray(), "mpress"u8.ToArray(),
        "fsg"u8.ToArray(), "lzma"u8.ToArray(), "nsp"u8.ToArray(), "pec"u8.ToArray(),
        "packed"u8.ToArray(), "armadillo"u8.ToArray(), "obsidium"u8.ToArray(),
        "pecompact"u8.ToArray(), "neolite"u8.ToArray(), "winlicense"u8.ToArray(), ".ndata"u8.ToArray(),
    };

    public byte[] Data { get; }
    public bool IsValid { get; private set; }
    public string? Error { get; private set; }

    public bool Is64 { get; private set; }
    public ushort Machine { get; private set; }
    public uint Characteristics { get; private set; }
    public uint TimeDateStamp { get; private set; }

    public int SizeOfCode { get; private set; }
    public int SizeOfInitializedData { get; private set; }
    public int SizeOfUninitializedData { get; private set; }
    public int AddressOfEntryPoint { get; private set; }
    public ulong ImageBase { get; private set; }
    public int SectionAlignment { get; private set; }
    public int FileAlignment { get; private set; }
    public int SizeOfImage { get; private set; }
    public int SizeOfHeaders { get; private set; }
    public uint CheckSum { get; private set; }
    public ushort Subsystem { get; private set; }
    public ushort DllCharacteristics { get; private set; }
    public ulong SizeOfStackReserve { get; private set; }
    public ulong SizeOfHeapReserve { get; private set; }
    public ushort MajorOperatingSystemVersion { get; private set; }
    public ushort MinorOperatingSystemVersion { get; private set; }
    public ushort MajorImageVersion { get; private set; }
    public ushort MinorImageVersion { get; private set; }
    public ushort MajorSubsystemVersion { get; private set; }
    public ushort MinorSubsystemVersion { get; private set; }
    public byte MajorLinkerVersion { get; private set; }
    public byte MinorLinkerVersion { get; private set; }
    public int NumberOfRvaAndSizes { get; private set; }

    public int ExportDirSize { get; private set; }
    public int ImportDirSize { get; private set; }
    public int ResourceDirSize { get; private set; }
    public int BaseRelocDirSize { get; private set; }
    public int DebugDirSize { get; private set; }
    public int TlsDirSize { get; private set; }
    public int SecurityDirSize { get; private set; }
    public int CorDirSize { get; private set; }

    public List<RawSection> Sections { get; } = new();
    public List<ImportEntry> Imports { get; } = new();
    public ExportTable Exports { get; } = new();
    public string PdbFileName { get; private set; } = string.Empty;
    public bool HasRichHeader { get; private set; }
    public bool ChecksumValid { get; private set; }

    public static bool LooksLikePe(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z') return false;
        var eLfanew = BitConverter.ToInt32(data.Slice(0x3C, 4));
        if (eLfanew < 0 || eLfanew + 4 > data.Length) return false;
        return data[eLfanew] == (byte)'P' && data[eLfanew + 1] == (byte)'E'
               && data[eLfanew + 2] == 0 && data[eLfanew + 3] == 0;
    }

    public PeImage(byte[] data)
    {
        Data = data;
        HasRichHeader = PeImage.IndexOf(data, "Rich"u8, 0, Math.Min(0x400, data.Length)) >= 0;
        if (!LooksLikePe(data))
        {
            Error = "not a PE";
            return;
        }

        try
        {
            using var reader = new PEReader(new MemoryStream(data, writable: false));
            var headers = reader.PEHeaders;
            var pe = headers.PEHeader;
            var coff = headers.CoffHeader;
            if (pe is null)
            {
                Error = "no optional header";
                return;
            }

            Is64 = pe.Magic == PEMagic.PE32Plus;
            Machine = (ushort)coff.Machine;
            Characteristics = (uint)coff.Characteristics;
            TimeDateStamp = (uint)coff.TimeDateStamp;

            SizeOfCode = pe.SizeOfCode;
            SizeOfInitializedData = pe.SizeOfInitializedData;
            SizeOfUninitializedData = pe.SizeOfUninitializedData;
            AddressOfEntryPoint = pe.AddressOfEntryPoint;
            ImageBase = pe.ImageBase;
            SectionAlignment = pe.SectionAlignment;
            FileAlignment = pe.FileAlignment;
            SizeOfImage = pe.SizeOfImage;
            SizeOfHeaders = pe.SizeOfHeaders;
            CheckSum = (uint)pe.CheckSum;
            Subsystem = (ushort)pe.Subsystem;
            DllCharacteristics = (ushort)pe.DllCharacteristics;
            SizeOfStackReserve = pe.SizeOfStackReserve;
            SizeOfHeapReserve = pe.SizeOfHeapReserve;
            MajorOperatingSystemVersion = pe.MajorOperatingSystemVersion;
            MinorOperatingSystemVersion = pe.MinorOperatingSystemVersion;
            MajorImageVersion = pe.MajorImageVersion;
            MinorImageVersion = pe.MinorImageVersion;
            MajorSubsystemVersion = pe.MajorSubsystemVersion;
            MinorSubsystemVersion = pe.MinorSubsystemVersion;
            MajorLinkerVersion = pe.MajorLinkerVersion;
            MinorLinkerVersion = pe.MinorLinkerVersion;
            NumberOfRvaAndSizes = pe.NumberOfRvaAndSizes;

            ExportDirSize = pe.ExportTableDirectory.Size;
            ImportDirSize = pe.ImportTableDirectory.Size;
            ResourceDirSize = pe.ResourceTableDirectory.Size;
            BaseRelocDirSize = pe.BaseRelocationTableDirectory.Size;
            DebugDirSize = pe.DebugTableDirectory.Size;
            TlsDirSize = pe.ThreadLocalStorageTableDirectory.Size;
            SecurityDirSize = pe.CertificateTableDirectory.Size;
            CorDirSize = pe.CorHeaderTableDirectory.Size;

            // 节表位于「PE 签名(4) + 文件头(20) + 可选头(SizeOfOptionalHeader)」之后，
            // 每项 40 字节，前 8 字节是名字。
            var sectionTableOffset = PeSignatureOffset + 24 + coff.SizeOfOptionalHeader;
            var sectionIndex = 0;
            foreach (var s in headers.SectionHeaders)
            {
                var nameBytes = TrimTrailingZeros(ReadSectionNameBytes(sectionTableOffset, sectionIndex));
                var raw = SliceRawData(s.PointerToRawData, s.SizeOfRawData);
                Sections.Add(new RawSection(
                    Latin1(nameBytes),
                    nameBytes,
                    s.VirtualAddress,
                    s.VirtualSize,
                    s.SizeOfRawData,
                    s.PointerToRawData,
                    (uint)s.SectionCharacteristics,
                    ByteMath.Entropy(raw)));
                sectionIndex++;
            }

            ParseImports();
            ParseExports();
            ParseDebug();
            ChecksumValid = ByteMath.PeChecksum(data) == CheckSum;
            IsValid = true;
        }
        catch (Exception ex)
        {
            Error = $"{ex.GetType().Name}: {ex.Message}";
        }
    }

    /// <summary>覆盖层起点（与 Python 端 <c>overlay_start</c> 一致）。</summary>
    public int? OverlayStart(int total)
    {
        var end = Math.Max(SizeOfHeaders, 0);
        foreach (var s in Sections)
        {
            var sectionEnd = s.PointerToRawData + s.RawSize;
            if (sectionEnd > end) end = sectionEnd;
        }
        return total > end && end > 0 ? end : null;
    }

    public ReadOnlySpan<byte> SliceRawData(int pointerToRawData, int size)
    {
        if (pointerToRawData < 0 || size <= 0 || pointerToRawData >= Data.Length) return ReadOnlySpan<byte>.Empty;
        var available = Math.Min(size, Data.Length - pointerToRawData);
        return Data.AsSpan(pointerToRawData, available);
    }

    // ---------------------------------------------------------------- RVA
    public int? RvaToOffset(int rva)
    {
        if (rva < 0) return null;
        foreach (var s in Sections)
        {
            var span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
            {
                var offset = s.PointerToRawData + (rva - s.VirtualAddress);
                return offset >= 0 && offset < Data.Length ? offset : null;
            }
        }
        return rva < SizeOfHeaders && rva < Data.Length ? rva : null;
    }

    private int U16(int offset) => offset >= 0 && offset + 2 <= Data.Length ? BitConverter.ToUInt16(Data, offset) : 0;
    private uint U32(int offset) => offset >= 0 && offset + 4 <= Data.Length ? BitConverter.ToUInt32(Data, offset) : 0u;

    /// <summary>PE 签名偏移（e_lfanew）。</summary>
    private int PeSignatureOffset => BitConverter.ToInt32(Data, 0x3C);

    private byte[] ReadSectionNameBytes(int sectionTableOffset, int index)
    {
        var offset = sectionTableOffset + index * 40;
        if (offset < 0 || offset + 8 > Data.Length) return Array.Empty<byte>();
        return Data.AsSpan(offset, 8).ToArray();
    }

    private string ReadCString(int? offset, int limit = 512)
    {
        if (offset is null) return string.Empty;
        var start = offset.Value;
        if (start < 0 || start >= Data.Length) return string.Empty;
        var end = start;
        var max = Math.Min(Data.Length, start + limit);
        while (end < max && Data[end] != 0) end++;
        return Latin1(Data.AsSpan(start, end - start));
    }

    private PEHeader? PEHeaderOf()
    {
        try
        {
            using var reader = new PEReader(new MemoryStream(Data, writable: false));
            return reader.PEHeaders.PEHeader;
        }
        catch
        {
            return null;
        }
    }

    // ---------------------------------------------------------------- 导入表
    private void ParseImports()
    {
        if (ImportDirSize == 0) return;
        var pe = PEHeaderOf();
        if (pe is null) return;
        var importRva = (int)pe.ImportTableDirectory.RelativeVirtualAddress;
        var offset = RvaToOffset(importRva);
        if (offset is null) return;

        var cursor = offset.Value;
        var thunkSize = Is64 ? 8 : 4;
        for (var descriptor = 0; descriptor < 4096; descriptor++)
        {
            if (cursor + 20 > Data.Length) break;
            var originalFirstThunk = U32(cursor);
            var nameRva = U32(cursor + 12);
            var firstThunk = U32(cursor + 16);
            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

            var dll = ReadCString(RvaToOffset((int)nameRva)).ToLowerInvariant();
            var functions = new List<string>();
            var ordinals = 0;
            var thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            var thunkOffset = RvaToOffset((int)thunkRva);
            if (thunkOffset is not null)
            {
                var t = thunkOffset.Value;
                for (var i = 0; i < 65536; i++)
                {
                    if (t + thunkSize > Data.Length) break;
                    if (Is64)
                    {
                        var value = BitConverter.ToUInt64(Data, t);
                        if (value == 0) break;
                        if ((value & 0x8000000000000000UL) != 0) ordinals++;
                        else
                        {
                            var nameOffset = RvaToOffset((int)(value & 0x7FFFFFFF));
                            if (nameOffset is not null) functions.Add(ReadCString(nameOffset.Value + 2));
                        }
                        t += 8;
                    }
                    else
                    {
                        var value = BitConverter.ToUInt32(Data, t);
                        if (value == 0) break;
                        if ((value & 0x80000000u) != 0) ordinals++;
                        else
                        {
                            var nameOffset = RvaToOffset((int)(value & 0x7FFFFFFF));
                            if (nameOffset is not null) functions.Add(ReadCString(nameOffset.Value + 2));
                        }
                        t += 4;
                    }
                }
            }
            if (!string.IsNullOrEmpty(dll)) Imports.Add(new ImportEntry(dll, functions, ordinals));
            cursor += 20;
        }
    }

    // ---------------------------------------------------------------- 导出表
    private void ParseExports()
    {
        var pe = PEHeaderOf();
        if (pe is null) return;
        var expRva = (int)pe.ExportTableDirectory.RelativeVirtualAddress;
        var expSize = pe.ExportTableDirectory.Size;
        Exports.DirectorySize = expSize;
        if (expRva == 0 || expSize == 0) return;

        var baseOffset = RvaToOffset(expRva);
        if (baseOffset is null || baseOffset.Value + 40 > Data.Length) return;
        var b = baseOffset.Value;

        var ordinalBase = U32(b + 16);
        var numFuncs = (int)Math.Min(U32(b + 20), 65535u);
        var numNames = (int)Math.Min(U32(b + 24), 65535u);
        var addrFuncs = U32(b + 28);
        var addrNames = U32(b + 32);
        var addrOrdinals = U32(b + 36);

        var funcsOff = RvaToOffset((int)addrFuncs);
        var namesOff = RvaToOffset((int)addrNames);
        var ordsOff = RvaToOffset((int)addrOrdinals);
        if (funcsOff is null) return;

        var nameByIndex = new Dictionary<int, string>();
        if (namesOff is not null && ordsOff is not null)
        {
            for (var i = 0; i < numNames; i++)
            {
                if (namesOff.Value + i * 4 + 4 > Data.Length || ordsOff.Value + i * 2 + 2 > Data.Length) break;
                var nameRva = U32(namesOff.Value + i * 4);
                var ordinalIndex = U16(ordsOff.Value + i * 2);
                nameByIndex[ordinalIndex] = ReadCString(RvaToOffset((int)nameRva));
            }
        }

        Exports.NumFunctions = numFuncs;
        Exports.NumNames = numNames;
        for (var i = 0; i < numFuncs; i++)
        {
            if (funcsOff.Value + i * 4 + 4 > Data.Length) break;
            var funcRva = U32(funcsOff.Value + i * 4);
            Exports.Ordinals.Add((int)(ordinalBase + (uint)i));
            if (nameByIndex.TryGetValue(i, out var name) && !string.IsNullOrEmpty(name)) Exports.Names.Add(name);
            else Exports.NoName++;
            if (funcRva != 0 && funcRva >= (uint)expRva && funcRva < (uint)(expRva + expSize)) Exports.Forwarders++;
        }
    }

    // ---------------------------------------------------------------- 调试目录
    private void ParseDebug()
    {
        var pe = PEHeaderOf();
        if (pe is null || DebugDirSize == 0) return;
        var dirOffset = RvaToOffset((int)pe.DebugTableDirectory.RelativeVirtualAddress);
        if (dirOffset is null) return;

        // IMAGE_DEBUG_DIRECTORY 每项 28 字节，取第一个带 PDB 路径的 CodeView 条目
        for (var i = 0; i < 16; i++)
        {
            var entry = dirOffset.Value + i * 28;
            if (entry + 28 > Data.Length) break;
            var type = U32(entry + 12);
            var sizeOfData = U32(entry + 16);
            var addressOfRawData = U32(entry + 20);
            var pointerToRawData = U32(entry + 24);
            if (type != 2 || sizeOfData == 0) continue;

            var off = pointerToRawData != 0
                ? (int)pointerToRawData
                : RvaToOffset((int)addressOfRawData) ?? -1;
            if (off < 0 || off + 4 > Data.Length) continue;

            // CodeView: "RSDS"(4) + GUID(16) + age(4) + 路径
            var name = ReadCString(off + 24, 260);
            if (!string.IsNullOrEmpty(name))
            {
                PdbFileName = name;
                return;
            }
        }
    }

    // ---------------------------------------------------------------- helpers
    internal static byte[] TrimTrailingZeros(byte[] input)
    {
        var end = input.Length;
        while (end > 0 && input[end - 1] == 0) end--;
        return end == input.Length ? input : input[..end];
    }

    internal static string Latin1(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty) return string.Empty;
        var chars = new char[bytes.Length];
        for (var i = 0; i < bytes.Length; i++) chars[i] = (char)bytes[i];
        return new string(chars);
    }

    internal static int IndexOf(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle, int start, int end)
    {
        if (needle.IsEmpty) return -1;
        var limit = Math.Min(end, haystack.Length) - needle.Length;
        for (var i = Math.Max(0, start); i <= limit; i++)
            if (haystack.Slice(i, needle.Length).SequenceEqual(needle))
                return i;
        return -1;
    }
}
