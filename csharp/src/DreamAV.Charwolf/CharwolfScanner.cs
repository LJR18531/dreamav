using System.Text;

namespace DreamAV.Charwolf;

/// <summary>可疑字符类别。</summary>
public enum CharwolfCategory
{
    ZeroWidth,        // 零宽字符：肉眼不可见，用于隐藏内容
    Bidirectional,    // 双向控制字符：可让文件名/代码显示顺序与真实顺序相反
    Control,          // 控制字符
    PrivateUse,       // Unicode 私用区：常见于自定义混淆映射
    Homoglyph,        // 同形异义字：西里尔/希腊字母冒充拉丁字母
    Combining,        // 组合附加符：单个字符叠加大量变音符号
    InvisibleFormat,  // 其它不可见格式字符
}

public sealed record CharwolfFinding(
    int CodePoint,
    char Display,
    CharwolfCategory Category,
    int Count,
    int Severity,
    string Description);

public sealed record CharwolfReport(
    int TotalSuspicious,
    double RiskScore,
    IReadOnlyList<CharwolfFinding> Findings,
    bool IsBinary = false)
{
    public bool IsSuspicious => !IsBinary && RiskScore >= 0.5;
}

/// <summary>
/// 字符狼：找出文本里「看起来正常、实际藏着东西」的字符。
///
/// 这类检测对以下场景有效：
/// - 伪装文件名（"invoice‮gpj.exe" 反转显示成 "invoice.exe"）
/// - 钓鱼文本里的同形异义字（"аpple.com" 用西里尔 а）
/// - 混淆脚本里的零宽字符拼接
///
/// 设计原则：**只看字符类别，不做语义判断**。它给出的是「这里不对劲」的信号，
/// 由引擎决定权重。
/// </summary>
public static class CharwolfScanner
{
    /// <summary>西里尔/希腊字母里最常被用来冒充拉丁字母的码点。</summary>
    private static readonly HashSet<int> HomoglyphCodePoints = new()
    {
        // 西里尔小写 а е о р с у х і ѕ ј һ
        0x0430, 0x0435, 0x043E, 0x0440, 0x0441, 0x0443, 0x0445, 0x0456, 0x0455, 0x0458, 0x04BB,
        // 西里尔大写 А В Е К М Н О Р С Т Х І Ј Ѕ
        0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422, 0x0425, 0x0406, 0x0408, 0x0405,
        // 希腊小写 ο α ν υ ρ
        0x03BF, 0x03B1, 0x03BD, 0x03C5, 0x03C1,
        // 希腊大写 Ο Α Β Ε Ζ Η Ι Κ Μ Ν Ρ Τ Υ Χ
        0x039F, 0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D, 0x03A1, 0x03A4, 0x03A5, 0x03A7,
    };

    public static CharwolfReport ScanText(string text)
    {
        if (string.IsNullOrEmpty(text)) return new CharwolfReport(0, 0.0, Array.Empty<CharwolfFinding>());

        var counts = new Dictionary<int, int>();
        var categories = new Dictionary<int, CharwolfCategory>();
        var total = 0;
        var combiningRun = 0;
        var maxCombiningRun = 0;

        for (var i = 0; i < text.Length; i++)
        {
            int cp;
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                cp = char.ConvertToUtf32(c, text[i + 1]);
                i++;
            }
            else
            {
                cp = c;
            }

            var category = Classify(cp);
            if (category is null)
            {
                // 统计连续组合附加符的长度（经典的 "Zalgo" 式混淆）
                combiningRun = IsCombiningMark(cp) ? combiningRun + 1 : 0;
                if (combiningRun > maxCombiningRun) maxCombiningRun = combiningRun;
                continue;
            }

            counts[cp] = counts.GetValueOrDefault(cp) + 1;
            categories[cp] = category.Value;
            total++;
        }

        var findings = counts
            .Select(kv =>
            {
                var category = categories[kv.Key];
                var severity = SeverityOf(category);
                return new CharwolfFinding(
                    kv.Key,
                    Describe(kv.Key),
                    category,
                    kv.Value,
                    severity,
                    DescriptionOf(category));
            })
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Count)
            .ToList();

        if (maxCombiningRun >= 8)
        {
            findings.Insert(0, new CharwolfFinding(0x0300, '̃', CharwolfCategory.Combining,
                maxCombiningRun, 2, "连续组合附加符异常（疑似 Zalgo 混淆）"));
            total += maxCombiningRun;
        }

        return new CharwolfReport(total, RiskScore(findings, text.Length, total), findings);
    }

    /// <summary>按 UTF-8 解码（失败则回退到 Latin-1），再扫描。</summary>
    public static CharwolfReport ScanBytes(ReadOnlySpan<byte> data, int maxBytes = 1 << 20)
    {
        var length = Math.Min(data.Length, maxBytes);
        var slice = data[..length];
        try
        {
            var text = new UTF8Encoding(false, true).GetString(slice);
            return ScanText(text);
        }
        catch (DecoderFallbackException)
        {
            var chars = new char[slice.Length];
            for (var i = 0; i < slice.Length; i++) chars[i] = (char)slice[i];
            return ScanText(new string(chars));
        }
    }

    public static CharwolfReport ScanFile(string path, int maxBytes = 1 << 20)
    {
        using var stream = File.OpenRead(path);
        var buffer = new byte[Math.Min(maxBytes, (int)Math.Min(stream.Length, maxBytes))];
        var read = stream.Read(buffer, 0, buffer.Length);
        var slice = buffer.AsSpan(0, read);

        // 二进制文件不是「可疑字符」的目标场景：PE/压缩包里到处都是控制字节，
        // 直接扫会稳定给出满风险分，等于噪声。检测到二进制就直接跳过。
        if (LooksBinary(slice))
            return new CharwolfReport(0, 0.0, Array.Empty<CharwolfFinding>(), IsBinary: true);

        return ScanBytes(slice);
    }

    /// <summary>粗略的二进制判定：不可打印控制字节占比超过 5%。</summary>
    private static bool LooksBinary(ReadOnlySpan<byte> data)
    {
        if (data.Length < 32) return false;
        var sample = data[..Math.Min(data.Length, 65536)];
        var control = 0;
        foreach (var b in sample)
        {
            // 允许 \t \n \r \f，其余控制字节计入
            if (b < 0x20 && b is not (0x09 or 0x0A or 0x0D or 0x0C)) control++;
        }
        return control > sample.Length * 0.05;
    }

    // ---------------------------------------------------------------- 分类
    private static CharwolfCategory? Classify(int cp) => cp switch
    {
        >= 0x200B and <= 0x200F => CharwolfCategory.ZeroWidth,  // ZWSP/ZWNJ/ZWJ/LRM/RLM
        0x2060 or 0xFEFF => CharwolfCategory.ZeroWidth,          // word joiner / BOM
        0x180E => CharwolfCategory.ZeroWidth,
        >= 0x202A and <= 0x202E => CharwolfCategory.Bidirectional,
        >= 0x2066 and <= 0x2069 => CharwolfCategory.Bidirectional,
        0x061C => CharwolfCategory.Bidirectional,
        >= 0x0000 and <= 0x001F when cp is not 0x09 and not 0x0A and not 0x0D => CharwolfCategory.Control,
        0x007F => CharwolfCategory.Control,
        >= 0xE000 and <= 0xF8FF => CharwolfCategory.PrivateUse,
        >= 0x00AD and <= 0x00AD => CharwolfCategory.InvisibleFormat, // 软连字符
        >= 0x2061 and <= 0x2064 => CharwolfCategory.InvisibleFormat,
        _ => HomoglyphCodePoints.Contains(cp) ? CharwolfCategory.Homoglyph : null,
    };

    private static bool IsCombiningMark(int cp) => cp is >= 0x0300 and <= 0x036F or >= 0x1AB0 and <= 0x1AFF;

    private static int SeverityOf(CharwolfCategory category) => category switch
    {
        CharwolfCategory.Bidirectional => 3,
        CharwolfCategory.ZeroWidth => 2,
        CharwolfCategory.PrivateUse => 2,
        CharwolfCategory.Control => 2,
        CharwolfCategory.Combining => 2,
        CharwolfCategory.Homoglyph => 1,
        _ => 1,
    };

    private static string DescriptionOf(CharwolfCategory category) => category switch
    {
        CharwolfCategory.ZeroWidth => "零宽字符（不可见，常用于隐藏内容）",
        CharwolfCategory.Bidirectional => "双向控制字符（可伪造显示顺序）",
        CharwolfCategory.Control => "控制字符",
        CharwolfCategory.PrivateUse => "Unicode 私用区字符（常见于自定义混淆）",
        CharwolfCategory.Homoglyph => "同形异义字（冒充拉丁字母）",
        CharwolfCategory.Combining => "组合附加符",
        _ => "不可见格式字符",
    };

    private static char Describe(int cp) => cp is >= 0x20 and <= 0x7E ? (char)cp : (char)('·');

    /// <summary>
    /// 风险分（0-1）。加权后按字符总数做饱和，避免长文本被稀释或放大：
    /// 同形字权重低（正常多语言文本也会出现），双向控制权重最高。
    /// </summary>
    private static double RiskScore(IReadOnlyList<CharwolfFinding> findings, int textLength, int totalSuspicious)
    {
        if (findings.Count == 0) return 0.0;

        var weighted = 0.0;
        foreach (var f in findings)
        {
            var weight = f.Category switch
            {
                CharwolfCategory.Bidirectional => 1.0,
                CharwolfCategory.ZeroWidth => 0.8,
                CharwolfCategory.PrivateUse => 0.6,
                CharwolfCategory.Control => 0.5,
                CharwolfCategory.Combining => 0.6,
                CharwolfCategory.Homoglyph => 0.15,
                _ => 0.2,
            };
            weighted += weight * Math.Log(1 + f.Count);
        }

        var density = textLength <= 0 ? 0.0 : Math.Min(1.0, totalSuspicious / Math.Max(1.0, textLength * 0.01));
        var raw = weighted * (0.5 + 0.5 * density);
        // 除以 3 而不是更大的数：单个 U+202E（RTL 覆盖）在文件名里就足以构成
        // 伪装信号，不应该被「字符少」稀释掉。
        return Math.Clamp(raw / 3.0, 0.0, 1.0);
    }
}
