using System.Numerics;

namespace DreamAV.Feature;

/// <summary>字节级数学工具：香农熵、字节直方图、字节-熵二维图、PE 校验和。</summary>
public static class ByteMath
{
    /// <summary>香农熵（0-8 bit/byte）。空数据返回 0。</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0.0;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (var b in data) counts[b]++;

        double total = data.Length;
        double entropy = 0.0;
        for (var i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            var p = counts[i] / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    /// <summary>字节值直方图（归一化，维度 256）。</summary>
    public static void ByteHistogram(ReadOnlySpan<byte> data, Span<float> output)
    {
        output.Clear();
        if (data.Length == 0) return;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (var b in data) counts[b]++;
        var inv = 1.0 / data.Length;
        for (var i = 0; i < 256; i++) output[i] = (float)(counts[i] * inv);
    }

    /// <summary>
    /// 16x16「字节-熵」二维直方图。
    ///
    /// 与 Python 端完全一致的算法：按 2048 字节窗口切分，逐窗口计算熵并量化到
    /// 16 档作为列；行取窗口内出现最多的字节高 4 位（众数半字节）。最后按
    /// 窗口数归一化。这套图对加壳/压缩样本非常敏感。
    /// </summary>
    public static void ByteEntropyGrid(ReadOnlySpan<byte> data, Span<float> output)
    {
        output.Clear();
        const int window = 2048;
        var nWin = data.Length / window;
        if (nWin <= 0) return;

        var grid = new double[16, 16];
        Span<int> nibbleCounts = stackalloc int[16];
        Span<int> byteCounts = stackalloc int[256];

        for (var w = 0; w < nWin; w++)
        {
            var slice = data.Slice(w * window, window);
            byteCounts.Clear();
            nibbleCounts.Clear();
            foreach (var b in slice)
            {
                byteCounts[b]++;
                nibbleCounts[b >> 4]++;
            }

            // 窗口熵
            double entropy = 0.0;
            const double inv = 1.0 / window;
            for (var i = 0; i < 256; i++)
            {
                if (byteCounts[i] == 0) continue;
                var p = byteCounts[i] * inv;
                entropy -= p * Math.Log2(p);
            }

            // 熵量化到 16 档（截断，与 numpy astype(int64) 一致）
            var entropyBin = (int)(entropy / 8.0 * 16.0);
            if (entropyBin < 0) entropyBin = 0;
            if (entropyBin > 15) entropyBin = 15;

            // 众数半字节决定行（取第一个最大值，与 np.bincount().argmax() 一致）
            var row = 0;
            var best = nibbleCounts[0];
            for (var i = 1; i < 16; i++)
            {
                if (nibbleCounts[i] > best)
                {
                    best = nibbleCounts[i];
                    row = i;
                }
            }
            grid[row, entropyBin] += 1.0;
        }

        var scale = 1.0 / nWin;
        for (var r = 0; r < 16; r++)
            for (var c = 0; c < 16; c++)
                output[r * 16 + c] = (float)(grid[r, c] * scale);
    }

    public static int PopCount(uint value) => BitOperations.PopCount(value);

    public static double SafeDiv(double numerator, double denominator)
    {
        if (denominator == 0.0 || double.IsNaN(denominator) || double.IsInfinity(denominator)) return 0.0;
        var value = numerator / denominator;
        return double.IsNaN(value) || double.IsInfinity(value) ? 0.0 : value;
    }

    public static double Log1p(double value) => Math.Log(1.0 + Math.Max(0.0, value));

    /// <summary>
    /// 标准 Windows IMAGE_CHECKSUM 算法（与 Python 端 <c>pe_checksum</c> 完全一致）。
    /// 关键点：校验和字段本身要先清零，奇数长度补一个 0 字节，最后加上文件长度。
    /// </summary>
    public static uint PeChecksum(ReadOnlySpan<byte> data)
    {
        var size = data.Length;
        if (size < 0x40) return 0;

        var eLfanew = BitConverter.ToInt32(data.Slice(0x3C, 4));
        var checksumOffset = eLfanew + 24 + 64;
        var padded = size % 2 != 0 ? size + 1 : size;

        byte[]? rented = null;
        Span<byte> buffer = padded <= 4096 ? stackalloc byte[padded] : (rented = new byte[padded]);
        if (rented is not null) buffer.Clear();

        // 复制数据（长度可能比源短 1 字节，尾部保持 0）
        data[..Math.Min(size, buffer.Length)].CopyTo(buffer);
        if (checksumOffset > 0 && checksumOffset + 4 <= buffer.Length)
            buffer.Slice(checksumOffset, 4).Clear();

        ulong sum = 0;
        for (var i = 0; i + 1 < buffer.Length; i += 2)
            sum += (ulong)(buffer[i] | (buffer[i + 1] << 8));

        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        return (uint)((sum & 0xFFFF) + (uint)size);
    }
}
