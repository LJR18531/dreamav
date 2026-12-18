using System.Security.Cryptography;
using System.Text;

namespace DreamAV.Feature;

/// <summary>
/// 稳定哈希：把字符串映射到固定维度桶。
///
/// 必须与 Python 训练端完全一致（SHA256 前 8 字节按小端解释再取模），
/// 否则导入表特征会落到不同桶里，模型给出完全错误的分数。
/// </summary>
public static class StableHash
{
    public static int Of(string text, int mod)
    {
        Span<byte> digest = stackalloc byte[32];
        var byteCount = Encoding.UTF8.GetByteCount(text);
        byte[]? rented = null;
        Span<byte> source = byteCount <= 256
            ? stackalloc byte[256]
            : (rented = new byte[byteCount]);

        Encoding.UTF8.GetBytes(text, source);
        SHA256.HashData(source[..byteCount], digest);

        ulong value = BitConverter.ToUInt64(digest[..8]); // 小端
        if (rented is not null) return (int)(value % (ulong)mod);
        return (int)(value % (ulong)mod);
    }
}
