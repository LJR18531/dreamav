using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DreamAV.Interface;

namespace DreamAV.Engine;

public sealed class QuarantineEntry
{
    public required string Sha256 { get; init; }
    public required string OriginalPath { get; init; }
    public long Size { get; init; }
    public string Verdict { get; init; } = "malicious";
    public double Score { get; init; }
    public string[] Reasons { get; init; } = Array.Empty<string>();
    public string QuarantinedAt { get; init; } = string.Empty;
    public string Nonce { get; init; } = string.Empty;
}

/// <summary>
/// 隔离元数据的 JSON 序列化上下文（源生成）。
///
/// NativeAOT 下反射式 JsonSerializer 不可用，必须用源生成，否则导出层会在
/// 运行时抛 NotSupportedException。
/// </summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, WriteIndented = true)]
[JsonSerializable(typeof(QuarantineEntry))]
internal partial class QuarantineJsonContext : JsonSerializerContext
{
}

/// <summary>
/// 隔离区。
///
/// 诚实说明：这里用的是**混淆存储**（XOR 流 + 改扩展名），目的是防止误双击执行、
/// 防止本机安全软件在语料目录上乱跳，**不是密码学意义上的加密**。
/// 需要真正保密的场景请自行接 AES。
///
/// 存储格式与 Python 版完全一致（同样的密钥流算法与 JSON 字段），因此两端的
/// 隔离区可以互相还原。
/// </summary>
public sealed class Quarantine
{
    private static readonly byte[] Key = Encoding.ASCII.GetBytes("DreamAV-quarantine");

    public string Root { get; }

    public Quarantine(string root)
    {
        Root = root;
        Directory.CreateDirectory(root);
    }

    private string BlobPath(string sha) => Path.Combine(Root, sha + ".quar");
    private string MetaPath(string sha) => Path.Combine(Root, sha + ".json");

    public bool Contains(string sha) => File.Exists(BlobPath(sha)) && File.Exists(MetaPath(sha));

    public QuarantineEntry Add(string sourcePath, string sha, string verdict, double score, IReadOnlyList<string> reasons)
    {
        var data = File.ReadAllBytes(sourcePath);
        var nonce = RandomNumberGenerator.GetBytes(16);
        var entry = new QuarantineEntry
        {
            Sha256 = sha,
            OriginalPath = Path.GetFullPath(sourcePath),
            Size = data.Length,
            Verdict = verdict,
            Score = score,
            Reasons = reasons.ToArray(),
            QuarantinedAt = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss"),
            Nonce = Convert.ToHexString(nonce).ToLowerInvariant(),
        };

        File.WriteAllBytes(BlobPath(sha), Xor(data, nonce));
        File.WriteAllText(MetaPath(sha), JsonSerializer.Serialize(entry, QuarantineJsonContext.Default.QuarantineEntry));
        return entry;
    }

    public byte[] ReadBytes(string sha)
    {
        var meta = ReadMeta(sha);
        return Xor(File.ReadAllBytes(BlobPath(sha)), Convert.FromHexString(meta.Nonce));
    }

    public string Restore(string sha, string? target)
    {
        var meta = ReadMeta(sha);
        var data = Xor(File.ReadAllBytes(BlobPath(sha)), Convert.FromHexString(meta.Nonce));
        var destination = target ?? meta.OriginalPath;
        var dir = Path.GetDirectoryName(destination);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllBytes(destination, data);
        return destination;
    }

    public bool Remove(string sha)
    {
        var removed = false;
        foreach (var path in new[] { BlobPath(sha), MetaPath(sha) })
        {
            try
            {
                if (File.Exists(path)) { File.Delete(path); removed = true; }
            }
            catch (IOException) { /* 文件被占用时忽略 */ }
        }
        return removed;
    }

    public IReadOnlyList<QuarantineEntry> List()
    {
        var entries = new List<QuarantineEntry>();
        foreach (var meta in Directory.EnumerateFiles(Root, "*.json"))
        {
            try
            {
                var entry = JsonSerializer.Deserialize(File.ReadAllText(meta), QuarantineJsonContext.Default.QuarantineEntry);
                if (entry is not null) entries.Add(entry);
            }
            catch (JsonException) { }
        }
        return entries;
    }

    public long TotalSize() => Directory.EnumerateFiles(Root, "*.quar").Sum(f => new FileInfo(f).Length);

    private QuarantineEntry ReadMeta(string sha) =>
        JsonSerializer.Deserialize(File.ReadAllText(MetaPath(sha)), QuarantineJsonContext.Default.QuarantineEntry)
        ?? throw new InvalidDataException($"隔离元数据损坏: {sha}");

    /// <summary>与 Python 版相同的 SHA256 计数器模式密钥流。</summary>
    private static byte[] Keystream(byte[] nonce, int length)
    {
        var output = new byte[length];
        var written = 0;
        ulong counter = 0;
        var buffer = new byte[32];
        while (written < length)
        {
            using var sha = SHA256.Create();
            sha.TransformBlock(Key, 0, Key.Length, null, 0);
            sha.TransformBlock(nonce, 0, nonce.Length, null, 0);
            var counterBytes = BitConverter.GetBytes(counter); // 小端
            sha.TransformFinalBlock(counterBytes, 0, counterBytes.Length);
            buffer = sha.Hash ?? buffer;
            var take = Math.Min(32, length - written);
            Buffer.BlockCopy(buffer, 0, output, written, take);
            written += take;
            counter++;
        }
        return output;
    }

    private static byte[] Xor(byte[] data, byte[] nonce)
    {
        var stream = Keystream(nonce, data.Length);
        var result = new byte[data.Length];
        for (var i = 0; i < data.Length; i++) result[i] = (byte)(data[i] ^ stream[i]);
        return result;
    }
}
