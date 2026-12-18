using System.Collections.Frozen;

namespace DreamAV.Interface;

/// <summary>扫描与判定策略。由 Core 从 config.json 装配，Engine 只读不改。</summary>
public sealed class ScanOptions
{
    public double MaliciousThreshold { get; set; } = 0.85;
    public double SuspiciousThreshold { get; set; } = 0.55;

    public double TreeWeight { get; set; } = 0.6;
    public double CnnWeight { get; set; } = 0.4;
    public double TreeShortCircuit { get; set; } = 0.995;
    public double CnnShortCircuit { get; set; } = 0.995;
    public double DisagreementThreshold { get; set; } = 0.7;

    /// <summary>单个文件最多读取的字节数，防止超大文件撑爆内存。</summary>
    public int MaxFileBytes { get; set; } = 256 * 1024 * 1024;

    /// <summary>并发扫描线程数；0 表示自动。</summary>
    public int Workers { get; set; }

    public bool Recursive { get; set; } = true;

    /// <summary>超过该大小的文件直接跳过；null 表示不跳过。</summary>
    public long? SkipOverBytes { get; set; } = 512L * 1024 * 1024;

    public FrozenSet<string> Whitelist { get; set; } = FrozenSet<string>.Empty;
    public FrozenSet<string> Blacklist { get; set; } = FrozenSet<string>.Empty;

    public int EffectiveWorkers => Workers > 0 ? Workers : Math.Max(1, Environment.ProcessorCount / 2);
}
