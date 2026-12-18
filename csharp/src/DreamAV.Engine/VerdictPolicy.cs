using DreamAV.Interface;

namespace DreamAV.Engine;

/// <summary>判定策略。与 Python 的 <c>decide()</c> 一致。</summary>
public static class VerdictPolicy
{
    public static Verdict Decide(double score, double maliciousThreshold, double suspiciousThreshold)
    {
        if (score >= maliciousThreshold) return Verdict.Malicious;
        if (score >= suspiciousThreshold) return Verdict.Suspicious;
        return Verdict.Clean;
    }
}
