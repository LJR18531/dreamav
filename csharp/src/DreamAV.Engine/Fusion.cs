namespace DreamAV.Engine;

/// <summary>融合结果。</summary>
public sealed record FusionOutcome(
    double Score,
    IReadOnlyDictionary<string, double> Weights,
    string? ShortCircuit,
    double Disagreement,
    string Note);

/// <summary>
/// 双引擎融合（与 Python <c>dreamav/models/fusion.py</c> 同一套逻辑）。
///
/// 融合不是简单平均，要处理三种现实情况：
/// 1. 某个引擎未加载 → 权重重新归一化，不能当成 0 分；
/// 2. 某个引擎极端确信 → 短路，省掉另一个引擎的算力；
/// 3. 两个引擎严重分歧 → 取较高分并记录「引擎分歧」，交人工复核，
///    而不是静默取平均把强信号稀释掉。
/// </summary>
public static class Fusion
{
    public static FusionOutcome Fuse(
        double? tree,
        double? cnn,
        double treeWeight = 0.6,
        double cnnWeight = 0.4,
        double treeShortCircuit = 0.995,
        double cnnShortCircuit = 0.995,
        double disagreementThreshold = 0.7)
    {
        var scores = new Dictionary<string, double>(2);
        if (tree is not null) scores["tree"] = tree.Value;
        if (cnn is not null) scores["cnn"] = cnn.Value;

        if (scores.Count == 0)
            return new FusionOutcome(0.0, new Dictionary<string, double>(), null, 0.0, "无可用引擎");

        if (scores.TryGetValue("tree", out var treeValue) && treeValue >= treeShortCircuit)
            return new FusionOutcome(treeValue, new Dictionary<string, double> { ["tree"] = 1.0 }, "tree", 0.0, "树模型极端确信");

        if (scores.TryGetValue("cnn", out var cnnValue) && cnnValue >= cnnShortCircuit)
            return new FusionOutcome(cnnValue, new Dictionary<string, double> { ["cnn"] = 1.0 }, "cnn", 0.0, "CNN 极端确信");

        if (scores.Count == 1)
        {
            var (name, value) = scores.First();
            return new FusionOutcome(value, new Dictionary<string, double> { [name] = 1.0 }, null, 0.0, $"仅 {name} 引擎可用");
        }

        var raw = new Dictionary<string, double>
        {
            ["tree"] = Math.Max(0.0, treeWeight),
            ["cnn"] = Math.Max(0.0, cnnWeight),
        };
        var denom = scores.Keys.Sum(k => raw[k]);
        var weights = denom <= 0
            ? scores.Keys.ToDictionary(k => k, _ => 1.0 / scores.Count)
            : scores.Keys.ToDictionary(k => k, k => raw[k] / denom);

        var blended = scores.Sum(kv => kv.Value * weights[kv.Key]);
        var disagreement = Math.Abs(scores.GetValueOrDefault("tree") - scores.GetValueOrDefault("cnn"));

        var final = blended;
        var note = string.Empty;
        if (disagreement >= disagreementThreshold)
        {
            final = Math.Max(blended, 0.5 * scores.Values.Max() + 0.5 * blended);
            note = $"引擎分歧 {disagreement:F2}（tree={scores.GetValueOrDefault("tree"):F4}, cnn={scores.GetValueOrDefault("cnn"):F4}），建议人工复核";
        }

        return new FusionOutcome(Math.Clamp(final, 0.0, 1.0), weights, null, disagreement, note);
    }
}
