using System.Text.Json;
using DreamAV.Interface;

namespace DreamAV.Inference;

/// <summary>一棵树的扁平节点数组。</summary>
internal sealed class FlatTree
{
    public required int[] Feature { get; init; }
    public required float[] Threshold { get; init; }
    public required int[] Left { get; init; }
    public required int[] Right { get; init; }
    public required float[] Leaf { get; init; }
    public required bool[] IsLeaf { get; init; }
    public int Count => Feature.Length;
}

/// <summary>
/// LightGBM 树模型的纯托管求值器。
///
/// 模型由 Python 训练后导出为扁平 JSON（<c>tools/export_tree_json.py</c>），
/// 这里只做「逐棵树按阈值走到底、叶子值求和、过 sigmoid」。
///
/// 为什么不直接调 LightGBM 原生库：
/// 1. NativeAOT 导出的 DLL 希望零外部依赖，带一个 C++ 运行时库会污染部署；
/// 2. 树模型推理本身就是几十次比较，纯托管反而更快；
/// 3. 只要导出时校验过与原生预测一致（导出脚本自带自检），就没必要背这个依赖。
/// </summary>
public sealed class TabularTreeModel : IModelScorer
{
    public string Name => "tree";
    public int Dimension { get; }
    public string FeatureSet { get; }
    public float Threshold { get; }
    public int NumTrees => _trees.Length;

    private readonly FlatTree[] _trees;

    private TabularTreeModel(FlatTree[] trees, int dimension, string featureSet, float threshold)
    {
        _trees = trees;
        Dimension = dimension;
        FeatureSet = featureSet;
        Threshold = threshold;
    }

    public static TabularTreeModel Load(string path)
    {
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream);
        return Parse(doc.RootElement);
    }

    public static TabularTreeModel Parse(JsonElement root)
    {
        var featureSet = root.TryGetProperty("featureSet", out var fs) ? fs.GetString() ?? "" : "";
        var dim = root.GetProperty("dim").GetInt32();
        var threshold = (float)root.GetProperty("threshold").GetDouble();

        var trees = new List<FlatTree>();
        foreach (var treeElement in root.GetProperty("trees").EnumerateArray())
        {
            var nodes = treeElement.GetProperty("nodes");
            var count = nodes.GetArrayLength();
            var feature = new int[count];
            var thr = new float[count];
            var left = new int[count];
            var right = new int[count];
            var leaf = new float[count];
            var isLeaf = new bool[count];

            var index = 0;
            foreach (var node in nodes.EnumerateArray())
            {
                if (node.TryGetProperty("leaf", out var leafElement))
                {
                    isLeaf[index] = true;
                    leaf[index] = (float)leafElement.GetDouble();
                }
                else
                {
                    feature[index] = node.GetProperty("f").GetInt32();
                    thr[index] = (float)node.GetProperty("t").GetDouble();
                    left[index] = node.GetProperty("l").GetInt32();
                    right[index] = node.GetProperty("r").GetInt32();
                }
                index++;
            }

            trees.Add(new FlatTree
            {
                Feature = feature,
                Threshold = thr,
                Left = left,
                Right = right,
                Leaf = leaf,
                IsLeaf = isLeaf,
            });
        }

        return new TabularTreeModel(trees.ToArray(), dim, featureSet, threshold);
    }

    /// <summary>原始分（各树叶子值之和）。</summary>
    public double RawScore(ReadOnlySpan<float> features)
    {
        if (features.Length != Dimension)
            throw new ArgumentException($"特征维度 {features.Length} 与模型 {Dimension} 不一致");

        double sum = 0.0;
        foreach (var tree in _trees)
        {
            var i = 0;
            while (!tree.IsLeaf[i])
            {
                // 与 LightGBM 一致：value <= threshold 走左
                i = features[tree.Feature[i]] <= tree.Threshold[i] ? tree.Left[i] : tree.Right[i];
            }
            sum += tree.Leaf[i];
        }
        return sum;
    }

    /// <summary>恶意概率（sigmoid，与 LightGBM 的 predict 一致）。</summary>
    public double Score(ReadOnlySpan<float> features)
    {
        var raw = RawScore(features);
        // 与 logistic 目标函数的 sigmoid 完全一致；用 1/(1+exp(-x)) 保持数值行为相同
        return 1.0 / (1.0 + Math.Exp(-raw));
    }

    public double Score(FeatureVector features) => Score(features.Values);

    /// <summary>为报告提供一句话说明。</summary>
    public string Describe() => $"树模型 {NumTrees} 棵 / {Dimension} 维 / 阈值 {Threshold:F4} / 特征集 {FeatureSet}";
}
