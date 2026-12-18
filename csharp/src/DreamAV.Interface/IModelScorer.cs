namespace DreamAV.Interface;

/// <summary>模型打分器：所有引擎统一契约，便于融合层按名字取值。</summary>
public interface IModelScorer
{
    string Name { get; }
    int Dimension { get; }

    /// <summary>返回恶意概率（0-1）。</summary>
    double Score(FeatureVector features);
}
