"""开集门控（Open-Set Gate）：给树模型灰区样本提供「像不像已知家族」的第二阶段证据。

定位（与 lead 的两阶段方案对齐）
--------------------------------
1. **阶段 1 树模型**负责已知家族的高吞吐判定（快、准，但对新家族保守）；
2. **阶段 2 本模块**只在树分数落在灰区（默认 0.05~0.75）时启用：
   用神经指纹嵌入到「已知家族自适应原型库」的距离，判断这条样本是否落在
   已知已知家族的覆盖范围之外（``novel_flag``），并提供可校准的分数。

单调性约束（硬约束，写进 API）
------------------------------
:meth:`OpenSetGate.shadow` 只会把「安全」抬到「可疑」，不会把可疑降成安全：
``final_score = max(tree_score, lift_floor) if lift else tree_score``，且
``lift_floor`` 只到可疑带（默认 0.35），永不越过恶意阈值（默认 0.75）。

安全约束
--------
- 加载时校验特征集名、特征维度、编码器哈希、原型维度/类别一致性；
  任何不匹配都抛 :class:`OpenSetModelError`（fail-closed，绝不静默降级）。
- 阈值来自**独立良性校准集**（训练时写入 meta.json 的校准集 hash + 分位数），
  不是测试集分位数。
- 推理用 ``threading.Lock`` 串行化 torch forward（模型只读，线程安全）。

用法
----
    from dreamav.scan.openset import load
    gate = load("data/models/openset/eval")
    out = gate.score(feature_row_1653)
    # {'distance_to_known': 0.42, 'nearest_family': '...', 'nearest_similarity': 0.58,
    #  'topk': [...], 'novel_flag': True, 'calibrated_score': 0.997, ...}
    shadow = gate.shadow(feature_row_1653, tree_score=0.22)
    # {'action': 'lift_to_suspicious', 'final_score': 0.35, ...}

单样本延迟（单线程 torch，本机实测见 docs/V8_OPENSET.md）约 0.5~0.7 ms，
低于 2 ms 预算。
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np

from ..config import MODELS_DIR

DEFAULT_MODEL_DIR = MODELS_DIR / "openset" / "eval"
EXPECTED_FEATURE_DIM = 1653
SUPPORTED_FORMATS = (1, 2)

try:  # 特征集常量以真实提取器为准
    from dreamav.features.pe_features import FEATURE_SET_NAME as _CURRENT_FEATURE_SET
except Exception:  # pragma: no cover - 防御性：特征模块不可用时仍要求 meta 显式匹配
    _CURRENT_FEATURE_SET = "dreamav-pe-v5-nostamp"


class OpenSetModelError(RuntimeError):
    """模型/特征集不匹配或产物损坏：拒绝加载/拒绝打分（fail-closed）。"""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _l2(a: np.ndarray) -> np.ndarray:
    a = np.asarray(a, dtype=np.float32)
    return a / np.maximum(np.linalg.norm(a, axis=-1, keepdims=True), 1e-9)


class OpenSetGate:
    """加载后的开集门控对象（只读、线程安全）。"""

    def __init__(
        self,
        *,
        encoder,
        torch_module,
        centroids: np.ndarray,
        classes: np.ndarray,
        radii: np.ndarray,
        counts: np.ndarray,
        class_names: Sequence[str],
        meta: dict[str, Any],
        model_dir: Path,
        onnx_session: Any = None,
        onnx_path: Path | None = None,
        encoder_path: Path | None = None,
        onnx_cfg: dict[str, Any] | None = None,
    ) -> None:
        self._encoder = encoder
        self._torch = torch_module
        self._onnx = onnx_session
        self._onnx_path = Path(onnx_path) if onnx_path is not None else None
        self._encoder_path = Path(encoder_path) if encoder_path is not None else None
        self._onnx_cfg = dict(onnx_cfg or {})
        self._backend_lock = threading.Lock()
        if onnx_session is not None:
            self._onnx_input = onnx_session.get_inputs()[0].name
            self._onnx_output = onnx_session.get_outputs()[0].name
        self.centroids = np.ascontiguousarray(_l2(centroids), dtype=np.float32)
        self.classes = np.asarray(classes, dtype=np.int32)
        self.radii = np.asarray(radii, dtype=np.float32)
        self.counts = np.asarray(counts, dtype=np.int32)
        self.class_names = [str(c) for c in class_names]
        self.meta = dict(meta)
        self.model_dir = Path(model_dir)
        self.feature_set = str(meta["feature_set"])
        self.feature_dim = int(meta["feature_dim"])
        self.dim = int(self.centroids.shape[1])
        self.topk = int(meta.get("score", {}).get("topk", 5))
        self._threshold = float(meta["calibration"]["threshold"])
        self._target_fpr = float(meta["calibration"].get("target_fpr", float("nan")))
        self._calib_quantiles = np.asarray(
            meta["calibration"]["benign_distance_quantiles"], dtype=np.float64
        )
        self._calib_percentiles = np.asarray(
            meta["calibration"].get(
                "benign_distance_percentiles",
                np.linspace(0.0, 1.0, len(self._calib_quantiles)).tolist(),
            ),
            dtype=np.float64,
        )
        if len(self._calib_quantiles) != len(self._calib_percentiles):
            raise OpenSetModelError("校准分位数数组长度不一致")
        # 只读标记：多线程读取安全
        for arr in (self.centroids, self.classes, self.radii, self.counts,
                    self._calib_quantiles, self._calib_percentiles):
            arr.setflags(write=False)
        self._lock = threading.Lock()
        self.n_score_calls = 0

    # ------------------------------------------------------------ 元信息
    @property
    def threshold(self) -> float:
        return self._threshold

    @property
    def target_fpr(self) -> float:
        return self._target_fpr

    @property
    def backend_label(self) -> str:
        if self._onnx is not None:
            return "ONNX"
        if self._onnx_path is not None:
            return "ONNX（按需加载）"
        return "torch"

    def _ensure_backend(self) -> None:
        """按需创建推理会话/加载编码器。

        默认配置下绝大多数样本树分在灰区之外，``shadow()`` 不会调用
        ``embed()``；以前引擎初始化和每个扫描 worker 启动都要导入
        onnxruntime 并创建 session（约 0.3s+ 与可观常驻内存），却没真正用过。
        """
        if self._onnx is not None or self._encoder is not None:
            return
        with self._backend_lock:
            if self._onnx is not None or self._encoder is not None:
                return
            errors: list[str] = []
            if self._onnx_path is not None:
                try:
                    import onnxruntime as ort

                    opts = ort.SessionOptions()
                    opts.intra_op_num_threads = 1
                    opts.inter_op_num_threads = 1
                    opts.log_severity_level = 3
                    opts.enable_cpu_mem_arena = False
                    opts.enable_mem_pattern = False
                    from ..models.acceleration import create_session

                    session, _providers = create_session(
                        ort, str(self._onnx_path), opts, preference="cpu"
                    )
                    self._onnx_input = session.get_inputs()[0].name
                    self._onnx_output = session.get_outputs()[0].name
                    self._onnx = session
                    return
                except Exception as exc:  # noqa: BLE001 - 尝试 torch 回退
                    errors.append(f"ONNX: {type(exc).__name__}: {exc}")
            if self._encoder_path is not None:
                try:
                    import torch

                    from dreamav.scan.fingerprint import FingerprintEncoder

                    ckpt = torch.load(
                        self._encoder_path, map_location="cpu", weights_only=True
                    )
                    cfg = dict(ckpt.get("config", {}))
                    if int(cfg.get("in_dim", -1)) != int(self.feature_dim):
                        raise OpenSetModelError("encoder.pt 的输入维度与 meta 不一致")
                    net = FingerprintEncoder(
                        in_dim=int(cfg["in_dim"]),
                        hidden=int(cfg.get("hidden", 256)),
                        dim=int(cfg.get("dim", 128)),
                        residual=bool(cfg.get("residual", False)),
                    )
                    net.load_state_dict(ckpt["state_dict"])
                    net.eval()
                    for parameter in net.parameters():
                        parameter.requires_grad_(False)
                    if int(cfg.get("dim", 128)) != int(self.dim):
                        raise OpenSetModelError("encoder.pt 的输出维度与原型不一致")
                    self._torch = torch
                    self._encoder = net
                    return
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"torch: {type(exc).__name__}: {exc}")
            raise OpenSetModelError(
                "推理依赖不可用（ONNX 与 torch 都不可用）"
                + (": " + "; ".join(errors) if errors else "")
            )

    @property
    def n_prototypes(self) -> int:
        return len(self.centroids)

    def info(self) -> dict[str, Any]:
        return {
            "model_dir": str(self.model_dir),
            "model_role": self.meta.get("model_role", "?"),
            "feature_set": self.feature_set,
            "feature_dim": self.feature_dim,
            "embedding_dim": self.dim,
            "param_count": int(self.meta.get("model", {}).get("param_count", 0)),
            "n_prototypes": self.n_prototypes,
            "n_classes": len(self.class_names),
            "threshold": self.threshold,
            "target_fpr": self.target_fpr,
            "calibration": {
                k: v for k, v in self.meta.get("calibration", {}).items()
                if k not in ("benign_distance_quantiles", "benign_distance_percentiles")
            },
        }

    # ------------------------------------------------------------ 嵌入
    def embed(self, feature_row: np.ndarray) -> np.ndarray:
        """原始 1653 维特征 → L2 归一化嵌入（线程安全）。

        ONNX Runtime 可用时走 ONNX（发布包没有 torch），否则回退 torch。
        两条路径的嵌入在真实特征上的最小余弦相似度 0.99999988。
        """
        x = np.asarray(feature_row, dtype=np.float32)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        if x.ndim != 2 or x.shape[1] != self.feature_dim:
            raise OpenSetModelError(
                f"特征维度不匹配：期望 (*,{self.feature_dim})，实际 {tuple(np.shape(feature_row))}"
            )
        if self._onnx is None and self._encoder is None:
            self._ensure_backend()
        if self._onnx is not None:
            out = self._onnx.run([self._onnx_output], {self._onnx_input: np.ascontiguousarray(x)})[0]
            return np.asarray(out, dtype=np.float32)
        with self._lock, self._torch.no_grad():
            out = self._encoder.embed_batch(x)
        return np.asarray(out, dtype=np.float32)

    # ------------------------------------------------------------ 打分
    def _score_from_embedding(self, z: np.ndarray) -> dict[str, Any]:
        z = _l2(np.asarray(z, dtype=np.float32).reshape(-1))
        sims = (self.centroids @ z).astype(np.float32)
        kk = max(1, min(self.topk, len(sims)))
        idx = np.argpartition(-sims, kk - 1)[:kk]
        idx = idx[np.argsort(-sims[idx])]
        dist = 1.0 - float(sims[idx[0]])
        topk = [
            {
                "rank": r + 1,
                "family": self.class_names[int(self.classes[i])],
                "similarity": float(sims[i]),
                "radius": float(self.radii[i]),
                "count": int(self.counts[i]),
            }
            for r, i in enumerate(idx)
        ]
        calibrated = float(
            np.interp(dist, self._calib_quantiles, self._calib_percentiles, left=0.0, right=1.0)
        )
        return {
            "distance_to_known": float(dist),
            "nearest_family": self.class_names[int(self.classes[idx[0]])],
            "nearest_similarity": float(sims[idx[0]]),
            "topk": topk,
            "novel_flag": bool(dist >= self._threshold),
            "calibrated_score": calibrated,
            "threshold": float(self._threshold),
            "feature_set": self.feature_set,
            "model_role": self.meta.get("model_role", "?"),
        }

    def score(self, feature_vec: np.ndarray) -> dict[str, Any]:
        """单条原始特征（1653 维）→ 开集证据 dict（单样本 < 2ms）。"""
        z = self.embed(feature_vec)
        return self._score_from_embedding(z[0])

    def score_embedding(self, embedding: np.ndarray) -> dict[str, Any]:
        """已嵌入向量 → 开集证据（供引擎复用 embed 结果，避免重复 forward）。"""
        return self._score_from_embedding(embedding)

    def score_batch(self, features: np.ndarray) -> list[dict[str, Any]]:
        """批量打分（校准/评估用；避免逐条走 Python 循环）。"""
        F = np.asarray(features, dtype=np.float32)
        if F.ndim != 2 or F.shape[1] != self.feature_dim:
            raise OpenSetModelError(
                f"特征矩阵不匹配：期望 (n,{self.feature_dim})，实际 {F.shape}"
            )
        Z = self.embed(F)  # 内部按后端（ONNX/torch）走，且已 L2 归一化
        return [self._score_from_embedding(z) for z in Z]

    # ------------------------------------------------------------ 影子模式 / 两阶段接线
    def shadow(
        self,
        feature_vec: np.ndarray,
        tree_score: float,
        *,
        gray_low: float = 0.05,
        gray_high: float = 0.75,
        suspicious_floor: float = 0.35,
        malicious_threshold: float = 0.75,
        return_evidence: bool = True,
    ) -> dict[str, Any]:
        """两阶段影子接口：给定树分数与开集证据，输出单调的最终分。

        约束（写死，违反会抛 AssertionError）：
        1. ``final_score >= tree_score`` —— 只抬不降；
        2. ``final_score <= max(tree_score, suspicious_floor)`` 且 lift 后 <= malicious_threshold
           —— 只抬到「可疑」，不直接判恶意；
        3. 只有 ``novel_flag`` 且树分数在灰区 ``[gray_low, gray_high)`` 才 lift。

        ``return_evidence=False`` 且树分在灰区外时跳过 embedding 推理（结果与
        ``outside_gray_zone`` 完全一致，只省掉不会被使用的证据）。
        """
        ts = float(tree_score)
        in_gray = bool(gray_low <= ts < gray_high)
        ev = self.score(feature_vec) if (in_gray or return_evidence) else None
        already_suspicious = ts >= suspicious_floor
        lift = bool(in_gray and ev is not None and ev["novel_flag"] and not already_suspicious)
        final = max(ts, float(suspicious_floor)) if lift else ts
        if not in_gray:
            action = "outside_gray_zone"
        elif not ev["novel_flag"]:
            action = "known_like"
        elif already_suspicious:
            action = "already_suspicious"
        else:
            action = "lift_to_suspicious"
        assert final >= ts - 1e-9, "单调性被破坏：final < tree_score"
        assert final <= max(ts, suspicious_floor) + 1e-9, "lift 超过可疑带上限"
        assert final < malicious_threshold + 1e-9 or ts >= malicious_threshold, "lift 越过了恶意阈值"
        out: dict[str, Any] = {
            "tree_score": ts,
            "final_score": float(final),
            "action": action,
            "lifted": bool(final > ts + 1e-12),
            "gray_zone": [float(gray_low), float(gray_high)],
            "openset": ev,
            "monotone_ok": True,
        }
        if ev is None:
            out["evidence_skipped"] = "outside_gray_zone"
        return out

    def shadow_batch(
        self,
        features: np.ndarray,
        tree_scores: Sequence[float],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """批量影子模式（校准/评估用）。"""
        evs = self.score_batch(features)
        out: list[dict[str, Any]] = []
        ts_arr = np.asarray(tree_scores, dtype=np.float64)
        if len(ts_arr) != len(evs):
            raise OpenSetModelError("features 与 tree_scores 行数不一致")
        gray_low = float(kwargs.get("gray_low", 0.05))
        gray_high = float(kwargs.get("gray_high", 0.75))
        suspicious_floor = float(kwargs.get("suspicious_floor", 0.35))
        for ts, ev in zip(ts_arr, evs):
            ts = float(ts)
            in_gray = bool(gray_low <= ts < gray_high)
            already = ts >= suspicious_floor
            lift = bool(in_gray and ev["novel_flag"] and not already)
            final = max(ts, suspicious_floor) if lift else ts
            action = "outside_gray_zone"
            if in_gray:
                action = "known_like" if not ev["novel_flag"] else ("already_suspicious" if already else "lift_to_suspicious")
            out.append(
                {
                    "tree_score": ts,
                    "final_score": float(final),
                    "action": action,
                    "lifted": bool(final > ts + 1e-12),
                    "novel_flag": ev["novel_flag"],
                    "distance_to_known": ev["distance_to_known"],
                    "calibrated_score": ev["calibrated_score"],
                }
            )
        return out


def load(model_dir: Path | str = DEFAULT_MODEL_DIR) -> OpenSetGate:
    """加载开集门控（fail-closed）。任何特征集/维度/哈希不匹配都抛 OpenSetModelError。"""
    out = Path(model_dir)
    meta_path = out / "meta.json"
    enc_path = out / "encoder.pt"
    onnx_path = out / "encoder.onnx"
    proto_path = out / "prototypes.npz"
    for p in (meta_path, proto_path):
        if not p.exists():
            raise OpenSetModelError(f"缺模型产物: {p}")
    if not enc_path.exists() and not onnx_path.exists():
        raise OpenSetModelError("缺编码器产物（encoder.pt / encoder.onnx 都没有）")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    # ---- 1) 特征集 / 维度 / 格式硬校验
    fmt = int(meta.get("format", 0))
    if fmt not in SUPPORTED_FORMATS:
        raise OpenSetModelError(f"不支持的 openset 格式 {fmt}")
    if str(meta.get("feature_set")) != _CURRENT_FEATURE_SET:
        raise OpenSetModelError(
            f"特征集不匹配：模型={meta.get('feature_set')!r} 当前提取器={_CURRENT_FEATURE_SET!r}"
        )
    if int(meta.get("feature_dim", -1)) != EXPECTED_FEATURE_DIM:
        raise OpenSetModelError(
            f"特征维度不匹配：模型={meta.get('feature_dim')} 期望={EXPECTED_FEATURE_DIM}"
        )
    artifacts = meta.get("artifacts", {})
    if enc_path.exists():
        expected_sha = artifacts.get("encoder_sha256")
        if not expected_sha:
            raise OpenSetModelError("meta.json 缺少 encoder_sha256，拒绝加载")
        actual_sha = _sha256_file(enc_path)
        if actual_sha != expected_sha:
            raise OpenSetModelError(
                f"encoder.pt 哈希不匹配（模型与 meta 不是同一次训练）：{actual_sha[:12]} != {expected_sha[:12]}"
            )

    # ---- 2) 编码器：优先 ONNX（发布包没有 torch），失败再回退 torch
    # ONNX session 延迟到第一次真正需要 embed() 时再创建：默认扫描绝大多数
    # 样本树分在灰区之外，从不进入 shadow 推理；引擎初始化/多进程 worker
    # 启动无需导入 onnxruntime 或常驻一个推理会话。
    session = None
    encoder_net = None
    torch_module = None
    lazy_onnx_path: Path | None = None
    cfg: dict[str, Any] = {}
    if onnx_path.exists() and artifacts.get("encoder_onnx_sha256"):
        expected_onnx = str(artifacts["encoder_onnx_sha256"])
        actual_onnx = _sha256_file(onnx_path)
        if actual_onnx != expected_onnx:
            raise OpenSetModelError(
                f"encoder.onnx 哈希不匹配：{actual_onnx[:12]} != {expected_onnx[:12]}"
            )
        cfg = {
            "in_dim": int(meta["feature_dim"]),
            "hidden": int(meta.get("hidden", 256)),
            "dim": int(artifacts.get("encoder_onnx_dim", meta.get("embedding_dim", 128))),
        }
        try:
            import importlib.util

            onnx_spec = importlib.util.find_spec("onnxruntime")
        except Exception:
            onnx_spec = None
        if onnx_spec is not None:
            lazy_onnx_path = onnx_path
    if lazy_onnx_path is None and session is None:
        try:
            import torch

            from dreamav.scan.fingerprint import FingerprintEncoder
        except Exception as exc:  # pragma: no cover
            raise OpenSetModelError(f"推理依赖不可用（ONNX 与 torch 都不可用）: {exc}") from exc
        torch_module = torch
        ckpt = torch.load(enc_path, map_location="cpu", weights_only=True)
        cfg = dict(ckpt.get("config", {}))
        if int(cfg.get("in_dim", -1)) != int(meta["feature_dim"]):
            raise OpenSetModelError("encoder.pt 的输入维度与 meta 不一致")
        encoder_net = FingerprintEncoder(
            in_dim=int(cfg["in_dim"]),
            hidden=int(cfg.get("hidden", 256)),
            dim=int(cfg.get("dim", 128)),
            residual=bool(cfg.get("residual", False)),
        )
        encoder_net.load_state_dict(ckpt["state_dict"])
        encoder_net.eval()
        for p in encoder_net.parameters():
            p.requires_grad_(False)

    # ---- 3) 原型库
    arr = np.load(proto_path, allow_pickle=True)
    proto_format = int(np.asarray(arr["format"]).reshape(-1)[0])
    if proto_format not in SUPPORTED_FORMATS:
        raise OpenSetModelError(f"不支持的原型库格式 {proto_format}")
    centroids = np.asarray(arr["centroids"], dtype=np.float32)
    classes = np.asarray(arr["classes"], dtype=np.int32)
    radii = np.asarray(arr["radii"], dtype=np.float32)
    counts = np.asarray(arr["counts"], dtype=np.int32)
    class_names = [str(c) for c in arr["class_names"]]
    if centroids.ndim != 2 or len(centroids) == 0:
        raise OpenSetModelError("原型库为空或维度错误")
    if not (len(centroids) == len(classes) == len(radii) == len(counts)):
        raise OpenSetModelError("原型库数组长度不一致")
    if int(centroids.shape[1]) != int(cfg.get("dim", 128)):
        raise OpenSetModelError(
            f"原型维度 {centroids.shape[1]} != encoder 输出维度 {cfg.get('dim')}"
        )
    if len(class_names) == 0 or int(classes.max()) >= len(class_names):
        raise OpenSetModelError("原型类别索引越界")
    if not np.all(np.isfinite(centroids)) or not np.all(np.isfinite(radii)):
        raise OpenSetModelError("原型库含 NaN/Inf")
    declared = meta.get("prototypes", {}).get("n_prototypes")
    if declared is not None and int(declared) != len(centroids):
        raise OpenSetModelError(
            f"原型数量不一致：meta={declared} npz={len(centroids)}"
        )
    n_fams = meta.get("training", {}).get("n_families")
    if n_fams is not None and len(class_names) != int(n_fams) + 1:
        raise OpenSetModelError(
            f"类别数不一致：class_names={len(class_names)} != n_families+1={int(n_fams)+1}"
        )
    if np.any(radii < 0):
        raise OpenSetModelError("原型半径含负值")

    # ---- 4) 校准信息
    cal = meta.get("calibration", {})
    for key in ("threshold", "benign_distance_quantiles"):
        if key not in cal:
            raise OpenSetModelError(f"meta.json 缺少 calibration.{key}")
    if not np.isfinite(float(cal["threshold"])):
        raise OpenSetModelError("阈值不是有限数")
    q = np.asarray(cal["benign_distance_quantiles"], dtype=np.float64)
    if len(q) < 2 or not np.all(np.isfinite(q)):
        raise OpenSetModelError("良性距离分位数非法")
    if np.any(np.diff(q) < -1e-9):
        raise OpenSetModelError("良性距离分位数非单调，calibrated_score 会破坏单调性")

    return OpenSetGate(
        encoder=encoder_net,
        torch_module=torch_module,
        centroids=centroids,
        classes=classes,
        radii=radii,
        counts=counts,
        class_names=class_names,
        meta=meta,
        model_dir=out,
        onnx_session=session,
        onnx_path=lazy_onnx_path,
        encoder_path=enc_path if lazy_onnx_path is not None else None,
        onnx_cfg=cfg if lazy_onnx_path is not None else None,
    )


def load_info(model_dir: Path | str = DEFAULT_MODEL_DIR) -> dict[str, Any]:
    """只读元信息（不加载 torch 权重；给 CLI/引擎做健康检查用）。"""
    gate = load(model_dir)
    return gate.info()


__all__ = [
    "DEFAULT_MODEL_DIR",
    "EXPECTED_FEATURE_DIM",
    "OpenSetGate",
    "OpenSetModelError",
    "load",
    "load_info",
]
