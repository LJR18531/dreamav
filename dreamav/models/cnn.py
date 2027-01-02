"""字节级 CNN（MalConv 变体）。

与 MalConv 原版的差异及原因
--------------------------
原版直接吃 2MB 原始字节，需要 GPU 才跑得动。本机只有核显 + CPU，因此：

1. **降采样**：按 ``stride`` 抽取字节，把输入长度压到几万个位置。字节级特征
   是连续的 n-gram 模式，适度降采样对「加壳/加密/导入表字符串」这类宏观
   模式影响有限。
2. **首尾拼接**：超长文件取「头部 + 尾部」各一半——恶意载荷常驻末尾覆盖层，
   只取头部会漏。
3. **自适应池化**：末端用 ``AdaptiveMaxPool1d``，输入长度变化不影响模型结构。
4. 卷积核从 500 缩到 64，通道 128→64，FLOPs 降两个数量级，CPU 可训练。

注意：这是**工程可用**的取舍，不是论文复现。评估报告里会如实标注。
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np

torch: Any = None
nn: Any = None
F: Any = None
TORCH_AVAILABLE = False
_TORCH_ERROR = ""
_TORCH_ATTEMPTED = False
MalConvLite: Any = None


def _build_lite_class() -> None:
    """在确认需要 PyTorch 后端后才定义 nn.Module 子类。"""
    global MalConvLite
    if MalConvLite is not None or nn is None or torch is None:
        return
    _nn = nn
    _torch = torch
    _F = F

    class _MalConvLite(_nn.Module):
        def __init__(self, cfg: dict[str, Any] | None = None) -> None:
            super().__init__()
            cfg = {**DEFAULT_CNN_CONFIG, **(cfg or {})}
            self.cfg = cfg
            self.embed = _nn.Embedding(VOCAB, cfg["embed_dim"], padding_idx=PAD_INDEX)
            self.conv_a = _nn.Conv1d(cfg["embed_dim"], cfg["channels"], cfg["kernel1"], stride=1)
            self.conv_g = _nn.Conv1d(cfg["embed_dim"], cfg["channels"], cfg["kernel1"], stride=1)
            self.pool = _nn.MaxPool1d(cfg["pool1"], stride=cfg["pool1"])
            self.conv2 = _nn.Conv1d(cfg["channels"], cfg["channels"], cfg["kernel2"], stride=1)
            self.global_pool = _nn.AdaptiveMaxPool1d(cfg["adaptive_pool"])
            self.dropout = _nn.Dropout(cfg["dropout"])
            self.fc1 = _nn.Linear(cfg["channels"] * cfg["adaptive_pool"], cfg["fc_hidden"])
            self.fc2 = _nn.Linear(cfg["fc_hidden"], 1)

        def forward(self, x: Any) -> Any:
            x = self.embed(x).transpose(1, 2)          # (B, E, L)
            a = _F.relu(self.conv_a(x))
            g = _torch.sigmoid(self.conv_g(x))
            h = a * g                                   # 门控卷积
            h = self.pool(h)
            h = _F.relu(self.conv2(h))
            h = self.global_pool(h).flatten(1)
            h = self.dropout(h)
            h = _F.relu(self.fc1(h))
            return self.fc2(h).squeeze(-1)              # logits

    _MalConvLite.__name__ = "MalConvLite"
    _MalConvLite.__qualname__ = "MalConvLite"
    MalConvLite = _MalConvLite


def _ensure_torch() -> Any:
    """按需导入 PyTorch。

    ONNX 推理路径（发布包 / BrewTotal / 默认 malconv.onnx）完全不需要 torch；
    顶层 import torch 会拖慢首个需要 CNN 的扫描 4~5 秒，因此只在真正回退到
    ``malconv.pt`` 时再导入。
    """
    global torch, nn, F, TORCH_AVAILABLE, _TORCH_ERROR, _TORCH_ATTEMPTED
    if _TORCH_ATTEMPTED:
        if not TORCH_AVAILABLE:
            raise RuntimeError("torch 不可用: " + _TORCH_ERROR)
        return torch
    _TORCH_ATTEMPTED = True
    try:
        import torch as _torch
        import torch.nn as _nn
        import torch.nn.functional as _F
    except Exception as exc:  # pragma: no cover - 环境无 torch 时走此分支
        torch = None  # type: ignore[assignment]
        nn = None  # type: ignore[assignment]
        F = None  # type: ignore[assignment]
        TORCH_AVAILABLE = False
        _TORCH_ERROR = f"{type(exc).__name__}: {exc}"
        raise RuntimeError("torch 不可用: " + _TORCH_ERROR) from exc
    torch = _torch
    nn = _nn
    F = _F
    TORCH_AVAILABLE = True
    _TORCH_ERROR = ""
    _build_lite_class()
    return torch

PAD_INDEX = 256
VOCAB = 257

DEFAULT_CNN_CONFIG: dict[str, Any] = {
    "max_input_bytes": 131072,
    "stride": 32,
    "embed_dim": 8,
    "channels": 64,
    "kernel1": 64,
    "kernel2": 3,
    "pool1": 64,
    "adaptive_pool": 8,
    "fc_hidden": 128,
    "dropout": 0.3,
}


def _tune_inference_threads() -> None:
    """加载推理模型后把 torch 线程数压到 1。

    实测（30 个系统 DLL，262144 字节输入 / 步长 8，同一份 malconv.pt）：

        threads=14 → 91.8 ms/文件
        threads=4  → 16.1 ms/文件
        threads=1  → 12.3 ms/文件   （快 7.5 倍）

    batch=1 的卷积太小，14 个线程的同步开销远大于并行收益。批量扫描的并行度
    由进程池提供（``dreamav/scan/parallel.py``），不依赖 torch 内部线程。
    训练路径不经过这里，所以单/多线程的选择不会影响训练。
    """
    try:
        torch.set_num_threads(1)  # type: ignore[union-attr]
    except Exception:  # pragma: no cover - 纯防御
        pass


def encode_bytes(data: bytes, max_input_bytes: int = 131072, stride: int = 32) -> np.ndarray:
    """把原始字节编码成固定长度序列（256 为填充符）。

    用 uint16 存储：填充符 256 无法放进 uint8，且索引化后作为 embedding
    查表的下标，uint16 与 int64 转换开销可忽略。

    规则：超过 max_input_bytes 时取首尾各一半；再按 stride 均匀抽样。
    """
    if max_input_bytes <= 0:
        raise ValueError("max_input_bytes 必须为正")
    stride = max(1, int(stride))
    out = np.full(max_input_bytes // stride, PAD_INDEX, dtype=np.uint16)
    if not data:
        return out
    arr = np.frombuffer(data, dtype=np.uint8)
    if len(arr) > max_input_bytes:
        half = max_input_bytes // 2
        # 常见配置（131072/32）下首尾半区都对齐 stride：直接从原 bytes 取样，
        # 省掉一次 128KB 首尾拼接拷贝和两次切片拷贝。
        if max_input_bytes % stride == 0 and half % stride == 0:
            head = arr[:half:stride]
            tail = arr[-half::stride]
            out[: len(head)] = head
            end = min(len(out), len(head) + len(tail))
            out[len(head) : end] = tail[: end - len(head)]
            return out
        data = data[:half] + data[-half:]
        arr = np.frombuffer(data, dtype=np.uint8)
    vals = arr[::stride]
    n = min(len(out), vals.size)
    out[:n] = vals[:n]
    return out


def build_byte_matrix(
    samples: Sequence[Any],
    reader: Callable[[Any], bytes],
    max_input_bytes: int = 131072,
    stride: int = 32,
    verbose: bool = True,
) -> np.ndarray:
    """把样本批量编码为 (n, L) 的 uint8 矩阵。全部驻留内存，避免训练时反复解压。"""
    length = max_input_bytes // max(1, stride)
    matrix = np.full((len(samples), length), PAD_INDEX, dtype=np.uint16)
    started = time.time()
    for i, sample in enumerate(samples):
        try:
            data = reader(sample)
            matrix[i] = encode_bytes(data, max_input_bytes, stride)
        except Exception:
            continue  # 读失败保持全填充，训练时仍可参与但无信息
        if verbose and (i + 1) % 1000 == 0:
            print(f"  字节矩阵 {i + 1}/{len(samples)}  已用 {time.time() - started:.0f}s")
    if verbose:
        print(f"[CNN] 字节矩阵 {matrix.shape}，耗时 {time.time() - started:.1f}s，占用 {matrix.nbytes / 1e6:.0f} MB")
    return matrix


class MalConvModel:
    """CNN 封装：训练好的权重 + 编码配置（PyTorch 延迟加载）。"""

    def __init__(self, net: Any, cfg: dict[str, Any] | None = None, meta: dict[str, Any] | None = None) -> None:
        self.net = net.eval()
        self.cfg = dict(cfg or net.cfg)
        self.meta = dict(meta or {})

    @classmethod
    def load(cls, path: Path | str, meta_path: Path | str | None = None) -> "MalConvModel":
        torch = _ensure_torch()
        blob = torch.load(str(path), map_location="cpu", weights_only=False)
        cfg = blob.get("cfg") or DEFAULT_CNN_CONFIG
        net = MalConvLite(cfg)
        net.load_state_dict(blob["state_dict"])
        meta = {}
        mp = Path(meta_path) if meta_path else None
        if mp and mp.exists():
            meta = json.loads(mp.read_text(encoding="utf-8"))
        _tune_inference_threads()
        return cls(net, cfg, meta)

    def save(self, path: Path | str, meta_path: Path | str | None = None) -> None:
        torch = _ensure_torch()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({"state_dict": self.net.state_dict(), "cfg": self.cfg}, str(path))
        if meta_path:
            Path(meta_path).write_text(json.dumps(self.meta, indent=2, ensure_ascii=False), encoding="utf-8")

    def predict_encoded(self, batch: np.ndarray) -> np.ndarray:
        torch = _ensure_torch()
        self.net.eval()
        with torch.no_grad():
            arr = np.asarray(batch)
            if arr.dtype == np.uint16:
                x = torch.from_numpy(arr.astype(np.int64))
            elif arr.dtype == np.uint8:  # 兼容旧缓存
                x = torch.from_numpy(arr.astype(np.int64))
            else:
                x = torch.from_numpy(arr).long()
            logits = self.net(x)
            return torch.sigmoid(logits).numpy().astype(np.float64).ravel()

    def predict_bytes(self, data: bytes) -> float:
        encoded = encode_bytes(
            data,
            int(self.cfg.get("max_input_bytes", 131072)),
            int(self.cfg.get("stride", 32)),
        )
        return float(self.predict_encoded(encoded[None, :])[0])


# ---------------------------------------------------------------- ONNX 推理
class MalConvOnnx:
    """ONNX Runtime 推理封装：与 :class:`MalConvModel` 同接口，但不需要 torch。

    发布包（单个 exe）里带 torch 要多 500MB+，而推理只需要一次前向；
    训练仍然走 torch。导出见 ``tools/export_cnn_onnx.py``（同参数下
    与 torch 的最大绝对误差 1.2e-07，阈值判定 0 分歧）。
    """

    def __init__(self, session: Any, cfg: dict[str, Any], meta: dict[str, Any] | None = None,
                 path: str | Path | None = None) -> None:
        self.session = session
        self.cfg = dict(cfg)
        self.meta = dict(meta or {})
        self.path = str(path or "")
        self.providers: list[str] = []
        self._input = session.get_inputs()[0].name
        self._output = session.get_outputs()[0].name

    @classmethod
    def load(cls, onnx_path: Path | str, meta_path: Path | str | None = None) -> "MalConvOnnx":
        import onnxruntime as ort  # 只有这里需要它

        onnx_path = Path(onnx_path)
        meta_file = Path(meta_path) if meta_path else Path(str(onnx_path) + ".meta.json")
        payload: dict[str, Any] = {}
        if meta_file.exists():
            payload = json.loads(meta_file.read_text(encoding="utf-8"))
        cfg = {**DEFAULT_CNN_CONFIG, **(payload.get("cfg") or {})}
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3
        # 单样本常驻扫描不需要 arena 预留；关掉可少占一块 RSS，推理速度影响很小。
        opts.enable_cpu_mem_arena = False
        opts.enable_mem_pattern = False
        from .acceleration import create_session

        session, _providers = create_session(ort, str(onnx_path), opts)
        out = cls(session, cfg, payload, onnx_path)
        out.providers = [str(p) for p in _providers]
        return out

    def predict_encoded(self, batch: np.ndarray) -> np.ndarray:
        arr = np.asarray(batch)
        if arr.dtype != np.int64:
            arr = arr.astype(np.int64)
        logits = self.session.run([self._output], {self._input: arr})[0]
        logits = np.asarray(logits, dtype=np.float64).ravel()
        # 数值稳定的 sigmoid：极端 logit 不触发 exp 溢出警告，结果与朴素公式一致。
        out = np.empty_like(logits)
        pos = logits >= 0
        out[pos] = 1.0 / (1.0 + np.exp(-logits[pos]))
        ex = np.exp(logits[~pos])
        out[~pos] = ex / (1.0 + ex)
        return out

    def predict_bytes(self, data: bytes) -> float:
        encoded = encode_bytes(
            data,
            int(self.cfg.get("max_input_bytes", 131072)),
            int(self.cfg.get("stride", 32)),
        )
        return float(self.predict_encoded(encoded[None, :])[0])


def load_cnn(path: Path | str, meta_path: Path | str | None = None) -> Any:
    """加载 CNN：优先同目录的 ``*.onnx``（ONNX Runtime），否则回退 torch 权重。

    这样发布包可以只带 ONNX（~0.6MB + onnxruntime），仓库开发环境仍然用 torch。
    """
    pt_path = Path(path)
    onnx_path = pt_path.with_suffix(".onnx")
    onnx_error: Exception | None = None
    if onnx_path.exists():
        try:
            return MalConvOnnx.load(onnx_path, meta_path)
        except Exception as exc:  # ONNX 坏了才回退，不静默退化
            onnx_error = exc
    try:
        _ensure_torch()
    except RuntimeError as torch_exc:
        if onnx_error is not None:
            raise RuntimeError(
                f"ONNX 推理不可用且没有 torch: {type(onnx_error).__name__}: {onnx_error}"
            ) from torch_exc
        raise RuntimeError("CNN 不可用：既没有 malconv.onnx 也没有 torch（" + _TORCH_ERROR + "）") from torch_exc
    if onnx_error is not None:
        print(f"[CNN] ONNX 加载失败（{type(onnx_error).__name__}: {onnx_error}），回退 torch")
    return MalConvModel.load(pt_path, meta_path)


def train_cnn(
    X_bytes: np.ndarray,
    y: np.ndarray,
    X_val: np.ndarray | None = None,
    y_val: np.ndarray | None = None,
    cfg: dict[str, Any] | None = None,
    epochs: int = 4,
    batch_size: int = 32,
    lr: float = 1e-3,
    weight_decay: float = 1e-5,
    device: str = "cpu",
    verbose: bool = True,
    on_epoch: Callable[[int, dict[str, float]], None] | None = None,
) -> tuple["MalConvModel", list[dict[str, float]]]:
    """训练 CNN，返回 (模型, 每轮指标)。"""
    torch = _ensure_torch()
    merged = {**DEFAULT_CNN_CONFIG, **(cfg or {})}
    torch.manual_seed(20261114)
    net = MalConvLite(merged).to(device)
    opt = torch.optim.Adam(net.parameters(), lr=lr, weight_decay=weight_decay)

    y = np.asarray(y).astype(np.float32)
    pos = float(y.sum())
    neg = float(len(y) - pos)
    pos_weight = torch.tensor([neg / max(1.0, pos)], device=device) if pos > 0 else None
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    X_t = torch.from_numpy(np.ascontiguousarray(X_bytes))
    y_t = torch.from_numpy(y)
    n = len(y)
    history: list[dict[str, float]] = []
    n_batches = (n + batch_size - 1) // batch_size

    for epoch in range(1, epochs + 1):
        net.train()
        perm = torch.randperm(n)
        total_loss = 0.0
        seen = 0
        started = time.time()
        for bi, start in enumerate(range(0, n, batch_size), start=1):
            idx = perm[start : start + batch_size]
            xb = X_t[idx].long().to(device)
            yb = y_t[idx].to(device)
            opt.zero_grad()
            logits = net(xb)
            loss = criterion(logits, yb)
            loss.backward()
            opt.step()
            total_loss += float(loss.detach()) * len(idx)
            seen += len(idx)
            # 心跳：长时间无输出会让人误以为卡死
            if verbose and bi % 50 == 0:
                rate = seen / max(1e-9, time.time() - started)
                print(f"    轮 {epoch} 批 {bi}/{n_batches} loss={total_loss / max(1, seen):.4f} "
                      f"({rate:.1f} 样本/秒)", flush=True)
        row = {"epoch": epoch, "train_loss": total_loss / max(1, seen), "seconds": round(time.time() - started, 1)}
        if X_val is not None and y_val is not None and len(y_val):
            model_tmp = MalConvModel(net, merged)
            scores = model_tmp.predict_encoded(X_val)
            try:
                from sklearn.metrics import roc_auc_score

                row["val_auc"] = float(roc_auc_score(y_val, scores))
            except Exception:
                row["val_auc"] = float("nan")
            row["val_accuracy"] = float(((scores >= 0.5).astype(int) == np.asarray(y_val)).mean())
        history.append(row)
        if verbose:
            extra = f" val_auc={row.get('val_auc', float('nan')):.4f}" if "val_auc" in row else ""
            print(f"  轮 {epoch}/{epochs} loss={row['train_loss']:.4f}{extra} ({row['seconds']}s)")
        if on_epoch:
            on_epoch(epoch, row)

    model = MalConvModel(net, merged, meta={"epochs": epochs, "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
    return model, history
