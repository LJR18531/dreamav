"""运行时兜底：发布包不再携带 scipy，但 LightGBM 4.x 顶层会导入 scipy.sparse。

DreamAV 只使用密集 numpy 数组做推理，不依赖稀疏矩阵。若真实 scipy 不存在，
安装一个极小的 scipy.sparse 类型占位模块，让 LightGBM 正常导入并在密集路径
工作；一旦有代码真的尝试创建/拼接稀疏矩阵，会抛出清晰的 RuntimeError，而不是
在 import 阶段让整个扫描引擎不可用。
"""

from __future__ import annotations

import sys
import types


def _install_shim() -> None:
    if "scipy" in sys.modules:
        return
    try:
        import scipy  # noqa: F401
        return
    except Exception:
        pass

    scipy = types.ModuleType("scipy")
    scipy.__path__ = []  # 标记为包
    scipy.__doc__ = "DreamAV 精简发布包：未随包提供 scipy（LightGBM 密集推理兼容占位）"
    sparse = types.ModuleType("scipy.sparse")
    sparse.__path__ = []

    class spmatrix:
        """scipy.sparse.spmatrix 占位类型，仅用于 isinstance 判断。"""

        def __init__(self, *args, **kwargs):
            raise RuntimeError("DreamAV 发布包未包含 scipy.sparse，稀疏矩阵不可用")

    class csr_matrix(spmatrix):
        pass

    class csc_matrix(spmatrix):
        pass

    def issparse(x) -> bool:
        return isinstance(x, spmatrix)

    def _unsupported(*args, **kwargs):
        raise RuntimeError("DreamAV 发布包未包含 scipy.sparse，稀疏矩阵拼接不可用")

    sparse.spmatrix = spmatrix
    sparse.csr_matrix = csr_matrix
    sparse.csc_matrix = csc_matrix
    sparse.issparse = issparse
    sparse.hstack = _unsupported
    sparse.vstack = _unsupported
    scipy.sparse = sparse
    sys.modules["scipy"] = scipy
    sys.modules["scipy.sparse"] = sparse


_install_shim()