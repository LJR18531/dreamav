"""DreamAV 自有本地情报库。

本包负责：
- 将只读分析/转换得到的第三方情报（例如火绒库）保存为 DreamAV 自有格式；
- 提供运行期查询接口（指纹、恶意域名、可信域名、IP、驱动、软件白名单等）；
- 不保存或分发第三方原始私有数据库文件，只保存转换后的结构化情报。
"""

from .store import (  # noqa: F401
    INTEL_DB,
    INTEL_DIR,
    MANIFEST_FILE,
    IntelStore,
    get_intel_store,
    huorong_stream_fingerprint,
)