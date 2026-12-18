"""从 theZoo（GitHub）按需下载真实恶意样本包。

为什么按需而不是整仓 clone：仓库 1.1 GB，其中还有源码与超大样本；
我们真正需要的是**家族多样性**（每个家族一个样本），按体积从小到大挑选
就能用很小的流量覆盖上百个家族。

安全约定：
- 样本始终以 zip 形式落盘（theZoo 自带密码 "infected"），不解压出明文 exe；
- 训练/扫描时在内存中解压读取，见 dreamav/data/corpus.py；
- 不执行任何样本。
"""

from __future__ import annotations

import json
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

API = "https://api.github.com/repos/ytisf/theZoo/git/trees/master?recursive=1"
RAW = "https://raw.githubusercontent.com/ytisf/theZoo/master/"
PASSWORD = b"infected"
UA = {"User-Agent": "dreamav-research"}


def fetch_tree() -> list[dict]:
    req = urllib.request.Request(API, headers=UA)
    with urllib.request.urlopen(req, timeout=90) as response:
        return json.load(response)["tree"]


def pick(tree: list[dict], max_samples: int, max_bytes: int, budget_bytes: int) -> list[dict]:
    zips = [
        t for t in tree
        if t["path"].startswith("malware/Binaries/")
        and t["path"].lower().endswith(".zip")
        and 0 < t.get("size", 0) <= max_bytes
    ]
    # 每个家族一个样本，按体积升序 → 同样的流量覆盖最多家族
    zips.sort(key=lambda t: t.get("size", 0))
    chosen: list[dict] = []
    total = 0
    for item in zips:
        if len(chosen) >= max_samples or total + item["size"] > budget_bytes:
            break
        chosen.append(item)
        total += item["size"]
    return chosen


def download(item: dict, out_dir: Path) -> tuple[bool, int, str]:
    family = item["path"].split("/")[2]
    name = Path(item["path"]).name
    target = out_dir / f"{family}__{name}"
    if target.exists() and target.stat().st_size == item.get("size"):
        return True, target.stat().st_size, "已存在"
    url = RAW + urllib.parse.quote(item["path"])
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=120) as response:
            data = response.read()
    except Exception as exc:
        return False, 0, f"下载失败 {type(exc).__name__}"
    target.write_bytes(data)
    return True, len(data), "OK"


def verify(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if not infos:
                return False
            # 加密包必须用密码才能读
            zf.read(infos[0].filename, pwd=PASSWORD)
            return True
    except Exception:
        return False


def main() -> int:
    out_dir = Path(r"E:\le\0Safe\my2dream\data\raw\thezoo")
    out_dir.mkdir(parents=True, exist_ok=True)
    max_samples = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    budget_mb = int(sys.argv[2]) if len(sys.argv) > 2 else 150

    print(f"[theZoo] 读取仓库树 ...")
    tree = fetch_tree()
    chosen = pick(tree, max_samples, max_bytes=3 * 1024 * 1024, budget_bytes=budget_mb * 1024 * 1024)
    planned = sum(t.get("size", 0) for t in chosen)
    print(f"[theZoo] 计划下载 {len(chosen)} 个样本，约 {planned / 1e6:.1f} MB")

    ok = fail = 0
    done_bytes = 0
    for index, item in enumerate(chosen, start=1):
        success, size, note = download(item, out_dir)
        done_bytes += size
        if success:
            ok += 1
        else:
            fail += 1
            print(f"  [{index}/{len(chosen)}] {note}: {item['path']}")
        if index % 10 == 0 or index == len(chosen):
            print(f"  [{index}/{len(chosen)}] 累计 {done_bytes / 1e6:.1f} MB，失败 {fail}", flush=True)

    print("[theZoo] 校验密码与完整性 ...")
    files = sorted(out_dir.glob("*.zip"))
    good = bad = 0
    for path in files:
        if verify(path):
            good += 1
        else:
            bad += 1
            path.unlink(missing_ok=True)
    print(f"[theZoo] 完成：可用 {good} 个，删除损坏 {bad} 个，目录 {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
