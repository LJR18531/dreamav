"""后量子签名的 YARA 规则清单。

- 清单包含每个规则文件的相对路径、大小、SHA256；
- 用 ML-DSA-65（FIPS 204）签名，公钥/私钥存放在 ``data/rules/pq_vault.json``，
  私钥由 Windows DPAPI 保护；
- ``verify`` 同时校验签名和文件哈希，任何改动/新增/删除都会被发现。

默认 YaraEngine 不强制要求签名（用户已有规则库只读引用）；可在打包/发布流程中
用 ``python -m dreamav rules sign`` 生成清单，再在审计/验收时 ``rules verify``。
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..crypto.pq import MLDSA_SCHEME, PQVault, mldsa_sign, mldsa_verify
from .audit import discover_rule_files

MANIFEST_NAME = "rules_manifest.json"
SIGNATURE_NAME = "rules_manifest.sig"


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def build_manifest(dirs: Iterable[Path | str] | Path | str | None = None,
                   *, base: Path | str | None = None) -> dict[str, Any]:
    base_path = Path(base) if base else Path.cwd()
    files = discover_rule_files(dirs)
    items: list[dict[str, Any]] = []
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        try:
            relative = str(path.resolve().relative_to(base_path.resolve()))
        except ValueError:
            relative = str(path)
        items.append({
            "path": relative.replace("\\", "/"),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    return {
        "version": 1,
        "scheme": MLDSA_SCHEME,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "base": str(base_path.resolve()),
        "files": items,
    }


def sign(dirs: Iterable[Path | str] | Path | str | None,
         *, vault_root: Path | str, manifest_path: Path | str,
         signature_path: Path | str | None = None,
         base: Path | str | None = None) -> dict[str, Any]:
    manifest = build_manifest(dirs, base=base)
    payload = _canonical(manifest)
    vault = PQVault(vault_root)
    signature = mldsa_sign(payload, vault.mldsa_private())
    manifest_file = Path(manifest_path)
    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                             encoding="utf-8")
    sig_file = Path(signature_path) if signature_path else manifest_file.with_name(SIGNATURE_NAME)
    sig_file.write_bytes(base64.b64encode(signature))
    return {
        "ok": True,
        "manifest": str(manifest_file),
        "signature": str(sig_file),
        "files": len(manifest["files"]),
        "public_key": base64.b64encode(vault.mldsa_public()).decode("ascii"),
    }


def verify(dirs: Iterable[Path | str] | Path | str | None,
           *, vault_root: Path | str, manifest_path: Path | str,
           signature_path: Path | str | None = None,
           base: Path | str | None = None) -> dict[str, Any]:
    manifest_file = Path(manifest_path)
    sig_file = Path(signature_path) if signature_path else manifest_file.with_name(SIGNATURE_NAME)
    errors: list[str] = []
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "errors": [f"清单读取失败：{exc}"]}
    try:
        signature = base64.b64decode(sig_file.read_bytes(), validate=True)
    except (OSError, ValueError) as exc:
        return {"ok": False, "errors": [f"签名读取失败：{exc}"]}
    try:
        public = PQVault(vault_root).mldsa_public()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "errors": [f"公钥读取失败：{exc}"]}
    if not mldsa_verify(_canonical(manifest), signature, public):
        errors.append("ML-DSA 签名校验失败：清单被篡改或公钥不匹配")
    expected = {item["path"]: item for item in manifest.get("files") or []}
    base_path = Path(base) if base else Path(manifest.get("base") or Path.cwd())
    actual_paths: set[str] = set()

    for path in discover_rule_files(dirs):
        try:
            relative = str(path.resolve().relative_to(base_path.resolve()))
        except ValueError:
            relative = str(path)
        key = relative.replace("\\", "/")
        actual_paths.add(key)
        item = expected.get(key)
        if item is None:
            errors.append(f"清单外新增规则：{key}")
            continue
        data = path.read_bytes()
        if len(data) != int(item.get("size") or -1):
            errors.append(f"大小不符：{key}")
        if hashlib.sha256(data).hexdigest() != item.get("sha256"):
            errors.append(f"SHA-256 不符：{key}")
    for key in expected:
        if key not in actual_paths:
            errors.append(f"规则缺失：{key}")
    return {"ok": not errors, "errors": errors,
            "files": len(actual_paths), "manifest": str(manifest_file)}
