"""加密保险库快照导出与完整性校验（第二位置灾备副本）。

边界
----
* 快照只复制 ``manifest.json``（含口令包裹的 DEK 与密文清单）及清单登记的
  ``items/*.dvlt`` 密文；**不需要也不导出**保险库口令、明文 DEK、原文件名、
  原始路径或资料明文。导出在主库锁定时也可执行。
* 快照目录写入同目标磁盘上的临时目录，逐文件 fsync、写 ``snapshot.json``
  完整性清单后再原子改名；失败清理临时目录，不覆盖已有快照。
* 默认给快照文件设置只读属性，减少误改/误删；这**不是**真正 WORM/不可变存储，
  同用户、管理员或勒索软件仍能清除属性并删除。请把快照复制到移动盘/另一台机器/
  受控网络位置后下线或设为不可变存储，并保留多份；DreamAV 不自动上传云端。
* 快照与主保险库共用同一独立口令；忘记口令无法恢复。快照不能防止主库当前
  解锁期间的同用户内存检查/管理员控制。
* 恢复：把快照中的 ``manifest.json`` 与 ``items/`` 复制到一个全新且为空的目录，
  以原口令解锁该目录。不要在已有保险库上直接覆盖。
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import stat
import time
from pathlib import Path
from typing import Any

from .user_vault import UserVault, VaultError, _is_hex

__all__ = [
    "SNAPSHOT_FORMAT", "SNAPSHOT_VERSION", "export_snapshot", "verify_snapshot",
    "snapshot_name",
]

SNAPSHOT_FORMAT = "dreamav-vault-snapshot"
SNAPSHOT_VERSION = 1
_CHUNK = 1024 * 1024
_MAX_SNAPSHOT_META = 4 * 1024 * 1024
_READ_ONLY = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)


def _is_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        int(getattr(info, "st_file_attributes", 0) or 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _sha256_file(path: Path, *, max_bytes: int | None = None) -> tuple[int, str]:
    size = 0
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if max_bytes is not None and size > max_bytes:
                raise VaultError("快照文件大小超过声明上限")
            digest.update(chunk)
    return size, digest.hexdigest()


def _cleanup_tree(path: Path) -> None:
    if not path.exists():
        return
    try:
        for root, _dirs, files in os.walk(path):
            for name in files:
                try:
                    os.chmod(Path(root) / name, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def snapshot_name(now: float | None = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(now if now is not None else time.time()))
    return f"DreamAV-Vault-Snapshot-{stamp}-{secrets.token_hex(3)}"


def _normalize_destination(destination: Path | str, vault: UserVault) -> Path:
    raw = str(destination or "").strip().strip("\"'")
    if not raw:
        raise VaultError("请先选择保存加密快照的目标文件夹")
    source = Path(os.path.expandvars(os.path.expanduser(raw)))
    try:
        info = source.lstat()
    except OSError as exc:
        raise VaultError("快照目标文件夹不存在或无法访问") from exc
    if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
        raise VaultError("快照目标必须是已有的普通本地文件夹（不支持符号链接/重解析点）")
    try:
        resolved = source.resolve()
        vault_root = vault.root.resolve()
    except OSError as exc:
        raise VaultError("无法解析快照目标或保险库路径") from exc
    if resolved == vault_root or resolved.is_relative_to(vault_root):
        raise VaultError("快照目标不能是保险库自身或其子目录")
    if vault_root.is_relative_to(resolved):
        raise VaultError("快照目标不能是包含保险库的上级目录；请另选独立文件夹")
    return resolved


def _set_readonly(path: Path) -> None:
    try:
        mode = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
        os.chmod(path, mode)
    except OSError:
        pass


def _write_snapshot_file(source: Path, destination: Path, expected_size: int,
                         *, copy_data: bool = True) -> tuple[str, int]:
    """流式复制/读取并返回 (sha256,size)；源必须是普通非重解析文件且大小匹配。"""
    try:
        info = source.lstat()
    except OSError as exc:
        raise VaultError("快照源文件缺失或无法访问") from exc
    if not stat.S_ISREG(info.st_mode) or _is_reparse(info):
        raise VaultError("快照源必须是普通本地文件，拒绝链接/重解析点")
    if stat.S_ISREG(info.st_mode) and info.st_size != expected_size:
        raise VaultError("快照源文件大小与保险库清单不一致")
    digest = hashlib.sha256()
    copied = 0
    try:
        with source.open("rb") as reader:
            writer = destination.open("xb") if copy_data else None
            try:
                while True:
                    chunk = reader.read(_CHUNK)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > expected_size:
                        raise VaultError("快照源文件在复制过程中变长，已中止")
                    digest.update(chunk)
                    if writer is not None:
                        writer.write(chunk)
                if copied != expected_size:
                    raise VaultError("快照源文件在复制过程中变短，已中止")
                if writer is not None:
                    writer.flush()
                    os.fsync(writer.fileno())
            finally:
                if writer is not None:
                    writer.close()
    except VaultError:
        raise
    except OSError as exc:
        raise VaultError(f"复制加密快照失败：{type(exc).__name__}") from exc
    return digest.hexdigest(), copied


def export_snapshot(vault: UserVault, destination_root: Path | str, *,
                    read_only: bool = True, now: float | None = None) -> dict[str, Any]:
    """将已加密清单与条目原子复制为独立快照；无需解锁，不读取明文密钥。"""
    destination = _normalize_destination(destination_root, vault)
    with vault._lock:
        try:
            root_info = vault.root.lstat()
            items_info = vault.items_dir.lstat()
            manifest_info = vault.manifest_path.lstat()
        except OSError as exc:
            raise VaultError("保险库目录或清单缺失，无法导出快照") from exc
        if (not stat.S_ISDIR(root_info.st_mode) or _is_reparse(root_info)
                or not stat.S_ISDIR(items_info.st_mode) or _is_reparse(items_info)
                or not stat.S_ISREG(manifest_info.st_mode) or _is_reparse(manifest_info)):
            raise VaultError("保险库目录、items 或清单不是普通本地文件/目录，已拒绝导出快照")
        manifest = vault._read_manifest()
        try:
            manifest_bytes = vault.manifest_path.read_bytes()
        except OSError as exc:
            raise VaultError("保险库清单无法读取") from exc
        if len(manifest_bytes) > 16 * 1024 * 1024:
            raise VaultError("保险库清单过大，已拒绝导出")
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        name = snapshot_name(now)
        final_dir = destination / name
        partial = destination / f".{name}.partial"
        try:
            os.mkdir(partial)
            items_dir = partial / "items"
            os.mkdir(items_dir)
            try:
                with (partial / "manifest.json").open("xb") as handle:
                    handle.write(manifest_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise VaultError(f"写入快照清单失败：{type(exc).__name__}") from exc
            files: list[dict[str, Any]] = [{
                "path": "manifest.json", "size": len(manifest_bytes), "sha256": manifest_sha,
            }]
            total = len(manifest_bytes)
            for item in manifest["items"]:
                for field, size_field in (("content_file", "content_bytes"),
                                          ("meta_file", "meta_bytes")):
                    filename = item[field]
                    if filename != Path(filename).name or "/" in filename or "\\" in filename:
                        raise VaultError("保险库清单中的文件名不安全，无法导出快照")
                    source = vault.items_dir / filename
                    target = items_dir / filename
                    digest, size = _write_snapshot_file(source, target, int(item[size_field]))
                    files.append({"path": "items/" + filename, "size": size, "sha256": digest})
                    total += size
            snapshot_meta = {
                "format": SNAPSHOT_FORMAT, "version": SNAPSHOT_VERSION,
                "created_at": float(now if now is not None else time.time()),
                "vault_id": manifest["vault_id"], "item_count": len(manifest["items"]),
                "file_count": len(files), "total_bytes": total,
                "read_only": bool(read_only), "files": files,
                "note": "加密保险库快照：仅含包裹后的DEK清单与密文；与主库共用口令。"
                        "只读属性仅防误改，不是不可变/离线/异地备份的替代。",
            }
            meta_path = partial / "snapshot.json"
            with meta_path.open("xb") as handle:
                handle.write((json.dumps(snapshot_meta, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            if read_only:
                for path in [meta_path, partial / "manifest.json", *items_dir.iterdir()]:
                    _set_readonly(path)
            try:
                os.rename(partial, final_dir)
            except OSError as exc:
                raise VaultError(f"提交快照目录失败：{type(exc).__name__}") from exc
        except Exception:
            _cleanup_tree(partial)
            raise
    return {
        "ok": True, "snapshot_dir": str(final_dir), "name": name,
        "item_count": len(manifest["items"]), "file_count": len(files),
        "total_bytes": total, "manifest_sha256": manifest_sha,
        "read_only": bool(read_only),
        "note": "已导出加密快照。请将整个快照目录复制到移动盘/另一位置并保留多份；只读属性不等于不可变存储。",
    }


def _safe_snapshot_relative(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or len(rel) > 300 or "\x00" in rel:
        return False
    if rel == "manifest.json":
        return True
    if not rel.startswith("items/"):
        return False
    name = rel[len("items/"):]
    return bool(name == Path(name).name and "/" not in name and "\\" not in name
                and (name.endswith(".dvlt") or name.endswith(".meta.dvlt")))


def verify_snapshot(snapshot_dir: Path | str) -> dict[str, Any]:
    """校验快照清单/文件哈希/清单与密文一致性；不修改快照。"""
    target = Path(snapshot_dir)
    errors: list[str] = []
    result: dict[str, Any] = {"ok": False, "snapshot_dir": str(target), "item_count": 0,
                              "total_bytes": 0, "file_count": 0, "errors": errors}

    def fail(message: str) -> dict[str, Any]:
        if not errors:
            errors.append(message)
        return result

    try:
        info = target.lstat()
    except OSError:
        return fail("快照目录不存在或无法访问")
    if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
        return fail("快照路径必须是普通本地目录")
    try:
        items_info = (target / "items").lstat()
        if not stat.S_ISDIR(items_info.st_mode) or _is_reparse(items_info):
            return fail("快照缺少普通 items 目录")
    except OSError:
        return fail("快照缺少 items 目录")
    meta_path = target / "snapshot.json"
    try:
        meta_info = meta_path.lstat()
        if not stat.S_ISREG(meta_info.st_mode) or _is_reparse(meta_info) or meta_info.st_size > _MAX_SNAPSHOT_META:
            return fail("snapshot.json 缺失、类型异常或过大")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return fail("snapshot.json 无法读取或不是有效 JSON")
    if (not isinstance(meta, dict) or meta.get("format") != SNAPSHOT_FORMAT
            or meta.get("version") != SNAPSHOT_VERSION):
        return fail("快照格式或版本不受支持")
    files = meta.get("files")
    if (not isinstance(files, list) or not files or len(files) > 100_002
            or not isinstance(meta.get("file_count"), int) or meta.get("file_count") != len(files)
            or type(meta.get("item_count")) is not int or meta["item_count"] < 0
            or not isinstance(meta.get("vault_id"), str) or not _is_hex(meta.get("vault_id"), 32)
            or type(meta.get("total_bytes")) is not int or meta["total_bytes"] < 0):
        return fail("快照元数据字段无效")
    seen: set[str] = set()
    declared_total = 0
    valid_files: list[dict[str, Any]] = []
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
            return fail("快照文件条目格式无效")
        rel, size, digest = entry["path"], entry["size"], entry["sha256"]
        if not _safe_snapshot_relative(rel) or rel in seen:
            return fail("快照包含不安全或重复的相对路径")
        if type(size) is not int or size < 0 or size > 1024 ** 4 or not _is_hex(digest, 64):
            return fail("快照文件大小或哈希格式无效")
        seen.add(rel)
        declared_total += size
        valid_files.append(entry)
    if declared_total != meta["total_bytes"]:
        return fail("快照总大小与文件清单不一致")
    if "manifest.json" not in seen:
        return fail("快照缺少 manifest.json")
    actual_files: set[str] = set()
    try:
        for root, dirs, names in os.walk(target):
            # 不跟随符号链接/目录重解析点。
            for dname in list(dirs):
                dinfo = (Path(root) / dname).lstat()
                if _is_reparse(dinfo):
                    return fail("快照包含重解析点/符号链接目录")
                rel_dir = (Path(root) / dname).relative_to(target).as_posix()
                if rel_dir != "items":
                    return fail("快照包含未登记的目录")
            for name in names:
                path = Path(root) / name
                file_info = path.lstat()
                if not stat.S_ISREG(file_info.st_mode) or _is_reparse(file_info):
                    return fail("快照包含非普通文件或符号链接")
                rel = path.relative_to(target).as_posix()
                if rel != "snapshot.json":
                    actual_files.add(rel)
        declared_paths = {entry["path"] for entry in valid_files}
        if actual_files != declared_paths:
            return fail("快照目录内容与完整性清单不一致（存在缺失或未登记文件）")
    except OSError:
        return fail("无法遍历快照目录")
    for entry in valid_files:
        path = target / entry["path"]
        try:
            size, digest = _sha256_file(path, max_bytes=entry["size"])
        except Exception:
            return fail(f"读取快照文件失败：{entry['path']}")
        if size != entry["size"] or digest != entry["sha256"]:
            return fail(f"快照文件哈希/大小不匹配：{entry['path']}")
    # 用 UserVault 的严格清单校验核对清单内的 items 与密文清单一致。
    try:
        manifest = UserVault(root=target)._read_manifest()
    except VaultError as exc:
        return fail(f"快照内保险库清单无效：{exc}")
    if manifest["vault_id"] != meta["vault_id"]:
        return fail("快照清单与元数据的保险库标识不一致")
    if len(manifest["items"]) != meta["item_count"]:
        return fail("快照条目数与清单不一致")
    expected_paths = {"manifest.json"}
    for item in manifest["items"]:
        expected_paths.add("items/" + item["content_file"])
        expected_paths.add("items/" + item["meta_file"])
    if expected_paths != seen:
        return fail("快照文件集合与保险库清单登记不一致")
    result.update({
        "ok": True, "item_count": len(manifest["items"]), "total_bytes": declared_total,
        "file_count": len(valid_files), "errors": [], "read_only": bool(meta.get("read_only")),
        "created_at": meta.get("created_at"), "vault_id": manifest["vault_id"],
        "note": "完整性清单、文件 SHA-256 与保险库密文清单已核对；用于发现缺失/损坏/误改，"
                "不验证口令，也不具备数字签名或防恶意重写能力（能写整个快照目录者可同时改写校验文件）。",
    })
    return result
