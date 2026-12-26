"""真机探针：BYOVD SHA-256 哈希拦截（含 65536 条上限的分块名单）是否在 R0 生效。

加载 DreamAVKernel 0.13.14，把 System32\\drivers 下一个**真实驱动副本**的
SHA-256 加入驱动哈希名单，再写服务的 ImagePath：

1. 名单为空：写入成功（对照）；
2. 加入哈希：同一 ImagePath 被内核拒绝（PermissionError）；
3. 清空哈希：写入恢复成功；
4. 在线全量名单（微软 + LOLDrivers，>1024 条）：分块 begin/add/commit 下发，
   内核 hash_count 与名单一致、max_hashes=65536；故意把探针哈希放在
   末尾，确认第 1024 条之后仍真实命中并拒绝；未提交的暂存名单不影响旧表。

全程使用独立测试服务键，结束后删除；不加载测试驱动。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import winreg
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SERVICE = "DreamAVKernelProbeHash"
TEST_SERVICE_KEY = r"SYSTEM\CurrentControlSet\Services\DreamAVHashProbe"
HASH_FILE = "dreamav_hash_probe.sys"


def _run(*args: str) -> tuple[int, str]:
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def _create_service(sys_path: Path) -> tuple[bool, str]:
    code, output = _run("sc.exe", "create", SERVICE, "type=", "kernel",
                        "start=", "demand", f"binPath={sys_path}")
    if code != 0 and "183" not in output and "already exists" not in output.lower():
        return False, output
    code, output = _run("sc.exe", "start", SERVICE)
    return code == 0, output


def _delete_service() -> None:
    for _ in range(3):
        _run("sc.exe", "stop", SERVICE)
        code, output = _run("sc.exe", "delete", SERVICE)
        if code == 0 or "1060" in output:
            break
        time.sleep(0.5)


def _delete_test_key() -> None:
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, TEST_SERVICE_KEY)
    except OSError:
        pass


def _write_image_path(value: str) -> str:
    try:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, TEST_SERVICE_KEY, 0,
                                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            winreg.SetValueEx(key, "ImagePath", 0, winreg.REG_EXPAND_SZ, value)
        return "ok"
    except PermissionError:
        return "denied"
    except OSError as exc:
        return f"other:{exc.winerror}:{exc.strerror}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--driver", default=str(
        ROOT / "bin" / "x64" / "Release" / "DreamAVKernelPackage" / "DreamAVKernel.sys"))
    args = parser.parse_args()

    from dreamav.elevation import is_admin

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {
        "ok": False, "started_at": datetime.now().astimezone().isoformat(),
        "checks": {}, "errors": [],
    }
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]

    source = Path(args.driver)
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    driver_target = system32 / "drivers" / f"{SERVICE}.sys"
    hash_target = system32 / "drivers" / HASH_FILE
    probe_source = system32 / "drivers" / "beep.sys"
    client = None
    try:
        checks["admin"] = is_admin()
        if not checks["admin"]:
            errors.append("需要管理员权限")
            return 1
        if not source.is_file() or not probe_source.is_file():
            errors.append(f"缺少驱动文件：{source} / {probe_source}")
            return 1

        shutil.copy2(source, driver_target)
        ok, output = _create_service(driver_target)
        checks["service_start"] = {"ok": ok, "output": output[-1200:]}
        if not ok:
            errors.append("驱动服务启动失败")
            return 1
        time.sleep(0.8)

        shutil.copy2(probe_source, hash_target)
        digest = hashlib.sha256(hash_target.read_bytes()).hexdigest()
        checks["probe_file"] = str(hash_target)
        checks["probe_sha256"] = digest

        from dreamav.r0.client import R0Client

        client = R0Client().open()
        checks["version"] = client.version()
        if not checks["version"].get("driver_hash_block"):
            errors.append("驱动版本不支持 driver_hash_block（需要 0.13.12）")
            return 1
        if not checks["version"].get("driver_hash_chunked"):
            errors.append("驱动版本不支持 driver_hash_chunked（需要 0.13.13+）")
            return 1
        if not (checks["version"].get("driver_hash_chunked")
                or checks["version"].get("driver_hash_bounded")):
            errors.append("驱动版本不支持分块驱动哈希（需要 0.13.13+）")
            return 1

        _delete_test_key()
        checks["policy"] = client.set_driver_policy([], [], True)
        checks["before_hash"] = _write_image_path(f"System32\\drivers\\{HASH_FILE}")
        _delete_test_key()
        if checks["before_hash"] != "ok":
            errors.append(f"哈希名单前的对照写入未成功：{checks['before_hash']}")

        checks["with_hash"] = client.set_driver_hashes([bytes.fromhex(digest)])
        checks["blocked_write"] = _write_image_path(f"System32\\drivers\\{HASH_FILE}")
        _delete_test_key()
        checks["policy_after_block"] = client.driver_policy()
        if checks["blocked_write"] != "denied":
            errors.append(f"命中 SHA-256 的 ImagePath 未被拒绝：{checks['blocked_write']}")

        checks["cleared"] = client.clear_driver_hashes()
        checks["after_clear"] = _write_image_path(f"System32\\drivers\\{HASH_FILE}")
        _delete_test_key()
        if checks["after_clear"] != "ok":
            errors.append(f"清空哈希后写入未恢复：{checks['after_clear']}")

        # 3) 在线全量名单：>1024 条分块上传，并验证第 1024 条之后仍能命中。
        from dreamav.guard.driver_blocklist import hashes as blocklist_hashes

        full = list(blocklist_hashes())
        probe_digest = bytes.fromhex(digest)
        full = [item for item in full if item != probe_digest]
        full.append(probe_digest)  # 放到末尾，确保索引 >= 1024
        checks["blocklist_count"] = len(full)
        checks["online_count"] = len(full)
        checks["probe_hash_index"] = len(full) - 1
        checks["chunked_upload"] = len(full) > 1024
        if len(full) <= 1024:
            errors.append(f"在线名单只有 {len(full)} 条，无法验证 >1024 分块容量")
        if full:
            full_status = client.set_driver_hashes(full)
            checks["online_status"] = full_status
            if int(full_status.get("hash_count") or 0) != len(full):
                errors.append(
                    f"在线名单未完整下发：{full_status.get('hash_count')}/{len(full)}")
            if int(full_status.get("max_hashes") or 0) != 65536:
                errors.append(
                    f"驱动上限不匹配 max_hashes={full_status.get('max_hashes')}，预期 65536")
            checks["full_listed_before_block"] = client.driver_policy()
            checks["blocked_tail_write"] = _write_image_path(
                f"System32\\drivers\\{HASH_FILE}")
            _delete_test_key()
            if checks["blocked_tail_write"] != "denied":
                errors.append(
                    f"名单末尾（索引 {len(full) - 1}）的探针哈希未被内核拦截："
                    f"{checks['blocked_tail_write']}")
            checks["full_policy_after_block"] = client.driver_policy()
            probe_bytes = bytes.fromhex(digest)
            if full:
                # 旧表在分块上传中途必须保持有效：开始新上传但不送最后一批。
                checks["staging_begin"] = {}
                try:
                    from dreamav.r0.client import (
                        IOCTL_ADD_DRIVER_HASHES,
                        IOCTL_BEGIN_DRIVER_HASHES,
                        _DriverHashBatchInput,
                        _DriverHashBeginInput,
                    )
                    begin = _DriverHashBeginInput()
                    begin.total = len(full)  # hint only
                    client._ioctl(IOCTL_BEGIN_DRIVER_HASHES, begin, 0)
                    batch = _DriverHashBatchInput()
                    batch.count = 1
                    for byte_index, byte in enumerate(probe_bytes):
                        batch.hashes[0][byte_index] = byte
                    client._ioctl(IOCTL_ADD_DRIVER_HASHES, batch, 0)
                    mid_status = client.driver_policy()
                    mid_blocked = _write_image_path(f"System32\\drivers\\{HASH_FILE}")
                    _delete_test_key()
                    checks["staging_begin"] = {
                        "hash_count_after_begin": mid_status.get("hash_count"),
                        "write_while_staging": mid_blocked,
                    }
                    if int(mid_status.get("hash_count") or 0) != len(full):
                        errors.append("开始分块上传时旧名单被提前清空")
                    if mid_blocked != "denied":
                        errors.append("分块上传未完成时旧名单失去拦截能力")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"分块暂存原子性检查失败：{type(exc).__name__}: {exc}")
            client.clear_driver_hashes()
            checks["after_full_clear"] = _write_image_path(
                f"System32\\drivers\\{HASH_FILE}")
            _delete_test_key()
            if checks["after_full_clear"] != "ok":
                errors.append("清空全量名单后写入未恢复")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        _delete_test_key()
        if client is not None:
            try:
                client.clear_driver_hashes()
                client.set_driver_policy([], [], False)
                client.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"策略清理失败：{type(exc).__name__}: {exc}")
        _delete_service()
        for path in (hash_target, driver_target):
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                errors.append(f"文件清理失败 {path}: {exc}")
        code, _output = _run("sc.exe", "query", SERVICE)
        checks["service_removed"] = code != 0 and not driver_target.exists() and not hash_target.exists()
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "errors": errors, "out": str(out_path)},
                         ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())
