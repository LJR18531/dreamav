"""后量子密码原语：混合 KEM、ML-DSA 签名与 Windows DPAPI 密钥保护。

- 隔离区加密：X25519 + ML-KEM-768 双共享秘密 → HKDF-SHA256 → AES-256-GCM。
  即使其中一种算法未来被攻破，另一种仍提供机密性（hybrid）。
- 规则/清单签名：ML-DSA-65（FIPS 204）签名，公钥可分发，私钥用 DPAPI 保护。
- 私钥落盘前用 DPAPI（当前 Windows 用户上下文）包裹；复制到其他账户/机器
  无法直接解封。DPAPI 不可用时上层必须明确降级或失败，不静默存明文私钥。
- 默认使用 Rust 核心（``rust/dreamav-core``，FIPS 203/204 实现）执行所有
  后量子原语，信封/密钥字节格式与 Python 后端完全互通；Rust 库不可用时
  自动回退 Python ``cryptography``，也可用 ``DREAMAV_PQ_BACKEND=python|rust``
  或函数参数强制选择。
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import rust_core

HYBRID_SCHEME = "x25519+mlkem768/hkdf-sha256/aes-256-gcm"
MLDSA_SCHEME = "ml-dsa-65"
_PQ_BACKEND_ENV = "DREAMAV_PQ_BACKEND"
_DPAPI_ENTROPY = b"DreamAV-PQ-Vault-v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class PQCryptoError(RuntimeError):
    pass


class PQUnavailable(PQCryptoError):
    pass


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(str(value), validate=True)
    except Exception as exc:
        raise PQCryptoError("base64 数据无效") from exc


# --------------------------------------------------------------------- backend
def resolve_backend(backend: str | None = None) -> str:
    """Resolve ``auto`` / ``rust`` / ``python`` to a concrete PQ backend."""
    raw = str(backend if backend is not None else os.environ.get(_PQ_BACKEND_ENV, "auto") or "auto")
    mode = raw.strip().lower()
    if mode in ("python", "py", "fallback"):
        return "python"
    if mode in ("rust", "rs", "core"):
        if not rust_core.available():
            raise PQUnavailable(f"Rust 后量子后端不可用：{rust_core.load_error()}")
        return "rust"
    if mode in ("auto", "default", ""):
        return "rust" if rust_core.available() else "python"
    raise PQCryptoError(f"未知后量子后端：{raw}（可选 auto/rust/python）")


def pq_backend(backend: str | None = None) -> str:
    return resolve_backend(backend)


def pq_status() -> dict[str, Any]:
    """Report the active PQ backend without creating keys or touching DPAPI."""
    preferred = str(os.environ.get(_PQ_BACKEND_ENV, "auto") or "auto").strip().lower()
    rust = rust_core.status()
    try:
        active = resolve_backend()
    except PQCryptoError:
        active = "unavailable"
    return {
        "preferred": preferred,
        "active": active,
        "rust_available": bool(rust.get("available")),
        "rust": rust,
        "hybrid_scheme": HYBRID_SCHEME,
        "mldsa_scheme": MLDSA_SCHEME,
        "dpapi_available": dpapi_available(),
    }


# --------------------------------------------------------------------- DPAPI
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> tuple[_DATA_BLOB, Any]:
    buffer = ctypes.create_string_buffer(data, len(data) or 1)
    return _DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer


def dpapi_available() -> bool:
    if os.name != "nt":
        return False
    try:
        return hasattr(ctypes, "windll") and bool(ctypes.windll.crypt32)
    except Exception:
        return False


def _dpapi(data: bytes, *, protect: bool) -> bytes:
    if not dpapi_available():
        raise PQUnavailable("DPAPI 不可用（仅支持 Windows 当前用户上下文）")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, in_buffer = _blob(data)
    entropy_blob, entropy_buffer = _blob(_DPAPI_ENTROPY)
    out_blob = _DATA_BLOB()
    description = ctypes.c_wchar_p("DreamAV PQ vault")
    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob), description, ctypes.byref(entropy_blob),
            None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob))
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob), None, ctypes.byref(entropy_blob),
            None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob))
    _ = (in_buffer, entropy_buffer)
    if not ok:
        raise PQCryptoError(f"DPAPI {'加密' if protect else '解密'}失败，"
                            f"错误码 {ctypes.get_last_error()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


# --------------------------------------------------------------------- hybrid KEM
def generate_hybrid_keypair(*, backend: str | None = None) -> dict[str, bytes]:
    mode = resolve_backend(backend)
    if mode == "rust":
        try:
            material = rust_core.call("pq.keygen")
            return {
                "x25519_private": b64d(str(material["x25519_private"])),
                "x25519_public": b64d(str(material["x25519_public"])),
                "mlkem_private": b64d(str(material["mlkem_private"])),
                "mlkem_public": b64d(str(material["mlkem_public"])),
            }
        except rust_core.RustCoreError as exc:
            raise PQCryptoError(f"Rust 生成混合密钥失败：{exc}") from exc
    x_private = x25519.X25519PrivateKey.generate()
    ml_private = mlkem.MLKEM768PrivateKey.generate()
    return {
        "x25519_private": x_private.private_bytes_raw(),
        "x25519_public": x_private.public_key().public_bytes_raw(),
        "mlkem_private": ml_private.private_bytes_raw(),
        "mlkem_public": ml_private.public_key().public_bytes_raw(),
    }


def _derive_key(shared_x: bytes, shared_ml: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"DreamAV-Hybrid-KEM-v1").derive(shared_x + shared_ml)


def seal_hybrid(data: bytes, *, x25519_public: bytes, mlkem_public: bytes,
                aad: bytes = b"", backend: str | None = None) -> dict[str, str]:
    if not data:
        raise PQCryptoError("不能封装空数据")
    mode = resolve_backend(backend)
    if mode == "rust":
        try:
            result = rust_core.call(
                "pq.hybrid_seal",
                data=b64e(bytes(data)),
                x25519_public=b64e(bytes(x25519_public)),
                mlkem_public=b64e(bytes(mlkem_public)),
                aad=b64e(bytes(aad)),
            )
            return {key: str(result[key]) for key in (
                "scheme", "x25519_ephemeral_public", "mlkem_ciphertext",
                "salt", "nonce", "ciphertext")}
        except rust_core.RustCoreError as exc:
            raise PQCryptoError(str(exc)) from exc
    ephemeral = x25519.X25519PrivateKey.generate()
    peer_x = x25519.X25519PublicKey.from_public_bytes(x25519_public)
    shared_x = ephemeral.exchange(peer_x)
    peer_ml = mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_public)
    shared_ml, kem_ciphertext = peer_ml.encapsulate()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(shared_x, shared_ml, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return {
        "scheme": HYBRID_SCHEME,
        "x25519_ephemeral_public": b64e(ephemeral.public_key().public_bytes_raw()),
        "mlkem_ciphertext": b64e(kem_ciphertext),
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def open_hybrid(envelope: dict[str, Any], *, x25519_private: bytes,
                mlkem_private: bytes, aad: bytes = b"",
                backend: str | None = None) -> bytes:
    mode = resolve_backend(backend)
    if mode == "rust":
        try:
            result = rust_core.call(
                "pq.hybrid_open",
                envelope=dict(envelope),
                x25519_private=b64e(bytes(x25519_private)),
                mlkem_private=b64e(bytes(mlkem_private)),
                aad=b64e(bytes(aad)),
            )
            return b64d(str(result["data"]))
        except rust_core.RustCoreError as exc:
            raise PQCryptoError(str(exc)) from exc
    if envelope.get("scheme") != HYBRID_SCHEME:
        raise PQCryptoError(f"不支持的混合 KEM 方案：{envelope.get('scheme')}")
    try:
        ephemeral_public = x25519.X25519PublicKey.from_public_bytes(
            b64d(envelope["x25519_ephemeral_public"]))
        shared_x = x25519.X25519PrivateKey.from_private_bytes(
            x25519_private).exchange(ephemeral_public)
        shared_ml = mlkem.MLKEM768PrivateKey.from_seed_bytes(
            mlkem_private).decapsulate(b64d(envelope["mlkem_ciphertext"]))
        salt = b64d(envelope["salt"])
        nonce = b64d(envelope["nonce"])
        key = _derive_key(shared_x, shared_ml, salt)
        return AESGCM(key).decrypt(nonce, b64d(envelope["ciphertext"]), aad)
    except PQCryptoError:
        raise
    except Exception as exc:
        raise PQCryptoError(f"混合 KEM 解封失败：{exc}") from exc


# --------------------------------------------------------------------- ML-DSA
def mldsa_keypair(*, backend: str | None = None) -> dict[str, bytes]:
    mode = resolve_backend(backend)
    if mode == "rust":
        try:
            result = rust_core.call("pq.mldsa_keygen")
            return {"private": b64d(str(result["private"])),
                    "public": b64d(str(result["public"]))}
        except rust_core.RustCoreError as exc:
            raise PQCryptoError(f"Rust 生成 ML-DSA 密钥失败：{exc}") from exc
    private = mldsa.MLDSA65PrivateKey.generate()
    return {"private": private.private_bytes_raw(),
            "public": private.public_key().public_bytes_raw()}


def mldsa_sign(message: bytes, private_raw: bytes, *,
               backend: str | None = None) -> bytes:
    mode = resolve_backend(backend)
    if mode == "rust":
        try:
            result = rust_core.call(
                "pq.mldsa_sign", message=b64e(bytes(message)),
                private=b64e(bytes(private_raw)))
            return b64d(str(result["signature"]))
        except rust_core.RustCoreError as exc:
            raise PQCryptoError(f"ML-DSA 私钥无效：{exc}") from exc
    try:
        key = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_raw)
    except Exception as exc:
        raise PQCryptoError(f"ML-DSA 私钥无效：{exc}") from exc
    return key.sign(message)


def mldsa_verify(message: bytes, signature: bytes, public_raw: bytes, *,
                 backend: str | None = None) -> bool:
    try:
        mode = resolve_backend(backend)
    except PQCryptoError:
        return False
    if mode == "rust":
        try:
            result = rust_core.call(
                "pq.mldsa_verify", message=b64e(bytes(message)),
                signature=b64e(bytes(signature)), public=b64e(bytes(public_raw)))
            return bool(result.get("valid"))
        except Exception:  # noqa: BLE001 - 校验类接口按契约返回 False
            return False
    try:
        key = mldsa.MLDSA65PublicKey.from_public_bytes(public_raw)
        key.verify(signature, message)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------- vault
class PQVault:
    """隔离区/规则签名使用的本地密钥库。

    公钥明文保存，私钥先 DPAPI 包裹再写入 JSON；文件权限继承数据目录。
    """

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.path = self.root / "pq_vault.json"
        self._data: dict[str, Any] | None = None

    @staticmethod
    def _wrap(private: bytes) -> str:
        return b64e(_dpapi(private, protect=True))

    @staticmethod
    def _unwrap(value: str) -> bytes:
        return _dpapi(b64d(value), protect=False)

    def load(self) -> dict[str, Any]:
        if self._data is not None:
            return self._data
        if self.path.is_file():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise PQCryptoError(f"PQ 密钥库损坏：{exc}") from exc
            if not isinstance(data, dict) or data.get("version") != 1:
                raise PQCryptoError("PQ 密钥库版本不受支持")
            self._data = data
            return data
        if not dpapi_available():
            raise PQUnavailable("创建 PQ 密钥库需要 Windows DPAPI")
        hybrid = generate_hybrid_keypair()
        signer = mldsa_keypair()
        data = {
            "version": 1,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "hybrid": {
                "x25519_public": b64e(hybrid["x25519_public"]),
                "mlkem_public": b64e(hybrid["mlkem_public"]),
                "x25519_private_dpapi": self._wrap(hybrid["x25519_private"]),
                "mlkem_private_dpapi": self._wrap(hybrid["mlkem_private"]),
            },
            "mldsa": {
                "public": b64e(signer["public"]),
                "private_dpapi": self._wrap(signer["private"]),
            },
        }
        self.root.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(temp, self.path)
        self._data = data
        return data

    def hybrid_public(self) -> tuple[bytes, bytes]:
        data = self.load()["hybrid"]
        return b64d(data["x25519_public"]), b64d(data["mlkem_public"])

    def hybrid_private(self) -> tuple[bytes, bytes]:
        data = self.load()["hybrid"]
        return (self._unwrap(data["x25519_private_dpapi"]),
                self._unwrap(data["mlkem_private_dpapi"]))

    def mldsa_public(self) -> bytes:
        return b64d(self.load()["mldsa"]["public"])

    def mldsa_private(self) -> bytes:
        return self._unwrap(self.load()["mldsa"]["private_dpapi"])
