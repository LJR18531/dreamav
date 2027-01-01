"""后量子密码证书（ML-DSA-65 签名，可选携带 ML-KEM-768 公钥）。

证书是真实可校验的 DER X.509 v3 结构，由 Rust 核心 ``dreamav-core`` 签发与
验证：

- ``signatureAlgorithm`` = id-alg-ml-dsa-65（2.16.840.1.101.3.4.3.18）
- ``subjectPublicKeyInfo`` = 原始 ML-DSA-65 公钥（1952 字节）
- 扩展 ``1.3.6.1.4.1.57264.1.1`` = 包装成 SubjectPublicKeyInfo 的
  ML-KEM-768 封装公钥（1184 字节），用于混合 KEM 证书发现

说明：这是 DreamAV 自主实现、可完整签发/校验的后量子证书格式；主流 TLS
栈尚未普遍接受 ML-DSA 证书，因此不宣称可被浏览器直接信任。
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

from .. import rust_core
from .pq import PQCryptoError, PQUnavailable, b64d, b64e, resolve_backend

_PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
_PEM_END = "-----END CERTIFICATE-----"


def _ensure_rust(backend: str | None = None) -> None:
    mode = resolve_backend(backend)
    if mode != "rust":
        raise PQUnavailable("后量子证书签发/验证需要 Rust 核心（DREAMAV_PQ_BACKEND=rust）")
    if not rust_core.available():
        raise PQUnavailable(f"Rust 核心不可用：{rust_core.load_error()}")


def _as_b64(value: bytes | bytearray | str) -> str:
    if isinstance(value, (bytes, bytearray)):
        return b64e(bytes(value))
    text = str(value or "").strip()
    if text.startswith(_PEM_BEGIN):
        return b64e(decode_pem(text))
    return text


def _decode_der(value: bytes | bytearray | str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if raw.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
            return decode_pem(raw.decode("ascii", "replace"))
        return raw
    text = str(value or "").strip()
    if text.startswith(_PEM_BEGIN):
        return decode_pem(text)
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise PQCryptoError("证书 DER 数据无效") from exc


def encode_pem(der: bytes) -> str:
    body = base64.b64encode(bytes(der)).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([_PEM_BEGIN, *lines, _PEM_END]) + "\n"


def decode_pem(pem: str | bytes) -> bytes:
    text = pem.decode("ascii", "replace") if isinstance(pem, (bytes, bytearray)) else str(pem)
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.strip().startswith("-----")]
    try:
        return base64.b64decode("".join(lines), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise PQCryptoError("PEM 证书数据无效") from exc


def self_sign_certificate(
    subject: str,
    *,
    issuer: str | None = None,
    serial: int = 1,
    validity_days: int = 365,
    include_mlkem: bool = True,
    backend: str | None = None,
) -> dict[str, Any]:
    """Generate fresh ML-DSA-65 (and optional ML-KEM-768) keys and a self-signed cert."""
    _ensure_rust(backend)
    subject = str(subject or "").strip()
    if not subject:
        return {"ok": False, "error": "subject 不能为空"}
    issuer = str(issuer or subject).strip() or subject
    try:
        result = rust_core.call(
            "pq.cert_self_sign",
            subject=subject,
            issuer=issuer,
            serial=max(1, int(serial)),
            validity_days=max(1, min(int(validity_days), 3650)),
            include_mlkem=bool(include_mlkem),
        )
    except rust_core.RustCoreError as exc:
        raise PQCryptoError(str(exc)) from exc
    result = dict(result)
    result["pem"] = encode_pem(b64d(result["der"]))
    return result


def issue_certificate(
    subject: str,
    subject_public: bytes | str,
    issuer_private: bytes | str,
    *,
    issuer: str = "DreamAV PQ Root",
    serial: int = 1,
    validity_days: int | None = 365,
    not_before: int | None = None,
    not_after: int | None = None,
    mlkem_public: bytes | str | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Issue a certificate for ``subject_public`` signed by ``issuer_private``."""
    _ensure_rust(backend)
    subject = str(subject or "").strip()
    issuer = str(issuer or "DreamAV PQ Root").strip()
    if not subject:
        return {"ok": False, "error": "subject 不能为空"}
    fields: dict[str, Any] = {
        "subject": subject,
        "issuer": issuer,
        "serial": max(1, int(serial)),
        "subject_public": _as_b64(subject_public),
        "issuer_private": _as_b64(issuer_private),
    }
    if validity_days is not None:
        fields["validity_days"] = max(1, min(int(validity_days), 3650))
    if not_before is not None:
        fields["not_before"] = int(not_before)
    if not_after is not None:
        fields["not_after"] = int(not_after)
    if mlkem_public:
        fields["mlkem_public"] = _as_b64(mlkem_public)
    try:
        result = rust_core.call("pq.cert_issue", **fields)
    except rust_core.RustCoreError as exc:
        raise PQCryptoError(str(exc)) from exc
    result = dict(result)
    result["pem"] = encode_pem(b64d(result["der"]))
    return result


def parse_certificate(der: bytes | bytearray | str, *, backend: str | None = None) -> dict[str, Any]:
    _ensure_rust(backend)
    raw = _decode_der(der)
    try:
        return dict(rust_core.call("pq.cert_parse", der=b64e(raw)))
    except rust_core.RustCoreError as exc:
        raise PQCryptoError(str(exc)) from exc


def verify_certificate(
    der: bytes | bytearray | str,
    *,
    issuer_public: bytes | bytearray | str | None = None,
    now: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Verify certificate signature. Without issuer_public, checks self-signature."""
    _ensure_rust(backend)
    raw = _decode_der(der)
    fields: dict[str, Any] = {"der": b64e(raw)}
    if issuer_public is not None:
        fields["issuer_public"] = _as_b64(issuer_public)
    if now is not None:
        fields["now"] = int(now)
    try:
        result = dict(rust_core.call("pq.cert_verify", **fields))
    except rust_core.RustCoreError as exc:
        raise PQCryptoError(str(exc)) from exc
    info = result.get("info") or {}
    signature_valid = bool(result.get("signature_valid", result.get("valid")))
    result["signature_valid"] = signature_valid
    result["valid"] = bool(signature_valid and result.get("within_validity") is not False)
    result["self_signed"] = bool(info.get("issuer") == info.get("subject"))
    result["pem"] = encode_pem(raw)
    return result


def issue_chain(
    subject: str,
    *,
    issuer: str = "DreamAV PQ Root",
    validity_days: int = 365,
    root_validity_days: int = 3650,
    serial: int = 1,
    include_mlkem: bool = True,
    backend: str | None = None,
) -> dict[str, Any]:
    """Create a root CA plus a leaf certificate signed by the root (both real ML-DSA-65)."""
    _ensure_rust(backend)
    subject = str(subject or "").strip()
    issuer = str(issuer or "DreamAV PQ Root").strip()
    root = self_sign_certificate(
        issuer, issuer=issuer, serial=1, validity_days=root_validity_days,
        include_mlkem=False, backend=backend,
    )
    try:
        leaf_material = rust_core.call("pq.keygen")
    except rust_core.RustCoreError as exc:
        raise PQCryptoError(str(exc)) from exc
    leaf = issue_certificate(
        subject,
        leaf_material["mldsa_public"],
        root["mldsa_private"],
        issuer=issuer,
        serial=max(1, int(serial)),
        validity_days=max(1, int(validity_days)),
        mlkem_public=leaf_material["mlkem_public"] if include_mlkem else None,
        backend=backend,
    )
    verification = verify_certificate(
        leaf["der"], issuer_public=root["mldsa_public"], backend=backend,
    )
    return {
        "root": root,
        "leaf": leaf,
        "leaf_private": leaf_material["mldsa_private"],
        "leaf_public": leaf_material["mldsa_public"],
        "leaf_mlkem_private": leaf_material["mlkem_private"] if include_mlkem else None,
        "leaf_mlkem_public": leaf_material["mlkem_public"] if include_mlkem else None,
        "verification": verification,
    }


def save_certificate(der: bytes | str, path: str | os.PathLike[str]) -> str:
    """Persist a certificate as PEM and return the written path."""
    raw = _decode_der(der)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(encode_pem(raw), encoding="ascii")
    return str(target)


def load_certificate(path: str | os.PathLike[str]) -> bytes:
    return decode_pem(Path(path).read_text(encoding="ascii"))


__all__ = [
    "decode_pem",
    "encode_pem",
    "issue_certificate",
    "issue_chain",
    "load_certificate",
    "parse_certificate",
    "save_certificate",
    "self_sign_certificate",
    "verify_certificate",
]