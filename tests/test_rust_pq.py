"""Rust 核心、后量子密码/证书与扫描加速测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.crypto import pq, pq_cert
from dreamav.crypto.pq import HYBRID_SCHEME, PQCryptoError, PQUnavailable
from dreamav.guard.advanced_defense import AdvancedDefenseCenter
from dreamav.guard.network_privacy import assess_certificate
from dreamav.scan.engine import _read_capped_with_sha256

pytestmark = pytest.mark.skipif(not rust_core.available(), reason="需要已构建的 Rust 核心 dreamav_core")

ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------- Rust core basics
def test_rust_core_status_info_and_errors() -> None:
    status = rust_core.status()
    assert status["available"] is True
    assert status["backend"] == "rust"
    assert status["version"]
    assert status["abi_version"] == 1
    info = rust_core.info()
    assert info["backend"] == "rust"
    assert "ML-KEM-768" in info["pq"]["kem"]
    assert info["pq"]["hybrid"] == HYBRID_SCHEME
    assert "ML-DSA-65" in info["pq"]["signature"]
    assert "scan.features" in info["scan"]["ops"]
    assert "dreamav_read_file_capped" in info["scan"]["c_abi"]
    with pytest.raises(rust_core.RustCoreError):
        rust_core.call("does.not_exist")


def test_pq_backend_resolution_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DREAMAV_PQ_BACKEND", raising=False)
    assert pq.resolve_backend() == "rust"
    assert pq.resolve_backend("auto") == "rust"
    assert pq.resolve_backend("python") == "python"
    assert pq.pq_backend("rust") == "rust"
    assert pq.pq_backend("py") == "python"
    status = pq.pq_status()
    assert status["active"] == "rust"
    assert status["rust_available"] is True
    assert status["hybrid_scheme"] == HYBRID_SCHEME
    with pytest.raises(PQCryptoError):
        pq.resolve_backend("bogus-backend")

    monkeypatch.setattr(pq.rust_core, "available", lambda: False)
    assert pq.resolve_backend("auto") == "python"
    with pytest.raises(PQUnavailable):
        pq.resolve_backend("rust")


# --------------------------------------------------------------------- hybrid KEM
def test_hybrid_roundtrip_tamper_and_cross_backend() -> None:
    kp = pq.generate_hybrid_keypair(backend="rust")
    assert len(kp["x25519_private"]) == 32
    assert len(kp["x25519_public"]) == 32
    assert len(kp["mlkem_private"]) == 64
    assert len(kp["mlkem_public"]) == 1184

    envelope = pq.seal_hybrid(
        b"dreamav-hybrid-payload", x25519_public=kp["x25519_public"],
        mlkem_public=kp["mlkem_public"], aad=b"quarantine-header", backend="rust")
    assert envelope["scheme"] == HYBRID_SCHEME
    assert len(base64.b64decode(envelope["mlkem_ciphertext"])) == 1088
    assert len(base64.b64decode(envelope["x25519_ephemeral_public"])) == 32
    assert len(base64.b64decode(envelope["nonce"])) == 12
    opened = pq.open_hybrid(
        envelope, x25519_private=kp["x25519_private"],
        mlkem_private=kp["mlkem_private"], aad=b"quarantine-header", backend="rust")
    assert opened == b"dreamav-hybrid-payload"

    tampered = dict(envelope)
    raw_ct = bytearray(base64.b64decode(tampered["ciphertext"]))
    raw_ct[0] ^= 1
    tampered["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with pytest.raises(PQCryptoError):
        pq.open_hybrid(tampered, x25519_private=kp["x25519_private"],
                       mlkem_private=kp["mlkem_private"], aad=b"quarantine-header", backend="rust")
    with pytest.raises(PQCryptoError):
        pq.open_hybrid(envelope, x25519_private=kp["x25519_private"],
                       mlkem_private=kp["mlkem_private"], aad=b"wrong-aad", backend="rust")
    with pytest.raises(PQCryptoError):
        pq.seal_hybrid(b"", x25519_public=kp["x25519_public"],
                       mlkem_public=kp["mlkem_public"], backend="rust")

    # Rust 封装 -> Python 解封，Python 封装 -> Rust 解封
    py_opened = pq.open_hybrid(
        envelope, x25519_private=kp["x25519_private"],
        mlkem_private=kp["mlkem_private"], aad=b"quarantine-header", backend="python")
    assert py_opened == b"dreamav-hybrid-payload"
    py_envelope = pq.seal_hybrid(
        b"from-python", x25519_public=kp["x25519_public"],
        mlkem_public=kp["mlkem_public"], aad=b"py-aad", backend="python")
    assert pq.open_hybrid(
        py_envelope, x25519_private=kp["x25519_private"],
        mlkem_private=kp["mlkem_private"], aad=b"py-aad", backend="rust") == b"from-python"


# --------------------------------------------------------------------- ML-DSA
def test_mldsa_roundtrip_and_cross_backend() -> None:
    keys = pq.mldsa_keypair(backend="rust")
    assert len(keys["private"]) == 32
    assert len(keys["public"]) == 1952
    message = b"dreamav-rules-pack-v1"
    signature = pq.mldsa_sign(message, keys["private"], backend="rust")
    assert len(signature) == 3309
    assert pq.mldsa_verify(message, signature, keys["public"], backend="rust") is True
    assert pq.mldsa_verify(b"tampered", signature, keys["public"], backend="rust") is False
    assert pq.mldsa_verify(message, signature, keys["public"], backend="python") is True

    py_keys = pq.mldsa_keypair(backend="python")
    py_sig = pq.mldsa_sign(message, py_keys["private"], backend="python")
    assert pq.mldsa_verify(message, py_sig, py_keys["public"], backend="rust") is True
    assert pq.mldsa_verify(message, signature[:-1] + bytes([signature[-1] ^ 1]),
                          keys["public"], backend="rust") is False
    assert pq.mldsa_verify(message, b"short", keys["public"], backend="rust") is False


# --------------------------------------------------------------------- PQ certificates
def test_pq_certificate_self_sign_chain_and_pem() -> None:
    self_cert = pq_cert.self_sign_certificate("DreamAV Local", validity_days=30, include_mlkem=True)
    assert self_cert["info"]["signature_algorithm"] == "ML-DSA-65"
    assert self_cert["info"]["subject"] == "DreamAV Local"
    assert self_cert["info"]["issuer"] == "DreamAV Local"
    assert self_cert["info"].get("mlkem_public")
    assert len(base64.b64decode(self_cert["mlkem_public"])) == 1184
    assert self_cert["pem"].startswith("-----BEGIN CERTIFICATE-----")
    raw = pq_cert.decode_pem(self_cert["pem"])

    verified = pq_cert.verify_certificate(self_cert["der"])
    assert verified["valid"] is True and verified["signature_valid"] is True
    assert verified["self_signed"] is True and verified["within_validity"] is True
    assert pq_cert.parse_certificate(self_cert["pem"])["subject"] == "DreamAV Local"
    assert pq_cert.parse_certificate(raw)["subject"] == "DreamAV Local"

    tampered = bytearray(raw)
    tampered[-4] ^= 1
    bad = pq_cert.verify_certificate(bytes(tampered))
    assert bad["valid"] is False and bad["signature_valid"] is False

    # 自签证书带域名不同 issuer DN 时，签名仍用自己的公钥验证通过
    custom = pq_cert.self_sign_certificate("leaf.test", issuer="Custom Root", include_mlkem=False)
    assert pq_cert.verify_certificate(custom["der"])["valid"] is True
    assert custom["info"].get("mlkem_public") is None

    # CA 签发链
    chain = pq_cert.issue_chain("leaf.dreamav.test", issuer="DreamAV Test Root", validity_days=15)
    leaf = chain["leaf"]
    ok = pq_cert.verify_certificate(leaf["der"], issuer_public=chain["root"]["mldsa_public"])
    assert ok["valid"] is True and ok["signer"] == "issuer"
    assert ok["self_signed"] is False and ok["within_validity"] is True
    wrong = pq_cert.verify_certificate(leaf["der"], issuer_public=chain["leaf_public"])
    assert wrong["valid"] is False and wrong["signature_valid"] is False

    expired = pq_cert.issue_certificate(
        "expired.test", chain["leaf_public"], chain["root"]["mldsa_private"],
        issuer="DreamAV Test Root", not_before=1000, not_after=2000, validity_days=None)
    ev = pq_cert.verify_certificate(expired["der"], issuer_public=chain["root"]["mldsa_public"], now=3000)
    assert ev["valid"] is False
    assert ev["signature_valid"] is True
    assert ev["within_validity"] is False


def test_assess_certificate_structured_and_oid_fallback() -> None:
    cert = pq_cert.self_sign_certificate("inspect.dreamav.test")
    raw = pq_cert.decode_pem(cert["pem"])
    for value in (cert["der"], raw, cert["pem"]):
        result = assess_certificate(value)
        assert result["state"] == "post_quantum"
        assert result["pq_ready"] is True
        assert result["pq_certificate"] is True
        assert "ML-DSA-65" in result["algorithms"]
        assert "ML-KEM-768" in result["algorithms"]
        assert result["structured"]["subject"] == "inspect.dreamav.test"
        assert result["verification"]["valid"] is True
    # 原有 OID 扫描兼容（非完整 DER）
    oid_only = assess_certificate(b"\x30" + bytes.fromhex("0609608648016503040312"))
    assert "ML-DSA-65" in oid_only["algorithms"] and oid_only["pq_ready"] is True
    assert oid_only["structured"] is None and oid_only["pq_certificate"] is False
    assert assess_certificate(b"\x30\x00")["state"] == "unknown"


# --------------------------------------------------------------------- advanced defense center
def test_advanced_center_pq_queries_and_cert_actions(tmp_path: Path) -> None:
    center = AdvancedDefenseCenter(tmp_path)
    status = center.status()
    assert status["ok"] is True
    assert status["crypto"]["active"] == "rust"
    assert status["crypto"]["rust_available"] is True

    q = center.query("encrypted", "pq_status")
    assert q["ok"] is True and q["active"] == "rust"
    selftest = center.query("encrypted", "pq_selftest")
    assert selftest["ok"] is True and selftest["backend"] == "rust"
    assert selftest["kem_ciphertext_bytes"] == 1452 and selftest["signature_bytes"] == 3309

    signed = center.action("encrypted", "cert_self_sign", {"subject": "DreamAV Local", "validity_days": 30})
    assert signed["ok"] is True
    assert signed["info"]["issuer"] == "DreamAV Local"
    assert signed["pem"].startswith("-----BEGIN CERTIFICATE-----")

    verified = center.query("encrypted", "cert_verify", {"cert": signed["der"]})
    assert verified["ok"] is True and verified["valid"] is True
    assert verified["signature_valid"] is True and verified["self_signed"] is True
    parsed = center.query("encrypted", "cert_parse", {"cert_pem": signed["pem"]})
    assert parsed["ok"] is True and parsed["info"]["subject"] == "DreamAV Local"

    # 用自签证书作 CA 再签发子证书（子证书使用独立密钥），并用 CA 公钥验证
    child_keys = rust_core.call("pq.keygen")
    child = center.action("encrypted", "cert_issue", {
        "subject": "child.dreamav.test",
        "issuer": "DreamAV Local",
        "subject_public": child_keys["mldsa_public"],
        "issuer_private": signed["mldsa_private"],
        "mlkem_public": child_keys["mlkem_public"],
        "validity_days": 5,
    })
    assert child["ok"] is True and child["info"]["issuer"] == "DreamAV Local"
    child_ok = center.query("encrypted", "cert_verify", {
        "cert": child["der"], "issuer_public": signed["info"]["subject_public"]})
    assert child_ok["valid"] is True and child_ok["signer"] == "issuer"
    assert child_ok["self_signed"] is False

    inspected = center.action("encrypted", "inspect_certificate", {
        "domain": "inspect.dreamav.test", "cert_pem": signed["pem"]})
    assert inspected["ok"] is True
    cert_view = inspected["certificate"]
    assert cert_view["state"] == "post_quantum" and cert_view["pq_certificate"] is True
    assert cert_view["verification"]["valid"] is True

    child_view = center.action("encrypted", "inspect_certificate", {
        "domain": "child.dreamav.test", "cert": child["der"]})
    assert child_view["ok"] is True and child_view["certificate"]["structured"]["subject"] == "child.dreamav.test"
    assert child_view["certificate"]["verification"] is None  # CA 证书需外部提供签发方公钥

    bad = center.action("encrypted", "inspect_certificate", {"domain": "bad.test", "cert_hex": "3000"})
    assert bad["certificate"]["state"] == "unknown" and bad["certificate"]["pq_certificate"] is False
    assert center.action("encrypted", "no_such_action", {})["ok"] is False


# --------------------------------------------------------------------- Rust scan primitives / engine hot path
def test_rust_scan_hash_features_and_batch(tmp_path: Path) -> None:
    data = (
        b"DreamAV " + b"https://example.invalid/a " + b"10.0.0.1 "
        b"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "
        + "U\0T\0F\0S\0t\0r\0i\0n\0g\0".encode("latin1")
    )
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()

    assert rust_core.sha256_bytes(data) == digest
    assert rust_core.sha256_bytes(b"") == hashlib.sha256(b"").hexdigest()
    hashed = rust_core.hash_file(path)
    assert hashed["sha256"] == digest and hashed["size"] == len(data)

    features = rust_core.features(path)
    assert features["sha256"] == digest and features["size"] == len(data)
    assert features["is_pe"] is False
    assert features["string_count"] >= 1
    assert features["url_count"] == 1 and features["ip_count"] == 1 and features["registry_count"] == 1
    assert features["utf16_string_count"] == 1
    assert "UTFString" in " ".join(features["strings_sample"])

    missing = tmp_path / "missing.bin"
    batch = rust_core.batch_features([path, missing, path])
    assert batch["count"] == 3
    assert [row["ok"] for row in batch["results"]] == [True, False, True]
    assert batch["results"][0]["features"]["sha256"] == digest
    assert batch["results"][2]["features"]["sha256"] == digest
    assert "error" in batch["results"][1]


def test_engine_uses_rust_capped_read_and_matches_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytes(range(256)) * 200 + b"tail-bytes"
    path = tmp_path / "payload.bin"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()

    rust_result = rust_core.read_file_capped(path, 4096, size_hint=path.stat().st_size)
    assert rust_result == (data[:4096], digest, True)

    monkeypatch.delenv("DREAMAV_SCAN_RUST", raising=False)
    assert _read_capped_with_sha256(path, 4096) == (data[:4096], digest, True)
    assert _read_capped_with_sha256(path, len(data)) == (data, digest, False)
    assert _read_capped_with_sha256(path, len(data) - 1) == (data[:-1], digest, True)
    assert _read_capped_with_sha256(path, 0) == (b"", digest, True)

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert _read_capped_with_sha256(empty, 1024) == (b"", hashlib.sha256(b"").hexdigest(), False)

    # 环境变量关闭与桥接失败都要透明回退 Python
    monkeypatch.setenv("DREAMAV_SCAN_RUST", "0")
    assert _read_capped_with_sha256(path, 4096) == (data[:4096], digest, True)
    monkeypatch.delenv("DREAMAV_SCAN_RUST", raising=False)
    monkeypatch.setattr(rust_core, "read_file_capped", lambda *a, **k: None)
    assert _read_capped_with_sha256(path, 4096) == (data[:4096], digest, True)
    monkeypatch.setattr(rust_core, "read_file_capped", lambda *a, **k: 1 / 0)
    assert _read_capped_with_sha256(path, 4096) == (data[:4096], digest, True)


# --------------------------------------------------------------------- CLI
def test_frozen_layout_resolves_dll_next_to_launcher(tmp_path: Path) -> None:
    """模拟 build.ps1 打包布局：DREAMAV_ROOT/rust/dreamav-core/dreamav_core.dll。"""
    src_dll = Path(rust_core.library_path())
    target_dir = tmp_path / "rust" / "dreamav-core"
    target_dir.mkdir(parents=True)
    target_dll = target_dir / src_dll.name
    target_dll.write_bytes(src_dll.read_bytes())
    code = (
        "import json; from dreamav import rust_core; "
        "rust_core.reset_for_tests(); "
        "st = rust_core.status(); "
        "print(json.dumps({'available': st.get('available'), 'lib_path': st.get('lib_path')}))"
    )
    env = dict(os.environ)
    env["DREAMAV_ROOT"] = str(tmp_path)
    env.pop("DREAMAV_RUST_CORE_LIB", None)
    env.pop("DREAMAV_RUST_CORE_DIR", None)
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 0, proc.stderr[-800:]
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["available"] is True
    assert Path(payload["lib_path"]).resolve() == target_dll.resolve()


def test_rust_cli_info_serve_and_self_sign(tmp_path: Path) -> None:
    exe = ROOT / "rust" / "dreamav-core" / "target" / "release" / (
        "dreamav-core-cli.exe" if os.name == "nt" else "dreamav-core-cli")
    if not exe.is_file():
        pytest.skip("需要先执行 cargo build --release 构建 dreamav-core-cli")
    proc = subprocess.run([str(exe), "call", '{"op":"system.info"}'],
                          capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["backend"] == "rust"

    serve_input = '{"op":"system.info"}\n{"op":"pq.mldsa_keygen"}\n'
    served = subprocess.run([str(exe), "serve"], input=serve_input,
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert served.returncode == 0
    lines = [json.loads(line) for line in served.stdout.splitlines() if line.strip()]
    assert len(lines) == 2 and all(row["ok"] for row in lines)
    assert len(base64.b64decode(lines[1]["result"]["public"])) == 1952

    sample = tmp_path / "cli.bin"
    sample.write_bytes(b"cli-scan")
    hashed = subprocess.run([str(exe), "hash", str(sample)],
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert hashed.returncode == 0
    assert json.loads(hashed.stdout)["result"]["sha256"] == hashlib.sha256(b"cli-scan").hexdigest()

    signed = subprocess.run([str(exe), "self-sign", "cli.dreamav.test", "7"],
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert signed.returncode == 0
    payload = json.loads(signed.stdout)
    assert payload["ok"] is True
    assert payload["result"]["info"]["subject"] == "cli.dreamav.test"
    assert payload["result"]["info"]["issuer"] == "cli.dreamav.test"