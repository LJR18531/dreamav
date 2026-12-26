//! Post-quantum cryptography (FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65).
//!
//! The envelope and key encodings are byte-compatible with DreamAV's existing
//! Python vault format (`dreamav/crypto/pq.py`):
//!   - hybrid KEM: X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM
//!   - signatures: ML-DSA-65 with a 32-byte seed as private key

use std::collections::HashMap;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use ml_dsa::signature::Signer;
use ml_dsa::{B32 as DsaSeed, Keypair, MlDsa65, Signature, SigningKey, Verifier, VerifyingKey};
use ml_kem::kem::Key as KemKey;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey768, KeyExport,
    MlKem768, Seed as KemSeed,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

pub const HYBRID_SCHEME: &str = "x25519+mlkem768/hkdf-sha256/aes-256-gcm";
pub const MLDSA_SCHEME: &str = "ml-dsa-65";
const HYBRID_INFO: &[u8] = b"DreamAV-Hybrid-KEM-v1";

pub type PqResult<T> = Result<T, String>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridEnvelope {
    pub scheme: String,
    pub x25519_ephemeral_public: String,
    pub mlkem_ciphertext: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn random_bytes(len: usize) -> PqResult<Vec<u8>> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out).map_err(|e| format!("系统随机源失败: {e}"))?;
    Ok(out)
}

pub fn b64e(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn b64d(value: &str) -> PqResult<Vec<u8>> {
    B64.decode(value.as_bytes())
        .map_err(|e| format!("base64 数据无效: {e}"))
}

fn fixed<const N: usize>(data: &[u8], what: &str) -> PqResult<[u8; N]> {
    <[u8; N]>::try_from(data).map_err(|_| format!("{what} 长度应为 {N} 字节，实际 {} 字节", data.len()))
}

// --------------------------------------------------------------------- key generation
/// Generate all key material needed by DreamAV's PQ vault.
/// - x25519: 32-byte private/public
/// - mlkem768: 64-byte seed private key, 1184-byte encapsulation key
/// - mldsa65: 32-byte seed private key, 1952-byte verifying key
pub fn generate_key_material() -> PqResult<HashMap<String, String>> {
    let x_priv_bytes = random_bytes(32)?;
    let x_priv = fixed::<32>(&x_priv_bytes, "X25519 私钥")?;
    let x_secret = X25519StaticSecret::from(x_priv);
    let x_public = X25519PublicKey::from(&x_secret);

    let kem_seed_bytes = random_bytes(64)?;
    let kem_seed = KemSeed::try_from(kem_seed_bytes.as_slice())
        .map_err(|_| "ML-KEM-768 私钥种子构造失败".to_string())?;
    let kem_dk = DecapsulationKey::<MlKem768>::from_seed(kem_seed);
    let kem_pk = kem_dk.encapsulation_key().to_bytes();

    let dsa_seed_bytes = random_bytes(32)?;
    let dsa_seed = DsaSeed::try_from(dsa_seed_bytes.as_slice())
        .map_err(|_| "ML-DSA-65 私钥种子构造失败".to_string())?;
    let dsa_sk = SigningKey::<MlDsa65>::from_seed(&dsa_seed);
    let dsa_pk = dsa_sk.verifying_key().encode();

    let mut out = HashMap::new();
    out.insert("x25519_private".into(), b64e(&x_priv_bytes));
    out.insert("x25519_public".into(), b64e(x_public.as_bytes()));
    out.insert("mlkem_private".into(), b64e(&kem_seed_bytes));
    out.insert("mlkem_public".into(), b64e(kem_pk.as_slice()));
    out.insert("mldsa_private".into(), b64e(&dsa_seed_bytes));
    out.insert("mldsa_public".into(), b64e(dsa_pk.as_slice()));
    Ok(out)
}

pub type HybridKeyPair = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

pub fn generate_hybrid_keypair() -> PqResult<HybridKeyPair> {
    let material = generate_key_material()?;
    Ok((
        b64d(&material["x25519_private"])?,
        b64d(&material["x25519_public"])?,
        b64d(&material["mlkem_private"])?,
        b64d(&material["mlkem_public"])?,
    ))
}

pub fn generate_mldsa_keypair() -> PqResult<(Vec<u8>, Vec<u8>)> {
    let seed_bytes = random_bytes(32)?;
    let seed = DsaSeed::try_from(seed_bytes.as_slice())
        .map_err(|_| "ML-DSA-65 私钥种子构造失败".to_string())?;
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let pk = sk.verifying_key().encode();
    Ok((seed_bytes, pk.as_slice().to_vec()))
}

// --------------------------------------------------------------------- hybrid KEM
fn derive_hybrid_key(shared_x: &[u8], shared_ml: &[u8], salt: &[u8]) -> PqResult<[u8; 32]> {
    let mut ikm = Vec::with_capacity(shared_x.len() + shared_ml.len());
    ikm.extend_from_slice(shared_x);
    ikm.extend_from_slice(shared_ml);
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut key = [0u8; 32];
    hk.expand(HYBRID_INFO, &mut key)
        .map_err(|e| format!("HKDF 密钥派生失败: {e}"))?;
    Ok(key)
}

fn parse_mlkem_public(mlkem_public: &[u8]) -> PqResult<EncapsulationKey768> {
    let key = KemKey::<EncapsulationKey768>::try_from(mlkem_public)
        .map_err(|_| format!("ML-KEM-768 公钥长度无效：{} 字节", mlkem_public.len()))?;
    EncapsulationKey768::new(&key).map_err(|_| "ML-KEM-768 公钥内容无效".to_string())
}

pub fn seal_hybrid(
    data: &[u8],
    x25519_public: &[u8],
    mlkem_public: &[u8],
    aad: &[u8],
) -> PqResult<HybridEnvelope> {
    if data.is_empty() {
        return Err("不能封装空数据".into());
    }
    let peer_x_bytes = fixed::<32>(x25519_public, "X25519 公钥")?;
    let peer_x = X25519PublicKey::from(peer_x_bytes);
    let peer_ml = parse_mlkem_public(mlkem_public)?;

    let eph_priv_bytes = random_bytes(32)?;
    let eph_secret = X25519StaticSecret::from(fixed::<32>(&eph_priv_bytes, "X25519 临时私钥")?);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let shared_x = eph_secret.diffie_hellman(&peer_x);

    // EncapsulationKey::encapsulate() uses the OS RNG from the crate's getrandom feature.
    let (ct, shared_ml) = peer_ml.encapsulate();

    let salt = random_bytes(16)?;
    let nonce = random_bytes(12)?;
    let key = derive_hybrid_key(shared_x.as_bytes(), shared_ml.as_slice(), &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "AES-256-GCM 密钥初始化失败".to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad })
        .map_err(|_| "AES-256-GCM 加密失败".to_string())?;

    Ok(HybridEnvelope {
        scheme: HYBRID_SCHEME.into(),
        x25519_ephemeral_public: b64e(eph_public.as_bytes()),
        mlkem_ciphertext: b64e(ct.as_slice()),
        salt: b64e(&salt),
        nonce: b64e(&nonce),
        ciphertext: b64e(&ciphertext),
    })
}

pub fn open_hybrid(
    envelope: &HybridEnvelope,
    x25519_private: &[u8],
    mlkem_private_seed: &[u8],
    aad: &[u8],
) -> PqResult<Vec<u8>> {
    if envelope.scheme != HYBRID_SCHEME {
        return Err(format!("不支持的混合 KEM 方案：{}", envelope.scheme));
    }
    let eph_public_bytes = fixed::<32>(&b64d(&envelope.x25519_ephemeral_public)?, "X25519 临时公钥")?;
    let peer_x = X25519PublicKey::from(eph_public_bytes);
    let x_private = fixed::<32>(x25519_private, "X25519 私钥")?;
    let x_secret = X25519StaticSecret::from(x_private);
    let shared_x = x_secret.diffie_hellman(&peer_x);

    let kem_seed = KemSeed::try_from(mlkem_private_seed)
        .map_err(|_| "ML-KEM-768 私钥种子长度无效".to_string())?;
    let dk = DecapsulationKey::<MlKem768>::from_seed(kem_seed);
    let ct_bytes = b64d(&envelope.mlkem_ciphertext)?;
    let ct = Ciphertext::<MlKem768>::try_from(ct_bytes.as_slice())
        .map_err(|_| format!("ML-KEM-768 密文长度无效：{} 字节", ct_bytes.len()))?;
    let shared_ml = dk.decapsulate(&ct);

    let salt = b64d(&envelope.salt)?;
    let nonce = b64d(&envelope.nonce)?;
    if nonce.len() != 12 {
        return Err("AES-GCM nonce 长度无效".into());
    }
    let key = derive_hybrid_key(shared_x.as_bytes(), shared_ml.as_slice(), &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "AES-256-GCM 密钥初始化失败".to_string())?;
    let ciphertext = b64d(&envelope.ciphertext)?;
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ciphertext, aad })
        .map_err(|_| "混合 KEM 解封失败：密文或 AAD 不匹配".to_string())
}

// --------------------------------------------------------------------- ML-DSA-65
pub fn mldsa_sign(message: &[u8], private_seed: &[u8]) -> PqResult<Vec<u8>> {
    let seed = DsaSeed::try_from(private_seed)
        .map_err(|_| format!("ML-DSA-65 私钥长度无效：{} 字节", private_seed.len()))?;
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let signature = sk.sign(message);
    Ok(signature.encode().as_slice().to_vec())
}

pub fn mldsa_verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> PqResult<bool> {
    // Match Python mldsa_verify(): malformed keys/signatures simply verify as false.
    if public_key.len() != 1952 || signature.len() != 3309 {
        return Ok(false);
    }
    let Ok(encoded_pk) = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return Ok(false);
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&encoded_pk);
    let Ok(encoded_sig) = ml_dsa::EncodedSignature::<MlDsa65>::try_from(signature) else {
        return Ok(false);
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&encoded_sig) else {
        return Ok(false);
    };
    Ok(vk.verify(message, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip() {
        let material = generate_key_material().unwrap();
        let x_priv = b64d(&material["x25519_private"]).unwrap();
        let x_pub = b64d(&material["x25519_public"]).unwrap();
        let ml_priv = b64d(&material["mlkem_private"]).unwrap();
        let ml_pub = b64d(&material["mlkem_public"]).unwrap();
        let aad = b"entry-1";
        let env = seal_hybrid(b"hello dreamav pq", &x_pub, &ml_pub, aad).unwrap();
        let plain = open_hybrid(&env, &x_priv, &ml_priv, aad).unwrap();
        assert_eq!(plain, b"hello dreamav pq");
        let mut wrong = env.clone();
        wrong.ciphertext = b64e(b"tampered");
        assert!(open_hybrid(&wrong, &x_priv, &ml_priv, aad).is_err());
        assert!(open_hybrid(&env, &x_priv, &ml_priv, b"other-aad").is_err());
    }

    #[test]
    fn mldsa_roundtrip_and_tamper() {
        let (priv_key, pub_key) = generate_mldsa_keypair().unwrap();
        assert_eq!(pub_key.len(), 1952);
        let msg = b"rule manifest v1";
        let sig = mldsa_sign(msg, &priv_key).unwrap();
        assert_eq!(sig.len(), 3309);
        assert!(mldsa_verify(msg, &sig, &pub_key).unwrap());
        assert!(!mldsa_verify(b"rule manifest v2", &sig, &pub_key).unwrap());
        let mut bad_pub = pub_key.clone();
        bad_pub[0] ^= 0xff;
        assert!(!mldsa_verify(msg, &sig, &bad_pub).unwrap());
    }
}