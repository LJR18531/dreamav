//! DreamAV user-vault cryptography backend.
//!
//! Security contract:
//! - Passphrases/keys are read from stdin, never command-line arguments.
//! - No automatic unlock, no OS-keyring/DPAPI fallback, no unauthenticated mode.
//! - Files are encrypted in bounded chunks (default 1 MiB) with AES-256-GCM.
//!   Each item uses its own random key supplied by the Python vault layer; the
//!   caller-provided AAD binds vault/item identity and filename metadata.
//! - Chunk order is authenticated by the nonce counter and AAD. A final empty
//!   authenticated marker distinguishes a complete file from a prefix.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const MAGIC: &[u8; 8] = b"DVLT0001";
const HEADER_LEN: usize = 16;
const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
const DEFAULT_ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 5_000_000;
const MAX_AAD_BYTES: usize = 64 * 1024;
const MIN_PASSPHRASE_CHARS: usize = 12;

#[derive(Debug, Clone)]
struct VaultMeta {
    iterations: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    wrapped_dek: [u8; WRAPPED_LEN],
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| "secure random generator failed".to_string())?;
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let raw = text.as_bytes();
    if raw.len() % 2 != 0 {
        return Err("hex value has odd length".into());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "hex value contains invalid character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "hex value contains invalid character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// PBKDF2-HMAC-SHA256 (RFC 8018). Used only for the password KDF.
fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Vec<u8>, String> {
    if iterations == 0 || dk_len == 0 || dk_len > 1024 {
        return Err("invalid PBKDF2 parameters".into());
    }
    let prf = <HmacSha256 as Mac>::new_from_slice(password)
        .map_err(|_| "invalid HMAC key length".to_string())?;
    let blocks = (dk_len + 31) / 32;
    let mut out = Vec::with_capacity(blocks * 32);
    for block in 1..=blocks as u32 {
        let mut first = prf.clone();
        first.update(salt);
        first.update(&block.to_be_bytes());
        let mut u = first.finalize().into_bytes();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut next = prf.clone();
            next.update(&u);
            u = next.finalize().into_bytes();
            for (left, right) in t.iter_mut().zip(u.iter()) {
                *left ^= *right;
            }
        }
        out.extend_from_slice(&t);
        u.zeroize();
        t.zeroize();
    }
    Ok(out)
}

fn wrap_aad(salt: &[u8; SALT_LEN], iterations: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + SALT_LEN + 4);
    aad.extend_from_slice(b"DreamAVVaultWrap1");
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&iterations.to_le_bytes());
    aad
}

fn derive_kek(passphrase: &str, salt: &[u8; SALT_LEN], iterations: u32) -> Result<[u8; KEY_LEN], String> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("vault KDF iteration count outside allowed range".into());
    }
    let derived = pbkdf2_sha256(passphrase.as_bytes(), salt, iterations, KEY_LEN)?;
    let mut kek = [0u8; KEY_LEN];
    kek.copy_from_slice(&derived);
    Ok(kek)
}

fn wrap_dek(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
    nonce: &[u8; NONCE_LEN],
    dek: &[u8; KEY_LEN],
) -> Result<[u8; WRAPPED_LEN], String> {
    let mut kek = derive_kek(passphrase, salt, iterations)?;
    let cipher = Aes256Gcm::new_from_slice(&kek).map_err(|_| "invalid vault key length".to_string());
    kek.zeroize();
    let cipher = cipher?;
    let aad = wrap_aad(salt, iterations);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: dek, aad: &aad })
        .map_err(|_| "failed to wrap vault data key".to_string())?;
    if encrypted.len() != WRAPPED_LEN {
        return Err("unexpected wrapped key length".into());
    }
    let mut wrapped = [0u8; WRAPPED_LEN];
    wrapped.copy_from_slice(&encrypted);
    Ok(wrapped)
}

fn unwrap_dek(passphrase: &str, meta: &VaultMeta) -> Result<[u8; KEY_LEN], String> {
    let mut kek = derive_kek(passphrase, &meta.salt, meta.iterations)?;
    let cipher_result = Aes256Gcm::new_from_slice(&kek)
        .map_err(|_| "invalid vault key length".to_string());
    kek.zeroize();
    let cipher = cipher_result?;
    let aad = wrap_aad(&meta.salt, meta.iterations);
    let mut plaintext = cipher
        .decrypt(
            Nonce::from_slice(&meta.nonce),
            Payload { msg: &meta.wrapped_dek, aad: &aad },
        )
        .map_err(|_| "vault unlock failed: wrong passphrase or corrupted password metadata".to_string())?;
    if plaintext.len() != KEY_LEN {
        plaintext.zeroize();
        return Err("vault unlock failed: invalid wrapped key".into());
    }
    let mut dek = [0u8; KEY_LEN];
    dek.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(dek)
}

fn meta_json(meta: &VaultMeta) -> String {
    format!(
        "{{\"version\":1,\"kdf\":\"pbkdf2-hmac-sha256\",\"cipher\":\"aes-256-gcm\",\"iterations\":{},\"salt_hex\":\"{}\",\"nonce_hex\":\"{}\",\"wrapped_dek_hex\":\"{}\",\"chunk_size\":{}}}",
        meta.iterations,
        hex_encode(&meta.salt),
        hex_encode(&meta.nonce),
        hex_encode(&meta.wrapped_dek),
        CHUNK_SIZE
    )
}

fn validate_new_passphrase(passphrase: &str) -> Result<(), String> {
    let chars = passphrase.chars().count();
    if chars < MIN_PASSPHRASE_CHARS {
        return Err(format!("vault passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"));
    }
    if chars > 1024 || passphrase.contains('\0') || passphrase.contains('\n') || passphrase.contains('\r') {
        return Err("vault passphrase is too long or contains control characters".into());
    }
    Ok(())
}

fn create_vault(passphrase: &str) -> Result<VaultMeta, String> {
    validate_new_passphrase(passphrase)?;
    let mut dek = random_bytes::<KEY_LEN>()?;
    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<NONCE_LEN>()?;
    let wrapped = wrap_dek(passphrase, &salt, DEFAULT_ITERATIONS, &nonce, &dek);
    dek.zeroize();
    Ok(VaultMeta { iterations: DEFAULT_ITERATIONS, salt, nonce, wrapped_dek: wrapped? })
}

fn rewrap_vault(old_passphrase: &str, old: &VaultMeta, new_passphrase: &str) -> Result<VaultMeta, String> {
    validate_new_passphrase(new_passphrase)?;
    let mut dek = unwrap_dek(old_passphrase, old)?;
    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<NONCE_LEN>()?;
    let wrapped = wrap_dek(new_passphrase, &salt, DEFAULT_ITERATIONS, &nonce, &dek);
    dek.zeroize();
    Ok(VaultMeta { iterations: DEFAULT_ITERATIONS, salt, nonce, wrapped_dek: wrapped? })
}

fn nonce_for(prefix: &[u8; 4], counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..4].copy_from_slice(prefix);
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn chunk_aad(base_aad: &[u8], header: &[u8; HEADER_LEN], counter: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(base_aad.len() + HEADER_LEN + 8);
    aad.extend_from_slice(base_aad);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad
}

/// Read until `buf` is full or EOF. A short read from a file is not EOF.
fn read_chunk<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("input read failed: {error}")),
        }
    }
    Ok(filled)
}

fn seal_reader<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    key: &[u8; KEY_LEN],
    base_aad: &[u8],
    chunk_size: usize,
) -> Result<(u64, u64), String> {
    if chunk_size == 0 || chunk_size > CHUNK_SIZE || base_aad.len() > MAX_AAD_BYTES {
        return Err("invalid seal parameters".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid item key length".to_string())?;
    let prefix = random_bytes::<4>()?;
    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&(chunk_size as u32).to_le_bytes());
    header[12..16].copy_from_slice(&prefix);
    output.write_all(&header).map_err(|e| format!("output write failed: {e}"))?;
    let mut bytes_written = HEADER_LEN as u64;
    let mut bytes_read = 0u64;
    let mut counter = 0u64;
    let mut buffer = vec![0u8; chunk_size];
    loop {
        let read = read_chunk(input, &mut buffer)?;
        let nonce = nonce_for(&prefix, counter);
        let aad = chunk_aad(base_aad, &header, counter);
        if read == 0 {
            let tag = cipher
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: &[], aad: &aad })
                .map_err(|_| "failed to authenticate final vault marker".to_string())?;
            if tag.len() != TAG_LEN {
                return Err("unexpected final marker length".into());
            }
            output.write_all(&0u32.to_le_bytes()).map_err(|e| format!("output write failed: {e}"))?;
            output.write_all(&tag).map_err(|e| format!("output write failed: {e}"))?;
            bytes_written += 4 + TAG_LEN as u64;
            break;
        }
        let encrypted = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &buffer[..read], aad: &aad })
            .map_err(|_| "file encryption failed".to_string())?;
        if encrypted.len() != read + TAG_LEN {
            return Err("unexpected ciphertext length".into());
        }
        output
            .write_all(&(read as u32).to_le_bytes())
            .map_err(|e| format!("output write failed: {e}"))?;
        output
            .write_all(&encrypted)
            .map_err(|e| format!("output write failed: {e}"))?;
        bytes_written += 4 + encrypted.len() as u64;
        bytes_read += read as u64;
        counter = counter.checked_add(1).ok_or_else(|| "vault file has too many chunks".to_string())?;
    }
    buffer.zeroize();
    output.flush().map_err(|e| format!("output flush failed: {e}"))?;
    Ok((bytes_read, bytes_written))
}

fn open_reader<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    key: &[u8; KEY_LEN],
    base_aad: &[u8],
) -> Result<(u64, u64), String> {
    if base_aad.len() > MAX_AAD_BYTES {
        return Err("vault AAD is too long".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid item key length".to_string())?;
    let mut header = [0u8; HEADER_LEN];
    input.read_exact(&mut header).map_err(|_| "vault item is truncated or not a DreamAV vault file".to_string())?;
    if &header[..8] != MAGIC {
        return Err("vault item has an unsupported format".into());
    }
    let mut size_bytes = [0u8; 4];
    size_bytes.copy_from_slice(&header[8..12]);
    let chunk_size = u32::from_le_bytes(size_bytes) as usize;
    if chunk_size == 0 || chunk_size > CHUNK_SIZE {
        return Err("vault item has an unsupported chunk size".into());
    }
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&header[12..16]);
    let mut counter = 0u64;
    let mut plaintext_written = 0u64;
    let mut ciphertext_read = HEADER_LEN as u64;
    loop {
        let mut length_bytes = [0u8; 4];
        input.read_exact(&mut length_bytes).map_err(|_| {
            "vault item is truncated (authenticated final marker is missing)".to_string()
        })?;
        ciphertext_read += 4;
        let record_len = u32::from_le_bytes(length_bytes) as usize;
        let nonce = nonce_for(&prefix, counter);
        let aad = chunk_aad(base_aad, &header, counter);
        if record_len == 0 {
            let mut tag = [0u8; TAG_LEN];
            input.read_exact(&mut tag).map_err(|_| "vault final marker is truncated".to_string())?;
            ciphertext_read += TAG_LEN as u64;
            let marker = cipher
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &tag, aad: &aad })
                .map_err(|_| "vault item failed authentication".to_string())?;
            if !marker.is_empty() {
                return Err("vault final marker is malformed".into());
            }
            let mut extra = [0u8; 1];
            if input.read(&mut extra).map_err(|e| format!("input read failed: {e}"))? != 0 {
                return Err("vault item has trailing data after its final marker".into());
            }
            output.flush().map_err(|e| format!("output flush failed: {e}"))?;
            return Ok((plaintext_written, ciphertext_read));
        }
        if record_len > chunk_size {
            return Err("vault item chunk exceeds declared bound".into());
        }
        let mut ciphertext = vec![0u8; record_len + TAG_LEN];
        input.read_exact(&mut ciphertext).map_err(|_| "vault item chunk is truncated".to_string())?;
        ciphertext_read += ciphertext.len() as u64;
        let mut plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ciphertext, aad: &aad })
            .map_err(|_| "vault item failed authentication (wrong key, wrong item, or tampering)".to_string())?;
        if plaintext.len() != record_len {
            plaintext.zeroize();
            return Err("vault decrypted chunk has invalid length".into());
        }
        output.write_all(&plaintext).map_err(|e| format!("output write failed: {e}"))?;
        plaintext.zeroize();
        plaintext_written += record_len as u64;
        counter = counter.checked_add(1).ok_or_else(|| "vault item has too many chunks".to_string())?;
    }
}

fn parse_flags(args: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut flags = BTreeMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let key = &args[index];
        if !key.starts_with("--") || key.len() < 3 {
            return Err("unexpected positional argument".into());
        }
        let value = args.get(index + 1).ok_or_else(|| format!("missing value for {key}"))?;
        if flags.insert(key.clone(), value.clone()).is_some() {
            return Err(format!("duplicate argument {key}"));
        }
        index += 2;
    }
    Ok(flags)
}

fn required_flag(flags: &BTreeMap<String, String>, name: &str) -> Result<String, String> {
    flags.get(name).cloned().ok_or_else(|| format!("missing required argument {name}"))
}

fn ensure_flags(flags: &BTreeMap<String, String>, allowed: &[&str]) -> Result<(), String> {
    if let Some(key) = flags.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown argument {key}"));
    }
    Ok(())
}

fn first_secret_line<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|_| "failed to read secret from stdin".to_string())?;
    if line.is_empty() {
        return Err("missing secret on stdin".into());
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    if line.contains('\0') {
        line.zeroize();
        return Err("secret contains NUL".into());
    }
    Ok(line)
}

fn read_inline_key<R: BufRead>(reader: &mut R) -> Result<[u8; KEY_LEN], String> {
    let mut line = first_secret_line(reader)?;
    let decoded = hex_decode(&line);
    line.zeroize();
    let raw = decoded?;
    if raw.len() != KEY_LEN {
        return Err("item key must be 32 bytes in hex".into());
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&raw);
    Ok(key)
}

fn meta_from_flags(flags: &BTreeMap<String, String>) -> Result<VaultMeta, String> {
    let iterations: u32 = required_flag(flags, "--iterations")?
        .parse()
        .map_err(|_| "invalid KDF iteration count".to_string())?;
    let salt = hex_decode(&required_flag(flags, "--salt-hex")?)?;
    let nonce = hex_decode(&required_flag(flags, "--nonce-hex")?)?;
    let wrapped = hex_decode(&required_flag(flags, "--wrapped-hex")?)?;
    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN || wrapped.len() != WRAPPED_LEN {
        return Err("vault password metadata has invalid lengths".into());
    }
    let mut salt_array = [0u8; SALT_LEN];
    let mut nonce_array = [0u8; NONCE_LEN];
    let mut wrapped_array = [0u8; WRAPPED_LEN];
    salt_array.copy_from_slice(&salt);
    nonce_array.copy_from_slice(&nonce);
    wrapped_array.copy_from_slice(&wrapped);
    Ok(VaultMeta { iterations, salt: salt_array, nonce: nonce_array, wrapped_dek: wrapped_array })
}

fn run_init(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &[])?;
    let mut passphrase = first_secret_line(&mut BufReader::new(io::stdin().lock()))?;
    let result = create_vault(&passphrase);
    passphrase.zeroize();
    let meta = result?;
    emit_stdout(&(meta_json(&meta) + "\n"))
}

fn run_unwrap(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &["--iterations", "--salt-hex", "--nonce-hex", "--wrapped-hex"])?;
    let meta = meta_from_flags(&flags)?;
    let mut passphrase = first_secret_line(&mut BufReader::new(io::stdin().lock()))?;
    let result = unwrap_dek(&passphrase, &meta);
    passphrase.zeroize();
    let mut dek = result?;
    let mut json = format!("{{\"dek_hex\":\"{}\"}}\n", hex_encode(&dek));
    let output = emit_stdout(&json);
    dek.zeroize();
    json.zeroize();
    output
}

fn run_rewrap(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(
        &flags,
        &[
            "--old-iterations",
            "--old-salt-hex",
            "--old-nonce-hex",
            "--old-wrapped-hex",
        ],
    )?;
    let mut renamed = BTreeMap::new();
    for (key, value) in &flags {
        let suffix = key.strip_prefix("--old-").ok_or_else(|| "unknown argument".to_string())?;
        renamed.insert(format!("--{suffix}"), value.clone());
    }
    let old_meta = meta_from_flags(&renamed)?;
    let mut reader = BufReader::new(io::stdin().lock());
    let mut old_passphrase = first_secret_line(&mut reader)?;
    let mut new_passphrase = first_secret_line(&mut reader)?;
    let result = rewrap_vault(&old_passphrase, &old_meta, &new_passphrase);
    old_passphrase.zeroize();
    new_passphrase.zeroize();
    let meta = result?;
    emit_stdout(&(meta_json(&meta) + "\n"))
}

fn emit_stdout(text: &str) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes()).map_err(|e| format!("stdout write failed: {e}"))?;
    stdout.flush().map_err(|e| format!("stdout flush failed: {e}"))
}

fn run_seal(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &["--in", "--out", "--aad-hex"])?;
    let input_path = PathBuf::from(required_flag(&flags, "--in")?);
    let output_path = PathBuf::from(required_flag(&flags, "--out")?);
    let aad = hex_decode(&required_flag(&flags, "--aad-hex")?)?;
    if aad.len() > MAX_AAD_BYTES {
        return Err("vault AAD is too long".into());
    }
    let mut key = read_inline_key(&mut BufReader::new(io::stdin().lock()))?;
    let result = (|| -> Result<(u64, u64), String> {
        let mut input = File::open(&input_path).map_err(|e| format!("input open failed: {e}"))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output_path)
            .map_err(|e| format!("output create failed: {e}"))?;
        seal_reader(&mut input, &mut output, &key, &aad, CHUNK_SIZE)
    })();
    key.zeroize();
    match result {
        Ok((bytes_read, bytes_written)) => emit_stdout(&format!(
            "{{\"ok\":true,\"bytes_read\":{bytes_read},\"bytes_written\":{bytes_written}}}\n"
        )),
        Err(error) => {
            remove_partial(&output_path);
            Err(error)
        }
    }
}

fn run_open(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &["--in", "--out", "--aad-hex"])?;
    let input_path = PathBuf::from(required_flag(&flags, "--in")?);
    let output_path = PathBuf::from(required_flag(&flags, "--out")?);
    let aad = hex_decode(&required_flag(&flags, "--aad-hex")?)?;
    if aad.len() > MAX_AAD_BYTES {
        return Err("vault AAD is too long".into());
    }
    let mut key = read_inline_key(&mut BufReader::new(io::stdin().lock()))?;
    let result = (|| -> Result<(u64, u64), String> {
        let mut input = File::open(&input_path).map_err(|e| format!("input open failed: {e}"))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output_path)
            .map_err(|e| format!("output create failed: {e}"))?;
        open_reader(&mut input, &mut output, &key, &aad)
    })();
    key.zeroize();
    match result {
        Ok((plaintext_written, ciphertext_read)) => emit_stdout(&format!(
            "{{\"ok\":true,\"plaintext_bytes\":{plaintext_written},\"ciphertext_bytes\":{ciphertext_read}}}\n"
        )),
        Err(error) => {
            remove_partial(&output_path);
            Err(error)
        }
    }
}

/// Stream plaintext from stdin to an encrypted vault file. stdin format:
/// first line = hex item key, all remaining bytes = plaintext payload.
/// The key is never accepted in argv, and no plaintext temp file is created.
fn run_seal_stdin(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &["--out", "--aad-hex"])?;
    let output_path = PathBuf::from(required_flag(&flags, "--out")?);
    let aad = hex_decode(&required_flag(&flags, "--aad-hex")?)?;
    if aad.len() > MAX_AAD_BYTES {
        return Err("vault AAD is too long".into());
    }
    let mut reader = BufReader::new(io::stdin().lock());
    let mut key = read_inline_key(&mut reader)?;
    let result = (|| -> Result<(u64, u64), String> {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output_path)
            .map_err(|e| format!("output create failed: {e}"))?;
        seal_reader(&mut reader, &mut output, &key, &aad, CHUNK_SIZE)
    })();
    key.zeroize();
    match result {
        Ok((bytes_read, bytes_written)) => emit_stdout(&format!(
            "{{\"ok\":true,\"bytes_read\":{bytes_read},\"bytes_written\":{bytes_written}}}\n"
        )),
        Err(error) => {
            remove_partial(&output_path);
            Err(error)
        }
    }
}

/// Decrypt a vault item to stdout without a plaintext temporary file. stdin is
/// one line containing the hex item key; stdout contains only plaintext bytes.
fn run_open_stdout(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    ensure_flags(&flags, &["--in", "--aad-hex"])?;
    let input_path = PathBuf::from(required_flag(&flags, "--in")?);
    let aad = hex_decode(&required_flag(&flags, "--aad-hex")?)?;
    if aad.len() > MAX_AAD_BYTES {
        return Err("vault AAD is too long".into());
    }
    let mut reader = BufReader::new(io::stdin().lock());
    let mut key = read_inline_key(&mut reader)?;
    let result = (|| -> Result<(u64, u64), String> {
        let mut input = File::open(&input_path).map_err(|e| format!("input open failed: {e}"))?;
        let stdout = io::stdout();
        let mut output = stdout.lock();
        open_reader(&mut input, &mut output, &key, &aad)
    })();
    key.zeroize();
    result.map(|_| ())
}

fn remove_partial(path: &Path) {
    // Only remove a path the caller asked us to create. create_new(true) means
    // we never overwrite an existing user file; on failure we clean our output.
    let _ = std::fs::remove_file(path);
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(|| "usage: dreamav-vaultctl <init|unwrap|rewrap|seal|open> ...".to_string())?;
    let rest: Vec<String> = args.collect();
    match command.as_str() {
        "init" => run_init(&rest),
        "unwrap" => run_unwrap(&rest),
        "rewrap" => run_rewrap(&rest),
        "seal" => run_seal(&rest),
        "open" => run_open(&rest),
        "seal-stdin" => run_seal_stdin(&rest),
        "open-stdout" => run_open_stdout(&rest),
        _ => Err("unknown command".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "error: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn key(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    fn test_meta(iterations: u32, pass: &str) -> (VaultMeta, [u8; KEY_LEN]) {
        let mut dek = key(0x5a);
        let salt = [0x11; SALT_LEN];
        let nonce = [0x22; NONCE_LEN];
        let wrapped = wrap_dek(pass, &salt, iterations, &nonce, &dek).unwrap();
        let meta = VaultMeta { iterations, salt, nonce, wrapped_dek: wrapped };
        let _ = &mut dek;
        (meta, dek)
    }

    #[test]
    fn pbkdf2_sha256_matches_rfc_vectors() {
        let cases = [
            (1u32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
            (2u32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
            (4096u32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
        ];
        for (iterations, expected) in cases {
            let got = pbkdf2_sha256(b"password", b"salt", iterations, 32).unwrap();
            assert_eq!(hex_encode(&got), expected);
        }
    }

    #[test]
    fn hex_roundtrip_and_rejections() {
        assert_eq!(hex_encode(&[0, 15, 16, 255]), "000f10ff");
        assert_eq!(hex_decode("000f10ff").unwrap(), vec![0, 15, 16, 255]);
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn password_wrap_rejects_wrong_passphrase_and_tampering() {
        let (meta, dek) = test_meta(MIN_ITERATIONS, "correct horse battery");
        assert_eq!(unwrap_dek("correct horse battery", &meta).unwrap(), dek);
        assert!(unwrap_dek("wrong horse battery", &meta).is_err());
        let mut tampered = meta.clone();
        tampered.wrapped_dek[0] ^= 1;
        assert!(unwrap_dek("correct horse battery", &tampered).is_err());
        let mut wrong_iterations = meta.clone();
        wrong_iterations.iterations = MIN_ITERATIONS + 1;
        assert!(unwrap_dek("correct horse battery", &wrong_iterations).is_err());
    }

    #[test]
    fn seal_open_roundtrip_across_chunk_boundaries() {
        for size in [0usize, 1, 7, 1024, 1025, 4096, 8193] {
            let data: Vec<u8> = (0..size).map(|i| ((i * 37 + 11) % 251) as u8).collect();
            let mut sealed = Vec::new();
            let (read, written) = seal_reader(
                &mut Cursor::new(&data), &mut sealed, &key(0x42), b"vault/item", 1024
            ).unwrap();
            assert_eq!(read as usize, size);
            assert_eq!(written as usize, sealed.len());
            assert!(!sealed.windows(16).any(|window| data.len() >= 16 && window == &data[..16]));
            let mut opened = Vec::new();
            let (plain, cipher) = open_reader(
                &mut Cursor::new(&sealed), &mut opened, &key(0x42), b"vault/item"
            ).unwrap();
            assert_eq!(opened, data);
            assert_eq!(plain, size as u64);
            assert_eq!(cipher as usize, sealed.len());
        }
    }

    #[test]
    fn open_rejects_wrong_key_wrong_aad_tamper_truncation_and_trailing_data() {
        let data = vec![0x7b; 2500];
        let mut sealed = Vec::new();
        seal_reader(&mut Cursor::new(&data), &mut sealed, &key(0x42), b"item-a", 1024).unwrap();

        let mut out = Vec::new();
        assert!(open_reader(&mut Cursor::new(&sealed), &mut out, &key(0x43), b"item-a").is_err());
        out.clear();
        assert!(open_reader(&mut Cursor::new(&sealed), &mut out, &key(0x42), b"item-b").is_err());
        for index in [0usize, 15, 16, 20, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[index] ^= 0x80;
            let mut out = Vec::new();
            assert!(open_reader(&mut Cursor::new(&bad), &mut out, &key(0x42), b"item-a").is_err(),
                    "tampering byte {index} was not detected");
        }
        let mut trailing = sealed.clone();
        trailing.push(0);
        let mut out = Vec::new();
        assert!(open_reader(&mut Cursor::new(&trailing), &mut out, &key(0x42), b"item-a").is_err());
        // A valid prefix ending on a chunk boundary must be rejected: no valid marker.
        let truncated = sealed[..sealed.len() - (TAG_LEN + 4)].to_vec();
        let mut out = Vec::new();
        assert!(open_reader(&mut Cursor::new(&truncated), &mut out, &key(0x42), b"item-a").is_err());
        // Reordering / cross-item substitution fails because AAD binds identity and counter.
        let mut swapped = sealed.clone();
        swapped[12..16].copy_from_slice(&[9, 9, 9, 9]);
        let mut out = Vec::new();
        assert!(open_reader(&mut Cursor::new(&swapped), &mut out, &key(0x42), b"item-a").is_err());
    }

    #[test]
    fn rewrap_keeps_item_key_but_rotates_password_wrap() {
        let (old_meta, dek) = test_meta(MIN_ITERATIONS, "old passphrase 123");
        let new_meta = rewrap_vault("old passphrase 123", &old_meta, "new passphrase 456").unwrap();
        assert!(unwrap_dek("old passphrase 123", &new_meta).is_err());
        assert_eq!(unwrap_dek("new passphrase 456", &new_meta).unwrap(), dek);
        assert_ne!(new_meta.salt, old_meta.salt);
    }

    #[test]
    fn passphrase_policy_rejects_short_and_control_characters() {
        let short = "x".repeat(MIN_PASSPHRASE_CHARS - 1);
        assert!(validate_new_passphrase(&short).is_err());
        assert!(validate_new_passphrase("123456789012").is_ok());
        assert!(validate_new_passphrase("12345678901\n").is_err());
        assert!(validate_new_passphrase(&"x".repeat(1025)).is_err());
    }
}
