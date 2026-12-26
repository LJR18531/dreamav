//! Real HTTP/1.x and TLS handshake parsing primitives.
//!
//! These parsers operate on raw bytes captured by the local protective proxy or
//! supplied by callers. They never fabricate results: malformed input returns a
//! structured error, and only certificates actually present in plaintext
//! handshake records are extracted (TLS 1.3 encrypted certificates require the
//! proxy's terminated session and are handled in user mode).

use serde::Serialize;
use std::collections::BTreeMap;

fn tls_version(value: u16) -> String {
    match value {
        0x0300 => "SSL 3.0".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0304 => "TLS 1.3".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn u24(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 3 {
        return None;
    }
    Some(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub sni: String,
    pub alpn: Vec<String>,
    pub version: String,
    pub supported_versions: Vec<String>,
    pub cipher_suites: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub extension_types: Vec<u16>,
    pub record_version: String,
}

/// Collect the first TLS handshake message from one or more contiguous TLS
/// handshake records (handles ClientHello fragmentation across records).
fn collect_first_handshake(raw: &[u8]) -> Result<(Vec<u8>, String), String> {
    if raw.is_empty() {
        return Err("数据太短，不是 TLS ClientHello".into());
    }
    if raw[0] != 0x16 {
        return Ok((raw.to_vec(), String::new()));
    }
    let mut stream = Vec::new();
    let mut offset = 0usize;
    let mut record_version = String::new();
    let mut first = true;
    while offset + 5 <= raw.len() {
        if raw[offset] != 0x16 {
            break;
        }
        let version = u16::from_be_bytes([raw[offset + 1], raw[offset + 2]]);
        if first {
            record_version = tls_version(version);
            first = false;
        }
        let length = u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]) as usize;
        let start = offset + 5;
        let end = start.saturating_add(length);
        if end > raw.len() {
            if stream.is_empty() {
                return Err("TLS 记录不完整".into());
            }
            break;
        }
        if length == 0 {
            return Err("TLS 记录为空".into());
        }
        stream.extend_from_slice(&raw[start..end]);
        offset = end;
        if stream.len() >= 4 {
            let need = 4usize.saturating_add(u24(&stream[1..4]).unwrap_or(0));
            if stream.len() >= need {
                break;
            }
        }
    }
    if stream.is_empty() {
        return Err("TLS 记录为空".into());
    }
    Ok((stream, record_version))
}

/// Parse a TLS ClientHello record (or raw handshake bytes) and extract SNI,
/// ALPN, versions, cipher suites and extension metadata.
pub fn parse_client_hello(raw: &[u8]) -> Result<ClientHelloInfo, String> {
    if raw.len() < 9 {
        return Err("数据太短，不是 TLS ClientHello".into());
    }
    let (stream, record_version) = collect_first_handshake(raw)?;
    if stream[0] != 0x01 {
        return Err("不是 TLS ClientHello 握手".into());
    }
    if stream.len() < 4 {
        return Err("握手长度不足".into());
    }
    let handshake_len = u24(&stream[1..4]).ok_or_else(|| "握手长度不足".to_string())?;
    let body_end = 4usize.saturating_add(handshake_len);
    if body_end > stream.len() || handshake_len < 38 {
        return Err("ClientHello 主体不完整".into());
    }
    let body = &stream[4..body_end];
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut p = 2 + 32;
    let sid_len = *body.get(p).ok_or_else(|| "会话 ID 越界".to_string())? as usize;
    p = p.saturating_add(1 + sid_len);
    if p + 2 > body.len() {
        return Err("会话 ID 越界".into());
    }
    let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + cs_len > body.len() {
        return Err("密码套件越界".into());
    }
    let mut cipher_suites = Vec::with_capacity((cs_len / 2).min(256));
    for chunk in body[p..p + cs_len].as_chunks::<2>().0.iter().take(256) {
        cipher_suites.push(u16::from_be_bytes(*chunk));
    }
    p += cs_len;
    let comp_len = match body.get(p) {
        Some(value) => *value as usize,
        None => {
            return Ok(ClientHelloInfo {
                sni: String::new(),
                alpn: Vec::new(),
                version: tls_version(legacy_version),
                supported_versions: vec![tls_version(legacy_version)],
                cipher_suites,
                supported_groups: Vec::new(),
                key_share_groups: Vec::new(),
                signature_algorithms: Vec::new(),
                extension_types: Vec::new(),
                record_version,
            });
        }
    };
    p = p.saturating_add(1 + comp_len);
    if p + 2 > body.len() {
        return Ok(ClientHelloInfo {
            sni: String::new(),
            alpn: Vec::new(),
            version: tls_version(legacy_version),
            supported_versions: vec![tls_version(legacy_version)],
            cipher_suites,
            supported_groups: Vec::new(),
            key_share_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            extension_types: Vec::new(),
            record_version,
        });
    }
    let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let end = (p + ext_total).min(body.len());
    let mut sni = String::new();
    let mut alpn: Vec<String> = Vec::new();
    let mut supported_versions: Vec<String> = Vec::new();
    let mut supported_groups: Vec<u16> = Vec::new();
    let mut key_share_groups: Vec<u16> = Vec::new();
    let mut signature_algorithms: Vec<u16> = Vec::new();
    let mut extension_types: Vec<u16> = Vec::new();

    while p <= end.saturating_sub(4) {
        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
        let elen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + elen > end {
            break;
        }
        let ext = &body[p..p + elen];
        p += elen;
        extension_types.push(etype);
        match etype {
            0x0000 => {
                // server_name: ServerNameList of (type, len, host_name)
                let mut q = 2usize;
                while q + 3 <= ext.len() {
                    let ntype = ext[q];
                    let nlen = u16::from_be_bytes([ext[q + 1], ext[q + 2]]) as usize;
                    q += 3;
                    if q + nlen > ext.len() {
                        break;
                    }
                    if ntype == 0 {
                        let host = String::from_utf8_lossy(&ext[q..q + nlen])
                            .trim()
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if sni.is_empty() {
                            sni = host;
                        }
                    }
                    q += nlen;
                }
            }
            0x0010 => {
                let mut q = 2usize;
                while q < ext.len() {
                    let alen = ext[q] as usize;
                    q += 1;
                    if q + alen > ext.len() {
                        break;
                    }
                    alpn.push(String::from_utf8_lossy(&ext[q..q + alen]).into_owned());
                    q += alen;
                }
            }
            0x002b => {
                if !ext.is_empty() {
                    let mut q = 1usize;
                    while q + 2 <= ext.len() {
                        let v = u16::from_be_bytes([ext[q], ext[q + 1]]);
                        supported_versions.push(tls_version(v));
                        q += 2;
                    }
                }
            }
            0x000a => {
                if ext.len() >= 2 {
                    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                    let list_end = (2 + list_len).min(ext.len());
                    let mut q = 2usize;
                    while q + 2 <= list_end {
                        supported_groups.push(u16::from_be_bytes([ext[q], ext[q + 1]]));
                        q += 2;
                    }
                }
            }
            0x0033 => {
                if ext.len() >= 2 {
                    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                    let list_end = (2 + list_len).min(ext.len());
                    let mut q = 2usize;
                    while q + 2 <= list_end {
                        signature_algorithms.push(u16::from_be_bytes([ext[q], ext[q + 1]]));
                        q += 2;
                    }
                }
            }
            0x0034 if ext.len() >= 2 => {
                let shares_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let shares_end = (2 + shares_len).min(ext.len());
                let mut q = 2usize;
                while q + 4 <= shares_end {
                    let group = u16::from_be_bytes([ext[q], ext[q + 1]]);
                    let klen = u16::from_be_bytes([ext[q + 2], ext[q + 3]]) as usize;
                    key_share_groups.push(group);
                    q += 4;
                    if q + klen > shares_end {
                        break;
                    }
                    q += klen;
                }
            }
            _ => {}
        }
    }
    if supported_versions.is_empty() {
        supported_versions.push(tls_version(legacy_version));
    }
    Ok(ClientHelloInfo {
        sni,
        alpn,
        version: tls_version(legacy_version),
        supported_versions,
        cipher_suites,
        supported_groups,
        key_share_groups,
        signature_algorithms,
        extension_types,
        record_version,
    })
}

fn collect_handshake_stream(raw: &[u8]) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut offset = 0usize;
    while offset + 5 <= raw.len() {
        let content_type = raw[offset];
        let length = u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]) as usize;
        let start = offset + 5;
        let end = start.saturating_add(length);
        if end > raw.len() {
            break;
        }
        if content_type == 0x16 {
            stream.extend_from_slice(&raw[start..end]);
        }
        offset = end;
    }
    if raw.first() != Some(&0x16) && raw.len() >= 4 && raw[0] == 0x0b {
        return raw.to_vec();
    }
    stream
}

fn parse_certificate_list(body: &[u8]) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    if body.len() < 4 {
        return certs;
    }
    // TLS 1.3 Certificate: context_len(1) + context + cert_list_len(3) + entries.
    // TLS 1.2 Certificate: cert_list_len(3) + entries (no context byte).
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    let ctx_len = body[0] as usize;
    if 1 + ctx_len + 3 <= body.len() {
        let list_len = u24(&body[1 + ctx_len..4 + ctx_len]).unwrap_or(0);
        let start = 4 + ctx_len;
        if list_len > 0 && start.saturating_add(list_len) <= body.len() {
            candidates.push((start, list_len));
        }
    }
    let list12 = u24(&body[0..3]).unwrap_or(0);
    if list12 > 0 && 3usize.saturating_add(list12) <= body.len() {
        candidates.push((3, list12));
    }
    for (start, len) in candidates {
        let mut out = Vec::new();
        let end = start + len;
        let mut q = start;
        let mut valid = true;
        while q < end {
            if q + 3 > end {
                valid = false;
                break;
            }
            let clen = u24(&body[q..q + 3]).unwrap_or(0);
            q += 3;
            if clen == 0 || clen > 256 * 1024 || q + clen > end {
                valid = false;
                break;
            }
            let der = &body[q..q + clen];
            if der.first() == Some(&0x30) {
                out.push(der.to_vec());
            } else {
                valid = false;
                break;
            }
            q += clen;
        }
        if valid && !out.is_empty() && q == end {
            certs = out;
            break;
        }
    }
    certs
}

/// Extract DER certificates from plaintext TLS Certificate handshake messages.
/// TLS 1.3 encrypted handshake records intentionally yield an empty list.
pub fn extract_tls_certificates(raw: &[u8]) -> Vec<Vec<u8>> {
    let stream = collect_handshake_stream(raw);
    let mut certs = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= stream.len() {
        let msg_type = stream[offset];
        let len = u24(&stream[offset + 1..offset + 4]).unwrap_or(0);
        let start = offset + 4;
        let end = start.saturating_add(len);
        if end > stream.len() {
            break;
        }
        if msg_type == 0x0b {
            let mut found = parse_certificate_list(&stream[start..end]);
            if !found.is_empty() {
                certs.append(&mut found);
            }
        }
        offset = end;
        if offset == start {
            break;
        }
    }
    certs.truncate(16);
    certs
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HttpInfo {
    pub direction: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub body_size: usize,
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Parse one HTTP/1.x request or response message, matching the user-mode
/// parser's line/header semantics with bounded allocation.
pub fn parse_http(raw: &[u8], direction: &str) -> Result<HttpInfo, String> {
    if raw.is_empty() {
        return Err("HTTP 内容为空".into());
    }
    if raw.len() > 16 * 1024 * 1024 {
        return Err("HTTP 数据超过 16 MiB 解析上限".into());
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| (pos, 4usize))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|pos| (pos, 2usize)));
    let (head_bytes, body_bytes) = match split {
        Some((pos, sep)) => (&raw[..pos], &raw[pos + sep..]),
        None => (raw, &[][..]),
    };
    let head_text = lossy(head_bytes);
    let normalized = head_text.replace("\r\n", "\n");
    let first_line = normalized
        .split('\n')
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| "缺少 HTTP 起始行".to_string())?;
    let first: Vec<&str> = first_line.split_whitespace().collect();
    let mut method = first.first().map(|s| s.to_ascii_uppercase()).unwrap_or_default();
    let mut url = String::new();
    let mut status: Option<u16> = None;
    const METHODS: [&str; 11] = [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "MKCOL",
    ];
    if METHODS.contains(&method.as_str()) && first.len() >= 2 {
        url = truncate_chars(first[1], 2048);
    } else if first
        .first()
        .map(|token| token.to_ascii_uppercase().starts_with("HTTP/"))
        .unwrap_or(false)
    {
        status = first.get(1).and_then(|s| s.parse::<u16>().ok());
        method = "RESPONSE".to_string();
    } else {
        return Err("无法识别的 HTTP 起始行".into());
    }
    let mut headers = BTreeMap::new();
    for line in normalized
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .skip(1)
    {
        if let Some((key, value)) = line.split_once(':') {
            if headers.len() >= 64 {
                break;
            }
            let key = key.trim().to_ascii_lowercase();
            let value = truncate_chars(value.trim(), 1024);
            if !key.is_empty() {
                headers.insert(key, value);
            }
        }
    }
    Ok(HttpInfo {
        direction: direction.to_string(),
        method,
        url,
        status,
        headers,
        body: lossy(body_bytes),
        body_size: body_bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: &str, alpn: &[&str]) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI
        let mut sni_entry = vec![0u8];
        sni_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_entry.extend_from_slice(sni.as_bytes());
        let mut sni_list = Vec::new();
        sni_list.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(&sni_entry);
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_list);
        // ALPN
        let mut alpn_list = Vec::new();
        for item in alpn {
            alpn_list.push(item.len() as u8);
            alpn_list.extend_from_slice(item.as_bytes());
        }
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&alpn_list);
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);
        // supported_versions: list length byte + two versions
        let sv = [0x04u8, 0x03, 0x04, 0x03, 0x03];
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut handshake = vec![1u8];
        handshake.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn client_hello_extracts_sni_alpn_versions() {
        let raw = build_client_hello("Example.COM", &["h2", "http/1.1"]);
        let info = parse_client_hello(&raw).unwrap();
        assert_eq!(info.sni, "example.com");
        assert_eq!(info.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(info.version, "TLS 1.2");
        assert_eq!(info.supported_versions, vec!["TLS 1.3", "TLS 1.2"]);
        assert_eq!(info.record_version, "TLS 1.0");
        assert_eq!(info.cipher_suites, vec![0x1301]);
        assert!(parse_client_hello(b"not-a-hello").is_err());
        assert!(parse_client_hello(b"\x16\x03\x01\x00").is_err());
    }

    #[test]
    fn http_parser_matches_request_and_response_semantics() {
        let raw = b"POST http://evil.test/login HTTP/1.1\r\nHost: evil.test\r\nCookie: sid=abc\r\n\r\nuser=a&password=b";
        let info = parse_http(raw, "outbound").unwrap();
        assert_eq!(info.method, "POST");
        assert_eq!(info.url, "http://evil.test/login");
        assert_eq!(info.headers.get("host").map(String::as_str), Some("evil.test"));
        assert_eq!(info.headers.get("cookie").map(String::as_str), Some("sid=abc"));
        assert!(info.body.contains("password=b"));
        assert_eq!(info.status, None);

        let resp = parse_http(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "inbound").unwrap();
        assert_eq!(resp.method, "RESPONSE");
        assert_eq!(resp.status, Some(403));
        assert_eq!(resp.direction, "inbound");
        assert!(parse_http(b"garbage", "outbound").is_err());
        assert!(parse_http(b"", "outbound").is_err());
    }

    fn der_stub() -> Vec<u8> {
        // Minimal DER-like body; the parser only requires leading 0x30.
        vec![0x30, 0x03, 0x02, 0x01, 0x05]
    }

    #[test]
    fn certificate_message_extraction_handles_tls12_and_tls13_lists() {
        let cert = der_stub();
        // TLS 1.2 Certificate message
        let mut list = vec![0u8, 0, 0];
        let entry_len = cert.len();
        list.push(((entry_len >> 16) & 0xff) as u8);
        list.push(((entry_len >> 8) & 0xff) as u8);
        list.push((entry_len & 0xff) as u8);
        list.extend_from_slice(&cert);
        let total = list.len() - 3;
        list[0] = ((total >> 16) & 0xff) as u8;
        list[1] = ((total >> 8) & 0xff) as u8;
        list[2] = (total & 0xff) as u8;
        let mut hs = vec![0x0b];
        hs.extend_from_slice(&[(list.len() >> 16) as u8, (list.len() >> 8) as u8, list.len() as u8]);
        hs.extend_from_slice(&list);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        assert_eq!(extract_tls_certificates(&record), vec![cert.clone()]);

        // TLS 1.3 Certificate message: context_len=0, list_len, entry
        let mut list13 = vec![0u8, 0, 0, 0];
        let mut inner = Vec::new();
        inner.extend_from_slice(&[(entry_len >> 16) as u8, (entry_len >> 8) as u8, entry_len as u8]);
        inner.extend_from_slice(&cert);
        list13[0] = 0;
        let inner_len = inner.len();
        list13[1] = ((inner_len >> 16) & 0xff) as u8;
        list13[2] = ((inner_len >> 8) & 0xff) as u8;
        list13[3] = (inner_len & 0xff) as u8;
        list13.extend_from_slice(&inner);
        let mut hs13 = vec![0x0b];
        hs13.extend_from_slice(&[
            ((list13.len() >> 16) & 0xff) as u8,
            ((list13.len() >> 8) & 0xff) as u8,
            (list13.len() & 0xff) as u8,
        ]);
        hs13.extend_from_slice(&list13);
        let mut record13 = vec![0x16, 0x03, 0x03];
        record13.extend_from_slice(&(hs13.len() as u16).to_be_bytes());
        record13.extend_from_slice(&hs13);
        assert_eq!(extract_tls_certificates(&record13), vec![cert]);
        // Application data never yields certificates.
        assert!(extract_tls_certificates(&[0x17, 0x03, 0x03, 0, 4, 1, 2, 3, 4]).is_empty());
    }
}