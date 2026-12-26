//! Real post-quantum X.509-like certificates signed with ML-DSA-65.
//!
//! Certificates are DER-encoded X.509 v3 structures:
//!   - signatureAlgorithm = id-alg-ml-dsa-65 (2.16.840.1.101.3.4.3.18)
//!   - subjectPublicKeyInfo = raw ML-DSA-65 verifying key (1952 bytes)
//!   - optional extension 1.3.6.1.4.1.57264.1.1 carries an OCTET STRING holding
//!     the ML-KEM-768 SubjectPublicKeyInfo (OID 2.16.840.1.101.3.4.4.2, 1184-byte
//!     encapsulation key), so peers and OID scanners can discover the hybrid KEM key.
//!
//! This is a real, verifiable PQ certificate format; it is not claimed to be
//! accepted by mainstream TLS stacks because ML-DSA certificate support is
//! still being standardized/deployed.

use serde::{Deserialize, Serialize};

use crate::pq::{b64d, b64e, generate_key_material, mldsa_sign, mldsa_verify, PqResult};

pub const ML_DSA_65_OID: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
pub const ML_KEM_768_OID: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 2];
pub const MLKEM_EXT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 1];
pub const CN_OID: &[u64] = &[2, 5, 4, 3];

pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_KEM_768_PUBLIC_LEN: usize = 1184;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub version: u8,
    pub serial: String,
    pub signature_algorithm: String,
    pub signature_oid: String,
    pub issuer: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub subject_public_algorithm: String,
    pub subject_public_oid: String,
    pub subject_public: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mlkem_public: Option<String>,
    pub tbs_sha256: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertVerifyResult {
    pub valid: bool,
    pub signature_valid: bool,
    pub reason: String,
    pub signer: String,
    pub info: CertInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within_validity: Option<bool>,
}

// --------------------------------------------------------------------- DER primitives
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = len.to_be_bytes().to_vec();
    while bytes.first() == Some(&0) {
        bytes.remove(0);
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes);
    out
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &concat(parts))
}

fn oid_content(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    if arcs.len() < 2 {
        return out;
    }
    out.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        let mut stack = [0u8; 10];
        let mut n = 0usize;
        let mut v = arc;
        stack[n] = (v & 0x7f) as u8;
        n += 1;
        v >>= 7;
        while v > 0 {
            stack[n] = ((v & 0x7f) as u8) | 0x80;
            n += 1;
            v >>= 7;
        }
        for i in (0..n).rev() {
            out.push(stack[i]);
        }
    }
    out
}

fn oid(arcs: &[u64]) -> Vec<u8> {
    tlv(0x06, &oid_content(arcs))
}

fn oid_to_string(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut arcs = Vec::new();
    let first = content[0];
    if first < 80 {
        arcs.push((first / 40) as u64);
        arcs.push((first % 40) as u64);
    } else {
        arcs.push(2);
        arcs.push((first - 80) as u64);
    }
    let mut value: u64 = 0;
    for &b in &content[1..] {
        value = (value << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")
}

fn alg_oid_name(oid_str: &str) -> String {
    match oid_str {
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65".into(),
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44".into(),
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87".into(),
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768".into(),
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512".into(),
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024".into(),
        "1.2.840.113549.1.1.1" => "RSA".into(),
        "1.2.840.10045.2.1" => "EC".into(),
        "1.3.101.112" => "Ed25519".into(),
        other => other.to_string(),
    }
}

fn integer_positive(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    while v.len() > 1 && v.first() == Some(&0) {
        v.remove(0);
    }
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

fn integer_u64(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    integer_positive(&bytes[start..])
}

fn utf8_string(value: &str) -> Vec<u8> {
    tlv(0x0c, value.as_bytes())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0);
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

fn name_cn(cn: &str) -> Vec<u8> {
    let atv = seq(&[oid(CN_OID), utf8_string(cn)]);
    let rdn = set(&[atv]);
    seq(&[rdn])
}

fn algorithm_identifier(arcs: &[u64]) -> Vec<u8> {
    seq(&[oid(arcs)])
}

fn unix_to_civil(ts: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let hour = (secs / 3600) as u32;
    let minute = ((secs % 3600) / 60) as u32;
    let second = (secs % 60) as u32;
    (year, m as u32, d as u32, hour, minute, second)
}

fn civil_to_unix(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month as i64 - 3 } else { month as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64
}

fn time_der(ts: i64) -> Vec<u8> {
    let (year, month, day, hour, minute, second) = unix_to_civil(ts);
    if (1950..2050).contains(&year) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        tlv(0x17, text.as_bytes())
    } else {
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        tlv(0x18, text.as_bytes())
    }
}

fn parse_time_text(text: &str) -> PqResult<(i64, String)> {
    let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 12 {
        let yy: i64 = digits[0..2].parse().map_err(|_| "UTCTime 年份无效".to_string())?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month: u32 = digits[2..4].parse().map_err(|_| "UTCTime 月份无效".to_string())?;
        let day: u32 = digits[4..6].parse().map_err(|_| "UTCTime 日期无效".to_string())?;
        let hour: u32 = digits[6..8].parse().map_err(|_| "UTCTime 小时无效".to_string())?;
        let minute: u32 = digits[8..10].parse().map_err(|_| "UTCTime 分钟无效".to_string())?;
        let second: u32 = digits[10..12].parse().map_err(|_| "UTCTime 秒无效".to_string())?;
        let ts = civil_to_unix(year, month, day, hour, minute, second);
        Ok((ts, format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")))
    } else if digits.len() == 14 {
        let year: i64 = digits[0..4].parse().map_err(|_| "GeneralizedTime 年份无效".to_string())?;
        let month: u32 = digits[4..6].parse().map_err(|_| "GeneralizedTime 月份无效".to_string())?;
        let day: u32 = digits[6..8].parse().map_err(|_| "GeneralizedTime 日期无效".to_string())?;
        let hour: u32 = digits[8..10].parse().map_err(|_| "GeneralizedTime 小时无效".to_string())?;
        let minute: u32 = digits[10..12].parse().map_err(|_| "GeneralizedTime 分钟无效".to_string())?;
        let second: u32 = digits[12..14].parse().map_err(|_| "GeneralizedTime 秒无效".to_string())?;
        let ts = civil_to_unix(year, month, day, hour, minute, second);
        Ok((ts, format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")))
    } else {
        Err(format!("无法识别的时间格式：{text}"))
    }
}

// --------------------------------------------------------------------- DER parser
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    raw: &'a [u8],
    content: &'a [u8],
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> PqResult<Tlv<'a>> {
    if *pos + 2 > data.len() {
        return Err("DER 数据不完整".into());
    }
    let start = *pos;
    let tag = data[*pos];
    *pos += 1;
    // Reject high-tag-number form; certificates generated here never use it.
    if tag & 0x1f == 0x1f {
        return Err("不支持的 DER 标签".into());
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return Err("DER 长度无效".into());
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | data[*pos] as usize;
            *pos += 1;
        }
        v
    };
    if *pos + len > data.len() {
        return Err("DER 内容越界".into());
    }
    let content_start = *pos;
    *pos += len;
    Ok(Tlv {
        tag,
        raw: &data[start..*pos],
        content: &data[content_start..*pos],
    })
}

fn parse_children<'a>(content: &'a [u8]) -> PqResult<Vec<Tlv<'a>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < content.len() {
        out.push(read_tlv(content, &mut pos)?);
    }
    Ok(out)
}

fn parse_single<'a>(data: &'a [u8]) -> PqResult<Tlv<'a>> {
    let mut pos = 0usize;
    let tlv = read_tlv(data, &mut pos)?;
    if pos != data.len() {
        return Err("DER 末尾存在多余数据".into());
    }
    Ok(tlv)
}

fn expect_tag<'a>(tlv: &Tlv<'a>, tag: u8, what: &str) -> PqResult<()> {
    if tlv.tag != tag {
        return Err(format!("{what} 标签无效：期望 0x{tag:02x}，实际 0x{:02x}", tlv.tag));
    }
    Ok(())
}

fn parse_oid(tlv: &Tlv<'_>) -> PqResult<String> {
    expect_tag(tlv, 0x06, "OID")?;
    Ok(oid_to_string(tlv.content))
}

fn parse_name_cn(raw: &[u8]) -> PqResult<String> {
    let name = parse_single(raw)?;
    expect_tag(&name, 0x30, "Name")?;
    let mut fallback = String::new();
    for rdn in parse_children(name.content)? {
        if rdn.tag != 0x31 {
            continue;
        }
        for atv in parse_children(rdn.content)? {
            if atv.tag != 0x30 {
                continue;
            }
            let parts = parse_children(atv.content)?;
            if parts.len() < 2 {
                continue;
            }
            if parse_oid(&parts[0])? == "2.5.4.3" {
                let value = match parts[1].tag {
                    0x0c | 0x13 | 0x16 => String::from_utf8_lossy(parts[1].content).to_string(),
                    0x1e => {
                        let (units, _) = parts[1].content.as_chunks::<2>();
                        let units: Vec<u16> = units
                            .iter()
                            .map(|c| u16::from_be_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&units)
                    }
                    _ => String::from_utf8_lossy(parts[1].content).to_string(),
                };
                if !value.is_empty() {
                    fallback = value;
                }
            }
        }
    }
    Ok(fallback)
}

fn parse_alg_id(raw: &[u8]) -> PqResult<(String, String)> {
    let alg = parse_single(raw)?;
    expect_tag(&alg, 0x30, "AlgorithmIdentifier")?;
    let parts = parse_children(alg.content)?;
    if parts.is_empty() {
        return Err("AlgorithmIdentifier 为空".into());
    }
    let oid = parse_oid(&parts[0])?;
    let name = alg_oid_name(&oid);
    Ok((oid, name))
}

fn parse_spki(raw: &[u8]) -> PqResult<(String, String, Vec<u8>)> {
    let spki = parse_single(raw)?;
    expect_tag(&spki, 0x30, "SubjectPublicKeyInfo")?;
    let parts = parse_children(spki.content)?;
    if parts.len() < 2 {
        return Err("SubjectPublicKeyInfo 字段不足".into());
    }
    let (oid, name) = parse_alg_id(parts[0].raw)?;
    expect_tag(&parts[1], 0x03, "subjectPublicKey")?;
    if parts[1].content.is_empty() || parts[1].content[0] != 0 {
        return Err("BIT STRING 未使用位数无效".into());
    }
    Ok((oid, name, parts[1].content[1..].to_vec()))
}

fn parse_integer_hex(tlv: &Tlv<'_>) -> PqResult<String> {
    expect_tag(tlv, 0x02, "INTEGER")?;
    let mut bytes = tlv.content;
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn parse_extensions(raw: &[u8]) -> PqResult<Option<Vec<u8>>> {
    let outer = parse_single(raw)?;
    if outer.tag != 0xa3 {
        return Err("扩展字段标签无效".into());
    }
    let inner = parse_single(outer.content)?;
    expect_tag(&inner, 0x30, "Extensions")?;
    let mut mlkem_public = None;
    for ext in parse_children(inner.content)? {
        if ext.tag != 0x30 {
            continue;
        }
        let parts = parse_children(ext.content)?;
        if parts.is_empty() {
            continue;
        }
        let ext_oid = parse_oid(&parts[0])?;
        if ext_oid == "1.3.6.1.4.1.57264.1.1" {
            // [ extnID, (critical BOOLEAN)?, extnValue OCTET STRING ]
            // extnValue wraps a DER SubjectPublicKeyInfo for ML-KEM-768.
            if let Some(last) = parts.last() {
                expect_tag(last, 0x04, "extension value")?;
                let (key_oid, _, key_bytes) = parse_spki(last.content)?;
                if key_oid == "2.16.840.1.101.3.4.4.2" {
                    mlkem_public = Some(key_bytes);
                } else {
                    return Err(format!("扩展中的 KEM 算法无效：{key_oid}"));
                }
            }
        }
    }
    Ok(mlkem_public)
}

type ParsedCertificate = (Vec<u8>, Vec<u8>, Vec<u8>, CertInfo);

fn parse_certificate_der(der: &[u8]) -> PqResult<ParsedCertificate> {
    let cert = parse_single(der)?;
    expect_tag(&cert, 0x30, "Certificate")?;
    let outer = parse_children(cert.content)?;
    if outer.len() != 3 {
        return Err(format!("证书顶层字段应为 3 个，实际 {}", outer.len()));
    }
    let tbs_raw = outer[0].raw.to_vec();
    expect_tag(&outer[0], 0x30, "TBSCertificate")?;
    let (sig_oid, sig_alg) = parse_alg_id(outer[1].raw)?;
    expect_tag(&outer[2], 0x03, "signatureValue")?;
    if outer[1..2].len() != 1 || outer[2].content.is_empty() || outer[2].content[0] != 0 {
        return Err("signatureValue BIT STRING 无效".into());
    }
    let signature = outer[2].content[1..].to_vec();

    let fields = parse_children(outer[0].content)?;
    if fields.len() < 7 {
        return Err(format!("TBSCertificate 字段不足：{}", fields.len()));
    }
    let mut idx = 0usize;
    let version = if fields[0].tag == 0xa0 {
        let v = parse_single(fields[0].content)?;
        expect_tag(&v, 0x02, "version")?;
        idx += 1;
        if v.content.is_empty() { 0 } else { v.content[v.content.len() - 1] + 1 }
    } else {
        0
    };
    if fields.len() < idx + 6 {
        return Err("TBSCertificate 核心字段不足".into());
    }
    let serial = parse_integer_hex(&fields[idx])?;
    let (tbs_sig_oid, tbs_sig_alg) = parse_alg_id(fields[idx + 1].raw)?;
    if tbs_sig_oid != sig_oid || tbs_sig_alg != sig_alg {
        return Err("TBSCertificate 签名算法与外部 signatureAlgorithm 不一致".into());
    }
    let issuer = parse_name_cn(fields[idx + 2].raw)?;
    let validity = parse_single(fields[idx + 3].raw)?;
    expect_tag(&validity, 0x30, "Validity")?;
    let times = parse_children(validity.content)?;
    if times.len() != 2 {
        return Err("Validity 时间字段不足".into());
    }
    let (not_before_unix, not_before) =
        parse_time_text(&String::from_utf8_lossy(times[0].content))?;
    let (not_after_unix, not_after) =
        parse_time_text(&String::from_utf8_lossy(times[1].content))?;
    let subject = parse_name_cn(fields[idx + 4].raw)?;
    let (spki_oid, spki_alg, subject_public) = parse_spki(fields[idx + 5].raw)?;
    let mut mlkem_public = None;
    for extra in &fields[idx + 6..] {
        if extra.tag == 0xa3
            && let Some(key) = parse_extensions(extra.raw)?
        {
            mlkem_public = Some(b64e(&key));
        }
    }
    let tbs_sha256 = crate::scan::sha256_hex(&tbs_raw);
    let info = CertInfo {
        version,
        serial,
        signature_algorithm: sig_alg,
        signature_oid: sig_oid,
        issuer,
        subject,
        not_before,
        not_after,
        not_before_unix,
        not_after_unix,
        subject_public_algorithm: spki_alg,
        subject_public_oid: spki_oid,
        subject_public: b64e(&subject_public),
        mlkem_public,
        tbs_sha256,
        signature: b64e(&signature),
    };
    Ok((tbs_raw, signature, subject_public, info))
}

// --------------------------------------------------------------------- issue / parse / verify
#[derive(Debug, Clone, Deserialize)]
pub struct IssueRequest {
    pub subject: String,
    #[serde(default = "default_issuer")]
    pub issuer: String,
    #[serde(default = "default_serial")]
    pub serial: u64,
    #[serde(default)]
    pub not_before: Option<i64>,
    #[serde(default)]
    pub not_after: Option<i64>,
    #[serde(default)]
    pub validity_days: Option<i64>,
    pub subject_public: String,
    pub issuer_private: String,
    #[serde(default)]
    pub mlkem_public: Option<String>,
}

fn default_serial() -> u64 {
    1
}

fn default_issuer() -> String {
    "DreamAV PQ Root".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueResult {
    pub der: String,
    pub info: CertInfo,
}

pub fn issue_certificate(req: &IssueRequest) -> PqResult<IssueResult> {
    let subject = req.subject.trim();
    let issuer = req.issuer.trim();
    if subject.is_empty() || issuer.is_empty() {
        return Err("subject 与 issuer 不能为空".into());
    }
    if subject.len() > 128 || issuer.len() > 128 {
        return Err("subject/issuer 过长（最多 128 字节）".into());
    }
    let subject_public = b64d(&req.subject_public)?;
    if subject_public.len() != ML_DSA_65_PUBLIC_LEN {
        return Err(format!(
            "被签发方 ML-DSA-65 公钥应为 {ML_DSA_65_PUBLIC_LEN} 字节，实际 {} 字节",
            subject_public.len()
        ));
    }
    let issuer_private = b64d(&req.issuer_private)?;
    if issuer_private.len() != 32 {
        return Err("签发方 ML-DSA-65 私钥种子应为 32 字节".into());
    }
    let mlkem_public = match &req.mlkem_public {
        Some(value) if !value.is_empty() => {
            let bytes = b64d(value)?;
            if bytes.len() != ML_KEM_768_PUBLIC_LEN {
                return Err(format!(
                    "ML-KEM-768 公钥应为 {ML_KEM_768_PUBLIC_LEN} 字节，实际 {} 字节",
                    bytes.len()
                ));
            }
            Some(bytes)
        }
        _ => None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let not_before = req.not_before.unwrap_or(now - 300);
    let days = req.validity_days.unwrap_or(365).clamp(1, 3650);
    let not_after = req.not_after.unwrap_or(not_before + days * 86400);
    if not_after <= not_before {
        return Err("not_after 必须晚于 not_before".into());
    }

    let mut tbs_fields = vec![
        tlv(0xa0, &integer_u64(2)),
        integer_u64(req.serial.max(1)),
        algorithm_identifier(ML_DSA_65_OID),
        name_cn(issuer),
        seq(&[time_der(not_before), time_der(not_after)]),
        name_cn(subject),
        seq(&[
            algorithm_identifier(ML_DSA_65_OID),
            bit_string(&subject_public),
        ]),
    ];
    if let Some(mlkem) = &mlkem_public {
        let kem_spki = seq(&[
            algorithm_identifier(ML_KEM_768_OID),
            bit_string(mlkem),
        ]);
        let ext = seq(&[oid(MLKEM_EXT_OID), octet_string(&kem_spki)]);
        tbs_fields.push(tlv(0xa3, &seq(&[ext])));
    }
    let tbs = seq(&tbs_fields);
    let signature = mldsa_sign(&tbs, &issuer_private)?;
    if signature.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err("ML-DSA-65 签名长度异常".into());
    }
    let cert = seq(&[
        tbs,
        algorithm_identifier(ML_DSA_65_OID),
        bit_string(&signature),
    ]);
    let (_, _, _, info) = parse_certificate_der(&cert)?;
    Ok(IssueResult {
        der: b64e(&cert),
        info,
    })
}

pub fn parse_certificate(der_b64: &str) -> PqResult<CertInfo> {
    let der = b64d(der_b64)?;
    let (_, _, _, info) = parse_certificate_der(&der)?;
    Ok(info)
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyRequest {
    pub der: String,
    #[serde(default)]
    pub issuer_public: Option<String>,
    #[serde(default)]
    pub now: Option<i64>,
}

pub fn verify_certificate(req: &VerifyRequest) -> PqResult<CertVerifyResult> {
    let der = b64d(&req.der)?;
    let (tbs_raw, signature, subject_public, info) = parse_certificate_der(&der)?;
    let candidate_public = match &req.issuer_public {
        Some(value) if !value.is_empty() => b64d(value)?,
        _ => subject_public.clone(),
    };
    let now = req.now.or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64)
    });
    let within_validity = now.map(|n| n >= info.not_before_unix && n <= info.not_after_unix);
    if info.signature_algorithm != "ML-DSA-65" || info.signature_oid != "2.16.840.1.101.3.4.3.18" {
        return Ok(CertVerifyResult {
            valid: false,
            signature_valid: false,
            reason: format!("不支持的签名算法：{}", info.signature_algorithm),
            signer: "unknown".into(),
            info,
            now,
            within_validity,
        });
    }
    let signature_valid = mldsa_verify(&tbs_raw, &signature, &candidate_public)?;
    let self_signed = req
        .issuer_public
        .as_deref()
        .map(|v| v.trim().is_empty() || v == info.subject_public)
        .unwrap_or(true);
    let time_ok = within_validity.unwrap_or(true);
    let valid = signature_valid && time_ok;
    let reason = if valid {
        if self_signed {
            "self-signed ML-DSA-65 certificate verified".into()
        } else {
            "issuer ML-DSA-65 signature verified".into()
        }
    } else if !signature_valid {
        "ML-DSA-65 签名校验失败：证书被篡改或签发方公钥不匹配".into()
    } else {
        "证书已过期或尚未生效（ML-DSA-65 签名本身有效）".into()
    };
    Ok(CertVerifyResult {
        valid,
        signature_valid,
        reason,
        signer: if self_signed { "self".into() } else { "issuer".into() },
        info,
        now,
        within_validity,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct SelfSignRequest {
    pub subject: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default = "default_serial")]
    pub serial: u64,
    #[serde(default)]
    pub validity_days: Option<i64>,
    #[serde(default = "default_true")]
    pub include_mlkem: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfSignResult {
    pub der: String,
    pub info: CertInfo,
    pub mldsa_private: String,
    pub mldsa_public: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mlkem_private: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mlkem_public: Option<String>,
}

pub fn self_sign_certificate(req: &SelfSignRequest) -> PqResult<SelfSignResult> {
    let material = generate_key_material()?;
    let mlkem_public = if req.include_mlkem {
        Some(material["mlkem_public"].clone())
    } else {
        None
    };
    let issuer_dn = req
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(req.subject.as_str())
        .to_string();
    let issue = issue_certificate(&IssueRequest {
        subject: req.subject.clone(),
        issuer: issuer_dn,
        serial: req.serial,
        not_before: None,
        not_after: None,
        validity_days: req.validity_days,
        subject_public: material["mldsa_public"].clone(),
        issuer_private: material["mldsa_private"].clone(),
        mlkem_public,
    })?;
    Ok(SelfSignResult {
        der: issue.der,
        info: issue.info,
        mldsa_private: material["mldsa_private"].clone(),
        mldsa_public: material["mldsa_public"].clone(),
        mlkem_private: if req.include_mlkem { Some(material["mlkem_private"].clone()) } else { None },
        mlkem_public: if req.include_mlkem { Some(material["mlkem_public"].clone()) } else { None },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_oid_roundtrip() {
        let der = oid(ML_DSA_65_OID);
        assert_eq!(der, bytes_from_hex("0609608648016503040312"));
        let parsed = parse_single(&der).unwrap();
        assert_eq!(oid_to_string(parsed.content), "2.16.840.1.101.3.4.3.18");
    }

    fn bytes_from_hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    #[test]
    fn self_signed_certificate_roundtrip() {
        let result = self_sign_certificate(&SelfSignRequest {
            subject: "dreamav.local".into(),
            issuer: Some("DreamAV PQ Root".into()),
            serial: 42,
            validity_days: Some(30),
            include_mlkem: true,
        })
        .unwrap();
        assert_eq!(result.info.signature_algorithm, "ML-DSA-65");
        assert_eq!(result.info.subject, "dreamav.local");
        assert_eq!(result.info.issuer, "DreamAV PQ Root");
        assert_eq!(result.info.serial, "2a");
        assert!(result.info.mlkem_public.is_some());
        let verify = verify_certificate(&VerifyRequest {
            der: result.der.clone(),
            issuer_public: None,
            now: None,
        })
        .unwrap();
        assert!(verify.valid);
        assert_eq!(verify.within_validity, Some(true));

        let mut der = b64d(&result.der).unwrap();
        let last = der.len() - 1;
        der[last] ^= 1;
        let bad = verify_certificate(&VerifyRequest {
            der: b64e(&der),
            issuer_public: None,
            now: None,
        })
        .unwrap();
        assert!(!bad.valid);
    }

    #[test]
    fn ca_issued_certificate_uses_issuer_key() {
        let ca = generate_key_material().unwrap();
        let leaf = generate_key_material().unwrap();
        let issued = issue_certificate(&IssueRequest {
            subject: "app.dreamav.test".into(),
            issuer: "DreamAV Test CA".into(),
            serial: 7,
            not_before: Some(1_700_000_000),
            not_after: Some(1_700_086_400),
            validity_days: None,
            subject_public: leaf["mldsa_public"].clone(),
            issuer_private: ca["mldsa_private"].clone(),
            mlkem_public: Some(leaf["mlkem_public"].clone()),
        })
        .unwrap();
        let ok = verify_certificate(&VerifyRequest {
            der: issued.der.clone(),
            issuer_public: Some(ca["mldsa_public"].clone()),
            now: Some(1_700_043_200),
        })
        .unwrap();
        assert!(ok.valid);
        assert!(ok.signature_valid);
        assert_eq!(ok.signer, "issuer");
        let expired = verify_certificate(&VerifyRequest {
            der: issued.der.clone(),
            issuer_public: Some(ca["mldsa_public"].clone()),
            now: Some(1_700_200_000),
        })
        .unwrap();
        assert!(!expired.valid);
        assert!(expired.signature_valid);
        assert_eq!(expired.within_validity, Some(false));
        let wrong = verify_certificate(&VerifyRequest {
            der: issued.der,
            issuer_public: Some(leaf["mldsa_public"].clone()),
            now: Some(1_700_043_200),
        })
        .unwrap();
        assert!(!wrong.valid);
        assert!(!wrong.signature_valid);

        let default_issuer_cert = self_sign_certificate(&SelfSignRequest {
            subject: "self.dreamav.test".into(),
            issuer: None,
            serial: 1,
            validity_days: Some(1),
            include_mlkem: false,
        })
        .unwrap();
        assert_eq!(default_issuer_cert.info.issuer, "self.dreamav.test");
        assert!(default_issuer_cert.info.mlkem_public.is_none());
    }
}