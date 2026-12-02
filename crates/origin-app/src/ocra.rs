// SPDX-License-Identifier: Apache-2.0

//! RFC 6287 OCRA suite parser & ceremony helpers built atop `origin_crypto_sdk::ocra`
//! and `origin_identity::SubkeyDomain`.

use origin_crypto_sdk::kdf::mac::HashAlgorithm;
use origin_crypto_sdk::ocra::{ocra, OcraRequest, OcraResponse, OCRA_MIN_KEY_LEN};
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

/// Parsed RFC 6287 OCRA Suite string (e.g. `OCRA-1:HOTP-SHA256-8:QN08`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OcraSuite {
    pub suite_string: String,
    #[serde(skip)]
    pub hash_alg: HashAlgorithmCopy,
    pub hash_name: String,
    pub digits: u32,
    pub has_counter: bool,
    pub challenge_format: char,
    pub challenge_len: usize,
    pub has_password: bool,
    pub has_timestamp: bool,
}

/// Copyable wrapper for [`HashAlgorithm`] (whose upstream enum may not derive `Deserialize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashAlgorithmCopy {
    Sha1,
    #[default]
    Sha256,
    Sha512,
}

impl From<HashAlgorithmCopy> for HashAlgorithm {
    fn from(value: HashAlgorithmCopy) -> Self {
        match value {
            HashAlgorithmCopy::Sha1 => HashAlgorithm::Sha1,
            HashAlgorithmCopy::Sha256 => HashAlgorithm::Sha256,
            HashAlgorithmCopy::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

impl OcraSuite {
    /// Parse an RFC 6287 Suite string such as `OCRA-1:HOTP-SHA256-8:C-QN08-T1M`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let suite = raw.trim();
        let parts: Vec<&str> = suite.split(':').collect();
        if parts.len() != 3 || parts[0] != "OCRA-1" {
            return Err(format!(
                "invalid OCRA suite '{suite}' (expected 'OCRA-1:<CryptoFunction>:<DataInput>')"
            ));
        }

        let cf_parts: Vec<&str> = parts[1].split('-').collect();
        if cf_parts.len() != 3 || cf_parts[0] != "HOTP" {
            return Err(format!(
                "unsupported OCRA crypto function '{}' (expected HOTP-<SHA1|SHA256|SHA512>-<digits>)",
                parts[1]
            ));
        }
        let (hash_alg, hash_name) = match cf_parts[1] {
            "SHA1" => (HashAlgorithmCopy::Sha1, "SHA1".to_string()),
            "SHA256" => (HashAlgorithmCopy::Sha256, "SHA256".to_string()),
            "SHA512" => (HashAlgorithmCopy::Sha512, "SHA512".to_string()),
            other => return Err(format!("unsupported OCRA hash algorithm '{other}'")),
        };
        let digits: u32 = cf_parts[2]
            .parse()
            .map_err(|_| format!("invalid OCRA digit width '{}'", cf_parts[2]))?;
        if !(4..=10).contains(&digits) {
            return Err(format!("OCRA digits {digits} must be in 4..=10"));
        }

        let mut has_counter = false;
        let mut challenge_spec: Option<(char, usize)> = None;
        let mut has_password = false;
        let mut has_timestamp = false;

        for tok in parts[2].split('-') {
            if tok == "C" {
                has_counter = true;
            } else if let Some(rest) = tok.strip_prefix('Q') {
                let mut chars = rest.chars();
                let fmt = chars
                    .next()
                    .ok_or_else(|| format!("malformed OCRA challenge token '{tok}'"))?;
                if !matches!(fmt, 'N' | 'A' | 'H') {
                    return Err(format!(
                        "unsupported OCRA challenge format '{fmt}' in '{tok}' (expected N, A, or H)"
                    ));
                }
                let len_str: String = chars.collect();
                let q_len: usize = len_str
                    .parse()
                    .map_err(|_| format!("invalid challenge length in '{tok}'"))?;
                if !(4..=64).contains(&q_len) {
                    return Err(format!("OCRA challenge length {q_len} must be in 4..=64"));
                }
                challenge_spec = Some((fmt, q_len));
            } else if tok.starts_with('P') {
                if !matches!(tok, "PSHA1" | "PSHA256" | "PSHA512") {
                    return Err(format!("unsupported OCRA password spec '{tok}'"));
                }
                has_password = true;
            } else if tok.starts_with('S') {
                // Optional session byte length marker (`S` or `S064`); session bytes are passed in request.
            } else if let Some(rest) = tok.strip_prefix('T') {
                let valid = rest.ends_with('S') || rest.ends_with('M') || rest.ends_with('H');
                let num_ok = rest.len() >= 2 && rest[..rest.len() - 1].chars().all(|c| c.is_ascii_digit());
                if !valid || !num_ok {
                    return Err(format!("invalid OCRA timestamp token '{tok}'"));
                }
                has_timestamp = true;
            } else {
                return Err(format!("unknown OCRA DataInput token '{tok}'"));
            }
        }

        let (challenge_format, challenge_len) =
            challenge_spec.ok_or_else(|| "OCRA suite requires a Q[NAH]xx challenge input".to_string())?;

        Ok(Self {
            suite_string: suite.to_string(),
            hash_alg,
            hash_name,
            digits,
            has_counter,
            challenge_format,
            challenge_len,
            has_password,
            has_timestamp,
        })
    }
}

/// Generate a fresh CSPRNG (`OsRng`) challenge matching the suite's format & length.
pub fn mint_challenge(suite: &OcraSuite) -> String {
    let alphabet: &[u8] = match suite.challenge_format {
        'N' => b"0123456789",
        'H' => b"0123456789ABCDEF",
        _ => b"0123456789ABCDEFGHJKMNPQRSTVWXYZ",
    };
    let mut out = String::with_capacity(suite.challenge_len);
    for _ in 0..suite.challenge_len {
        let idx = (OsRng.next_u32() as usize) % alphabet.len();
        out.push(alphabet[idx] as char);
    }
    out
}

/// Build the deterministic canonical ceremony transcript sealed under 3-family archival signatures.
pub fn canonical_ceremony_transcript(
    suite: &str,
    action: &str,
    challenge: &str,
    counter: u64,
    session: &str,
    timestamp: Option<u64>,
) -> String {
    json!({
        "format": "origin-ocra-ceremony-v1",
        "suite": suite,
        "action": action,
        "challenge": challenge,
        "counter": counter,
        "session": session,
        "timestamp": timestamp,
    })
    .to_string()
}

/// Derive the human vault's domain-separated OCRA key (`SubkeyDomain::Custom("origin/ocra/v1")`).
pub fn derive_vault_ocra_key(id: &UnlockedIdentity) -> Result<Zeroizing<[u8; 32]>, String> {
    let seed = id
        .derive_domain_seed(SubkeyDomain::Custom("origin/ocra/v1"))
        .map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(seed))
}

/// Decode a caller-supplied custom shared secret (`utf8` or `hex`) and enforce `OCRA_MIN_KEY_LEN`.
pub fn decode_custom_ocra_key(raw: &str, encoding: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("custom OCRA key cannot be empty".to_string());
    }
    let bytes = if encoding.eq_ignore_ascii_case("hex") {
        hex::decode(trimmed).map_err(|e| format!("invalid hex OCRA key: {e}"))?
    } else {
        raw.as_bytes().to_vec()
    };
    if bytes.len() < OCRA_MIN_KEY_LEN {
        return Err(format!(
            "OCRA key too short ({} bytes, minimum {OCRA_MIN_KEY_LEN} bytes per RFC 6287)",
            bytes.len()
        ));
    }
    Ok(Zeroizing::new(bytes))
}

/// Non-reversible 16-hex-character key fingerprint for audit & ceremony UI binding.
pub fn key_fingerprint_hex(key: &[u8]) -> String {
    let digest = origin_crypto_sdk::blake3::derive_key("origin/ocra/key-fp/v1", key);
    hex::encode(&digest[..8])
}

/// Explicit ceremony fields passed into RFC 6287 OCRA computation/verification.
#[derive(Debug, Clone, Copy)]
pub struct OcraInputs<'a> {
    pub challenge: &'a str,
    pub counter: u64,
    pub password: Option<&'a str>,
    pub session: &'a str,
    pub timestamp: Option<u64>,
}

/// Compute an RFC 6287 OCRA code for the given key, parsed suite, and explicit ceremony inputs.
pub fn compute_ocra_code(
    key: &[u8],
    suite: &OcraSuite,
    inputs: OcraInputs<'_>,
) -> Result<OcraResponse, String> {
    if inputs.challenge.trim().is_empty() {
        return Err("OCRA challenge cannot be empty".to_string());
    }
    let req = OcraRequest {
        counter: inputs.counter,
        challenge: inputs.challenge.as_bytes(),
        password: inputs.password.map(str::as_bytes),
        session: inputs.session.as_bytes(),
        timestamp: inputs.timestamp,
    };
    ocra(key, &req, suite.digits, suite.hash_alg.into()).map_err(|e| e.to_string())
}

/// Verify an OCRA numeric code in constant time via [`OcraResponse::verify`].
pub fn verify_ocra_code(
    key: &[u8],
    suite: &OcraSuite,
    inputs: OcraInputs<'_>,
    provided_code: &str,
) -> Result<bool, String> {
    let code_trimmed = provided_code.trim();
    if code_trimmed.len() != suite.digits as usize
        || !code_trimmed.chars().all(|c| c.is_ascii_digit())
    {
        return Ok(false);
    }
    let provided_val: u64 = code_trimmed
        .parse()
        .map_err(|_| "invalid OCRA code digits".to_string())?;
    let expected = compute_ocra_code(key, suite, inputs)?;
    let provided = OcraResponse {
        value: provided_val,
        digits: suite.digits,
    };
    Ok(expected.verify(&provided))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocra_rfc6287_appendix_a1_vector_1() {
        let suite = OcraSuite::parse("OCRA-1:HOTP-SHA1-6:QN08").expect("parse suite");
        let key = b"12345678901234567890";
        let inputs = OcraInputs {
            challenge: "00000000",
            counter: 0,
            password: None,
            session: "",
            timestamp: None,
        };
        let resp = compute_ocra_code(key, &suite, inputs).unwrap();
        assert_eq!(resp.format_code(), "196958");
        assert!(verify_ocra_code(key, &suite, inputs, "196958").unwrap());
        assert!(!verify_ocra_code(key, &suite, inputs, "196959").unwrap());
    }

    #[test]
    fn ocra_suite_parser_variants() {
        let s1 = OcraSuite::parse("OCRA-1:HOTP-SHA256-8:C-QN08-T1M").unwrap();
        assert_eq!(s1.digits, 8);
        assert_eq!(s1.challenge_format, 'N');
        assert_eq!(s1.challenge_len, 8);
        assert!(s1.has_counter);
        assert!(s1.has_timestamp);

        let s2 = OcraSuite::parse("OCRA-1:HOTP-SHA512-10:QA12-PSHA256-S064").unwrap();
        assert_eq!(s2.digits, 10);
        assert_eq!(s2.challenge_format, 'A');
        assert_eq!(s2.challenge_len, 12);
        assert!(s2.has_password);

        assert!(OcraSuite::parse("BAD-SUITE").is_err());
        assert!(OcraSuite::parse("OCRA-1:HOTP-SHA256-8:C").is_err());
    }

    #[test]
    fn ocra_vault_derived_ceremony_roundtrip() {
        let id = UnlockedIdentity::from_seed_unchecked([0x42u8; 32]);
        let key = derive_vault_ocra_key(&id).expect("derive");
        assert_eq!(key_fingerprint_hex(key.as_slice()).len(), 16);

        let suite = OcraSuite::parse("OCRA-1:HOTP-SHA256-8:QH08").unwrap();
        let chal = mint_challenge(&suite);
        assert_eq!(chal.len(), 8);
        assert!(chal.chars().all(|c| c.is_ascii_hexdigit()));

        let inputs = OcraInputs {
            challenge: &chal,
            counter: 1,
            password: None,
            session: "release-v1",
            timestamp: Some(100),
        };
        let resp = compute_ocra_code(key.as_slice(), &suite, inputs).unwrap();
        let code = resp.format_code();
        assert_eq!(code.len(), 8);
        assert!(verify_ocra_code(key.as_slice(), &suite, inputs, &code).unwrap());
        let bad_counter = OcraInputs { counter: 2, ..inputs };
        assert!(!verify_ocra_code(key.as_slice(), &suite, bad_counter, &code).unwrap());
    }
}
