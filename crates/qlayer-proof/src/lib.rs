//! QLP-001 portable proof envelope (PRD FR-04).
//!
//! signing input  = UTF8("QLAYER:QLP-001:SIGNED\n") || JCS(envelope without `signature`)
//! commitment     = keccak256(JCS(envelope with `signature`))       (EVM anchor value)
//! payload.hash   = SHA-256(raw payload bytes)                      (not SHA3, not Keccak)
//! key.id         = SHA-256(serialized provider public key bytes)
//!
//! This crate never performs signature cryptography itself; callers pass a
//! [`SignatureVerifier`] backed by a real provider. Every check is reported
//! separately (see [`qlayer_types::Evidence`]).
pub mod jcs;
pub mod key_request;
pub mod strict;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use qlayer_types::{AlgorithmId, Check, Evidence, ProviderId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub const PROTOCOL: &str = "qlp-001";
pub const VERSION: u64 = 1;
pub const AUDIENCE: &str = "qlayer-proof-v1";
pub const DOMAIN_PREFIX: &[u8] = b"QLAYER:QLP-001:SIGNED\n";
pub const MAX_PAYLOAD_BYTES: usize = 5 * 1024 * 1024;
/// Added to every offline report: the two on-chain checks were not attempted.
pub const OFFLINE_NOTE: &str =
    "key binding and anchoring require the testnet registries; not checked offline";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Domain {
    pub chain_id: u64,
    /// EVM address of the proof registry this proof is intended for; `None` until deployed.
    pub proof_registry: Option<String>,
    pub audience: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Payload {
    pub hash_algorithm: String,
    pub hash: String,
    pub media_type: String,
    pub byte_length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    pub id: String,
    pub version: u64,
    pub provider: String,
    pub algorithm: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Envelope {
    pub protocol: String,
    pub version: u64,
    pub domain: Domain,
    pub subject: Subject,
    pub action: String,
    pub payload: Payload,
    pub key: KeyRef,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub signature: String,
}

/// Exported proof package: envelope plus the public key needed for offline verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Bundle {
    pub qlp_bundle: u64,
    pub envelope: Envelope,
    pub public_key: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    #[error(transparent)]
    Strict(#[from] strict::StrictError),
    #[error("schema: {0}")]
    Schema(String),
    #[error(transparent)]
    Jcs(#[from] jcs::JcsError),
}

fn schema<T>(msg: impl Into<String>) -> Result<T, ProofError> {
    Err(ProofError::Schema(msg.into()))
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == 2 + bytes * 2
        && s.starts_with("0x")
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_rfc3339_utc_seconds(s: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SSZ, exact width, digits checked; calendar validity is not inferred.
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time in seconds (civil-from-days, no external crate).
pub fn rfc3339_utc_seconds(unix_seconds: u64) -> String {
    let secs = unix_seconds as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(Sha256::digest(bytes)))
}
pub fn keccak256_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(Keccak256::digest(bytes)))
}
pub fn key_id(public_key: &[u8]) -> String {
    sha256_hex(public_key)
}
pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
pub fn unb64(s: &str) -> Result<Vec<u8>, ProofError> {
    B64.decode(s)
        .map_err(|_| ProofError::Schema("invalid base64url".into()))
}

impl Envelope {
    /// Structural validation of every field (no cryptography).
    pub fn validate(&self) -> Result<AlgorithmId, ProofError> {
        if self.protocol != PROTOCOL || self.version != VERSION {
            return schema("unsupported protocol or version");
        }
        if self.domain.audience != AUDIENCE {
            return schema("unexpected audience");
        }
        if let Some(r) = &self.domain.proof_registry {
            if !is_hex(&r.to_ascii_lowercase(), 20) || r != &r.to_ascii_lowercase() {
                return schema("proofRegistry must be a lowercase 0x address");
            }
        }
        if !matches!(self.subject.kind.as_str(), "qid" | "key") || !is_hex(&self.subject.id, 32) {
            return schema("subject must be qid|key with a 32-byte 0x id");
        }
        let a = &self.action;
        if a.is_empty()
            || a.len() > 64
            || !a
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        {
            return schema("action must be 1-64 chars of [a-z0-9._-]");
        }
        if self.payload.hash_algorithm != "sha-256" || !is_hex(&self.payload.hash, 32) {
            return schema("payload hash must be sha-256, lowercase 0x hex");
        }
        if self.payload.byte_length > MAX_PAYLOAD_BYTES as u64 {
            return schema("payload exceeds 5 MiB");
        }
        let mt = &self.payload.media_type;
        if mt.is_empty()
            || mt.len() > 127
            || !mt.contains('/')
            || mt.bytes().any(|c| !(0x20..0x7f).contains(&c))
        {
            return schema("invalid mediaType");
        }
        if !is_hex(&self.key.id, 32) || self.key.version == 0 {
            return schema("key id must be 32-byte 0x hex and version >= 1");
        }
        let Some(alg) = AlgorithmId::parse(&self.key.algorithm) else {
            return schema("unsupported algorithm");
        };
        if self.key.provider != alg.provider().as_str() {
            return schema("provider does not match algorithm");
        }
        match unb64(&self.nonce) {
            Ok(n) if n.len() == 16 && b64(&n) == self.nonce => {}
            _ => return schema("nonce must be canonical base64url of 16 bytes"),
        }
        if !is_rfc3339_utc_seconds(&self.issued_at) {
            return schema("issuedAt must be YYYY-MM-DDTHH:MM:SSZ");
        }
        if let Some(e) = &self.expires_at {
            if !is_rfc3339_utc_seconds(e) || e.as_str() <= self.issued_at.as_str() {
                return schema("expiresAt must be a later YYYY-MM-DDTHH:MM:SSZ");
            }
        }
        match unb64(&self.signature) {
            Ok(s) if !s.is_empty() && b64(&s) == self.signature => {}
            _ => return schema("signature must be canonical non-empty base64url"),
        }
        Ok(alg)
    }

    fn unsigned_value(&self) -> Value {
        let mut v = serde_json::to_value(self).expect("envelope serializes");
        v.as_object_mut().expect("object").remove("signature");
        v
    }

    /// Exact bytes the provider signs.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProofError> {
        let mut out = DOMAIN_PREFIX.to_vec();
        out.extend_from_slice(jcs::canonicalize(&self.unsigned_value())?.as_bytes());
        Ok(out)
    }

    /// keccak256 of the canonical signed envelope (lowercase 0x hex).
    pub fn commitment(&self) -> Result<String, ProofError> {
        let v = serde_json::to_value(self).expect("envelope serializes");
        Ok(keccak256_hex(jcs::canonicalize(&v)?.as_bytes()))
    }
}

impl Bundle {
    pub fn parse(bytes: &[u8]) -> Result<Self, ProofError> {
        let v = strict::parse(bytes)?;
        let b: Bundle = serde_json::from_value(v).map_err(|e| ProofError::Schema(e.to_string()))?;
        if b.qlp_bundle != 1 {
            return schema("unsupported bundle version");
        }
        Ok(b)
    }
    pub fn to_canonical_json(&self) -> Result<String, ProofError> {
        Ok(jcs::canonicalize(
            &serde_json::to_value(self).expect("serializes"),
        )?)
    }
}

/// Outcome a real provider reports. Malformed/unavailable are not "invalid".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigOutcome {
    Valid,
    Invalid,
    Malformed,
    KeyMismatch,
    Unavailable,
}

pub trait SignatureVerifier {
    fn verify(
        &mut self,
        alg: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> SigOutcome;
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub commitment: Option<String>,
    pub algorithm: Option<String>,
    pub evidence: Evidence,
    pub notes: Vec<String>,
}

/// Offline verification pipeline (PRD FR-04): parse → schema → payload → key commitment →
/// signature. Anchoring and key binding are reported as not checked here.
pub fn verify_bundle(
    bytes: &[u8],
    payload: Option<&[u8]>,
    verifier: &mut dyn SignatureVerifier,
) -> Report {
    let mut ev = Evidence::default();
    let mut notes = vec![];
    let report = |ev: Evidence, notes: Vec<String>, c: Option<String>, a: Option<String>| Report {
        commitment: c,
        algorithm: a,
        evidence: ev,
        notes,
    };
    let bundle = match Bundle::parse(bytes) {
        Ok(b) => b,
        Err(e) => {
            ev.envelope_well_formed = Check::Fail;
            return report(ev, vec![e.to_string()], None, None);
        }
    };
    let env = &bundle.envelope;
    let alg = match env.validate() {
        Ok(a) => a,
        Err(e) => {
            ev.envelope_well_formed = Check::Fail;
            return report(ev, vec![e.to_string()], None, None);
        }
    };
    let (Ok(pk), Ok(sig), Ok(input), Ok(commit)) = (
        unb64(&bundle.public_key),
        unb64(&env.signature),
        env.signing_input(),
        env.commitment(),
    ) else {
        ev.envelope_well_formed = Check::Fail;
        return report(ev, vec!["undecodable field".into()], None, None);
    };
    ev.envelope_well_formed = Check::Pass;
    ev.payload_match = match payload {
        None => {
            notes.push("payload not provided; payload hash not checked".into());
            Check::NotChecked
        }
        Some(p)
            if p.len() as u64 == env.payload.byte_length && sha256_hex(p) == env.payload.hash =>
        {
            Check::Pass
        }
        Some(_) => Check::Fail,
    };
    if key_id(&pk) != env.key.id {
        ev.signature = Check::Fail;
        notes.push("bundle public key does not match key.id commitment".into());
    } else {
        ev.signature = match verifier.verify(alg, &pk, &input, &sig) {
            SigOutcome::Valid => Check::Pass,
            SigOutcome::Invalid | SigOutcome::KeyMismatch | SigOutcome::Malformed => Check::Fail,
            SigOutcome::Unavailable => {
                notes.push("signature provider unavailable".into());
                Check::Unavailable
            }
        };
    }
    notes.push(OFFLINE_NOTE.into());
    let _ = ProviderId::CellframeDap;
    report(ev, notes, Some(commit), Some(alg.to_string()))
}

#[cfg(test)]
mod tests;
