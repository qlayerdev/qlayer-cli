//! Key registration request, format `qlayerKeyRequest` 1: proof of possession.
//!
//! Before an identity's controller registers a post-quantum public key, the holder of the
//! matching private key signs a statement naming exactly where the key is going:
//!
//! ```text
//! signing input = UTF8("QLAYER:QID-KEY:v1\n") || JCS(statement)
//! statement     = { chainId, identityKeyRegistry, qid, keyVersion, pubKeyHash, algorithm, issuedAt }
//! pubKeyHash    = SHA-256(public key bytes)        (the QLP-001 key.id, what the registry stores)
//! ```
//!
//! Because the statement names the chain, the registry, the QID and the version, a request
//! cannot be reused for another identity, another version, another registry or another
//! chain. The prefix differs from QLP-001's, so a possession proof can never be read as a
//! signed document or the other way round.
//!
//! The registry contract neither sees nor checks this signature (decision D-06). The request
//! file is kept so that anyone can repeat the check.
use crate::{ProofError, SigOutcome, SignatureVerifier, b64, is_hex, jcs, schema, strict, unb64};
use crate::{is_rfc3339_utc_seconds, key_id};
use qlayer_types::{AlgorithmId, Check};
use serde::{Deserialize, Serialize};

pub const KEY_REQUEST_VERSION: u64 = 1;
pub const KEY_REQUEST_PREFIX: &[u8] = b"QLAYER:QID-KEY:v1\n";
/// Conventional file name suffix of a request file.
pub const KEY_REQUEST_SUFFIX: &str = ".qkeyreq.json";

/// What the key holder signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyStatement {
    pub chain_id: u64,
    /// Lowercase 0x address of the `QIdentityKeyRegistry` the key is registered in.
    pub identity_key_registry: String,
    pub qid: String,
    /// The version the key gets when registered: the identity's key count plus one.
    pub key_version: u64,
    pub pub_key_hash: String,
    pub algorithm: String,
    pub issued_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyRequest {
    pub qlayer_key_request: u64,
    pub statement: KeyStatement,
    pub public_key: String,
    pub signature: String,
}

fn canonical_b64(s: &str) -> Option<Vec<u8>> {
    unb64(s)
        .ok()
        .filter(|bytes| !bytes.is_empty() && b64(bytes) == s)
}

impl KeyStatement {
    /// Structural validation of every field (no cryptography).
    pub fn validate(&self) -> Result<AlgorithmId, ProofError> {
        if self.chain_id == 0 || self.chain_id > jcs::MAX_SAFE_INTEGER {
            return schema("chainId must be between 1 and 2^53-1");
        }
        let r = &self.identity_key_registry;
        if !is_hex(r, 20) || r.bytes().skip(2).all(|b| b == b'0') {
            return schema("identityKeyRegistry must be a lowercase, non-zero 0x address");
        }
        if !is_hex(&self.qid, 32) {
            return schema("qid must be 32-byte lowercase 0x hex");
        }
        if self.key_version == 0 || self.key_version > jcs::MAX_SAFE_INTEGER {
            return schema("keyVersion must be between 1 and 2^53-1");
        }
        if !is_hex(&self.pub_key_hash, 32) {
            return schema("pubKeyHash must be 32-byte lowercase 0x hex");
        }
        let Some(algorithm) = AlgorithmId::parse(&self.algorithm) else {
            return schema("unsupported algorithm");
        };
        if !is_rfc3339_utc_seconds(&self.issued_at) {
            return schema("issuedAt must be YYYY-MM-DDTHH:MM:SSZ");
        }
        Ok(algorithm)
    }

    /// Exact bytes the key holder signs.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProofError> {
        let value = serde_json::to_value(self).expect("statement serializes");
        let mut out = KEY_REQUEST_PREFIX.to_vec();
        out.extend_from_slice(jcs::canonicalize(&value)?.as_bytes());
        Ok(out)
    }
}

impl KeyRequest {
    /// Strict parse: duplicate keys, unknown fields and other versions are rejected.
    pub fn parse(bytes: &[u8]) -> Result<Self, ProofError> {
        let value = strict::parse(bytes)?;
        let request: KeyRequest =
            serde_json::from_value(value).map_err(|e| ProofError::Schema(e.to_string()))?;
        if request.qlayer_key_request != KEY_REQUEST_VERSION {
            return schema("unsupported key request version");
        }
        Ok(request)
    }

    /// Structural validation (no cryptography, no hash comparison).
    pub fn validate(&self) -> Result<AlgorithmId, ProofError> {
        if self.qlayer_key_request != KEY_REQUEST_VERSION {
            return schema("unsupported key request version");
        }
        let algorithm = self.statement.validate()?;
        if canonical_b64(&self.public_key).is_none() {
            return schema("publicKey must be canonical non-empty base64url");
        }
        if canonical_b64(&self.signature).is_none() {
            return schema("signature must be canonical non-empty base64url");
        }
        Ok(algorithm)
    }

    pub fn to_canonical_json(&self) -> Result<String, ProofError> {
        Ok(jcs::canonicalize(
            &serde_json::to_value(self).expect("serializes"),
        )?)
    }
}

/// Result of re-checking a request file. Each check is reported on its own.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRequestReport {
    /// The statement, once the file is well formed.
    pub statement: Option<KeyStatement>,
    pub well_formed: Check,
    /// SHA-256 of the public key in the file equals `pubKeyHash`.
    pub public_key_match: Check,
    /// The signature over the statement verifies under that public key.
    pub possession: Check,
    pub notes: Vec<String>,
}

/// Re-checks a request file: structure, key hash, then the possession signature through a
/// real provider. Says nothing about the chain; whether the identity exists and the version
/// is the next one is a separate, on-chain question.
pub fn check_key_request(bytes: &[u8], verifier: &mut dyn SignatureVerifier) -> KeyRequestReport {
    let mut report = KeyRequestReport {
        statement: None,
        well_formed: Check::NotChecked,
        public_key_match: Check::NotChecked,
        possession: Check::NotChecked,
        notes: vec![],
    };
    let parsed = KeyRequest::parse(bytes).and_then(|r| r.validate().map(|a| (r, a)));
    let (request, algorithm) = match parsed {
        Ok(ok) => ok,
        Err(e) => {
            report.well_formed = Check::Fail;
            report.notes.push(e.to_string());
            return report;
        }
    };
    let (Some(public_key), Some(signature), Ok(input)) = (
        canonical_b64(&request.public_key),
        canonical_b64(&request.signature),
        request.statement.signing_input(),
    ) else {
        report.well_formed = Check::Fail;
        report.notes.push("undecodable field".into());
        return report;
    };
    report.well_formed = Check::Pass;
    if key_id(&public_key) != request.statement.pub_key_hash {
        report.public_key_match = Check::Fail;
        report
            .notes
            .push("the public key in the file does not hash to pubKeyHash".into());
    } else {
        report.public_key_match = Check::Pass;
        report.possession = match verifier.verify(algorithm, &public_key, &input, &signature) {
            SigOutcome::Valid => Check::Pass,
            SigOutcome::Invalid | SigOutcome::KeyMismatch | SigOutcome::Malformed => Check::Fail,
            SigOutcome::Unavailable => {
                report.notes.push("signature provider unavailable".into());
                Check::Unavailable
            }
        };
    }
    report.statement = Some(request.statement);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DOMAIN_PREFIX, sha256_hex};
    use serde_json::{Value, json};

    const DILITHIUM: &str = "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1";

    fn statement() -> KeyStatement {
        KeyStatement {
            chain_id: 46630,
            identity_key_registry: "0x5fbdb2315678afecb367f032d93f642f64180aa3".into(),
            qid: format!("0x{}", "11".repeat(32)),
            key_version: 1,
            pub_key_hash: sha256_hex(b"public-key-bytes"),
            algorithm: DILITHIUM.into(),
            issued_at: "2026-12-05T00:00:00Z".into(),
        }
    }

    fn request() -> KeyRequest {
        KeyRequest {
            qlayer_key_request: 1,
            statement: statement(),
            public_key: b64(b"public-key-bytes"),
            signature: b64(b"sig"),
        }
    }

    /// Test double that checks bytes exactly; stands in for a provider only in unit tests.
    struct Exact {
        pk: Vec<u8>,
        msg: Vec<u8>,
        sig: Vec<u8>,
        available: bool,
    }
    impl SignatureVerifier for Exact {
        fn verify(&mut self, _: AlgorithmId, pk: &[u8], m: &[u8], s: &[u8]) -> SigOutcome {
            if !self.available {
                SigOutcome::Unavailable
            } else if pk != self.pk {
                SigOutcome::KeyMismatch
            } else if m == self.msg && s == self.sig {
                SigOutcome::Valid
            } else {
                SigOutcome::Invalid
            }
        }
    }

    fn verifier() -> Exact {
        Exact {
            pk: b"public-key-bytes".to_vec(),
            msg: statement().signing_input().unwrap(),
            sig: b"sig".to_vec(),
            available: true,
        }
    }

    fn bytes(v: &Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    #[test]
    fn signing_input_is_the_prefix_and_the_canonical_statement() {
        let input = statement().signing_input().unwrap();
        // Keys in code-unit order, no whitespace, exactly as any RFC 8785 implementation
        // must produce them.
        let expected = format!(
            "QLAYER:QID-KEY:v1\n{{\"algorithm\":\"{DILITHIUM}\",\"chainId\":46630,\
             \"identityKeyRegistry\":\"0x5fbdb2315678afecb367f032d93f642f64180aa3\",\
             \"issuedAt\":\"2026-12-05T00:00:00Z\",\"keyVersion\":1,\
             \"pubKeyHash\":\"{}\",\"qid\":\"0x{}\"}}",
            sha256_hex(b"public-key-bytes"),
            "11".repeat(32)
        );
        assert_eq!(String::from_utf8(input.clone()).unwrap(), expected);
        assert!(
            !input.starts_with(DOMAIN_PREFIX),
            "never confusable with a QLP-001 signing input"
        );
    }

    #[test]
    fn every_statement_field_changes_what_is_signed() {
        let base = statement().signing_input().unwrap();
        type Edit = fn(&mut KeyStatement);
        let edits: [Edit; 7] = [
            |s| s.chain_id = 4663,
            |s| s.identity_key_registry = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512".into(),
            |s| s.qid = format!("0x{}", "12".repeat(32)),
            |s| s.key_version = 2,
            |s| s.pub_key_hash = sha256_hex(b"another key"),
            |s| s.algorithm = "cellframe-dap/falcon/sha3-256/dap-sign-v1".into(),
            |s| s.issued_at = "2026-12-05T00:00:01Z".into(),
        ];
        for edit in edits {
            let mut s = statement();
            edit(&mut s);
            s.validate().unwrap();
            assert_ne!(s.signing_input().unwrap(), base);
        }
    }

    #[test]
    fn a_good_request_passes_every_check() {
        let file = request().to_canonical_json().unwrap();
        let report = check_key_request(file.as_bytes(), &mut verifier());
        assert_eq!(report.well_formed, Check::Pass);
        assert_eq!(report.public_key_match, Check::Pass);
        assert_eq!(report.possession, Check::Pass);
        assert_eq!(report.statement, Some(statement()));
        assert!(report.notes.is_empty());
        // Parsing the canonical form gives the same request back.
        assert_eq!(KeyRequest::parse(file.as_bytes()).unwrap(), request());
    }

    #[test]
    fn checks_fail_independently() {
        // Signed for another identity: the signature no longer covers the statement.
        let mut other = request();
        other.statement.qid = format!("0x{}", "12".repeat(32));
        let report = check_key_request(
            other.to_canonical_json().unwrap().as_bytes(),
            &mut verifier(),
        );
        assert_eq!(report.well_formed, Check::Pass);
        assert_eq!(report.public_key_match, Check::Pass);
        assert_eq!(report.possession, Check::Fail);

        // A different public key than the hash names: possession is not even attempted.
        let mut swapped = request();
        swapped.public_key = b64(b"another key");
        let report = check_key_request(
            swapped.to_canonical_json().unwrap().as_bytes(),
            &mut verifier(),
        );
        assert_eq!(report.well_formed, Check::Pass);
        assert_eq!(report.public_key_match, Check::Fail);
        assert_eq!(report.possession, Check::NotChecked);

        // A wrong signature.
        let mut forged = request();
        forged.signature = b64(b"sig2");
        let report = check_key_request(
            forged.to_canonical_json().unwrap().as_bytes(),
            &mut verifier(),
        );
        assert_eq!(report.possession, Check::Fail);

        // No provider: unavailable, never pass or fail.
        let mut down = verifier();
        down.available = false;
        let report =
            check_key_request(request().to_canonical_json().unwrap().as_bytes(), &mut down);
        assert_eq!(report.public_key_match, Check::Pass);
        assert_eq!(report.possession, Check::Unavailable);
    }

    #[test]
    fn malformed_requests_are_rejected_before_any_check() {
        let good = serde_json::to_value(request()).unwrap();
        type Edit = fn(&mut Value);
        let cases: [(&str, Edit); 19] = [
            ("version", |v| v["qlayerKeyRequest"] = json!(2)),
            ("unknown field", |v| v["note"] = json!("x")),
            ("unknown statement field", |v| {
                v["statement"]["controller"] = json!("0x00")
            }),
            ("missing signature", |v| {
                v.as_object_mut().unwrap().remove("signature");
            }),
            ("zero chain", |v| v["statement"]["chainId"] = json!(0)),
            ("chain as string", |v| {
                v["statement"]["chainId"] = json!("46630")
            }),
            ("uppercase registry", |v| {
                v["statement"]["identityKeyRegistry"] =
                    json!("0x5FbDB2315678afecb367f032d93F642f64180aa3")
            }),
            ("zero registry", |v| {
                v["statement"]["identityKeyRegistry"] =
                    json!("0x0000000000000000000000000000000000000000")
            }),
            ("short qid", |v| v["statement"]["qid"] = json!("0x1111")),
            ("zero version", |v| v["statement"]["keyVersion"] = json!(0)),
            ("fractional version", |v| {
                v["statement"]["keyVersion"] = json!(1.5)
            }),
            ("short key hash", |v| {
                v["statement"]["pubKeyHash"] = json!("0x00")
            }),
            ("unknown algorithm", |v| {
                v["statement"]["algorithm"] = json!("cellframe-dap/sphincsplus")
            }),
            ("ml-dsa is not offered", |v| {
                v["statement"]["algorithm"] = json!("ml-dsa-44")
            }),
            ("date format", |v| {
                v["statement"]["issuedAt"] = json!("2026-12-05 00:00:00")
            }),
            ("empty public key", |v| v["publicKey"] = json!("")),
            ("padded base64", |v| v["publicKey"] = json!("cHVibGlj=")),
            ("standard base64 alphabet", |v| {
                v["signature"] = json!("+/+/")
            }),
            ("empty signature", |v| v["signature"] = json!("")),
        ];
        for (name, edit) in cases {
            let mut v = good.clone();
            edit(&mut v);
            let report = check_key_request(&bytes(&v), &mut verifier());
            assert_eq!(report.well_formed, Check::Fail, "{name}");
            assert_eq!(report.public_key_match, Check::NotChecked, "{name}");
            assert_eq!(report.possession, Check::NotChecked, "{name}");
            assert!(report.statement.is_none(), "{name}");
        }

        // Duplicate keys are rejected before deserialization.
        let mut dup = String::from_utf8(bytes(&good)).unwrap();
        dup.insert_str(1, "\"qlayerKeyRequest\":1,");
        assert_eq!(
            check_key_request(dup.as_bytes(), &mut verifier()).well_formed,
            Check::Fail
        );
        // A QLP-001 bundle is not a key request.
        let bundle = json!({"qlpBundle": 1, "envelope": {}, "publicKey": "AA"});
        assert_eq!(
            check_key_request(&bytes(&bundle), &mut verifier()).well_formed,
            Check::Fail
        );
        assert_eq!(
            check_key_request(b"not json", &mut verifier()).well_formed,
            Check::Fail
        );
    }
}
