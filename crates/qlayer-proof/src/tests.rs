use super::*;
use serde_json::json;

fn golden() -> Value {
    serde_json::from_str(include_str!("../fixtures/golden-qlp001.json")).unwrap()
}
fn golden_env() -> Envelope {
    serde_json::from_value(golden()["envelope"].clone()).unwrap()
}

#[test]
fn golden_matches_independent_js_implementation() {
    // fixtures/generate-golden.mjs: ECMAScript JSON.stringify + @noble/hashes keccak/sha256.
    let g = golden();
    let env = golden_env();
    env.validate().unwrap();
    let input = env.signing_input().unwrap();
    assert_eq!(
        std::str::from_utf8(&input[DOMAIN_PREFIX.len()..]).unwrap(),
        g["signingInputJcs"]
    );
    assert_eq!(sha256_hex(&input), g["signingInputSha256"]);
    assert_eq!(env.commitment().unwrap(), g["commitment"]);
    assert_eq!(
        sha256_hex(b"QLAYER golden fixture payload\n"),
        g["payloadHash"]
    );
}

#[test]
fn signature_is_excluded_from_signing_input_but_bound_by_commitment() {
    let a = golden_env();
    let mut b = a.clone();
    b.signature = b64(b"different");
    assert_eq!(a.signing_input().unwrap(), b.signing_input().unwrap());
    assert_ne!(a.commitment().unwrap(), b.commitment().unwrap());
}

type Mutator = Box<dyn Fn(&mut Envelope)>;

#[test]
fn schema_rejections() {
    let base = golden_env();
    let cases: Vec<(&str, Mutator)> = vec![
        ("protocol", Box::new(|e| e.protocol = "qlp-002".into())),
        ("audience", Box::new(|e| e.domain.audience = "x".into())),
        (
            "uppercase hash",
            Box::new(|e| e.payload.hash = e.payload.hash.to_uppercase().replacen("0X", "0x", 1)),
        ),
        (
            "sha3 hash",
            Box::new(|e| e.payload.hash_algorithm = "sha3-256".into()),
        ),
        (
            "algorithm",
            Box::new(|e| e.key.algorithm = "ML-DSA-65".into()),
        ),
        ("provider", Box::new(|e| e.key.provider = "noble".into())),
        ("nonce length", Box::new(|e| e.nonce = b64(&[0u8; 8]))),
        (
            "nonce padding",
            Box::new(|e| e.nonce = format!("{}==", e.nonce)),
        ),
        (
            "issuedAt",
            Box::new(|e| e.issued_at = "2026-12-04 00:00:00".into()),
        ),
        (
            "expiry before issue",
            Box::new(|e| e.expires_at = Some("2026-01-01T00:00:00Z".into())),
        ),
        ("action", Box::new(|e| e.action = "Document Signed".into())),
        ("key version", Box::new(|e| e.key.version = 0)),
        (
            "payload size",
            Box::new(|e| e.payload.byte_length = (MAX_PAYLOAD_BYTES + 1) as u64),
        ),
        (
            "registry",
            Box::new(|e| e.domain.proof_registry = Some("0xABC".into())),
        ),
    ];
    for (name, f) in cases {
        let mut e = base.clone();
        f(&mut e);
        assert!(e.validate().is_err(), "{name} should be rejected");
    }
}

fn bundle_bytes(env: &Envelope, pk: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({"qlpBundle": 1, "envelope": env, "publicKey": b64(pk)})).unwrap()
}

/// Test double that checks bytes exactly; stands in for a provider only in unit tests.
struct ExactVerifier {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}
impl SignatureVerifier for ExactVerifier {
    fn verify(&mut self, _: AlgorithmId, pk: &[u8], m: &[u8], s: &[u8]) -> SigOutcome {
        if pk != self.pk {
            SigOutcome::KeyMismatch
        } else if m == self.msg && s == self.sig {
            SigOutcome::Valid
        } else {
            SigOutcome::Invalid
        }
    }
}

#[test]
fn verify_pipeline_reports_independent_fields() {
    let pk = b"public-key-bytes".to_vec();
    let mut env = golden_env();
    env.key.id = key_id(&pk);
    env.subject.id = env.key.id.clone();
    let sig = b"sig".to_vec();
    env.signature = b64(&sig);
    let mut v = ExactVerifier {
        pk: pk.clone(),
        msg: env.signing_input().unwrap(),
        sig,
    };
    let payload = b"QLAYER golden fixture payload\n";

    let r = verify_bundle(&bundle_bytes(&env, &pk), Some(payload), &mut v);
    assert_eq!(r.evidence.envelope_well_formed, Check::Pass);
    assert_eq!(r.evidence.payload_match, Check::Pass);
    assert_eq!(r.evidence.signature, Check::Pass);
    assert_eq!(r.evidence.anchored, Check::NotChecked);
    assert_eq!(r.evidence.key_binding, Check::NotChecked);

    let r = verify_bundle(
        &bundle_bytes(&env, &pk),
        Some(b"QLAYER golden fixture payload!"),
        &mut v,
    );
    assert_eq!(r.evidence.payload_match, Check::Fail);
    assert_eq!(
        r.evidence.signature,
        Check::Pass,
        "payload mismatch must not be reported as bad signature"
    );

    let r = verify_bundle(&bundle_bytes(&env, &pk), None, &mut v);
    assert_eq!(r.evidence.payload_match, Check::NotChecked);

    let r = verify_bundle(&bundle_bytes(&env, b"other-key"), Some(payload), &mut v);
    assert_eq!(
        r.evidence.signature,
        Check::Fail,
        "key.id commitment mismatch"
    );

    let mut dup = String::from_utf8(bundle_bytes(&env, &pk)).unwrap();
    dup.insert_str(1, "\"qlpBundle\":1,");
    let r = verify_bundle(dup.as_bytes(), Some(payload), &mut v);
    assert_eq!(
        r.evidence.envelope_well_formed,
        Check::Fail,
        "duplicate keys rejected"
    );

    let mut extra = serde_json::to_value(&env).unwrap();
    extra["unexpected"] = json!(true);
    let b =
        serde_json::to_vec(&json!({"qlpBundle":1,"envelope":extra,"publicKey":b64(&pk)})).unwrap();
    assert_eq!(
        verify_bundle(&b, None, &mut v)
            .evidence
            .envelope_well_formed,
        Check::Fail
    );
}

#[test]
fn rfc3339_formatting_matches_known_instants() {
    assert_eq!(rfc3339_utc_seconds(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339_utc_seconds(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(rfc3339_utc_seconds(1_796_483_780), "2026-12-05T15:16:20Z");
    assert!(is_rfc3339_utc_seconds(&rfc3339_utc_seconds(4_102_444_799)));
}
