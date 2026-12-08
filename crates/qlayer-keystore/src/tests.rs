use super::*;
use serde_json::json;

const PASS: &[u8] = b"correct horse battery";
/// Cheapest parameters Argon2 accepts. Only for tests that open a file thousands of times;
/// the public API refuses files this weak (see `weak_files_are_refused_by_the_public_api`).
const WEAK: KdfParams = KdfParams {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};
const TEST_LIMITS: KdfLimits = KdfLimits {
    min: WEAK,
    max: KdfLimits::STANDARD.max,
};

/// The keystore treats both keys as opaque bytes, so patterned stand-ins of the real
/// Dilithium sizes are enough here. Real keys are exercised in the worker's tests.
fn keys() -> (Vec<u8>, Vec<u8>) {
    (
        (0..1196u32).map(|i| (i * 7 + 3) as u8).collect(),
        (0..2812u32).map(|i| (i * 13 + 5) as u8).collect(),
    )
}

fn meta(public_key: &[u8]) -> NewKey<'_> {
    NewKey {
        algorithm: AlgorithmId::CellframeDilithiumMode1,
        public_key,
        label: "test key",
        created_at: "2026-12-05T00:00:00Z",
    }
}

fn weak_file() -> Vec<u8> {
    let (pk, sk) = keys();
    seal_with(&meta(&pk), &sk, PASS, WEAK, &[0x11; 16], &[0x22; 24]).unwrap()
}

/// Re-serializes an edited document canonically, so that the only thing wrong with the
/// result is the edit itself.
fn edited(file: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(file).unwrap();
    edit(&mut v);
    let mut out = jcs::canonicalize(&v).unwrap().into_bytes();
    out.push(b'\n');
    out
}

#[test]
fn round_trip_with_production_parameters() {
    let (pk, sk) = keys();
    let file = seal(&meta(&pk), &sk, PASS).unwrap();
    assert_eq!(file.last(), Some(&b'\n'));

    let info = inspect(&file).unwrap();
    assert_eq!(info.key_id, key_id(&pk));
    assert_eq!(info.algorithm, AlgorithmId::CellframeDilithiumMode1);
    assert_eq!(info.public_key, pk);
    assert_eq!(info.label, "test key");
    assert_eq!(info.created_at, "2026-12-05T00:00:00Z");
    assert_eq!(info.kdf, KdfParams::DEFAULT);

    let (opened, private) = open(&file, PASS).unwrap();
    assert_eq!(opened, info);
    assert_eq!(*private, sk);

    assert_eq!(
        open(&file, b"correct horse batterz").map(|_| ()),
        Err(KeystoreError::Authentication)
    );
    assert_eq!(
        open(&file, b"").map(|_| ()),
        Err(KeystoreError::Authentication)
    );
    // Fresh salt and nonce every time: sealing the same key twice gives different files.
    assert_ne!(seal(&meta(&pk), &sk, PASS).unwrap(), file);
}

#[test]
fn the_file_never_contains_the_private_key() {
    let (pk, sk) = keys();
    let file = seal_with(&meta(&pk), &sk, PASS, WEAK, &[0x11; 16], &[0x22; 24]).unwrap();
    let text = String::from_utf8(file).unwrap();
    for window in sk.chunks(24) {
        assert!(!text.contains(&b64(window)));
    }
    assert!(!text.contains(&b64(&sk)));
}

#[test]
fn every_single_byte_change_is_rejected() {
    let file = weak_file();
    assert!(open_with(&file, PASS, TEST_LIMITS).is_ok());
    let mut accepted = vec![];
    for i in 0..file.len() {
        for mask in [0x01u8, 0x04, 0x20, 0x80] {
            let mut f = file.clone();
            f[i] ^= mask;
            if open_with(&f, PASS, TEST_LIMITS).is_ok() {
                accepted.push((i, mask));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "modified files were accepted: {accepted:?}"
    );
    assert!(open_with(&file[..file.len() - 1], PASS, TEST_LIMITS).is_err());
    assert!(open_with(&[&file[..], b"\n"].concat(), PASS, TEST_LIMITS).is_err());
    assert!(open_with(&[b" ", &file[..]].concat(), PASS, TEST_LIMITS).is_err());
}

#[test]
fn non_canonical_encodings_are_rejected() {
    let file = weak_file();
    let v: Value = serde_json::from_slice(&file).unwrap();
    let text = std::str::from_utf8(&file).unwrap();
    let reject = |bytes: &[u8], why: &str| {
        assert!(
            matches!(
                open_with(bytes, PASS, TEST_LIMITS),
                Err(KeystoreError::Malformed(_))
            ),
            "{why}"
        );
        assert!(inspect(bytes).is_err(), "{why} (inspect)");
    };
    reject(
        (serde_json::to_string_pretty(&v).unwrap() + "\n").as_bytes(),
        "pretty-printed",
    );
    reject(text.trim_end().as_bytes(), "no trailing newline");
    reject(text.replace('\n', "\r\n").as_bytes(), "CRLF");
    reject(text.replacen(':', ": ", 1).as_bytes(), "extra space");
    reject(
        text.replacen("{\"algorithm\"", "{\"label\":\"test key\",\"algorithm\"", 1)
            .as_bytes(),
        "duplicate key",
    );
    reject(&edited(&file, |v| v["extra"] = json!(1)), "unknown field");
    reject(
        &edited(&file, |v| v["kdf"]["extra"] = json!(1)),
        "unknown nested field",
    );
    reject(
        &edited(&file, |v| {
            v.as_object_mut().unwrap().remove("label");
        }),
        "missing field",
    );
    // Same bytes, non-canonical base64 spelling of the ciphertext (padding added).
    reject(
        &edited(&file, |v| {
            let s = v["ciphertext"].as_str().unwrap().to_owned() + "=";
            v["ciphertext"] = json!(s);
        }),
        "padded base64",
    );
}

#[test]
fn header_fields_are_authenticated() {
    let file = weak_file();
    let (other_pk, _) = keys();
    let other_pk: Vec<u8> = other_pk.iter().map(|b| b ^ 0x5a).collect();
    type Edit = Box<dyn FnOnce(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("label", Box::new(|v| v["label"] = json!("another label"))),
        (
            "createdAt",
            Box::new(|v| v["createdAt"] = json!("2027-01-01T00:00:00Z")),
        ),
        (
            "algorithm",
            Box::new(|v| v["algorithm"] = json!(AlgorithmId::CellframeFalcon.as_str())),
        ),
        (
            "kdf.iterations",
            Box::new(|v| v["kdf"]["iterations"] = json!(2)),
        ),
        (
            "kdf.memoryKiB",
            Box::new(|v| v["kdf"]["memoryKiB"] = json!(16)),
        ),
        (
            "kdf.salt",
            Box::new(|v| v["kdf"]["salt"] = json!(b64(&[0x12; 16]))),
        ),
        (
            "cipher.nonce",
            Box::new(|v| v["cipher"]["nonce"] = json!(b64(&[0x23; 24]))),
        ),
        (
            "publicKey with matching keyId",
            Box::new(move |v| {
                v["publicKey"] = json!(b64(&other_pk));
                v["keyId"] = json!(key_id(&other_pk));
            }),
        ),
    ];
    for (name, edit) in cases {
        let f = edited(&file, edit);
        // Still a well-formed, canonical file ...
        assert!(parse(&f, TEST_LIMITS).is_ok(), "{name}: should still parse");
        // ... but it no longer decrypts.
        assert_eq!(
            open_with(&f, PASS, TEST_LIMITS).map(|_| ()),
            Err(KeystoreError::Authentication),
            "{name}"
        );
    }
    // A public key that does not hash to keyId is caught without the passphrase.
    let f = edited(&file, |v| v["publicKey"] = json!(b64(&[1, 2, 3])));
    assert!(matches!(inspect(&f), Err(KeystoreError::Malformed(_))));
}

#[test]
fn weak_or_excessive_kdf_parameters_are_refused_before_any_derivation() {
    let file = weak_file();
    // The public API does not accept the cheap parameters used by these tests.
    assert!(matches!(
        open(&file, PASS),
        Err(KeystoreError::Unsupported(_))
    ));
    assert!(matches!(inspect(&file), Err(KeystoreError::Unsupported(_))));
    // A crafted file asking for 4 TiB returns at once instead of allocating.
    for (field, value) in [
        ("memoryKiB", json!(4_294_967_295u64)),
        ("memoryKiB", json!(9_007_199_254_740_991u64)),
        ("iterations", json!(1_000_000)),
        ("parallelism", json!(64)),
    ] {
        let f = edited(&file, |v| v["kdf"][field] = value);
        let started = std::time::Instant::now();
        assert!(matches!(
            open_with(&f, PASS, TEST_LIMITS),
            Err(KeystoreError::Unsupported(_))
        ));
        assert!(started.elapsed().as_secs() < 2, "{field}");
    }
    for (field, value) in [("name", json!("scrypt")), ("version", json!(16))] {
        let f = edited(&file, |v| v["kdf"][field] = value);
        assert!(matches!(
            open_with(&f, PASS, TEST_LIMITS),
            Err(KeystoreError::Unsupported(_))
        ));
    }
    let f = edited(&file, |v| v["cipher"]["name"] = json!("aes-256-gcm"));
    assert!(matches!(
        open_with(&f, PASS, TEST_LIMITS),
        Err(KeystoreError::Unsupported(_))
    ));
    let f = edited(&file, |v| v["qlayerKeystore"] = json!(2));
    assert!(matches!(
        open_with(&f, PASS, TEST_LIMITS),
        Err(KeystoreError::Unsupported(_))
    ));
}

#[test]
fn passphrase_and_metadata_rules() {
    let (pk, sk) = keys();
    let seal_weak = |m: &NewKey<'_>, sk: &[u8], pass: &[u8]| {
        seal_with(m, sk, pass, WEAK, &[0x11; 16], &[0x22; 24]).map(|_| ())
    };
    assert_eq!(
        seal_weak(&meta(&pk), &sk, b"elevenbytes"),
        Err(KeystoreError::Passphrase)
    );
    assert_eq!(seal_weak(&meta(&pk), &sk, b"twelve bytes"), Ok(()));
    assert_eq!(
        seal_weak(&meta(&pk), &sk, &[b'a'; MAX_PASSPHRASE_BYTES + 1]),
        Err(KeystoreError::Passphrase)
    );
    assert_eq!(
        open_with(&weak_file(), &[b'a'; MAX_PASSPHRASE_BYTES + 1], TEST_LIMITS).map(|_| ()),
        Err(KeystoreError::Passphrase)
    );
    let long = "x".repeat(MAX_LABEL_CHARS + 1);
    for label in [long.as_str(), "line\nbreak", "bell\u{7}"] {
        let m = NewKey { label, ..meta(&pk) };
        assert!(matches!(
            seal_weak(&m, &sk, PASS),
            Err(KeystoreError::Metadata(_))
        ));
    }
    let m = NewKey {
        label: "kunci utama \u{1f511}",
        ..meta(&pk)
    };
    assert_eq!(seal_weak(&m, &sk, PASS), Ok(()));
    let m = NewKey {
        created_at: "2026-12-05 00:00:00",
        ..meta(&pk)
    };
    assert!(matches!(
        seal_weak(&m, &sk, PASS),
        Err(KeystoreError::Metadata(_))
    ));
    assert!(matches!(
        seal_weak(&meta(&[]), &sk, PASS),
        Err(KeystoreError::Metadata(_))
    ));
    assert!(matches!(
        seal_weak(&meta(&pk), &[], PASS),
        Err(KeystoreError::Metadata(_))
    ));
}

#[test]
fn file_names() {
    let id = key_id(b"some public key");
    let name = file_name(&id).unwrap();
    assert_eq!(name.len(), 64 + FILE_SUFFIX.len());
    assert!(name.ends_with(".qkey.json") && !name.contains("0x"));
    for bad in [
        "",
        "0x12",
        &id[2..],
        &id.to_uppercase(),
        "0x../../etc/passwd",
    ] {
        assert_eq!(file_name(bad), None, "{bad}");
    }
}

/// Fixed inputs of `fixtures/generate-golden.py`.
fn golden_inputs() -> (Vec<u8>, Vec<u8>, [u8; 16], [u8; 24]) {
    let (pk, sk) = keys();
    let salt: [u8; 16] = std::array::from_fn(|i| 0x10 + i as u8);
    let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
    (pk, sk, salt, nonce)
}

#[test]
fn golden_file_from_libsodium_matches_byte_for_byte() {
    // Written by PyNaCl/libsodium (fixtures/generate-golden.py), not by this crate.
    let golden = include_bytes!("../fixtures/golden-keystore-v1.qkey.json");
    let pass = b"golden passphrase 2026";
    let (pk, sk, salt, nonce) = golden_inputs();

    let (info, private) = open(golden, pass).unwrap();
    assert_eq!(*private, sk);
    assert_eq!(info.public_key, pk);
    assert_eq!(info.label, "golden vector");
    assert_eq!(info.kdf, KdfParams::DEFAULT);

    let m = NewKey {
        label: "golden vector",
        ..meta(&pk)
    };
    let ours = seal_with(&m, &sk, pass, KdfParams::DEFAULT, &salt, &nonce).unwrap();
    assert_eq!(
        std::str::from_utf8(&ours).unwrap(),
        std::str::from_utf8(golden).unwrap()
    );
}
