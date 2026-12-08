//! Keeps the seed inputs of the FFI fuzz targets (fuzz/seeds) valid.
//!
//! `ffi_verify` treats the two `*-valid` seeds as the only signatures a real key made, so
//! they have to verify with the current shim, and nothing else may. The seeds hold a public
//! key, a message and a signature: public data. No private key is written anywhere.
//!
//! To record new ones (after a deliberate change of the shim's canonical checks), delete the
//! files and run: QLAYER_WRITE_FIXTURES=1 cargo test -p cellframe-adapter --test fuzz_seeds
use cellframe_adapter::CellframeProvider;
use qlayer_crypto::{CryptoError, CryptoProvider, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::fs;
use std::path::PathBuf;

#[allow(dead_code)]
#[path = "../fuzz/src/lib.rs"]
mod input;
use input::{Edit, KeysCase, VerifyCase};

const MESSAGE: &[u8] = b"qlayer fuzz seed";

fn seeds(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds")
        .join(target)
}

fn recording() -> bool {
    std::env::var_os("QLAYER_WRITE_FIXTURES").is_some()
}

#[test]
fn the_signed_seeds_verify_and_a_changed_one_does_not() {
    let mut provider = CellframeProvider::new().expect("native provider");
    for (name, algorithm) in [
        ("dilithium-valid", AlgorithmId::CellframeDilithiumMode1),
        ("falcon-valid", AlgorithmId::CellframeFalcon),
    ] {
        let path = seeds("ffi_verify").join(name);
        if recording() && !path.exists() {
            let key = provider.generate_key_pair(algorithm).expect("keygen");
            let case = VerifyCase {
                algorithm,
                mirror: false,
                public_key: &provider.public_key(key).expect("public key"),
                message: MESSAGE,
                signature: &provider.sign(key, MESSAGE).expect("sign"),
            };
            fs::write(&path, case.encode()).expect("write a seed");
            provider.destroy_key(key).expect("destroy");
        }
        let bytes = fs::read(&path).expect("seed");
        let case = VerifyCase::parse(&bytes).expect("seed is in the target's format");
        assert_eq!(case.algorithm, algorithm, "{name}");
        assert!(!case.mirror, "{name}");
        assert_eq!(case.encode(), bytes, "{name} is not in its shortest form");
        assert_eq!(
            provider.verify(algorithm, case.public_key, case.message, case.signature),
            Ok(VerificationOutcome::Valid),
            "{name} no longer verifies"
        );
        let mut changed = case.signature.to_vec();
        *changed.last_mut().expect("signature") ^= 1;
        assert_ne!(
            provider.verify(algorithm, case.public_key, case.message, &changed),
            Ok(VerificationOutcome::Valid),
            "{name} with a changed signature verifies"
        );
    }
}

/// M6-F2: a public key whose parameter field is out of range, in both copies (the expected
/// key and the one in the container), must be refused by the shim before the SDK parses it.
/// For Falcon, `degree` 40 is past the shift width of R0-F7. Before shim ABI 3 this answered
/// `Ok(Invalid)`, after the SDK had parsed the key; the instrumented SDK build of the fuzz
/// target traps on it. The seed keeps the case in every fuzz run.
#[test]
fn a_public_key_with_an_out_of_range_parameter_is_refused_before_the_sdk_reads_it() {
    let mut provider = CellframeProvider::new().expect("native provider");
    let valid = fs::read(seeds("ffi_verify").join("falcon-valid")).expect("seed");
    let valid = VerifyCase::parse(&valid).expect("seed");
    let path = seeds("ffi_verify").join("falcon-degree-40-mirrored");
    if recording() && !path.exists() {
        let mut public_key = valid.public_key.to_vec();
        public_key[8..12].copy_from_slice(&40u32.to_le_bytes());
        let case = VerifyCase {
            mirror: true,
            public_key: &public_key,
            ..valid
        };
        fs::write(&path, case.encode()).expect("write a seed");
    }
    let bytes = fs::read(&path).expect("seed");
    let case = VerifyCase::parse(&bytes).expect("seed is in the target's format");
    assert!(case.mirror);
    assert_eq!(case.algorithm, AlgorithmId::CellframeFalcon);
    assert_eq!(
        &case.public_key[8..12],
        &40u32.to_le_bytes(),
        "degree field"
    );
    let signature = case.signature_to_verify();
    assert_eq!(
        &signature[input::EMBEDDED_KEY_AT..input::EMBEDDED_KEY_AT + case.public_key.len()],
        case.public_key,
        "both copies carry the changed key"
    );
    assert!(
        matches!(
            provider.verify(case.algorithm, case.public_key, case.message, &signature),
            Err(CryptoError::Malformed(_))
        ),
        "the shim let the SDK read a key it should have refused"
    );
    // The same container with the intact key still verifies.
    let restored = VerifyCase {
        public_key: valid.public_key,
        ..case
    };
    assert_eq!(
        provider.verify(
            restored.algorithm,
            restored.public_key,
            restored.message,
            &restored.signature_to_verify()
        ),
        Ok(VerificationOutcome::Valid)
    );
}

#[test]
fn the_key_seeds_are_in_the_targets_format() {
    let expected: [(&str, &[u8], KeysCase); 6] = [
        (
            "sign-dilithium",
            b"\x00message",
            KeysCase::Sign {
                algorithm: AlgorithmId::CellframeDilithiumMode1,
                message: b"message",
            },
        ),
        (
            "sign-falcon",
            b"\x01message",
            KeysCase::Sign {
                algorithm: AlgorithmId::CellframeFalcon,
                message: b"message",
            },
        ),
        (
            "import-dilithium-unchanged",
            b"\x02",
            KeysCase::Import {
                algorithm: AlgorithmId::CellframeDilithiumMode1,
                edits: vec![],
            },
        ),
        (
            "import-falcon-unchanged",
            b"\x03",
            KeysCase::Import {
                algorithm: AlgorithmId::CellframeFalcon,
                edits: vec![],
            },
        ),
        (
            "import-dilithium-edited",
            b"\x02\x00\x00\x10\x01\x01\x00\x20\x80",
            KeysCase::Import {
                algorithm: AlgorithmId::CellframeDilithiumMode1,
                edits: vec![
                    Edit::XorPrivate { at: 16, with: 1 },
                    Edit::XorPublic { at: 32, with: 0x80 },
                ],
            },
        ),
        (
            "import-falcon-resized",
            b"\x03\x02\x00\x08\x00\x03\xff\xff\x55",
            KeysCase::Import {
                algorithm: AlgorithmId::CellframeFalcon,
                edits: vec![
                    Edit::ResizePrivate { to: 8, fill: 0 },
                    Edit::ResizePublic {
                        to: 0xffff,
                        fill: 0x55,
                    },
                ],
            },
        ),
    ];
    let dir = seeds("ffi_keys");
    for (name, bytes, case) in &expected {
        if recording() {
            fs::write(dir.join(name), bytes).expect("write a seed");
        }
        let stored = fs::read(dir.join(name)).expect("seed");
        assert_eq!(&stored, bytes, "{name}");
        assert_eq!(KeysCase::parse(&stored).as_ref(), Some(case), "{name}");
    }
    let on_disk = fs::read_dir(&dir).expect("seed directory").count();
    assert_eq!(on_disk, expected.len(), "seed files nobody checks");
}
