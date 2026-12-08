//! A private key whose stored bytes changed must never produce a signature that does not
//! verify.
//!
//! The shim's import check signs one probe message and verifies it. That shows the two halves
//! belong together, not that the private key is intact (Cellframe adoption review, "Key
//! persistence"): a slightly damaged Dilithium private key usually passes and then signs
//! wrongly some of the time. The `ffi_keys` fuzz target found a released invalid signature
//! on its first run (TEST-REPORT.md, M6-F1), so the adapter now verifies every signature
//! under the key's own public key before it returns it.
//!
//! Every byte of the serialized private key is damaged in turn (one bit, then another one).
//! Prints what happened; run with `--nocapture` to see it.
use cellframe_adapter::CellframeProvider;
use qlayer_crypto::{CryptoError, CryptoProvider, VerificationOutcome};
use qlayer_types::AlgorithmId;

const SIGNATURES_PER_KEY: usize = 6;

#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    damaged: usize,
    refused_at_import: usize,
    accepted: usize,
    accepted_and_sound: usize,
    signatures_withheld: usize,
    invalid_signatures_released: usize,
}

fn damage_every_byte(algorithm: AlgorithmId) -> Tally {
    let mut p = CellframeProvider::new().expect("native provider");
    let key = p.generate_key_pair(algorithm).expect("keygen");
    let public = p.public_key(key).expect("public key");
    let private = p.export_private_key(key).expect("export");
    let mut tally = Tally::default();
    for bit in [0x01u8, 0x40] {
        for at in 0..private.len() {
            let mut damaged = private.to_vec();
            damaged[at] ^= bit;
            tally.damaged += 1;
            let imported = match p.import_key(algorithm, &damaged, &public) {
                Ok(imported) => imported,
                Err(CryptoError::Malformed(_) | CryptoError::KeyMismatch) => {
                    tally.refused_at_import += 1;
                    continue;
                }
                Err(other) => panic!("byte {at}: import failed with {other:?}"),
            };
            tally.accepted += 1;
            let mut withheld = 0;
            for n in 0..SIGNATURES_PER_KEY {
                let message = format!("damaged key, byte {at}, message {n}");
                match p.sign(imported, message.as_bytes()) {
                    Ok(signature) => {
                        let verified = p.verify(algorithm, &public, message.as_bytes(), &signature);
                        if verified != Ok(VerificationOutcome::Valid) {
                            tally.invalid_signatures_released += 1;
                        }
                    }
                    Err(CryptoError::Internal(_)) => withheld += 1,
                    Err(other) => panic!("byte {at}: sign failed with {other:?}"),
                }
            }
            tally.signatures_withheld += withheld;
            if withheld == 0 {
                tally.accepted_and_sound += 1;
            }
            p.destroy_key(imported).expect("destroy");
        }
    }
    println!(
        "{algorithm:?}: {} private key bytes, {tally:?}",
        private.len()
    );
    tally
}

#[test]
fn a_damaged_dilithium_key_never_releases_an_invalid_signature() {
    let tally = damage_every_byte(AlgorithmId::CellframeDilithiumMode1);
    assert_eq!(tally.invalid_signatures_released, 0, "{tally:?}");
    assert!(tally.refused_at_import > 0, "{tally:?}");
}

#[test]
fn a_damaged_falcon_key_never_releases_an_invalid_signature() {
    let tally = damage_every_byte(AlgorithmId::CellframeFalcon);
    assert_eq!(tally.invalid_signatures_released, 0, "{tally:?}");
    assert!(tally.refused_at_import > 0, "{tally:?}");
}
