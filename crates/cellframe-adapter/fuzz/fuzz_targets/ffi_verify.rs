//! What a verifier does with a public key, a message and a signature from a stranger: all
//! three go through the adapter and the shim into the Cellframe DAP SDK parsers.
//!
//! Checked on every input: the process survives (no crash, no trapped undefined behaviour in
//! the instrumented C code, no hang), the same input gets the same answer twice, and nothing
//! verifies except the signatures a real key made (seeds/ffi_verify/*-valid, public data).
//! The fuzzer has no private key, so any other "valid" is a forged or altered signature.
//!
//! With the selector's "mirror" bit the public key is also written into the container, so a
//! change to the key reaches both copies the shim compares. That is how a key encoding the
//! shim did not check at verification (M6-F2) gets in front of the SDK's parser; the seed
//! `falcon-degree-40-mirrored` is such an input and must be refused.
#![no_main]
use cellframe_adapter::CellframeProvider;
use cellframe_adapter_fuzz::VerifyCase;
use libfuzzer_sys::fuzz_target;
use qlayer_crypto::{CryptoProvider, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::cell::RefCell;

const SIGNED: [&[u8]; 2] = [
    include_bytes!("../seeds/ffi_verify/dilithium-valid"),
    include_bytes!("../seeds/ffi_verify/falcon-valid"),
];

thread_local! {
    static PROVIDER: RefCell<CellframeProvider> =
        RefCell::new(CellframeProvider::new().expect("native provider"));
}

/// What the verifier is asked: algorithm, public key, message and signature bytes.
fn question(case: &VerifyCase) -> (AlgorithmId, Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        case.algorithm,
        case.public_key.to_vec(),
        case.message.to_vec(),
        case.signature_to_verify(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Some(case) = VerifyCase::parse(data) else {
        return;
    };
    let signature = case.signature_to_verify();
    PROVIDER.with_borrow_mut(|provider| {
        let mut verify =
            || provider.verify(case.algorithm, case.public_key, case.message, &signature);
        let answer = verify();
        assert_eq!(answer, verify(), "the same input verified differently");
        if answer == Ok(VerificationOutcome::Valid) {
            let asked = question(&case);
            assert!(
                SIGNED
                    .iter()
                    .filter_map(|s| VerifyCase::parse(s))
                    .any(|s| question(&s) == asked),
                "accepted a signature that no key made"
            );
        }
    });
});
