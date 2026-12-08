//! The key side of the native boundary: signing arbitrary messages and importing serialized
//! key pairs that were changed.
//!
//! The harness makes one key per algorithm when the process starts. Those keys exist for
//! this process only and sign nothing but fuzz input; no key is read from or written to disk.
//! Because the keys differ from run to run, a crash input reproduces the operation and the
//! edits, not the exact key bytes.
//!
//! Checked on every input, besides surviving it:
//! * an empty message is refused (R0-F5); any other message is signed and verifies;
//! * the signature with one byte changed, the message with one byte changed and the public
//!   key with one byte changed do not verify;
//! * a changed key pair is either refused or accepted under the unchanged public key, which
//!   it then reports; an accepted key signs correctly or not at all. (The shim's import check
//!   is one probe signature, so a damaged private key can be accepted; the adapter withholds
//!   every signature that does not verify. See tests/damaged_keys.rs.)
#![no_main]
use cellframe_adapter::CellframeProvider;
use cellframe_adapter_fuzz::{Edit, KeysCase, apply};
use libfuzzer_sys::fuzz_target;
use qlayer_crypto::{CryptoProvider, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::cell::RefCell;

const PROBE: &[u8] = b"qlayer fuzz probe";
const VALID: Result<VerificationOutcome, qlayer_crypto::CryptoError> =
    Ok(VerificationOutcome::Valid);

struct Pair {
    algorithm: AlgorithmId,
    key: KeyHandle,
    public: Vec<u8>,
    private: Vec<u8>,
}

struct Harness {
    provider: CellframeProvider,
    pairs: [Pair; 2],
}

impl Harness {
    fn new() -> Self {
        let mut provider = CellframeProvider::new().expect("native provider");
        let pairs = [
            AlgorithmId::CellframeDilithiumMode1,
            AlgorithmId::CellframeFalcon,
        ]
        .map(|algorithm| {
            let key = provider.generate_key_pair(algorithm).expect("keygen");
            let public = provider.public_key(key).expect("public key");
            let private = provider.export_private_key(key).expect("export").to_vec();
            Pair {
                algorithm,
                key,
                public,
                private,
            }
        });
        Self { provider, pairs }
    }

    fn pair(&self, algorithm: AlgorithmId) -> &Pair {
        self.pairs
            .iter()
            .find(|p| p.algorithm == algorithm)
            .expect("one pair per algorithm")
    }

    fn sign(&mut self, algorithm: AlgorithmId, message: &[u8]) {
        let (key, public) = {
            let pair = self.pair(algorithm);
            (pair.key, pair.public.clone())
        };
        let signed = self.provider.sign(key, message);
        let Some((&first, _)) = message.split_first() else {
            assert!(signed.is_err(), "an empty message was signed");
            return;
        };
        let signature = signed.expect("a loaded key signs");
        let p = &mut self.provider;
        assert_eq!(p.verify(algorithm, &public, message, &signature), VALID);

        // One byte changed; the input picks which byte and how.
        let at = usize::from(u16::from_be_bytes([first, *message.get(1).unwrap_or(&0)]));
        let with = message.last().copied().unwrap_or(0) | 1;
        let changed = |bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            let at = at % bytes.len();
            bytes[at] ^= with;
            bytes
        };
        assert_ne!(
            p.verify(algorithm, &public, message, &changed(&signature)),
            VALID,
            "a changed signature verified"
        );
        assert_ne!(
            p.verify(algorithm, &public, &changed(message), &signature),
            VALID,
            "a changed message verified"
        );
        assert_ne!(
            p.verify(algorithm, &changed(&public), message, &signature),
            VALID,
            "a changed public key verified"
        );
    }

    fn import(&mut self, algorithm: AlgorithmId, edits: &[Edit]) {
        let pair = self.pair(algorithm);
        let original = pair.public.clone();
        let (mut private, mut public) = (pair.private.clone(), pair.public.clone());
        apply(edits, &mut private, &mut public);
        let p = &mut self.provider;
        let Ok(key) = p.import_key(algorithm, &private, &public) else {
            return;
        };
        assert_eq!(public, original, "a changed public key was imported");
        assert_eq!(p.public_key(key).expect("public key"), original);
        if let Ok(signature) = p.sign(key, PROBE) {
            assert_eq!(p.verify(algorithm, &original, PROBE, &signature), VALID);
        }
        p.destroy_key(key).expect("an imported key is destroyed");
    }
}

thread_local! {
    static HARNESS: RefCell<Harness> = RefCell::new(Harness::new());
}

fuzz_target!(|data: &[u8]| {
    let Some(case) = KeysCase::parse(data) else {
        return;
    };
    HARNESS.with_borrow_mut(|harness| match case {
        KeysCase::Sign { algorithm, message } => harness.sign(algorithm, message),
        KeysCase::Import { algorithm, edits } => harness.import(algorithm, &edits),
    });
});
