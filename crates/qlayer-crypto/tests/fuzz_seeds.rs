//! The seed inputs of the `ipc_frames` fuzz target (fuzz/seeds/ipc_frames) are one frame per
//! request and reply kind of the current protocol. This test keeps them current: a change to
//! the protocol that is not reflected in the seeds fails here.
//!
//! Re-record after a deliberate protocol change: QLAYER_WRITE_FIXTURES=1 cargo test -p qlayer-crypto
use qlayer_crypto::ipc::{self, Bytes, Op, PassphraseSource, Reply, Request, Response, StoredKey};
use qlayer_crypto::{Capabilities, CryptoError, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn frame<T: serde::Serialize>(message: &T) -> Vec<u8> {
    let mut wire = Vec::new();
    ipc::write_frame(&mut wire, message).expect("frame");
    wire
}

fn request(id: u64, call: Op) -> Vec<u8> {
    frame(&Request {
        v: ipc::PROTOCOL_VERSION,
        id,
        call,
    })
}

fn response(id: u64, result: Result<Reply, CryptoError>) -> Vec<u8> {
    frame(&Response {
        v: ipc::PROTOCOL_VERSION,
        id,
        result,
    })
}

fn seeds() -> BTreeMap<&'static str, Vec<u8>> {
    let dilithium = AlgorithmId::CellframeDilithiumMode1;
    let falcon = AlgorithmId::CellframeFalcon;
    let key = KeyHandle(1);
    let tty = PassphraseSource::Tty {};
    let file = PassphraseSource::File {
        path: "/run/user/1000/passphrase".into(),
    };
    let stored = StoredKey {
        key,
        key_id: "sha256:00".into(),
        algorithm: dilithium,
        public_key: Bytes(vec![1, 2, 3, 4]),
        label: "main".into(),
        created_at: "2026-12-06T00:00:00Z".into(),
        path: "/home/user/.qlayer/keys/main.json".into(),
    };
    let capabilities = Capabilities {
        provider: "cellframe-dap".into(),
        provider_version: "0".into(),
        abi_version: 2,
        algorithms: vec![dilithium, falcon],
        notes: vec!["note".into()],
    };
    let mut all = BTreeMap::new();
    let mut requests = vec![
        ("req-capabilities", Op::Capabilities {}),
        (
            "req-keygen",
            Op::Keygen {
                algorithm: dilithium,
            },
        ),
        ("req-public-key", Op::PublicKey { key }),
        (
            "req-sign",
            Op::Sign {
                key,
                message: Bytes(b"message".to_vec()),
            },
        ),
        (
            "req-verify",
            Op::Verify {
                algorithm: falcon,
                public_key: Bytes(vec![5; 16]),
                message: Bytes(b"message".to_vec()),
                signature: Bytes(vec![6; 24]),
            },
        ),
        ("req-destroy", Op::Destroy { key }),
        (
            "req-keystore-create",
            Op::KeystoreCreate {
                algorithm: dilithium,
                dir: "/home/user/.qlayer/keys".into(),
                label: "main".into(),
                passphrase: tty,
            },
        ),
        (
            "req-keystore-open",
            Op::KeystoreOpen {
                path: "/home/user/.qlayer/keys/main.json".into(),
                passphrase: file,
            },
        ),
    ];
    for (id, (name, call)) in requests.drain(..).enumerate() {
        all.insert(name, request(id as u64 + 1, call));
    }
    let replies = [
        ("res-capabilities", Ok(Reply::Capabilities(capabilities))),
        ("res-key", Ok(Reply::Key(key))),
        ("res-bytes", Ok(Reply::Bytes(Bytes(vec![7; 12])))),
        (
            "res-verified",
            Ok(Reply::Verified(VerificationOutcome::Invalid)),
        ),
        ("res-done", Ok(Reply::Done)),
        ("res-stored-key", Ok(Reply::StoredKey(stored))),
        ("res-error-unsupported", Err(CryptoError::Unsupported)),
        (
            "res-error-malformed",
            Err(CryptoError::Malformed("message too large".into())),
        ),
        (
            "res-error-authentication",
            Err(CryptoError::KeystoreAuthentication),
        ),
    ];
    for (id, (name, result)) in replies.into_iter().enumerate() {
        all.insert(name, response(id as u64 + 1, result));
    }
    // Two frames in one stream, as the worker reads them.
    let mut stream = all["req-capabilities"].clone();
    stream.extend_from_slice(&all["req-keygen"]);
    all.insert("stream-two-requests", stream);
    all
}

#[test]
fn the_fuzz_seeds_are_frames_of_the_current_protocol() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/ipc_frames");
    let expected = seeds();
    if std::env::var_os("QLAYER_WRITE_FIXTURES").is_some() {
        fs::create_dir_all(&dir).expect("seed directory");
        for entry in fs::read_dir(&dir).expect("seed directory") {
            fs::remove_file(entry.expect("entry").path()).expect("remove an old seed");
        }
        for (name, bytes) in &expected {
            fs::write(dir.join(name), bytes).expect("write a seed");
        }
    }
    let mut on_disk: Vec<String> = fs::read_dir(&dir)
        .expect("fuzz/seeds/ipc_frames exists")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    on_disk.sort();
    let names: Vec<String> = expected.keys().map(|n| (*n).to_owned()).collect();
    assert_eq!(on_disk, names, "seed files and protocol messages differ");
    for (name, bytes) in &expected {
        let stored = fs::read(dir.join(name)).expect("seed");
        assert_eq!(&stored, bytes, "seed {name} is not a current frame");
    }
}
