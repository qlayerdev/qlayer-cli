//! Drives the real worker binary through the real client.
use qlayer_crypto::client::WorkerClient;
use qlayer_crypto::{CryptoError, CryptoProvider, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn worker() -> WorkerClient {
    WorkerClient::spawn(Path::new(env!("CARGO_BIN_EXE_qlayer-crypto-worker"))).unwrap()
}

#[test]
fn sign_verify_over_ipc() {
    let mut w = worker();
    let caps = w.capabilities().unwrap();
    assert_eq!(caps.algorithms.len(), 2);
    for alg in AlgorithmId::ALL {
        let k = w.generate_key_pair(alg).unwrap();
        let pk = w.public_key(k).unwrap();
        let s = w.sign(k, b"ipc message").unwrap();
        assert_eq!(
            w.verify(alg, &pk, b"ipc message", &s).unwrap(),
            VerificationOutcome::Valid
        );
        assert_eq!(
            w.verify(alg, &pk, b"ipc messagE", &s).unwrap(),
            VerificationOutcome::Invalid
        );
        w.destroy_key(k).unwrap();
        assert_eq!(w.sign(k, b"x"), Err(CryptoError::UnknownKey));
    }
}

#[test]
fn keys_do_not_survive_worker_restart() {
    let mut a = worker();
    let k = a
        .generate_key_pair(AlgorithmId::CellframeDilithiumMode1)
        .unwrap();
    drop(a);
    let mut b = worker();
    assert_eq!(b.sign(k, b"x"), Err(CryptoError::UnknownKey));
    assert_eq!(b.sign(KeyHandle(9999), b"x"), Err(CryptoError::UnknownKey));
}

#[test]
fn malformed_frames_terminate_worker() {
    for frame in [
        vec![0xff, 0xff, 0xff, 0xff],           // oversize length
        [&[0, 0, 0, 5][..], b"nope!"].concat(), // not JSON
        [&[0, 0, 0, 2][..], b"{}"].concat(),    // wrong shape
        [&[0, 0, 0, 3][..], b"{"].concat(),     // truncated body (then EOF)
    ] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_qlayer-crypto-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.as_mut().unwrap().write_all(&frame).unwrap();
        drop(c.stdin.take());
        let st = c.wait().unwrap();
        assert_eq!(st.code(), Some(2), "frame {frame:?}");
    }
}

#[test]
fn oversize_message_rejected_before_ipc() {
    let mut w = worker();
    let k = w.generate_key_pair(AlgorithmId::CellframeFalcon).unwrap();
    let big = vec![0u8; qlayer_crypto::ipc::MAX_MESSAGE + 1];
    assert!(matches!(w.sign(k, &big), Err(CryptoError::Malformed(_))));
    // worker still alive afterwards
    assert!(w.sign(k, b"ok").is_ok());
}
