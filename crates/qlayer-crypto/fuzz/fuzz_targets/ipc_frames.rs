//! What the worker does with its stdin, and what the client does with the worker's stdout:
//! length-prefixed frames, each parsed as a request and as a response.
//!
//! Checked on every input: nothing panics, no frame body is empty or longer than
//! `MAX_FRAME`, and a message that one side accepts is a message the other side can send
//! (writing it and reading it back gives the same message in exactly one frame).
#![no_main]
use libfuzzer_sys::fuzz_target;
use qlayer_crypto::ipc::{self, Request, Response};
use serde::{Serialize, de::DeserializeOwned};
use std::fmt::Debug;

fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(body: &[u8]) {
    let Ok(message) = serde_json::from_slice::<T>(body) else {
        return;
    };
    let mut wire = Vec::new();
    ipc::write_frame(&mut wire, &message).expect("an accepted message fits in a frame");
    let mut rest = wire.as_slice();
    let back = ipc::read_frame(&mut rest)
        .expect("a written frame is readable")
        .expect("a written frame is not an end of input");
    assert!(rest.is_empty(), "bytes left after the frame");
    let again: T = serde_json::from_slice(&back).expect("a written message parses");
    assert_eq!(message, again);
}

fuzz_target!(|data: &[u8]| {
    // As a stream: frames until the input ends or a frame is refused.
    let mut stream = data;
    while let Ok(Some(body)) = ipc::read_frame(&mut stream) {
        assert!(!body.is_empty() && body.len() <= ipc::MAX_FRAME);
        round_trip::<Request>(&body);
        round_trip::<Response>(&body);
    }
    // As one frame body, so that the fuzzer does not have to guess a length prefix.
    round_trip::<Request>(data);
    round_trip::<Response>(data);
});
