//! Starting a worker switches off core dumps in the launching process first, so the worker
//! runs without them from its first instruction. A test binary of its own: the limit is a
//! property of the whole process.
#![cfg(unix)]

use qlayer_crypto::CryptoError;
use qlayer_crypto::client::WorkerClient;
use rustix::process::{Resource, getrlimit};
use std::path::Path;
use std::process::Command;

#[test]
fn spawning_a_worker_switches_off_core_dumps_even_when_the_worker_cannot_start() {
    // Nothing in this test binary lowered the limit yet. (Where the environment already
    // forbids core dumps this test cannot tell the difference and passes.)
    let before = getrlimit(Resource::Core);
    let started = WorkerClient::spawn(Path::new("/nonexistent/qlayer-crypto-worker"));
    assert!(matches!(started, Err(CryptoError::Unavailable(_))));
    let after = getrlimit(Resource::Core);
    assert_eq!(
        (after.current, after.maximum),
        (Some(0), Some(0)),
        "limit before the attempt: {before:?}"
    );
    // A child started now inherits it, as the worker does.
    let seen = Command::new("sh")
        .args(["-c", "ulimit -H -c"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&seen.stdout).trim(), "0");
}
