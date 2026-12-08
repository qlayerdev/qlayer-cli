//! Client for the isolated worker process. One request in flight at a time;
//! every request has a deadline; a hung or crashed worker is killed and the
//! client fails closed (all handles become invalid). Never retries signing.
use crate::ipc::{self, Bytes, Op, PassphraseSource, Reply, Request, Response, StoredKey};
use crate::{Capabilities, CryptoError, CryptoProvider, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::io::BufReader;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

/// A person typing a passphrase needs longer than a machine operation.
const TTY_PASSPHRASE_TIMEOUT: Duration = Duration::from_secs(600);
/// Key derivation is deliberately slow (64 MiB Argon2id, run twice when creating a key).
const KEYSTORE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct WorkerClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    rx: Receiver<std::io::Result<Option<Vec<u8>>>>,
    next_id: u64,
    pub timeout: Duration,
}

impl WorkerClient {
    /// Starts the worker. Core dumps are switched off first, for this process and so for
    /// the worker from its first instruction; if that fails the worker is not started.
    pub fn spawn(program: &Path) -> Result<Self, CryptoError> {
        crate::harden::disable_core_dumps().map_err(|e| {
            CryptoError::Unavailable(format!(
                "cannot switch off core dumps before starting the worker: {e}"
            ))
        })?;
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .env_clear()
            .spawn()
            .map_err(|e| {
                CryptoError::Unavailable(format!("cannot start worker {}: {e}", program.display()))
            })?;
        let stdout = child.stdout.take().expect("piped");
        let stdin = child.stdin.take();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            loop {
                let f = ipc::read_frame(&mut r);
                let stop = !matches!(f, Ok(Some(_)));
                if tx.send(f).is_err() || stop {
                    break;
                }
            }
        });
        Ok(Self {
            child: Some(child),
            stdin,
            rx,
            next_id: 1,
            timeout: Duration::from_secs(20),
        })
    }

    fn fail_closed(&mut self, e: CryptoError) -> CryptoError {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.stdin = None;
        e
    }

    fn call(&mut self, op: Op) -> Result<Reply, CryptoError> {
        self.call_within(op, self.timeout)
    }

    fn call_within(&mut self, op: Op, timeout: Duration) -> Result<Reply, CryptoError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(CryptoError::Unavailable("worker stopped".into()));
        };
        let id = self.next_id;
        self.next_id += 1;
        if let Err(e) = ipc::write_frame(
            stdin,
            &Request {
                v: ipc::PROTOCOL_VERSION,
                id,
                call: op,
            },
        ) {
            return Err(self.fail_closed(CryptoError::Unavailable(format!("worker write: {e}"))));
        }
        let body = match self.rx.recv_timeout(timeout) {
            Ok(Ok(Some(b))) => b,
            Ok(Ok(None)) | Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => {
                return Err(self.fail_closed(CryptoError::Unavailable(
                    "worker exited or sent a bad frame".into(),
                )));
            }
            Err(RecvTimeoutError::Timeout) => return Err(self.fail_closed(CryptoError::Timeout)),
        };
        let resp: Response = serde_json::from_slice(&body)
            .map_err(|e| CryptoError::Internal(format!("bad worker response: {e}")))?;
        if resp.id != id || resp.v != ipc::PROTOCOL_VERSION {
            return Err(self.fail_closed(CryptoError::Internal(
                "response correlation mismatch".into(),
            )));
        }
        resp.result
    }
}

fn utf8(path: &Path) -> Result<String, CryptoError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| CryptoError::Keystore("path is not valid UTF-8".into()))
}

fn keystore_timeout(source: &PassphraseSource, base: Duration) -> Duration {
    match source {
        PassphraseSource::Tty {} => TTY_PASSPHRASE_TIMEOUT,
        PassphraseSource::File { .. } => base.max(KEYSTORE_TIMEOUT),
    }
}

/// Keystore operations (protocol 2). They are not part of [`CryptoProvider`]: only the
/// worker stores keys, and the passphrase is read by the worker, never sent to it.
impl WorkerClient {
    /// Generates a key in the worker and stores it encrypted under `dir`.
    pub fn keystore_create(
        &mut self,
        algorithm: AlgorithmId,
        dir: &Path,
        label: &str,
        passphrase: PassphraseSource,
    ) -> Result<StoredKey, CryptoError> {
        let timeout = keystore_timeout(&passphrase, self.timeout);
        let op = Op::KeystoreCreate {
            algorithm,
            dir: utf8(dir)?,
            label: label.to_owned(),
            passphrase,
        };
        match self.call_within(op, timeout)? {
            Reply::StoredKey(k) => Ok(k),
            _ => Err(unexpected()),
        }
    }

    /// Decrypts the key file at `path` in the worker and loads the key.
    pub fn keystore_open(
        &mut self,
        path: &Path,
        passphrase: PassphraseSource,
    ) -> Result<StoredKey, CryptoError> {
        let timeout = keystore_timeout(&passphrase, self.timeout);
        let op = Op::KeystoreOpen {
            path: utf8(path)?,
            passphrase,
        };
        match self.call_within(op, timeout)? {
            Reply::StoredKey(k) => Ok(k),
            _ => Err(unexpected()),
        }
    }
}

impl Drop for WorkerClient {
    fn drop(&mut self) {
        self.stdin = None; // EOF: worker destroys all keys and exits
        if let Some(mut c) = self.child.take() {
            for _ in 0..50 {
                if let Ok(Some(_)) = c.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn unexpected() -> CryptoError {
    CryptoError::Internal("unexpected reply type".into())
}

impl CryptoProvider for WorkerClient {
    fn capabilities(&mut self) -> Result<Capabilities, CryptoError> {
        match self.call(Op::Capabilities {})? {
            Reply::Capabilities(c) => Ok(c),
            _ => Err(unexpected()),
        }
    }
    fn generate_key_pair(&mut self, algorithm: AlgorithmId) -> Result<KeyHandle, CryptoError> {
        match self.call(Op::Keygen { algorithm })? {
            Reply::Key(k) => Ok(k),
            _ => Err(unexpected()),
        }
    }
    fn public_key(&mut self, key: KeyHandle) -> Result<Vec<u8>, CryptoError> {
        match self.call(Op::PublicKey { key })? {
            Reply::Bytes(b) => Ok(b.0),
            _ => Err(unexpected()),
        }
    }
    fn sign(&mut self, key: KeyHandle, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if message.len() > ipc::MAX_MESSAGE {
            return Err(CryptoError::Malformed(
                "message too large for worker".into(),
            ));
        }
        match self.call(Op::Sign {
            key,
            message: Bytes(message.to_vec()),
        })? {
            Reply::Bytes(b) => Ok(b.0),
            _ => Err(unexpected()),
        }
    }
    fn verify(
        &mut self,
        algorithm: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<VerificationOutcome, CryptoError> {
        if message.len() > ipc::MAX_MESSAGE {
            return Err(CryptoError::Malformed(
                "message too large for worker".into(),
            ));
        }
        let op = Op::Verify {
            algorithm,
            public_key: Bytes(public_key.to_vec()),
            message: Bytes(message.to_vec()),
            signature: Bytes(signature.to_vec()),
        };
        match self.call(op)? {
            Reply::Verified(v) => Ok(v),
            _ => Err(unexpected()),
        }
    }
    fn destroy_key(&mut self, key: KeyHandle) -> Result<(), CryptoError> {
        match self.call(Op::Destroy { key })? {
            Reply::Done => Ok(()),
            _ => Err(unexpected()),
        }
    }
}
