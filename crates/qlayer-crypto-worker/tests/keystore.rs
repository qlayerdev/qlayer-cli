//! Keystore operations through the real worker binary (decision D-10, milestone M1).
//! Every test uses production KDF parameters and real Cellframe keys.
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use qlayer_crypto::client::WorkerClient;
use qlayer_crypto::ipc::{self, Op, PassphraseSource, Request, Response, StoredKey};
use qlayer_crypto::{CryptoError, CryptoProvider, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const WORKER: &str = env!("CARGO_BIN_EXE_qlayer-crypto-worker");
const PASS: &str = "correct horse battery staple";

fn worker() -> WorkerClient {
    WorkerClient::spawn(Path::new(WORKER)).unwrap()
}

/// A private scratch directory holding a keystore and passphrase files, removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qlayer-m1-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // macOS temp paths go through a symlink; the worker wants real absolute paths.
        Self(fs::canonicalize(dir).unwrap())
    }
    fn keystore(&self) -> PathBuf {
        self.0.join("keys")
    }
    fn secret_file(&self, name: &str, content: &str, mode: u32) -> PassphraseSource {
        let p = self.0.join(name);
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        PassphraseSource::File {
            path: p.to_str().unwrap().into(),
        }
    }
    fn pass(&self) -> PassphraseSource {
        self.secret_file("pass", &format!("{PASS}\n"), 0o600)
    }
    fn key_files(&self) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(self.keystore()) else {
            return vec![];
        };
        let mut v: Vec<PathBuf> = rd.map(|e| e.unwrap().path()).collect();
        v.sort();
        v
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create(w: &mut WorkerClient, s: &Scratch, alg: AlgorithmId, label: &str) -> StoredKey {
    w.keystore_create(alg, &s.keystore(), label, s.pass())
        .unwrap()
}

#[test]
fn stored_key_survives_worker_restart_and_its_signatures_verify() {
    let s = Scratch::new("restart");
    for alg in AlgorithmId::ALL {
        // First worker: create, sign, exit.
        let mut a = worker();
        let made = create(&mut a, &s, alg, "restart test");
        assert_eq!(made.algorithm, alg);
        assert_eq!(made.label, "restart test");
        assert_eq!(made.key_id, qlayer_proof::key_id(&made.public_key.0));
        let sig_a = a.sign(made.key, b"signed before restart").unwrap();
        drop(a);

        // Second worker: the handle from the first means nothing, the file brings the key back.
        let mut b = worker();
        assert_eq!(b.sign(made.key, b"x"), Err(CryptoError::UnknownKey));
        let loaded = b.keystore_open(Path::new(&made.path), s.pass()).unwrap();
        assert_eq!(loaded.key_id, made.key_id);
        assert_eq!(loaded.public_key, made.public_key);
        assert_eq!(loaded.created_at, made.created_at);
        assert_eq!(b.public_key(loaded.key).unwrap(), made.public_key.0);
        let sig_b = b.sign(loaded.key, b"signed after restart").unwrap();
        drop(b);

        // Third worker holds no key at all: verification needs the public key only.
        let mut c = worker();
        let pk = &made.public_key.0;
        for (msg, sig) in [
            (&b"signed before restart"[..], &sig_a),
            (&b"signed after restart"[..], &sig_b),
        ] {
            assert_eq!(
                c.verify(alg, pk, msg, sig).unwrap(),
                VerificationOutcome::Valid
            );
        }
        assert_eq!(
            c.verify(alg, pk, b"signed after restarT", &sig_b).unwrap(),
            VerificationOutcome::Invalid
        );
    }
    assert_eq!(s.key_files().len(), 2);
}

#[test]
fn files_are_owner_only_and_never_overwritten() {
    let s = Scratch::new("perms");
    let mut w = worker();
    let k1 = create(&mut w, &s, AlgorithmId::CellframeFalcon, "one");
    let k2 = create(&mut w, &s, AlgorithmId::CellframeFalcon, "two");
    assert_ne!(k1.key_id, k2.key_id);
    assert_ne!(k1.key, k2.key);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&s.keystore()), 0o700);
    let files = s.key_files();
    assert_eq!(files.len(), 2, "no temporary files left behind: {files:?}");
    for f in &files {
        assert_eq!(mode(f), 0o600);
        let name = f.file_name().unwrap().to_str().unwrap();
        assert!(name.ends_with(qlayer_keystore::FILE_SUFFIX) && !name.starts_with('.'));
    }
    assert_eq!(
        PathBuf::from(&k1.path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
        qlayer_keystore::file_name(&k1.key_id).unwrap()
    );
    // The file on disk is exactly what the format crate reads.
    let info = qlayer_keystore::inspect(&fs::read(&k1.path).unwrap()).unwrap();
    assert_eq!(info.key_id, k1.key_id);
    assert_eq!(info.label, "one");
    assert_eq!(info.kdf, qlayer_keystore::KdfParams::DEFAULT);
}

#[test]
fn wrong_passphrase_is_refused_and_worker_stays_usable() {
    let s = Scratch::new("wrongpass");
    let mut w = worker();
    let k = create(&mut w, &s, AlgorithmId::CellframeDilithiumMode1, "");
    let wrong = s.secret_file("wrong", "correct horse battery stapla\n", 0o600);
    assert_eq!(
        w.keystore_open(Path::new(&k.path), wrong),
        Err(CryptoError::KeystoreAuthentication)
    );
    let empty = s.secret_file("empty", "", 0o600);
    assert_eq!(
        w.keystore_open(Path::new(&k.path), empty),
        Err(CryptoError::KeystoreAuthentication)
    );
    // Not a crash: the same worker still opens the key with the right passphrase.
    let again = w.keystore_open(Path::new(&k.path), s.pass()).unwrap();
    assert_eq!(again.key_id, k.key_id);
    assert_ne!(again.key, k.key, "a second load gets its own handle");
}

#[test]
fn a_key_file_changed_by_one_byte_is_refused() {
    let s = Scratch::new("tamper");
    let mut w = worker();
    let k = create(&mut w, &s, AlgorithmId::CellframeFalcon, "tamper");
    let original = fs::read(&k.path).unwrap();
    let text = std::str::from_utf8(&original).unwrap();
    let at = |needle: &str| text.find(needle).unwrap() + needle.len() + 2;
    // One position inside every field, plus the edges of the file. The format crate's own
    // test covers every byte position with cheap KDF parameters; here the full path through
    // the worker is checked with production parameters.
    let mut positions = vec![0, 1, original.len() - 2, original.len() - 1];
    for field in [
        "\"algorithm\":",
        "\"ciphertext\":",
        "\"nonce\":",
        "\"createdAt\":",
        "\"iterations\":",
        "\"memoryKiB\":",
        "\"salt\":",
        "\"keyId\":",
        "\"label\":",
        "\"publicKey\":",
        "\"qlayerKeystore\":",
    ] {
        positions.push(at(field));
    }
    let ct = at("\"ciphertext\":");
    let ct_len = text[ct..].find('"').unwrap();
    positions.extend([ct + ct_len / 2, ct + ct_len - 1]);
    let tampered = s.0.join("tampered.qkey.json");
    for pos in positions {
        for mask in [0x01u8, 0x40] {
            let mut f = original.clone();
            f[pos] ^= mask;
            fs::write(&tampered, &f).unwrap();
            let r = w.keystore_open(&tampered, s.pass());
            assert!(
                matches!(
                    r,
                    Err(CryptoError::Keystore(_)) | Err(CryptoError::KeystoreAuthentication)
                ),
                "byte {pos} ^ {mask:#x} gave {r:?}"
            );
        }
    }
    // The untouched bytes still open, so the refusals above were caused by the edits.
    fs::write(&tampered, &original).unwrap();
    assert!(w.keystore_open(&tampered, s.pass()).is_ok());
}

#[test]
fn passphrase_sources_and_paths_are_checked() {
    let s = Scratch::new("sources");
    let mut w = worker();
    let ks = s.keystore();
    let alg = AlgorithmId::CellframeFalcon;
    let keystore_err = |r: Result<StoredKey, CryptoError>, what: &str| match r {
        Err(CryptoError::Keystore(m)) => m,
        other => panic!("{what}: expected a keystore error, got {other:?}"),
    };

    let m = keystore_err(
        w.keystore_create(
            alg,
            &ks,
            "",
            s.secret_file("loose", "long enough passphrase\n", 0o644),
        ),
        "group-readable passphrase file",
    );
    assert!(m.contains("chmod 600"), "{m}");
    let m = keystore_err(
        w.keystore_create(alg, &ks, "", s.secret_file("short", "elevenbytes\n", 0o600)),
        "short passphrase",
    );
    assert!(m.contains("12"), "{m}");
    keystore_err(
        w.keystore_create(
            alg,
            &ks,
            "",
            s.secret_file("long", &"p".repeat(2000), 0o600),
        ),
        "oversized passphrase file",
    );
    keystore_err(
        w.keystore_create(
            alg,
            &ks,
            "",
            PassphraseSource::File {
                path: s.0.join("missing").to_str().unwrap().into(),
            },
        ),
        "missing passphrase file",
    );
    keystore_err(
        w.keystore_create(alg, &ks, "bad\nlabel", s.pass()),
        "label with a control character",
    );
    keystore_err(
        w.keystore_create(alg, Path::new("relative/keys"), "", s.pass()),
        "relative keystore directory",
    );
    keystore_err(
        w.keystore_create(alg, &s.0.join("a/../keys"), "", s.pass()),
        "keystore directory with ..",
    );
    keystore_err(
        w.keystore_create(
            alg,
            &ks,
            "",
            PassphraseSource::File {
                path: "pass".into(),
            },
        ),
        "relative passphrase file",
    );
    assert!(s.key_files().is_empty(), "a refused request stores nothing");

    // Opening: not a file, a symlink, and a file that is not a key file. The last one is
    // refused before the passphrase is read, so the missing passphrase file is never reached.
    keystore_err(w.keystore_open(&s.0, s.pass()), "directory as key file");
    let k = create(&mut w, &s, alg, "");
    let link = s.0.join("link.qkey.json");
    std::os::unix::fs::symlink(&k.path, &link).unwrap();
    keystore_err(w.keystore_open(&link, s.pass()), "symlink as key file");
    let junk = s.0.join("junk.qkey.json");
    fs::write(&junk, b"{\"qlayerKeystore\":1}\n").unwrap();
    let m = keystore_err(
        w.keystore_open(
            &junk,
            PassphraseSource::File {
                path: s.0.join("missing").to_str().unwrap().into(),
            },
        ),
        "malformed key file",
    );
    assert!(m.contains("malformed"), "{m}");
    // Still alive after all of that.
    assert_eq!(w.capabilities().unwrap().abi_version, 3);
}

/// Speaks raw frames to the worker and returns everything it wrote to stdout and stderr.
fn raw_session(calls: Vec<Op>) -> (Vec<Response>, Vec<u8>, Vec<u8>) {
    let mut c = Command::new(WORKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()
        .unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let mut stdout = c.stdout.take().unwrap();
    let mut responses = vec![];
    let mut wire = vec![];
    for (i, call) in calls.into_iter().enumerate() {
        let req = Request {
            v: ipc::PROTOCOL_VERSION,
            id: i as u64 + 1,
            call,
        };
        ipc::write_frame(&mut stdin, &req).unwrap();
        let mut len = [0u8; 4];
        stdout.read_exact(&mut len).unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        stdout.read_exact(&mut body).unwrap();
        responses.push(serde_json::from_slice(&body).unwrap());
        wire.extend_from_slice(&len);
        wire.extend_from_slice(&body);
    }
    drop(stdin);
    stdout.read_to_end(&mut wire).unwrap();
    let mut stderr = vec![];
    c.stderr.take().unwrap().read_to_end(&mut stderr).unwrap();
    assert!(c.wait().unwrap().success());
    (responses, wire, stderr)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn private_key_and_passphrase_never_appear_in_any_frame_or_on_stderr() {
    let s = Scratch::new("leak");
    for alg in AlgorithmId::ALL {
        let ks = s.keystore();
        let (first, wire1, err1) = raw_session(vec![
            Op::Capabilities {},
            Op::KeystoreCreate {
                algorithm: alg,
                dir: ks.to_str().unwrap().into(),
                label: "leak test".into(),
                passphrase: s.pass(),
            },
        ]);
        let Ok(ipc::Reply::StoredKey(made)) = &first[1].result else {
            panic!("create failed: {:?}", first[1].result);
        };
        // A second process loads the key, exports its public key, signs, verifies, makes
        // every keystore error it can, and exits.
        let wrong = s.secret_file("wrong", "not the right passphrase\n", 0o600);
        let (second, wire2, err2) = raw_session(vec![
            Op::KeystoreOpen {
                path: made.path.clone(),
                passphrase: wrong,
            },
            Op::KeystoreOpen {
                path: made.path.clone(),
                passphrase: s.pass(),
            },
            Op::PublicKey { key: KeyHandle(1) },
            Op::Sign {
                key: KeyHandle(1),
                message: ipc::Bytes(b"leak test message".to_vec()),
            },
            Op::Sign {
                key: KeyHandle(77),
                message: ipc::Bytes(b"x".to_vec()),
            },
            Op::Destroy { key: KeyHandle(1) },
        ]);
        assert_eq!(second[0].result, Err(CryptoError::KeystoreAuthentication));
        assert!(matches!(second[1].result, Ok(ipc::Reply::StoredKey(_))));
        assert!(matches!(second[3].result, Ok(ipc::Reply::Bytes(_))));

        // This test may know the private key: it holds the passphrase, so it can decrypt
        // the file with the format crate, exactly as an attacker with both would.
        let file = fs::read(&made.path).unwrap();
        let (_, private) = qlayer_keystore::open(&file, PASS.as_bytes()).unwrap();
        assert!(private.len() > 1000);

        // The serialized private key starts with a public header and, for Dilithium, the
        // public seed that is also part of the public key. Everything after that is secret.
        let secret = &private[64..];
        let mut output = vec![];
        for part in [&wire1, &wire2, &err1, &err2] {
            output.extend_from_slice(part);
            output.push(b'\n');
        }
        assert!(contains(&output, b"keystore_auth") || contains(&output, b"KEYSTORE_AUTH"));
        assert!(!contains(&output, PASS.as_bytes()), "passphrase in output");
        for window in secret.windows(16).step_by(8) {
            assert!(
                !contains(&output, window),
                "raw private key bytes in output"
            );
        }
        // Base64 in both alphabets, at each of the three possible alignments.
        for engine in [&STANDARD as &dyn Encode, &URL_SAFE_NO_PAD] {
            for offset in 0..3 {
                let encoded = engine.enc(&secret[offset..]);
                let body = &encoded.as_bytes()[..encoded.len() - 4];
                for window in body.chunks(24).filter(|c| c.len() == 24) {
                    assert!(!contains(&output, window), "base64 private key in output");
                }
            }
        }
        // Sanity check of the search itself: the public key, which is allowed, is found.
        let public_b64 = STANDARD.encode(&made.public_key.0);
        assert!(contains(&output, &public_b64.as_bytes()[..64]));
    }
}

trait Encode {
    fn enc(&self, bytes: &[u8]) -> String;
}
impl<E: Engine> Encode for E {
    fn enc(&self, bytes: &[u8]) -> String {
        self.encode(bytes)
    }
}

#[test]
fn protocol_1_requests_are_refused_by_a_protocol_2_worker() {
    let mut c = Command::new(WORKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let body = br#"{"v":1,"id":9,"call":{"op":"capabilities"}}"#;
    let mut stdin = c.stdin.take().unwrap();
    stdin.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    stdin.write_all(body).unwrap();
    drop(stdin);
    let mut out = vec![];
    c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(c.wait().unwrap().success());
    let resp: Response = serde_json::from_slice(&out[4..]).unwrap();
    assert_eq!((resp.v, resp.id), (2, 9));
    assert_eq!(resp.result, Err(CryptoError::Unsupported));
}
