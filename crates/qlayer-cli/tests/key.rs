//! End-to-end tests of `qlayer key` and stored-key signing: the real CLI binary driving the
//! real worker binary and real Cellframe keys.
//!
//! The worker is a different package that needs the native DAP SDK, so it exists only after
//! `cargo test --workspace` (or a build of `qlayer-crypto-worker`). Tests that need it print
//! a SKIPPED line and return when it has not been built; nothing is substituted for it.
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const QLAYER: &str = env!("CARGO_BIN_EXE_qlayer");

fn worker_built() -> bool {
    let present = Path::new(QLAYER)
        .with_file_name("qlayer-crypto-worker")
        .exists();
    if !present {
        eprintln!("SKIPPED: qlayer-crypto-worker is not built (run `cargo test --workspace`)");
    }
    present
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qlayer-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let s = Self(fs::canonicalize(dir).unwrap());
        s.secret("pass", "correct horse battery staple\n");
        s.secret("wrong", "correct horse battery stable\n");
        fs::write(s.path("doc.txt"), "a document signed with a stored key\n").unwrap();
        s
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn secret(&self, name: &str, content: &str) {
        fs::write(self.path(name), content).unwrap();
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    /// Runs `qlayer` with the scratch keystore selected through the environment.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(QLAYER)
            .args(args)
            .current_dir(&self.0)
            .env("QLAYER_KEYSTORE", self.path("keys"))
            .env_remove("QLAYER_WORKER")
            .output()
            .unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "qlayer {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(2), "qlayer {args:?} should fail");
        assert!(out.stdout.is_empty(), "no result on stdout when failing");
        String::from_utf8(out.stderr).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn listing_needs_neither_worker_nor_passphrase() {
    let s = Scratch::new("list");
    // A worker path that cannot be started proves `key list` never starts one.
    let empty = s.json(&["--worker", "/nonexistent/worker", "key", "list"]);
    assert_eq!(empty["keys"], serde_json::json!([]));
    assert_eq!(empty["unreadable"], serde_json::json!([]));
    assert_eq!(
        empty["keystore"],
        s.path("keys").to_str().unwrap(),
        "QLAYER_KEYSTORE selects the directory"
    );

    // Files that are not key files are reported, not hidden; other files are ignored.
    fs::create_dir_all(s.path("keys")).unwrap();
    fs::write(s.path("keys/broken.qkey.json"), "{}\n").unwrap();
    fs::write(s.path("keys/notes.txt"), "not a key").unwrap();
    let listed = s.json(&["--worker", "/nonexistent/worker", "key", "list"]);
    assert_eq!(listed["keys"], serde_json::json!([]));
    assert_eq!(listed["unreadable"].as_array().unwrap().len(), 1);
    assert!(
        listed["unreadable"][0]["file"]
            .as_str()
            .unwrap()
            .ends_with("broken.qkey.json")
    );

    let err = s.fails(&["key", "show", "abc"]);
    assert!(err.contains("at least 8 hex digits"), "{err}");
    let err = s.fails(&["key", "show", "0123456789abcdef"]);
    assert!(err.contains("no key matching"), "{err}");
}

#[test]
fn create_list_show_sign_verify_with_a_stored_key() {
    if !worker_built() {
        return;
    }
    let s = Scratch::new("flow");
    let made = s.json(&[
        "key",
        "new",
        "--label",
        "kunci utama",
        "--passphrase-file",
        "pass",
    ]);
    let id = made["keyId"].as_str().unwrap().to_owned();
    assert_eq!(
        made["algorithm"],
        "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1"
    );
    assert_eq!(made["label"], "kunci utama");
    let file = PathBuf::from(made["file"].as_str().unwrap());
    assert_eq!(file.parent().unwrap(), s.path("keys"));
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let falcon = s.json(&[
        "key",
        "new",
        "--algorithm",
        "falcon",
        "--passphrase-file",
        "pass",
    ]);

    let listed = s.json(&["key", "list"]);
    let ids: Vec<&str> = listed["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["keyId"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&id.as_str()) && ids.contains(&falcon["keyId"].as_str().unwrap()));
    let text = listed.to_string();
    assert!(
        !text.contains("ciphertext") && !text.contains("salt"),
        "listing shows the public header only"
    );

    // A prefix names the key; without --unlock the worker is not needed.
    let shown = s.json(&["--worker", "/nonexistent/worker", "key", "show", &id[..12]]);
    assert_eq!(shown["keyId"], id.as_str());
    assert_eq!(shown["unlocked"], false);
    assert_eq!(shown["kdf"]["memoryKiB"], 65536);
    assert_eq!(shown["publicKeyBytes"], 1196);
    let unlocked = s.json(&[
        "key",
        "show",
        &id[2..14],
        "--unlock",
        "--passphrase-file",
        "pass",
    ]);
    assert_eq!(unlocked["unlocked"], true);

    // Two signatures in two separate processes with the same stored key.
    let mut commitments = vec![];
    for out in ["proof-1.json", "proof-2.json"] {
        let signed = s.json(&[
            "sign",
            "--key",
            &id,
            "--passphrase-file",
            "pass",
            "--payload",
            "doc.txt",
            "--out",
            out,
            "--media-type",
            "text/plain",
        ]);
        assert_eq!(signed["keyId"], id.as_str());
        assert_eq!(signed["keySource"], "keystore");
        commitments.push(signed["commitment"].as_str().unwrap().to_owned());

        let report = s.json(&["verify", out, "--payload", "doc.txt"]);
        assert_eq!(report["evidence"]["envelopeWellFormed"], "pass");
        assert_eq!(report["evidence"]["payloadMatch"], "pass");
        assert_eq!(report["evidence"]["signature"], "pass");
        assert_eq!(report["evidence"]["keyBinding"], "not-checked");
        assert_eq!(report["evidence"]["anchored"], "not-checked");
        assert_eq!(report["commitment"], signed["commitment"]);

        let bundle: Value = serde_json::from_slice(&fs::read(s.path(out)).unwrap()).unwrap();
        assert_eq!(bundle["envelope"]["key"]["id"], id.as_str());
        assert_eq!(bundle["publicKey"], shown["publicKey"]);
    }
    assert_ne!(commitments[0], commitments[1], "fresh nonce per signature");

    // A one-time key is still the default and is a different key.
    let once = s.json(&["sign", "--payload", "doc.txt", "--out", "once.json"]);
    assert_eq!(once["keySource"], "one-time");
    assert_ne!(once["keyId"], id.as_str());
    assert_eq!(
        s.json(&["key", "list"])["keys"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn wrong_passphrase_tampering_and_bad_arguments_fail_closed() {
    if !worker_built() {
        return;
    }
    let s = Scratch::new("fail");
    let made = s.json(&["key", "new", "--passphrase-file", "pass"]);
    let id = made["keyId"].as_str().unwrap().to_owned();
    let file = PathBuf::from(made["file"].as_str().unwrap());
    let sign = |pass: &'static str| {
        vec![
            "sign",
            "--key",
            id.as_str(),
            "--passphrase-file",
            pass,
            "--payload",
            "doc.txt",
            "--out",
            "out.json",
        ]
    };

    let err = s.fails(&sign("wrong"));
    assert!(err.contains("wrong passphrase"), "{err}");
    assert!(!s.path("out.json").exists(), "nothing written on failure");

    // One changed byte in the middle of the ciphertext.
    let original = fs::read(&file).unwrap();
    let mut tampered = original.clone();
    let at = original.len() / 2;
    tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
    fs::write(&file, &tampered).unwrap();
    let err = s.fails(&sign("pass"));
    assert!(
        err.contains("modified") || err.contains("malformed"),
        "{err}"
    );
    assert!(!s.path("out.json").exists());
    fs::write(&file, &original).unwrap();
    assert!(s.run(&sign("pass")).status.success());

    // The algorithm belongs to the stored key and cannot be overridden.
    let out = s.run(&[
        "sign",
        "--key",
        &id,
        "--algorithm",
        "falcon",
        "--payload",
        "doc.txt",
        "--out",
        "x.json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));

    // Passphrase rules are enforced by the worker and reported through the CLI.
    s.secret("short", "too short\n");
    let err = s.fails(&["key", "new", "--passphrase-file", "short"]);
    assert!(err.contains("12"), "{err}");
    fs::set_permissions(s.path("pass"), fs::Permissions::from_mode(0o644)).unwrap();
    let err = s.fails(&["key", "new", "--passphrase-file", "pass"]);
    assert!(err.contains("chmod 600"), "{err}");
    let err = s.fails(&["key", "new", "--label", &"x".repeat(65)]);
    assert!(err.contains("label"), "{err}");
    assert_eq!(
        s.json(&["key", "list"])["keys"].as_array().unwrap().len(),
        1
    );
}
