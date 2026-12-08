//! The MVP flow end to end on a local chain: the real CLI, the real worker with real
//! Cellframe keys, and the real compiled registries on anvil.
//!
//!   identity -> key request -> registerKey -> sign --qid -> anchorProof -> verify --chain
//!
//! The CLI never sends a transaction. The transactions a controller's wallet would send from
//! the site are sent here with `cast` from anvil's own unlocked dev accounts; no key exists
//! in this repository or this test.
//!
//! Needs the worker binary (built by `cargo test --workspace`) and Foundry (`anvil`, `cast`,
//! `forge`). Without them the test prints a SKIPPED line and returns.
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

const QLAYER: &str = env!("CARGO_BIN_EXE_qlayer");
const DILITHIUM: &str = "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1";
const FALCON: &str = "cellframe-dap/falcon/sha3-256/dap-sign-v1";

/// ABI and bytecode of the registries as deployed (scripts/sync-registries.mjs).
fn registries_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../registries")
}

/// `name` from PATH, or from Foundry's default install directory.
fn foundry(name: &str) -> Option<PathBuf> {
    let installed =
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".foundry/bin").join(name));
    [Some(PathBuf::from(name)), installed]
        .into_iter()
        .flatten()
        .find(|c| {
            Command::new(c)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
}

struct Lab {
    dir: PathBuf,
    anvil: Child,
    cast: PathBuf,
    url: String,
    accounts: Vec<String>,
    registry: String,
    proofs: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.anvil.kill();
        let _ = self.anvil.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Lab {
    fn start(name: &str) -> Option<Self> {
        let worker = Path::new(QLAYER).with_file_name("qlayer-crypto-worker");
        let (Some(anvil), Some(cast)) = (foundry("anvil"), foundry("cast")) else {
            eprintln!("SKIPPED: Foundry (anvil, cast) is not installed");
            return None;
        };
        if !worker.exists() {
            eprintln!("SKIPPED: qlayer-crypto-worker is not built (run `cargo test --workspace`)");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("qlayer-chain-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(dir).unwrap();

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let anvil = Command::new(anvil)
            .args([
                "--port",
                &port.to_string(),
                "--chain-id",
                "31337",
                "--silent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lab = Self {
            dir,
            anvil,
            cast,
            url: format!("http://127.0.0.1:{port}"),
            accounts: vec![],
            registry: String::new(),
            proofs: String::new(),
        };
        for _ in 0..200 {
            if lab.try_cast(&["chain-id"]).is_some_and(|id| id == "31337") {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let accounts: Vec<String> =
            serde_json::from_str(&lab.cast(&["rpc", "eth_accounts"])).unwrap();
        lab.accounts = accounts;

        // Both registries, as qlayer-contracts' script/Deploy.s.sol creates them.
        let allowlist = format!("[{},{}]", lab.keccak(DILITHIUM), lab.keccak(FALCON));
        lab.registry = lab.deploy(
            "QIdentityKeyRegistry",
            &["constructor(bytes32[])", &allowlist],
        );
        let registry = lab.registry.clone();
        lab.proofs = lab.deploy("QProofRegistry", &["constructor(address)", &registry]);
        lab.write_record("local.json", 31337, "local");

        lab.secret("pass", "correct horse battery staple\n");
        fs::write(lab.path("doc.txt"), "a document signed by an identity\n").unwrap();
        Some(lab)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn secret(&self, name: &str, content: &str) {
        fs::write(self.path(name), content).unwrap();
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A deployment record in the shape the deploy script writes.
    fn write_record(&self, name: &str, chain_id: u64, network: &str) {
        let record = json!({
            "algorithmHashes": {
                DILITHIUM: self.keccak(DILITHIUM),
                FALCON: self.keccak(FALCON),
            },
            "chainId": chain_id,
            "compiler": "solc 0.8.28, evm shanghai, optimizer 200 runs",
            "identityKeyRegistry": self.registry,
            "network": network,
            "proofRegistry": self.proofs,
            "schemaVersion": 1,
        });
        fs::write(self.path(name), record.to_string()).unwrap();
    }

    fn try_cast(&self, args: &[&str]) -> Option<String> {
        let out = Command::new(&self.cast)
            .arg(args[0])
            .args(["--rpc-url", &self.url])
            .args(&args[1..])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }

    fn cast(&self, args: &[&str]) -> String {
        // The endpoint goes right after the subcommand: `send --create` takes no options
        // after the code.
        let out = Command::new(&self.cast)
            .arg(args[0])
            .args(["--rpc-url", &self.url])
            .args(&args[1..])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cast {} ...: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// keccak256 of a string, as 0x hex (`cast keccak` takes no endpoint).
    fn keccak(&self, text: &str) -> String {
        let out = Command::new(&self.cast)
            .args(["keccak", text])
            .output()
            .unwrap();
        assert!(out.status.success(), "cast keccak");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn deploy(&self, name: &str, constructor: &[&str]) -> String {
        let artifact: Value = serde_json::from_slice(
            &fs::read(registries_dir().join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        let code = artifact["bytecode"]["object"].as_str().unwrap();
        let mut args = vec![
            "send",
            "--unlocked",
            "--from",
            self.accounts[0].as_str(),
            "--json",
            "--create",
            code,
        ];
        args.extend(constructor);
        let receipt: Value = serde_json::from_str(&self.cast(&args)).unwrap();
        assert_eq!(receipt["status"], "0x1", "{name} deployed");
        receipt["contractAddress"].as_str().unwrap().to_owned()
    }

    /// What the controller's wallet does on the site: one transaction from `from`.
    fn wallet(&self, from: &str, to: &str, signature: &str, args: &[&str]) {
        let mut all = vec![
            "send",
            "--unlocked",
            "--from",
            from,
            "--json",
            to,
            signature,
        ];
        all.extend(args);
        let receipt: Value = serde_json::from_str(&self.cast(&all)).unwrap();
        assert_eq!(receipt["status"], "0x1", "{signature} succeeded");
    }

    fn create_identity(&self, controller: &str, salt: &str) -> String {
        self.wallet(
            controller,
            &self.registry,
            "createIdentity(bytes32)",
            &[salt],
        );
        self.cast(&[
            "call",
            &self.registry,
            "qidFor(address,bytes32)(bytes32)",
            controller,
            salt,
        ])
    }

    /// Registers the key a request file names, with the values taken from the file.
    fn register_from_request(&self, controller: &str, file: &str) {
        let request: Value = serde_json::from_slice(&fs::read(self.path(file)).unwrap()).unwrap();
        let statement = &request["statement"];
        let algorithm = self.keccak(statement["algorithm"].as_str().unwrap());
        self.wallet(
            controller,
            &self.registry,
            "registerKey(bytes32,bytes32,bytes32)",
            &[
                statement["qid"].as_str().unwrap(),
                statement["pubKeyHash"].as_str().unwrap(),
                &algorithm,
            ],
        );
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(QLAYER)
            .args(args)
            .current_dir(&self.dir)
            .env("QLAYER_KEYSTORE", self.path("keys"))
            .env("QLAYER_DEPLOYMENT", self.path("local.json"))
            .env("QLAYER_RPC_URL", &self.url)
            .env_remove("QLAYER_WORKER")
            .output()
            .unwrap()
    }

    /// Runs `qlayer`, requires the given exit status, returns the JSON on stdout.
    fn json(&self, status: i32, args: &[&str]) -> Value {
        let out = self.run(args);
        assert_eq!(
            out.status.code(),
            Some(status),
            "qlayer {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Runs `qlayer`, requires a usage/configuration failure, returns stderr.
    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(2), "qlayer {args:?} should fail");
        assert!(out.stdout.is_empty(), "no result on stdout when failing");
        String::from_utf8(out.stderr).unwrap()
    }

    fn new_key(&self, algorithm: &str) -> String {
        let made = self.json(
            0,
            &[
                "key",
                "new",
                "--algorithm",
                algorithm,
                "--passphrase-file",
                "pass",
            ],
        );
        made["keyId"].as_str().unwrap().to_owned()
    }
}

fn evidence(report: &Value) -> (&str, &str, &str, &str) {
    let e = &report["evidence"];
    (
        e["signature"].as_str().unwrap(),
        e["payloadMatch"].as_str().unwrap(),
        e["keyBinding"].as_str().unwrap(),
        e["anchored"].as_str().unwrap(),
    )
}

fn args(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn notes(report: &Value) -> String {
    report["notes"].to_string()
}

#[test]
fn identity_key_request_sign_anchor_verify() {
    let Some(lab) = Lab::start("flow") else {
        return;
    };
    let (alice, bob) = (lab.accounts[1].clone(), lab.accounts[2].clone());
    let salt = lab.keccak("alice's identity");
    let k1 = lab.new_key("dilithium");
    let k2 = lab.new_key("falcon");
    let k3 = lab.new_key("dilithium");

    // ---- before the identity exists
    let no_identity = lab.keccak("no such identity");
    let err = lab.fails(&[
        "key",
        "request",
        "--key",
        &k1,
        "--qid",
        &no_identity,
        "--out",
        "x.json",
        "--passphrase-file",
        "pass",
    ]);
    assert!(err.contains("does not exist on chain 31337"), "{err}");
    assert!(!lab.path("x.json").exists());

    // ---- 1. the controller's wallet creates the identity
    let qid = lab.create_identity(&alice, &salt);

    // ---- 3. key request: proof of possession, checked by the worker, nothing sent
    let sign_as_identity = |key: &str, out: &str| -> Vec<String> {
        [
            "sign",
            "--qid",
            &qid,
            "--key",
            key,
            "--passphrase-file",
            "pass",
            "--payload",
            "doc.txt",
            "--out",
            out,
            "--media-type",
            "text/plain",
        ]
        .map(String::from)
        .to_vec()
    };
    let err = lab.fails(&args(&sign_as_identity(&k1, "early.json")));
    assert!(err.contains("no active key"), "{err}");

    let requested = lab.json(
        0,
        &[
            "key",
            "request",
            "--key",
            &k1,
            "--qid",
            &qid,
            "--out",
            "k1.qkeyreq.json",
            "--passphrase-file",
            "pass",
        ],
    );
    assert_eq!(requested["qid"], qid.as_str());
    assert_eq!(requested["keyVersion"], 1);
    assert_eq!(requested["pubKeyHash"], k1.as_str());
    assert_eq!(requested["algorithm"], DILITHIUM);
    assert_eq!(requested["algorithmHash"], lab.keccak(DILITHIUM).as_str());
    assert_eq!(requested["controller"], alice.to_lowercase().as_str());
    assert_eq!(requested["chain"]["chainId"], 31337);
    assert_eq!(requested["chain"]["network"], "local");
    let file: Value =
        serde_json::from_slice(&fs::read(lab.path("k1.qkeyreq.json")).unwrap()).unwrap();
    assert_eq!(file["qlayerKeyRequest"], 1);
    assert_eq!(
        file["statement"]["identityKeyRegistry"],
        lab.registry.to_lowercase().as_str()
    );
    assert_eq!(file["statement"]["chainId"], 31337);

    // Anyone can repeat the check, offline; the registry status needs --chain.
    let checked = lab.json(0, &["key", "check", "k1.qkeyreq.json"]);
    assert_eq!(checked["wellFormed"], "pass");
    assert_eq!(checked["publicKeyMatch"], "pass");
    assert_eq!(checked["possession"], "pass");
    assert!(checked.get("registration").is_none());
    let checked = lab.json(0, &["key", "check", "k1.qkeyreq.json", "--chain"]);
    assert_eq!(checked["registration"]["status"], "pending");
    assert_eq!(
        checked["registration"]["controller"],
        alice.to_lowercase().as_str()
    );

    // A request altered after signing: the statement no longer matches the signature.
    let mut altered = file.clone();
    altered["statement"]["keyVersion"] = json!(2);
    fs::write(lab.path("altered.json"), altered.to_string()).unwrap();
    let checked = lab.json(1, &["key", "check", "altered.json"]);
    assert_eq!(checked["wellFormed"], "pass");
    assert_eq!(checked["possession"], "fail");
    // A request with someone else's public key swapped in.
    let other = lab.json(0, &["key", "show", &k3]);
    let mut swapped = file.clone();
    swapped["publicKey"] = other["publicKey"].clone();
    fs::write(lab.path("swapped.json"), swapped.to_string()).unwrap();
    let checked = lab.json(1, &["key", "check", "swapped.json"]);
    assert_eq!(checked["publicKeyMatch"], "fail");
    assert_eq!(checked["possession"], "not-checked");

    // ---- the wallet registers exactly what the request names
    lab.register_from_request(&alice, "k1.qkeyreq.json");
    let checked = lab.json(0, &["key", "check", "k1.qkeyreq.json", "--chain"]);
    assert_eq!(checked["registration"]["status"], "registered");
    assert_eq!(checked["registration"]["keyStatus"], "active");
    let err = lab.fails(&[
        "key",
        "request",
        "--key",
        &k1,
        "--qid",
        &qid,
        "--out",
        "again.json",
        "--passphrase-file",
        "pass",
    ]);
    assert!(err.contains("already the identity's active key"), "{err}");

    // ---- 4. sign as the identity: no wallet, the registry supplies version and registry
    let signed = lab.json(0, &args(&sign_as_identity(&k1, "proof.json")));
    assert_eq!(signed["qid"], qid.as_str());
    assert_eq!(signed["keyVersion"], 1);
    assert_eq!(signed["keyId"], k1.as_str());
    assert_eq!(signed["anchored"], false);
    let commitment = signed["commitment"].as_str().unwrap().to_owned();
    let bundle: Value = serde_json::from_slice(&fs::read(lab.path("proof.json")).unwrap()).unwrap();
    let envelope = &bundle["envelope"];
    assert_eq!(envelope["subject"], json!({"type": "qid", "id": qid}));
    assert_eq!(envelope["key"]["version"], 1);
    assert_eq!(envelope["domain"]["chainId"], 31337);
    assert_eq!(
        envelope["domain"]["proofRegistry"],
        lab.proofs.to_lowercase().as_str()
    );

    // ---- 7. verify: offline first, then against the registries
    let verify = ["verify", "proof.json", "--payload", "doc.txt"];
    let offline = lab.json(0, &verify);
    assert_eq!(
        evidence(&offline),
        ("pass", "pass", "not-checked", "not-checked")
    );
    assert!(offline.get("chain").is_none());

    let verify_chain = ["verify", "proof.json", "--payload", "doc.txt", "--chain"];
    let before_anchor = lab.json(1, &verify_chain);
    assert_eq!(evidence(&before_anchor), ("pass", "pass", "pass", "fail"));
    assert!(notes(&before_anchor).contains("not anchored"));
    assert_eq!(before_anchor["chain"]["keyActiveAtAnchor"], "not-checked");
    assert_eq!(before_anchor["chain"]["keyStatus"], "active");

    // ---- 5. the wallet anchors the commitment
    lab.wallet(
        &alice,
        &lab.proofs,
        "anchorProof(bytes32,bytes32,uint64)",
        &[&commitment, &qid, "1"],
    );
    let anchored = lab.json(0, &verify_chain);
    assert_eq!(evidence(&anchored), ("pass", "pass", "pass", "pass"));
    assert_eq!(anchored["commitment"], commitment.as_str());
    let chain = &anchored["chain"];
    assert_eq!(chain["keyActiveAtAnchor"], "pass");
    assert_eq!(chain["keyStatus"], "active");
    assert_eq!(chain["finality"], "latest");
    assert_eq!(chain["proofRegistry"], lab.proofs.to_lowercase().as_str());
    assert_eq!(chain["records"]["anchor"]["qid"], qid.as_str());
    assert_eq!(chain["records"]["anchor"]["keyVersion"], 1);
    assert_eq!(
        chain["records"]["anchor"]["submitter"]
            .as_str()
            .unwrap()
            .to_lowercase(),
        alice.to_lowercase()
    );
    assert_eq!(chain["records"]["key"]["pubKeyHash"], k1.as_str());
    assert!(chain["block"]["number"].as_u64().unwrap() > 0);
    assert!(!notes(&anchored).contains("not checked offline"));

    // A changed payload fails its own check only.
    fs::write(lab.path("other.txt"), "another document\n").unwrap();
    let tampered = lab.json(
        1,
        &["verify", "proof.json", "--payload", "other.txt", "--chain"],
    );
    assert_eq!(evidence(&tampered), ("pass", "fail", "pass", "pass"));

    // ---- rotation: a third key asks for version 2, but K2 gets there first
    for (key, out) in [(&k3, "k3.qkeyreq.json"), (&k2, "k2.qkeyreq.json")] {
        let requested = lab.json(
            0,
            &[
                "key",
                "request",
                "--key",
                key,
                "--qid",
                &qid,
                "--out",
                out,
                "--passphrase-file",
                "pass",
            ],
        );
        assert_eq!(requested["keyVersion"], 2);
    }
    lab.register_from_request(&alice, "k2.qkeyreq.json");
    let stale = lab.json(1, &["key", "check", "k3.qkeyreq.json", "--chain"]);
    assert_eq!(stale["possession"], "pass");
    assert_eq!(stale["registration"]["status"], "superseded");
    let old = lab.json(0, &["key", "check", "k1.qkeyreq.json", "--chain"]);
    assert_eq!(old["registration"]["status"], "registered");
    assert_eq!(old["registration"]["keyStatus"], "revoked");

    // The old proof stays bound and anchored; only the key's status today changed.
    let after_rotation = lab.json(0, &verify_chain);
    assert_eq!(evidence(&after_rotation), ("pass", "pass", "pass", "pass"));
    assert_eq!(after_rotation["chain"]["keyStatus"], "revoked");
    assert_eq!(after_rotation["chain"]["keyActiveAtAnchor"], "pass");

    // The revoked key cannot sign as the identity any more; the new one can.
    let err = lab.fails(&args(&sign_as_identity(&k1, "late.json")));
    assert!(err.contains("not the active key"), "{err}");
    assert!(!lab.path("late.json").exists());
    let second = lab.json(0, &args(&sign_as_identity(&k2, "proof-2.json")));
    assert_eq!(second["keyVersion"], 2);
    assert_eq!(second["algorithm"], FALCON);

    // ---- finding C-F1: another identity anchors that commitment first
    let bob_qid = lab.create_identity(&bob, &salt);
    lab.wallet(
        &bob,
        &lab.registry,
        "registerKey(bytes32,bytes32,bytes32)",
        &[&bob_qid, &lab.keccak("any key"), &lab.keccak(DILITHIUM)],
    );
    lab.wallet(
        &bob,
        &lab.proofs,
        "anchorProof(bytes32,bytes32,uint64)",
        &[second["commitment"].as_str().unwrap(), &bob_qid, "1"],
    );
    let taken = lab.json(
        1,
        &["verify", "proof-2.json", "--payload", "doc.txt", "--chain"],
    );
    assert_eq!(evidence(&taken), ("pass", "pass", "pass", "fail"));
    assert!(notes(&taken).contains("different identity"));

    // ---- a one-time key names no identity
    let once = lab.json(
        0,
        &[
            "sign",
            "--payload",
            "doc.txt",
            "--out",
            "once.json",
            "--chain-id",
            "31337",
        ],
    );
    assert_eq!(once["keySource"], "one-time");
    assert!(once.get("qid").is_none());
    let unbound = lab.json(
        1,
        &["verify", "once.json", "--payload", "doc.txt", "--chain"],
    );
    assert_eq!(evidence(&unbound), ("pass", "pass", "not-checked", "fail"));
    assert!(notes(&unbound).contains("bare key"));

    // ---- a proof made for another chain is not compared with this one
    lab.json(
        0,
        &["sign", "--payload", "doc.txt", "--out", "testnet.json"],
    );
    let elsewhere = lab.json(
        1,
        &["verify", "testnet.json", "--payload", "doc.txt", "--chain"],
    );
    assert_eq!(
        evidence(&elsewhere),
        ("pass", "pass", "not-checked", "not-checked")
    );
    assert!(notes(&elsewhere).contains("chain 46630"));
}

#[test]
fn chain_failures_are_never_reported_as_pass_or_fail() {
    let Some(lab) = Lab::start("unavailable") else {
        return;
    };
    let alice = lab.accounts[1].clone();
    let qid = lab.create_identity(&alice, &lab.keccak("salt"));
    let key = lab.new_key("dilithium");
    lab.json(
        0,
        &[
            "key",
            "request",
            "--key",
            &key,
            "--qid",
            &qid,
            "--out",
            "k.qkeyreq.json",
            "--passphrase-file",
            "pass",
        ],
    );
    lab.register_from_request(&alice, "k.qkeyreq.json");
    let signed = lab.json(
        0,
        &[
            "sign",
            "--qid",
            &qid,
            "--key",
            &key,
            "--passphrase-file",
            "pass",
            "--payload",
            "doc.txt",
            "--out",
            "proof.json",
        ],
    );
    lab.wallet(
        &alice,
        &lab.proofs,
        "anchorProof(bytes32,bytes32,uint64)",
        &[signed["commitment"].as_str().unwrap(), &qid, "1"],
    );
    let verify = ["verify", "proof.json", "--payload", "doc.txt", "--chain"];
    assert_eq!(
        evidence(&lab.json(0, &verify)),
        ("pass", "pass", "pass", "pass")
    );
    // Settled blocks can be asked for explicitly.
    let settled = lab.json(
        0,
        &[
            "verify",
            "proof.json",
            "--chain",
            "--finality",
            "latest",
            "--payload",
            "doc.txt",
        ],
    );
    assert_eq!(settled["chain"]["finality"], "latest");

    // Nothing listening: both chain checks are unavailable, the signature still passes.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dead = format!("http://127.0.0.1:{closed}");
    let mut with_url = verify.to_vec();
    with_url.extend(["--rpc-url", &dead]);
    let report = lab.json(1, &with_url);
    assert_eq!(
        evidence(&report),
        ("pass", "pass", "unavailable", "unavailable")
    );
    assert!(notes(&report).contains("chain unavailable"));
    let status = lab.json(
        1,
        &[
            "key",
            "check",
            "k.qkeyreq.json",
            "--chain",
            "--rpc-url",
            &dead,
        ],
    );
    assert_eq!(status["possession"], "pass");
    assert_eq!(status["registration"]["status"], "unavailable");

    // The endpoint serves another chain than the record names: unavailable as well.
    lab.write_record("claims-testnet.json", 46630, "testnet");
    let mut wrong_chain = verify.to_vec();
    wrong_chain.extend(["--deployment", "claims-testnet.json"]);
    let report = lab.json(1, &wrong_chain);
    assert_eq!(
        evidence(&report),
        ("pass", "pass", "unavailable", "unavailable")
    );
    assert!(notes(&report).contains("chain 31337"), "{}", notes(&report));

    // A deployment that is not the one the proof was made for: nothing is compared.
    let other_registry = lab.deploy(
        "QIdentityKeyRegistry",
        &[
            "constructor(bytes32[])",
            &format!("[{},{}]", lab.keccak(DILITHIUM), lab.keccak(FALCON)),
        ],
    );
    let other_proofs = lab.deploy("QProofRegistry", &["constructor(address)", &other_registry]);
    let mut record: Value =
        serde_json::from_slice(&fs::read(lab.path("local.json")).unwrap()).unwrap();
    record["identityKeyRegistry"] = other_registry.into();
    record["proofRegistry"] = other_proofs.into();
    fs::write(lab.path("other-deployment.json"), record.to_string()).unwrap();
    let mut elsewhere = verify.to_vec();
    elsewhere.extend(["--deployment", "other-deployment.json"]);
    let report = lab.json(1, &elsewhere);
    assert_eq!(
        evidence(&report),
        ("pass", "pass", "not-checked", "not-checked")
    );
    assert!(notes(&report).contains("proof registry"));
    let status = lab.json(
        1,
        &[
            "key",
            "check",
            "k.qkeyreq.json",
            "--chain",
            "--deployment",
            "other-deployment.json",
        ],
    );
    assert_eq!(status["registration"]["status"], "not-checked");

    // Configuration mistakes end the run instead of producing a report.
    let err = lab.fails(&[
        "verify",
        "proof.json",
        "--chain",
        "--deployment",
        "missing.json",
    ]);
    assert!(err.contains("deployment record"), "{err}");
    let err = lab.fails(&[
        "verify",
        "proof.json",
        "--chain",
        "--rpc-url",
        "http://rpc.testnet.chain.robinhood.com",
    ]);
    assert!(err.contains("https"), "{err}");
    let err = lab.fails(&["verify", "proof.json", "--rpc-url", &lab.url]);
    assert!(err.contains("only used with --chain"), "{err}");
    let err = lab.fails(&[
        "sign",
        "--payload",
        "doc.txt",
        "--out",
        "x.json",
        "--finality",
        "safe",
    ]);
    assert!(err.contains("only used with --qid"), "{err}");
    // --qid needs a stored key, and fixes the chain id itself.
    let out = lab.run(&[
        "sign",
        "--qid",
        &qid,
        "--payload",
        "doc.txt",
        "--out",
        "x.json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = lab.run(&[
        "sign",
        "--qid",
        &qid,
        "--key",
        &key,
        "--chain-id",
        "4663",
        "--payload",
        "doc.txt",
        "--out",
        "x.json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!lab.path("x.json").exists());
}
