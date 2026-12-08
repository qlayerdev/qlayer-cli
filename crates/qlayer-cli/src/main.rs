//! `qlayer` CLI. Does not link native crypto: it drives `qlayer-crypto-worker` over IPC.
//! Chain access is read-only (`qlayer-chain`); transactions are sent by the controller's
//! wallet on the site, never by this program.
mod chain;

use chain::{ChainArgs, OpenError, Session, lower, parse_address, parse_word};
use clap::{Args, Parser, Subcommand, ValueEnum};
use qlayer_chain::{ClaimSubject, ProofClaim, algorithm_hash, assess, claim_matches_deployment};
use qlayer_crypto::client::WorkerClient;
use qlayer_crypto::ipc::PassphraseSource;
use qlayer_crypto::{CryptoError, CryptoProvider, VerificationOutcome};
use qlayer_keystore::{self as ks, KeyInfo};
use qlayer_proof::key_request::{KEY_REQUEST_VERSION, KeyRequest, KeyStatement, check_key_request};
use qlayer_proof::{
    AUDIENCE, Bundle, Domain, Envelope, KeyRef, MAX_PAYLOAD_BYTES, OFFLINE_NOTE, PROTOCOL, Payload,
    SigOutcome, SignatureVerifier, Subject, VERSION, b64, key_id, rfc3339_utc_seconds, sha256_hex,
    verify_bundle,
};
use qlayer_types::{AlgorithmId, Check, ROBINHOOD_TESTNET_CHAIN_ID};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "qlayer",
    version,
    about = "QLAYER Genesis CLI (local, offline-capable; chain access is read-only)"
)]
struct Cli {
    /// Path to qlayer-crypto-worker (default: next to this binary, or $QLAYER_WORKER)
    #[arg(long, global = true)]
    worker: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Alg {
    Dilithium,
    Falcon,
}
impl From<Alg> for AlgorithmId {
    fn from(a: Alg) -> Self {
        match a {
            Alg::Dilithium => AlgorithmId::CellframeDilithiumMode1,
            Alg::Falcon => AlgorithmId::CellframeFalcon,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the worker and report the provider's real capabilities
    Doctor,
    /// Create and inspect keys in the encrypted keystore
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Sign a payload file and write a QLP-001 bundle. Without --key, a one-time key is
    /// generated for this signature and destroyed afterwards.
    Sign {
        #[arg(long)]
        payload: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Algorithm for a one-time key [default: dilithium]; a stored key has its own
        #[arg(long, value_enum, conflicts_with = "key")]
        algorithm: Option<Alg>,
        /// Sign with a stored key: its id, or a unique prefix of at least 8 hex digits
        #[arg(long)]
        key: Option<String>,
        /// Sign as a QLAYER identity. The stored key must be the identity's active key in
        /// the registry; the QID, the key version and the proof registry are filled in
        /// from the chain. Reads the chain; no wallet is involved
        #[arg(long, requires = "key", conflicts_with = "chain_id")]
        qid: Option<String>,
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long, default_value = "document.signed")]
        action: String,
        #[arg(long, default_value = "application/octet-stream")]
        media_type: String,
        /// Chain the proof is intended for [default: 46630]. With --qid it is the
        /// deployment's chain
        #[arg(long)]
        chain_id: Option<u64>,
        #[command(flatten)]
        chain: ChainArgs,
    },
    /// Verify a bundle; each check is reported separately. Offline unless --chain is given
    Verify {
        bundle: PathBuf,
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Also read the registries and report key binding and anchoring. The exit status
        /// is then 0 only if those pass too
        #[arg(long = "chain")]
        on_chain: bool,
        #[command(flatten)]
        chain: ChainArgs,
    },
    /// Measure keygen/sign/verify on this machine and print a JSON report
    Bench {
        #[arg(long, default_value_t = 50)]
        iterations: usize,
    },
}

#[derive(Args)]
struct StoreArgs {
    /// Keystore directory [default: $QLAYER_KEYSTORE, else ~/.qlayer/keys]
    #[arg(long)]
    keystore: Option<PathBuf>,
    /// File holding the passphrase (owner-only permissions). Without it, the worker asks
    /// on the terminal. The passphrase never passes through this program.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Generate a key in the worker and store it encrypted under a passphrase
    New {
        #[arg(long, value_enum, default_value = "dilithium")]
        algorithm: Alg,
        /// Free-text name shown by `key list` (not secret, at most 64 characters)
        #[arg(long, default_value = "")]
        label: String,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// List stored keys. Needs neither the passphrase nor the worker
    List {
        /// Keystore directory [default: $QLAYER_KEYSTORE, else ~/.qlayer/keys]
        #[arg(long)]
        keystore: Option<PathBuf>,
    },
    /// Show one stored key, including its public key
    Show {
        /// Key id, or a unique prefix of at least 8 hex digits
        key: String,
        /// Also decrypt the key in the worker: checks the passphrase, the file's integrity
        /// and that the private key matches the public key
        #[arg(long)]
        unlock: bool,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// Write a key registration request: the key signs a statement naming the identity,
    /// registry, chain and the version it will get. The identity's controller then
    /// registers the key from the site with their wallet; nothing is sent from here
    Request {
        /// Key id, or a unique prefix of at least 8 hex digits
        #[arg(long)]
        key: String,
        /// The identity the key is to be registered for
        #[arg(long)]
        qid: String,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        store: StoreArgs,
        #[command(flatten)]
        chain: ChainArgs,
    },
    /// Re-check a key registration request: structure, key hash and the possession
    /// signature. With --chain, also where the request stands in the registry
    Check {
        request: PathBuf,
        #[arg(long = "chain")]
        on_chain: bool,
        #[command(flatten)]
        chain: ChainArgs,
    },
}

fn worker_path(arg: Option<PathBuf>) -> PathBuf {
    arg.or_else(|| std::env::var_os("QLAYER_WORKER").map(PathBuf::from))
        .unwrap_or_else(|| {
            let exe = std::env::current_exe().unwrap_or_default();
            exe.with_file_name("qlayer-crypto-worker")
        })
}

/// RFC 3339 UTC seconds from the system clock.
fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs();
    rfc3339_utc_seconds(secs)
}

fn read_payload(p: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if meta.len() > MAX_PAYLOAD_BYTES as u64 {
        return Err(format!(
            "payload exceeds {MAX_PAYLOAD_BYTES} bytes (checked before reading)"
        ));
    }
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn keystore_dir(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = arg
        .or_else(|| std::env::var_os("QLAYER_KEYSTORE").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".qlayer/keys")))
        .ok_or("no keystore directory: pass --keystore or set QLAYER_KEYSTORE")?;
    std::path::absolute(&dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Tells the worker where to read the passphrase. This program never reads it.
fn passphrase_source(file: Option<PathBuf>) -> Result<PassphraseSource, String> {
    match file {
        None => Ok(PassphraseSource::Tty {}),
        Some(f) => {
            let abs = std::path::absolute(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            let path = abs
                .to_str()
                .ok_or("passphrase file path is not valid UTF-8")?
                .to_owned();
            Ok(PassphraseSource::File { path })
        }
    }
}

struct StoredFile {
    path: PathBuf,
    info: KeyInfo,
}

#[derive(Default)]
struct Scan {
    keys: Vec<StoredFile>,
    /// Files named like key files that could not be read as one, with the reason.
    unreadable: Vec<(PathBuf, String)>,
}

/// Reads the public header of every key file in `dir`. Files that cannot be read as key
/// files are returned separately instead of being skipped silently.
fn scan_keystore(dir: &Path) -> Result<Scan, String> {
    let Scan {
        mut keys,
        mut unreadable,
    } = Scan::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Scan::default()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') || !name.ends_with(ks::FILE_SUFFIX) {
            continue;
        }
        let read = std::fs::metadata(&path)
            .map_err(|e| e.to_string())
            .and_then(|m| {
                if m.len() > ks::MAX_FILE_BYTES as u64 {
                    Err("too large to be a key file".to_owned())
                } else {
                    std::fs::read(&path).map_err(|e| e.to_string())
                }
            })
            .and_then(|bytes| ks::inspect(&bytes).map_err(|e| e.to_string()));
        match read {
            Ok(info) => keys.push(StoredFile { path, info }),
            Err(e) => unreadable.push((path, e)),
        }
    }
    keys.sort_by(|a, b| {
        (&a.info.created_at, &a.info.key_id).cmp(&(&b.info.created_at, &b.info.key_id))
    });
    unreadable.sort();
    Ok(Scan { keys, unreadable })
}

fn find_key(dir: &Path, reference: &str) -> Result<StoredFile, String> {
    let want = reference
        .strip_prefix("0x")
        .unwrap_or(reference)
        .to_ascii_lowercase();
    if want.len() < 8 || want.len() > 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("a key is named by its id or by at least 8 hex digits of it".into());
    }
    let mut found: Vec<StoredFile> = scan_keystore(dir)?
        .keys
        .into_iter()
        .filter(|k| k.info.key_id[2..].starts_with(&want))
        .collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!("no key matching {reference} in {}", dir.display())),
        n => Err(format!("{n} keys match {reference}; use more digits")),
    }
}

fn key_json(k: &StoredFile) -> serde_json::Value {
    serde_json::json!({
        "keyId": k.info.key_id,
        "algorithm": k.info.algorithm.to_string(),
        "label": k.info.label,
        "createdAt": k.info.created_at,
        "publicKeyBytes": k.info.public_key.len(),
        "file": k.path.display().to_string(),
    })
}

fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).expect("serializes"));
}

fn open_chain(args: &ChainArgs) -> Result<Session, String> {
    chain::open(args).map_err(OpenError::message)
}

fn no_chain_options(args: &ChainArgs, needs: &str) -> Result<(), String> {
    if args.any() {
        return Err(format!(
            "--deployment, --rpc-url and --finality are only used with {needs}"
        ));
    }
    Ok(())
}

/// The parts of a validated envelope that are compared with the chain.
fn claim_of(
    env: &Envelope,
    algorithm: AlgorithmId,
    commitment: &str,
) -> Result<ProofClaim, String> {
    Ok(ProofClaim {
        chain_id: env.domain.chain_id,
        proof_registry: env
            .domain
            .proof_registry
            .as_deref()
            .map(|r| parse_address("proofRegistry", r))
            .transpose()?,
        subject: match env.subject.kind.as_str() {
            "qid" => ClaimSubject::Qid(parse_word("subject.id", &env.subject.id)?),
            _ => ClaimSubject::Key,
        },
        key_id: parse_word("key.id", &env.key.id)?,
        key_version: env.key.version,
        algorithm,
        commitment: parse_word("commitment", commitment)?,
    })
}

/// A request file is small; refuse anything else before reading it.
fn read_small(p: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if meta.len() > qlayer_proof::strict::MAX_ENVELOPE_BYTES as u64 {
        return Err(format!("{}: too large", p.display()));
    }
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// An identity signing as itself: what the registry said when the bundle was made.
struct Bound {
    qid: String,
    key_version: u64,
    session: Session,
}

struct WorkerVerifier<'a>(&'a mut WorkerClient);
impl SignatureVerifier for WorkerVerifier<'_> {
    fn verify(&mut self, alg: AlgorithmId, pk: &[u8], msg: &[u8], sig: &[u8]) -> SigOutcome {
        match self.0.verify(alg, pk, msg, sig) {
            Ok(VerificationOutcome::Valid) => SigOutcome::Valid,
            Ok(VerificationOutcome::Invalid) => SigOutcome::Invalid,
            Err(CryptoError::KeyMismatch) => SigOutcome::KeyMismatch,
            Err(CryptoError::Malformed(_)) | Err(CryptoError::Unsupported) => SigOutcome::Malformed,
            Err(_) => SigOutcome::Unavailable,
        }
    }
}

/// Fills in `keyBinding` and `anchored` from the registries and returns what was read.
/// A configuration error ends the run; an endpoint that cannot be used makes both checks
/// `unavailable`, never pass or fail.
fn chain_checks(
    bundle: &[u8],
    report: &mut qlayer_proof::Report,
    args: &ChainArgs,
) -> Result<Option<serde_json::Value>, String> {
    let parsed = Bundle::parse(bundle)
        .ok()
        .and_then(|b| b.envelope.validate().ok().map(|a| (b, a)));
    let (Some((bundle, algorithm)), Some(commitment)) = (parsed, report.commitment.clone()) else {
        report
            .notes
            .push("the envelope is not well formed; the chain was not read".into());
        return Ok(None);
    };
    let claim = claim_of(&bundle.envelope, algorithm, &commitment)?;
    let session = match chain::open(args) {
        Ok(session) => session,
        Err(OpenError::Config(e)) => return Err(e),
        Err(OpenError::Unavailable(e)) => {
            report.evidence.key_binding = Check::Unavailable;
            report.evidence.anchored = Check::Unavailable;
            report.notes.push(format!("chain unavailable: {e}"));
            return Ok(None);
        }
    };
    let mut details = session.context();
    if let Err(why) = claim_matches_deployment(&claim, session.deployment()) {
        report
            .notes
            .push(format!("{why}; the chain checks were not made"));
        return Ok(Some(details));
    }
    match session.facts(&claim) {
        Ok(facts) => {
            let assessment = assess(&claim, &facts);
            report.evidence.key_binding = assessment.key_binding;
            report.evidence.anchored = assessment.anchored;
            report.notes.extend(assessment.notes);
            details["keyActiveAtAnchor"] =
                serde_json::to_value(assessment.key_active_at_anchor).expect("serializes");
            details["keyStatus"] = serde_json::to_value(assessment.key_status).expect("serializes");
            details["records"] = serde_json::to_value(facts).expect("serializes");
            details["recordedBlockNote"] = "`registered`, `revoked` and the anchor's `recorded` are Solidity block.number values. On Robinhood Chain that is the parent chain's block number; it is not comparable with `block.number` above".into();
        }
        Err(e) => {
            report.evidence.key_binding = Check::Unavailable;
            report.evidence.anchored = Check::Unavailable;
            report.notes.push(format!("chain unavailable: {e}"));
        }
    }
    Ok(Some(details))
}

/// Where a key registration request stands in the registry.
fn registration_status(
    statement: &KeyStatement,
    args: &ChainArgs,
) -> Result<serde_json::Value, String> {
    let session = match chain::open(args) {
        Ok(session) => session,
        Err(OpenError::Config(e)) => return Err(e),
        Err(OpenError::Unavailable(e)) => {
            return Ok(serde_json::json!({ "status": "unavailable", "note": e }));
        }
    };
    let deployment = session.deployment();
    let status = |status: &str, note: String| serde_json::json!({ "status": status, "note": note, "chain": session.context() });
    if statement.chain_id != deployment.chain_id()
        || statement.identity_key_registry != lower(deployment.identity_key_registry())
    {
        return Ok(status(
            "not-checked",
            "the request is for another chain or registry than this deployment".into(),
        ));
    }
    let qid = parse_word("qid", &statement.qid)?;
    let unavailable = |e: qlayer_chain::ChainError| serde_json::json!({ "status": "unavailable", "note": e.to_string() });
    let identity = match session.identity(qid) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            return Ok(status(
                "unknown-identity",
                "no such identity in the registry".into(),
            ));
        }
        Err(e) => return Ok(unavailable(e)),
    };
    let mut out = if statement.key_version == identity.key_count + 1 {
        status(
            "pending",
            "the identity's controller can register this key now".into(),
        )
    } else if statement.key_version > identity.key_count + 1 {
        status(
            "not-next",
            format!(
                "the identity has {} key version(s); this request is for version {}",
                identity.key_count, statement.key_version
            ),
        )
    } else {
        match session.key(qid, statement.key_version) {
            Err(e) => return Ok(unavailable(e)),
            Ok(Some(key))
                if key.pub_key_hash.to_string() == statement.pub_key_hash
                    && key.algorithm.map(|a| a.to_string()).as_deref()
                        == Some(statement.algorithm.as_str()) =>
            {
                let mut registered = status(
                    "registered",
                    format!("registered as version {}", statement.key_version),
                );
                registered["keyStatus"] = if key.revoked.is_some() {
                    "revoked".into()
                } else {
                    "active".into()
                };
                registered
            }
            Ok(_) => status(
                "superseded",
                format!(
                    "version {} of the identity is a different key; make a new request",
                    statement.key_version
                ),
            ),
        }
    };
    out["controller"] = lower(identity.controller).into();
    Ok(out)
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let wp = worker_path(cli.worker);
    // `key list` and a plain `key show` read public headers only and must work without
    // the worker, so it is started by the commands that need it.
    let worker = || WorkerClient::spawn(&wp).map_err(|e| e.to_string());
    match cli.cmd {
        Cmd::Doctor => {
            let caps = worker()?.capabilities().map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&caps).unwrap());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Key { cmd } => match cmd {
            KeyCmd::New {
                algorithm,
                label,
                store,
            } => {
                let dir = keystore_dir(store.keystore)?;
                ks::validate_label(&label).map_err(|e| e.to_string())?;
                let source = passphrase_source(store.passphrase_file)?;
                let k = worker()?
                    .keystore_create(algorithm.into(), &dir, &label, source)
                    .map_err(|e| e.to_string())?;
                eprintln!(
                    "key stored. Back up {} and keep the passphrase: without both, the key cannot be recovered.",
                    k.path
                );
                print_json(&serde_json::json!({
                    "keyId": k.key_id,
                    "algorithm": k.algorithm.to_string(),
                    "label": k.label,
                    "createdAt": k.created_at,
                    "publicKeyBytes": k.public_key.0.len(),
                    "file": k.path,
                }));
                Ok(ExitCode::SUCCESS)
            }
            KeyCmd::List { keystore } => {
                let dir = keystore_dir(keystore)?;
                let Scan { keys, unreadable } = scan_keystore(&dir)?;
                print_json(&serde_json::json!({
                    "keystore": dir.display().to_string(),
                    "keys": keys.iter().map(key_json).collect::<Vec<_>>(),
                    "unreadable": unreadable.iter().map(|(p, e)| serde_json::json!({
                        "file": p.display().to_string(), "error": e
                    })).collect::<Vec<_>>(),
                }));
                Ok(ExitCode::SUCCESS)
            }
            KeyCmd::Show { key, unlock, store } => {
                let dir = keystore_dir(store.keystore)?;
                let found = find_key(&dir, &key)?;
                let mut out = key_json(&found);
                out["publicKey"] = b64(&found.info.public_key).into();
                out["kdf"] = serde_json::json!({
                    "name": "argon2id",
                    "memoryKiB": found.info.kdf.memory_kib,
                    "iterations": found.info.kdf.iterations,
                    "parallelism": found.info.kdf.parallelism,
                });
                out["cipher"] = "xchacha20-poly1305".into();
                if unlock {
                    let source = passphrase_source(store.passphrase_file)?;
                    let k = worker()?
                        .keystore_open(&found.path, source)
                        .map_err(|e| e.to_string())?;
                    if k.key_id != found.info.key_id || k.public_key.0 != found.info.public_key {
                        return Err("worker opened a different key than the one listed".into());
                    }
                    out["unlocked"] = true.into();
                } else {
                    out["unlocked"] = false.into();
                    out["note"] = "header read without the passphrase; --unlock authenticates it and checks the private key".into();
                }
                print_json(&out);
                Ok(ExitCode::SUCCESS)
            }
            KeyCmd::Request {
                key,
                qid,
                out,
                store,
                chain,
            } => {
                let qid = parse_word("--qid", &qid)?;
                let dir = keystore_dir(store.keystore)?;
                let found = find_key(&dir, &key)?;
                // The chain is read before the passphrase is asked for.
                let session = open_chain(&chain)?;
                let deployment = session.deployment().clone();
                let identity = session
                    .identity(qid)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        format!(
                            "identity {qid} does not exist on chain {}; create it first",
                            deployment.chain_id()
                        )
                    })?;
                if let Some(active) = identity.active_version {
                    let record = session
                        .key(qid, active)
                        .map_err(|e| e.to_string())?
                        .ok_or("the registry has no record of the identity's active key")?;
                    if record.pub_key_hash.to_string() == found.info.key_id {
                        return Err(format!(
                            "this key is already the identity's active key (version {active})"
                        ));
                    }
                }
                let statement = KeyStatement {
                    chain_id: deployment.chain_id(),
                    identity_key_registry: lower(deployment.identity_key_registry()),
                    qid: qid.to_string(),
                    key_version: identity.key_count + 1,
                    pub_key_hash: found.info.key_id.clone(),
                    algorithm: found.info.algorithm.to_string(),
                    issued_at: now_rfc3339(),
                };
                statement
                    .validate()
                    .map_err(|e| format!("internal: produced invalid statement: {e}"))?;
                let input = statement.signing_input().map_err(|e| e.to_string())?;

                let source = passphrase_source(store.passphrase_file)?;
                let mut w = worker()?;
                let k = w
                    .keystore_open(&found.path, source)
                    .map_err(|e| e.to_string())?;
                if k.key_id != found.info.key_id || key_id(&k.public_key.0) != k.key_id {
                    return Err("worker opened a different key than the one requested".into());
                }
                let signature = w.sign(k.key, &input).map_err(|e| e.to_string())?;
                w.destroy_key(k.key).map_err(|e| e.to_string())?;
                // The request is written only if the worker accepts the signature itself.
                match w.verify(k.algorithm, &k.public_key.0, &input, &signature) {
                    Ok(VerificationOutcome::Valid) => {}
                    Ok(_) => return Err("the possession signature did not verify".into()),
                    Err(e) => {
                        return Err(format!("could not verify the possession signature: {e}"));
                    }
                }
                let request = KeyRequest {
                    qlayer_key_request: KEY_REQUEST_VERSION,
                    statement,
                    public_key: b64(&k.public_key.0),
                    signature: b64(&signature),
                };
                request
                    .validate()
                    .map_err(|e| format!("internal: produced invalid request: {e}"))?;
                std::fs::write(
                    &out,
                    request.to_canonical_json().map_err(|e| e.to_string())? + "\n",
                )
                .map_err(|e| format!("{}: {e}", out.display()))?;
                eprintln!(
                    "request written to {}. Nothing was sent to the chain: the identity's controller {} registers the key from the Identity page with their wallet.",
                    out.display(),
                    lower(identity.controller)
                );
                print_json(&serde_json::json!({
                    "file": out.display().to_string(),
                    "qid": request.statement.qid,
                    "keyVersion": request.statement.key_version,
                    "pubKeyHash": request.statement.pub_key_hash,
                    "algorithm": request.statement.algorithm,
                    "algorithmHash": algorithm_hash(k.algorithm).to_string(),
                    "controller": lower(identity.controller),
                    "possession": "pass",
                    "chain": session.context(),
                }));
                Ok(ExitCode::SUCCESS)
            }
            KeyCmd::Check {
                request,
                on_chain,
                chain,
            } => {
                if !on_chain {
                    no_chain_options(&chain, "--chain")?;
                }
                let bytes = read_small(&request)?;
                let mut w = worker()?;
                let report = check_key_request(&bytes, &mut WorkerVerifier(&mut w));
                let mut ok = report.well_formed == Check::Pass
                    && report.public_key_match == Check::Pass
                    && report.possession == Check::Pass;
                let mut out = serde_json::to_value(&report).expect("serializes");
                if on_chain {
                    let registration = match &report.statement {
                        None => serde_json::json!({
                            "status": "not-checked",
                            "note": "the request is not well formed",
                        }),
                        Some(statement) => registration_status(statement, &chain)?,
                    };
                    ok &= matches!(
                        registration["status"].as_str(),
                        Some("pending" | "registered")
                    );
                    out["registration"] = registration;
                }
                print_json(&out);
                Ok(if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
        },
        Cmd::Sign {
            payload,
            out,
            algorithm,
            key,
            qid,
            store,
            action,
            media_type,
            chain_id,
            chain,
        } => {
            let bytes = read_payload(&payload)?;
            let stored_key = match &key {
                Some(reference) => Some(find_key(&keystore_dir(store.keystore)?, reference)?),
                None => None,
            };
            // Signing as an identity: the registry must name this key as the identity's
            // active key. Checked before the passphrase is asked for.
            let bound = match (&qid, &stored_key) {
                (Some(qid), Some(found)) => {
                    let word = parse_word("--qid", qid)?;
                    let session = open_chain(&chain)?;
                    let identity = session
                        .identity(word)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            format!(
                                "identity {word} does not exist on chain {}",
                                session.deployment().chain_id()
                            )
                        })?;
                    let Some(key_version) = identity.active_version else {
                        return Err(
                            "the identity has no active key; register this key first (qlayer key request)"
                                .into(),
                        );
                    };
                    let record = session
                        .key(word, key_version)
                        .map_err(|e| e.to_string())?
                        .ok_or("the registry has no record of the identity's active key")?;
                    if record.pub_key_hash.to_string() != found.info.key_id
                        || record.algorithm != Some(found.info.algorithm)
                    {
                        return Err(format!(
                            "key {} is not the active key of this identity (active: version {key_version}, key {}); register it first (qlayer key request)",
                            found.info.key_id, record.pub_key_hash
                        ));
                    }
                    Some(Bound {
                        qid: word.to_string(),
                        key_version,
                        session,
                    })
                }
                _ => {
                    no_chain_options(&chain, "--qid")?;
                    None
                }
            };
            let mut w = worker()?;
            let (key, pk, alg, stored) = match stored_key {
                Some(found) => {
                    let source = passphrase_source(store.passphrase_file)?;
                    let k = w
                        .keystore_open(&found.path, source)
                        .map_err(|e| e.to_string())?;
                    if k.key_id != found.info.key_id || key_id(&k.public_key.0) != k.key_id {
                        return Err("worker opened a different key than the one requested".into());
                    }
                    (k.key, k.public_key.0, k.algorithm, true)
                }
                None => {
                    let alg: AlgorithmId = algorithm.unwrap_or(Alg::Dilithium).into();
                    let key = w.generate_key_pair(alg).map_err(|e| e.to_string())?;
                    let pk = w.public_key(key).map_err(|e| e.to_string())?;
                    (key, pk, alg, false)
                }
            };
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).map_err(|e| format!("OS entropy unavailable: {e}"))?;
            let kid = key_id(&pk);
            let mut env = Envelope {
                protocol: PROTOCOL.into(),
                version: VERSION,
                domain: Domain {
                    chain_id: match &bound {
                        Some(b) => b.session.deployment().chain_id(),
                        None => chain_id.unwrap_or(ROBINHOOD_TESTNET_CHAIN_ID),
                    },
                    proof_registry: bound
                        .as_ref()
                        .map(|b| lower(b.session.deployment().proof_registry())),
                    audience: AUDIENCE.into(),
                },
                subject: match &bound {
                    Some(b) => Subject {
                        kind: "qid".into(),
                        id: b.qid.clone(),
                    },
                    None => Subject {
                        kind: "key".into(),
                        id: kid.clone(),
                    },
                },
                action,
                payload: Payload {
                    hash_algorithm: "sha-256".into(),
                    hash: sha256_hex(&bytes),
                    media_type,
                    byte_length: bytes.len() as u64,
                },
                key: KeyRef {
                    id: kid,
                    version: bound.as_ref().map_or(1, |b| b.key_version),
                    provider: alg.provider().as_str().into(),
                    algorithm: alg.to_string(),
                },
                nonce: b64(&nonce),
                issued_at: now_rfc3339(),
                expires_at: None,
                signature: "AA".into(), // placeholder, excluded from signing input
            };
            let input = env.signing_input().map_err(|e| e.to_string())?;
            let sig = w.sign(key, &input).map_err(|e| e.to_string())?;
            w.destroy_key(key).map_err(|e| e.to_string())?;
            env.signature = b64(&sig);
            env.validate()
                .map_err(|e| format!("internal: produced invalid envelope: {e}"))?;
            let bundle = Bundle {
                qlp_bundle: 1,
                envelope: env,
                public_key: b64(&pk),
            };
            std::fs::write(
                &out,
                bundle.to_canonical_json().map_err(|e| e.to_string())? + "\n",
            )
            .map_err(|e| format!("{}: {e}", out.display()))?;
            eprintln!(
                "{}; bundle written to {}",
                if stored {
                    "signed with the stored key (unloaded from the worker)"
                } else {
                    "one-time key destroyed"
                },
                out.display()
            );
            let mut summary = serde_json::json!({
                "commitment": bundle.envelope.commitment().map_err(|e| e.to_string())?,
                "algorithm": alg.to_string(),
                "keyId": bundle.envelope.key.id,
                "keySource": if stored { "keystore" } else { "one-time" },
                "publicKeyBytes": pk.len(),
                "signatureBytes": sig.len(),
                "anchored": false
            });
            if let Some(b) = &bound {
                eprintln!(
                    "not anchored yet: the identity's controller anchors this bundle from the Anchor page with their wallet."
                );
                summary["qid"] = b.qid.clone().into();
                summary["keyVersion"] = b.key_version.into();
                summary["chain"] = b.session.context();
            }
            println!("{summary}");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            bundle,
            payload,
            on_chain,
            chain,
        } => {
            if !on_chain {
                no_chain_options(&chain, "--chain")?;
            }
            let bytes = std::fs::read(&bundle).map_err(|e| format!("{}: {e}", bundle.display()))?;
            let p = payload.as_deref().map(read_payload).transpose()?;
            let mut w = worker()?;
            let mut report = verify_bundle(&bytes, p.as_deref(), &mut WorkerVerifier(&mut w));
            let mut on_chain_details = None;
            if on_chain {
                report.notes.retain(|n| n != OFFLINE_NOTE);
                on_chain_details = chain_checks(&bytes, &mut report, &chain)?;
            }
            let mut out = serde_json::to_value(&report).expect("serializes");
            if let Some(details) = on_chain_details {
                out["chain"] = details;
            }
            print_json(&out);
            let ok = report.evidence.signature == Check::Pass
                && report.evidence.payload_match != Check::Fail
                && report.evidence.envelope_well_formed == Check::Pass
                && (!on_chain
                    || (report.evidence.key_binding == Check::Pass
                        && report.evidence.anchored == Check::Pass));
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Cmd::Bench { iterations } => {
            let mut w = worker()?;
            let n = iterations.clamp(5, 10_000);
            let msg = vec![0x5au8; 512];
            let mut rows = vec![];
            for alg in AlgorithmId::ALL {
                let (mut kg, mut sg, mut vf) = (vec![], vec![], vec![]);
                let (mut pk_len, mut sig_len) = (0, 0);
                for i in 0..n + 3 {
                    let t = Instant::now();
                    let k = w.generate_key_pair(alg).map_err(|e| e.to_string())?;
                    let dk = t.elapsed();
                    let pk = w.public_key(k).map_err(|e| e.to_string())?;
                    let t = Instant::now();
                    let s = w.sign(k, &msg).map_err(|e| e.to_string())?;
                    let ds = t.elapsed();
                    let t = Instant::now();
                    let v = w.verify(alg, &pk, &msg, &s).map_err(|e| e.to_string())?;
                    let dv = t.elapsed();
                    if v != VerificationOutcome::Valid {
                        return Err("benchmark signature failed to verify".into());
                    }
                    w.destroy_key(k).map_err(|e| e.to_string())?;
                    if i >= 3 {
                        kg.push(dk.as_secs_f64() * 1e3);
                        sg.push(ds.as_secs_f64() * 1e3);
                        vf.push(dv.as_secs_f64() * 1e3);
                        pk_len = pk.len();
                        sig_len = s.len();
                    }
                }
                let stat = |v: &mut Vec<f64>| {
                    v.sort_by(|a, b| a.total_cmp(b));
                    let p95 = v[((v.len() as f64 * 0.95).ceil() as usize).saturating_sub(1)];
                    serde_json::json!({"medianMs": (v[v.len() / 2] * 1000.0).round() / 1000.0, "p95Ms": (p95 * 1000.0).round() / 1000.0})
                };
                rows.push(serde_json::json!({
                    "algorithm": alg.to_string(),
                    "keygen": stat(&mut kg), "sign": stat(&mut sg), "verify": stat(&mut vf),
                    "publicKeyBytes": pk_len, "signatureContainerBytes": sig_len
                }));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "measuredAt": now_rfc3339(),
                    "iterations": n, "warmup": 3, "messageBytes": msg.len(),
                    "includes": "IPC round trip to qlayer-crypto-worker (timings are end-to-end per call)",
                    "environment": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH,
                        "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
                        "profile": if cfg!(debug_assertions) {"debug"} else {"release"}},
                    "results": rows
                }))
                .unwrap()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("qlayer: {e}");
            ExitCode::from(2)
        }
    }
}
