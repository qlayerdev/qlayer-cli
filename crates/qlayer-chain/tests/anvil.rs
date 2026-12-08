//! The reader against the real compiled registries on a local anvil chain.
//!
//! Needs Foundry's `anvil` to run a chain; the registries come from `registries/`, the artifacts
//! of the deployed version. Without anvil the tests print a SKIPPED line and return; nothing
//! stands in for the chain.
//!
//! Fork lane: with `QLAYER_FORK_RPC_URL` set, anvil forks that endpoint (Robinhood Chain
//! testnet, chain 46630) and the same tests run on top of real chain state. A fork executes
//! locally; nothing is sent to the forked network.
//!
//! All transactions here are test fixtures: they are signed by anvil's own unlocked dev
//! accounts through `eth_sendTransaction`. No key exists in this repository or this test.
use alloy::network::TransactionBuilder;
use alloy::primitives::{Bytes, keccak256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::sol;
use alloy::sol_types::SolValue;
use qlayer_chain::{
    Address, AnchorRecord, B256, ChainError, ChainReader, Deployment, Finality, Identity,
    LOCAL_CHAIN_ID, algorithm_hash, qid,
};
use qlayer_types::{AlgorithmId, ROBINHOOD_TESTNET_CHAIN_ID};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

sol! {
    /// The state-changing half of the registries. Test fixture only: the library has no
    /// binding that can change state.
    #[sol(rpc)]
    interface IWrites {
        function createIdentity(bytes32 salt) external returns (bytes32 qid);
        function registerKey(bytes32 qid, bytes32 pubKeyHash, bytes32 algorithm) external returns (uint64 version);
        function revokeKey(bytes32 qid, uint64 version) external;
        function anchorProof(bytes32 commitment, bytes32 qid, uint64 keyVersion) external;
    }
}

const DILITHIUM: AlgorithmId = AlgorithmId::CellframeDilithiumMode1;
const FALCON: AlgorithmId = AlgorithmId::CellframeFalcon;

/// ABI and bytecode of the registries as deployed (scripts/sync-registries.mjs).
fn registries_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../registries")
}

/// `name` from PATH, or from Foundry's default install directory.
fn foundry(name: &str) -> Option<PathBuf> {
    let installed =
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".foundry/bin").join(name));
    let candidates = [Some(PathBuf::from(name)), installed];
    candidates.into_iter().flatten().find(|c| {
        Command::new(c)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Creation bytecode of both registries, from the artifacts of the deployed version.
fn bytecode() -> Option<&'static (Bytes, Bytes)> {
    static BUILT: OnceLock<Option<(Bytes, Bytes)>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let read = |name: &str| -> Bytes {
                let path = registries_dir().join(format!("{name}.json"));
                let artifact: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).expect("artifact exists"))
                        .expect("artifact is JSON");
                artifact["bytecode"]["object"]
                    .as_str()
                    .expect("bytecode.object")
                    .parse()
                    .expect("hex bytecode")
            };
            Some((read("QIdentityKeyRegistry"), read("QProofRegistry")))
        })
        .as_ref()
}

struct Chain {
    anvil: Child,
    url: String,
    chain_id: u64,
    /// Sends `eth_sendTransaction` from anvil's unlocked accounts.
    dev: DynProvider,
    accounts: Vec<Address>,
}

impl Drop for Chain {
    fn drop(&mut self) {
        let _ = self.anvil.kill();
        let _ = self.anvil.wait();
    }
}

impl Chain {
    /// Starts anvil on a free port, or returns `None` (after a SKIPPED line) without Foundry.
    async fn start() -> Option<Self> {
        let (Some(anvil), Some(_)) = (foundry("anvil"), bytecode()) else {
            eprintln!("SKIPPED: Foundry (anvil, forge) is not installed");
            return None;
        };
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut command = Command::new(anvil);
        command.args(["--port", &port.to_string(), "--silent"]);
        let chain_id = match std::env::var("QLAYER_FORK_RPC_URL") {
            Ok(fork) => {
                command.args(["--fork-url", &fork]);
                ROBINHOOD_TESTNET_CHAIN_ID
            }
            Err(_) => {
                command.args(["--chain-id", &LOCAL_CHAIN_ID.to_string()]);
                LOCAL_CHAIN_ID
            }
        };
        let anvil = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let url = format!("http://127.0.0.1:{port}");
        let dev = ProviderBuilder::new()
            .connect_http(url.parse().unwrap())
            .erased();
        let mut chain = Self {
            anvil,
            url,
            chain_id,
            dev,
            accounts: vec![],
        };
        for _ in 0..300 {
            if let Ok(id) = chain.dev.get_chain_id().await {
                assert_eq!(id, chain_id, "anvil serves the expected chain");
                chain.accounts = chain.dev.get_accounts().await.unwrap();
                return Some(chain);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("anvil did not answer on {}", chain.url);
    }

    async fn deploy(&self, code: &Bytes, constructor_args: Vec<u8>) -> Address {
        let mut input = code.to_vec();
        input.extend(constructor_args);
        let tx = TransactionRequest::default()
            .with_from(self.accounts[0])
            .with_deploy_code(input);
        let receipt = self
            .dev
            .send_transaction(tx)
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        assert!(receipt.status(), "deployment succeeded");
        receipt.contract_address.expect("a contract was created")
    }

    async fn deploy_registry(&self, allowed: &[AlgorithmId]) -> Address {
        let hashes: Vec<B256> = allowed.iter().map(|a| algorithm_hash(*a)).collect();
        self.deploy(&bytecode().unwrap().0, hashes.abi_encode())
            .await
    }

    async fn deploy_proofs(&self, registry: Address) -> Address {
        self.deploy(&bytecode().unwrap().1, registry.abi_encode())
            .await
    }

    /// Both registries as the deployment script creates them.
    async fn genesis(&self) -> Deployment {
        let registry = self.deploy_registry(&AlgorithmId::ALL).await;
        let proofs = self.deploy_proofs(registry).await;
        Deployment::new(self.chain_id, registry, proofs).unwrap()
    }

    async fn reader(&self, deployment: &Deployment) -> ChainReader {
        ChainReader::connect(&self.url, deployment.clone())
            .await
            .unwrap()
    }
}

/// Sends one state-changing call from an unlocked anvil account and requires it to succeed.
macro_rules! send {
    ($chain:expr, $to:expr, $from:expr, $method:ident($($arg:expr),*)) => {{
        let receipt = IWrites::new($to, &$chain.dev)
            .$method($($arg),*)
            .from($from)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        assert!(receipt.status(), concat!(stringify!($method), " succeeded"));
        receipt
    }};
}

fn word(label: &str) -> B256 {
    keccak256(label.as_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_identities_keys_and_anchors() {
    let Some(chain) = Chain::start().await else {
        return;
    };
    let deployment = chain.genesis().await;
    let (registry, proofs) = (
        deployment.identity_key_registry(),
        deployment.proof_registry(),
    );
    let reader = chain.reader(&deployment).await;
    assert_eq!(reader.deployment(), &deployment);

    let alice = chain.accounts[1];
    let salt = word("salt");
    // The offline derivation is the one the contract uses, chain id included.
    let id = qid(chain.chain_id, alice, salt);
    assert_ne!(id, qid(chain.chain_id + 1, alice, salt));

    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    assert_eq!(view.identity(id).await.unwrap(), None);
    assert_eq!(view.key(id, 1).await.unwrap(), None);
    assert_eq!(view.anchor(word("commitment")).await.unwrap(), None);

    send!(chain, registry, alice, createIdentity(salt));
    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    assert_eq!(
        view.identity(id).await.unwrap(),
        Some(Identity {
            controller: alice,
            key_count: 0,
            active_version: None
        }),
        "the contract derived the same QID"
    );
    assert_eq!(view.key(id, 1).await.unwrap(), None);

    // First key.
    send!(
        chain,
        registry,
        alice,
        registerKey(id, word("public key 1"), algorithm_hash(DILITHIUM))
    );
    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    let key1 = view.key(id, 1).await.unwrap().unwrap();
    assert_eq!(key1.version, 1);
    assert_eq!(key1.pub_key_hash, word("public key 1"));
    assert_eq!(key1.algorithm, Some(DILITHIUM));
    assert_eq!(key1.algorithm_hash, algorithm_hash(DILITHIUM));
    assert_eq!(key1.revoked, None);
    assert_eq!(view.key(id, 0).await.unwrap(), None);
    assert_eq!(view.key(id, 2).await.unwrap(), None);
    assert_eq!(view.key(word("another identity"), 1).await.unwrap(), None);
    assert_eq!(
        view.identity(id).await.unwrap().unwrap().active_version,
        Some(1)
    );

    // Rotation revokes the previous key.
    send!(
        chain,
        registry,
        alice,
        registerKey(id, word("public key 2"), algorithm_hash(FALCON))
    );
    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    let identity = view.identity(id).await.unwrap().unwrap();
    assert_eq!((identity.key_count, identity.active_version), (2, Some(2)));
    let rotated = view.key(id, 1).await.unwrap().unwrap();
    let key2 = view.key(id, 2).await.unwrap().unwrap();
    assert_eq!(rotated.registered, key1.registered);
    assert!(rotated.revoked.is_some_and(|at| at >= rotated.registered));
    assert_eq!(key2.algorithm, Some(FALCON));
    assert_eq!(key2.pub_key_hash, word("public key 2"));
    assert_eq!(key2.revoked, None);
    assert!(key2.registered >= key1.registered);

    // Anchor with the active key.
    let commitment = word("commitment");
    send!(chain, proofs, alice, anchorProof(commitment, id, 2));
    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    let anchor = view.anchor(commitment).await.unwrap().unwrap();
    assert_eq!(
        anchor,
        AnchorRecord {
            qid: id,
            key_version: 2,
            recorded: anchor.recorded,
            submitter: alice
        }
    );
    assert!(anchor.recorded >= key2.registered);
    assert_eq!(view.anchor(word("never anchored")).await.unwrap(), None);
    assert_eq!(view.anchor(B256::ZERO).await.unwrap(), None);

    // Revoking the key later does not touch the anchor.
    send!(chain, registry, alice, revokeKey(id, 2));
    let head = reader.head(Finality::Latest).await.unwrap();
    let view = reader.at(&head);
    assert_eq!(
        view.identity(id).await.unwrap().unwrap().active_version,
        None
    );
    let revoked = view.key(id, 2).await.unwrap().unwrap();
    assert!(revoked.revoked.is_some_and(|at| at >= anchor.recorded));
    assert_eq!(view.anchor(commitment).await.unwrap(), Some(anchor));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_view_is_pinned_to_its_block() {
    let Some(chain) = Chain::start().await else {
        return;
    };
    let deployment = chain.genesis().await;
    let (registry, proofs) = (
        deployment.identity_key_registry(),
        deployment.proof_registry(),
    );
    let reader = chain.reader(&deployment).await;
    let alice = chain.accounts[1];
    let id = qid(chain.chain_id, alice, word("salt"));
    send!(chain, registry, alice, createIdentity(word("salt")));
    send!(
        chain,
        registry,
        alice,
        registerKey(id, word("pk"), algorithm_hash(DILITHIUM))
    );

    let before = reader.head(Finality::Latest).await.unwrap();
    send!(chain, proofs, alice, anchorProof(word("c"), id, 1));
    send!(chain, registry, alice, revokeKey(id, 1));
    let after = reader.head(Finality::Latest).await.unwrap();
    assert!(after.number > before.number);
    assert_ne!(after.hash, before.hash);
    assert!(after.timestamp >= before.timestamp);

    // The old view still answers as of its block; the new one sees both changes.
    let old = reader.at(&before);
    assert_eq!(old.anchor(word("c")).await.unwrap(), None);
    assert_eq!(old.key(id, 1).await.unwrap().unwrap().revoked, None);
    assert_eq!(
        old.identity(id).await.unwrap().unwrap().active_version,
        Some(1)
    );
    let new = reader.at(&after);
    assert!(new.anchor(word("c")).await.unwrap().is_some());
    assert!(new.key(id, 1).await.unwrap().unwrap().revoked.is_some());
    assert_eq!(
        new.identity(id).await.unwrap().unwrap().active_version,
        None
    );

    // A block hash the chain does not have is an error, not an empty answer.
    let mut unknown = after;
    unknown.hash = word("no such block");
    assert!(matches!(
        reader.at(&unknown).anchor(word("c")).await,
        Err(ChainError::Rpc(_))
    ));
    assert!(matches!(
        reader.at(&unknown).identity(id).await,
        Err(ChainError::Rpc(_))
    ));
    assert!(matches!(
        reader.at(&unknown).key(id, 1).await,
        Err(ChainError::Rpc(_))
    ));

    // The settled tags name real blocks at or before the newest one.
    for finality in [Finality::Safe, Finality::Finalized] {
        let head = reader.head(finality).await.unwrap();
        assert!(head.number <= after.number, "{finality:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_refuses_what_is_not_the_genesis_deployment() {
    let Some(chain) = Chain::start().await else {
        return;
    };
    let good = chain.genesis().await;
    let (registry, proofs) = (good.identity_key_registry(), good.proof_registry());
    chain.reader(&good).await;

    let connect = async |deployment: Deployment| {
        ChainReader::connect(&chain.url, deployment)
            .await
            .unwrap_err()
    };

    // The record names another chain than the endpoint serves.
    let other_chain = if chain.chain_id == LOCAL_CHAIN_ID {
        ROBINHOOD_TESTNET_CHAIN_ID
    } else {
        LOCAL_CHAIN_ID
    };
    let err = connect(Deployment::new(other_chain, registry, proofs).unwrap()).await;
    assert!(
        matches!(err, ChainError::WrongChain { expected, actual }
            if expected == other_chain && actual == chain.chain_id),
        "{err}"
    );

    // Addresses without code.
    let nowhere = Address::repeat_byte(0xee);
    let err = connect(Deployment::new(chain.chain_id, nowhere, proofs).unwrap()).await;
    assert!(
        matches!(&err, ChainError::Contract(why) if why.contains("no contract code at identityKeyRegistry")),
        "{err}"
    );
    let err = connect(Deployment::new(chain.chain_id, registry, nowhere).unwrap()).await;
    assert!(
        matches!(&err, ChainError::Contract(why) if why.contains("no contract code at proofRegistry")),
        "{err}"
    );

    // Contracts, but not these: the two addresses swapped.
    let err = connect(Deployment::new(chain.chain_id, proofs, registry).unwrap()).await;
    assert!(matches!(err, ChainError::Contract(_)), "{err}");

    // A proof registry wired to a different identity registry.
    let second_registry = chain.deploy_registry(&AlgorithmId::ALL).await;
    let err = connect(Deployment::new(chain.chain_id, second_registry, proofs).unwrap()).await;
    assert!(
        matches!(&err, ChainError::Contract(why) if why.contains("wired to")),
        "{err}"
    );

    // A registry with a different allowlist.
    let narrow = chain.deploy_registry(&[DILITHIUM]).await;
    let narrow_proofs = chain.deploy_proofs(narrow).await;
    let err = connect(Deployment::new(chain.chain_id, narrow, narrow_proofs).unwrap()).await;
    assert!(
        matches!(&err, ChainError::Contract(why) if why.contains(FALCON.as_str())),
        "{err}"
    );

    // Nothing listening.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let err = ChainReader::connect(&format!("http://127.0.0.1:{closed}"), good.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, ChainError::Rpc(_)), "{err}");
    // A plain-http endpoint that is not this machine is refused before any request.
    let err = ChainReader::connect("http://rpc.testnet.chain.robinhood.com", good)
        .await
        .unwrap_err();
    assert!(matches!(err, ChainError::Url(_)), "{err}");
}
