//! Read-only access to the two QLAYER registries (`QIdentityKeyRegistry`, `QProofRegistry`).
//!
//! What this crate guarantees:
//!
//! * It holds no keys and sends no transactions. No Alloy `signer` feature is enabled, the
//!   contract interfaces below declare view functions only, and the provider is never handed
//!   out.
//! * [`ChainReader::connect`] refuses an endpoint whose `eth_chainId` differs from the
//!   deployment record, and addresses that do not hold the two registries wired together
//!   with exactly the Genesis algorithm allowlist.
//! * Every read goes through a [`View`] pinned to one block hash, so the values of one
//!   verification are mutually consistent.
//! * "Not found" is only reported when the contract said so. A failed request, a revert
//!   that cannot be decoded or a malformed answer is an error, never "not anchored".
//!
//! Block numbers (finding C-F2, decision D-13). The registries store Solidity
//! `block.number`. Robinhood Chain is an Arbitrum Nitro chain, where that value is the
//! *parent* chain's block number, not the chain's own. Stored values are therefore typed
//! [`RecordedBlock`] and must never be compared with [`Head::number`], receipts, logs or an
//! explorer. Two records with the same `RecordedBlock` happened within the same parent
//! block (about 12 s) in an order this crate cannot tell.

use alloy::eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy::primitives::{U256, keccak256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::sol;
use alloy::sol_types::SolValue;
use alloy::transports::http::reqwest;
use qlayer_types::{AlgorithmId, ROBINHOOD_TESTNET_CHAIN_ID};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub use alloy::primitives::{Address, B256};

mod assess;
mod events;
pub use assess::{
    Assessment, ChainFacts, ClaimSubject, KeyStatus, ProofClaim, assess, claim_matches_deployment,
};
pub use events::{BlockHeader, RegistryEvent, RegistryLog};

/// The public JSON-RPC endpoint of Robinhood Chain testnet, as published at
/// docs.robinhood.com/chain/connecting (read 2026-12-05). The chain id it reports is still
/// checked on every connection.
pub const TESTNET_PUBLIC_RPC_URL: &str = "https://rpc.testnet.chain.robinhood.com";

/// The endpoint used for a chain when none is configured: the public one for testnet, a
/// local node for a dev chain.
pub fn default_rpc_url(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        ROBINHOOD_TESTNET_CHAIN_ID => Some(TESTNET_PUBLIC_RPC_URL),
        LOCAL_CHAIN_ID => Some("http://127.0.0.1:8545"),
        _ => None,
    }
}

/// Chain id of a local development chain (anvil).
pub const LOCAL_CHAIN_ID: u64 = 31337;
/// Version of the deployment record written by `script/Deploy.s.sol` of qlayer-contracts.
pub const DEPLOYMENT_SCHEMA_VERSION: u64 = 1;
/// A deployment record is a few hundred bytes; anything larger is not one.
pub const MAX_DEPLOYMENT_BYTES: u64 = 64 * 1024;
/// Upper bound for one JSON-RPC request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

sol! {
    #[sol(rpc)]
    interface IQIdentityKeyRegistry {
        struct Key {
            bytes32 pubKeyHash;
            bytes32 algorithm;
            uint64 registeredBlock;
            uint64 revokedBlock;
        }

        error UnknownKeyVersion();

        function algorithmAllowed(bytes32 algorithm) external view returns (bool);
        function qidFor(address controller, bytes32 salt) external view returns (bytes32);
        function identity(bytes32 qid) external view returns (address controller, uint64 keyCount, uint64 activeVersion);
        function keyAt(bytes32 qid, uint64 version) external view returns (Key memory);
    }

    #[sol(rpc)]
    interface IQProofRegistry {
        struct Anchor {
            bytes32 qid;
            uint64 keyVersion;
            uint64 blockNumber;
            address submitter;
        }

        error NotAnchored();

        function identities() external view returns (address);
        function getAnchor(bytes32 commitment) external view returns (Anchor memory a);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The deployment record is missing, malformed or not a Genesis deployment.
    #[error("deployment record: {0}")]
    Deployment(String),
    /// The RPC URL is not acceptable.
    #[error("RPC URL: {0}")]
    Url(String),
    /// The endpoint serves another chain than the deployment record names.
    #[error("the RPC endpoint is on chain {actual}, the deployment record is for chain {expected}")]
    WrongChain { expected: u64, actual: u64 },
    /// The addresses in the record do not hold the Genesis registries.
    #[error("contract check failed: {0}")]
    Contract(String),
    /// The request failed or the answer could not be used. Says nothing about chain state.
    #[error("RPC request failed: {0}")]
    Rpc(String),
}

fn rpc<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> ChainError + '_ {
    move |e| ChainError::Rpc(format!("{what}: {e}"))
}

/// keccak256 of the exact AlgorithmId string: the value the registry stores and allowlists.
pub fn algorithm_hash(algorithm: AlgorithmId) -> B256 {
    keccak256(algorithm.as_str().as_bytes())
}

/// The algorithm a registry hash stands for, if it is one this build knows.
pub fn algorithm_from_hash(hash: B256) -> Option<AlgorithmId> {
    AlgorithmId::ALL
        .into_iter()
        .find(|a| algorithm_hash(*a) == hash)
}

/// The QID the registry on `chain_id` derives for `controller` and `salt`:
/// `keccak256(abi.encode(keccak256("QLAYER:QID:v1"), chainid, controller, salt))`.
pub fn qid(chain_id: u64, controller: Address, salt: B256) -> B256 {
    let domain = keccak256(b"QLAYER:QID:v1");
    keccak256((domain, U256::from(chain_id), controller, salt).abi_encode())
}

fn network_name(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        ROBINHOOD_TESTNET_CHAIN_ID => Some("testnet"),
        LOCAL_CHAIN_ID => Some("local"),
        // Mainnet 4663 has no Genesis deployment and needs an explicit owner decision.
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DeploymentFile {
    schema_version: u64,
    chain_id: u64,
    network: String,
    identity_key_registry: Address,
    proof_registry: Address,
    #[allow(dead_code)]
    compiler: String,
    algorithm_hashes: BTreeMap<String, B256>,
}

/// Where the registries live: a validated `deployments/<network>.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployment {
    chain_id: u64,
    identity_key_registry: Address,
    proof_registry: Address,
}

impl Deployment {
    /// A deployment on a supported chain (testnet 46630 or a local dev chain).
    pub fn new(
        chain_id: u64,
        identity_key_registry: Address,
        proof_registry: Address,
    ) -> Result<Self, ChainError> {
        if network_name(chain_id).is_none() {
            return Err(ChainError::Deployment(format!(
                "chain {chain_id} is not supported (testnet {ROBINHOOD_TESTNET_CHAIN_ID} or local {LOCAL_CHAIN_ID})"
            )));
        }
        if identity_key_registry.is_zero() || proof_registry.is_zero() {
            return Err(ChainError::Deployment("a registry address is zero".into()));
        }
        if identity_key_registry == proof_registry {
            return Err(ChainError::Deployment(
                "both registries have the same address".into(),
            ));
        }
        Ok(Self {
            chain_id,
            identity_key_registry,
            proof_registry,
        })
    }

    /// Parses a deployment record. Unknown fields, another schema version, a network name
    /// that does not belong to the chain id, or an algorithm list other than exactly the
    /// Genesis allowlist are rejected.
    pub fn parse(json: &[u8]) -> Result<Self, ChainError> {
        let file: DeploymentFile =
            serde_json::from_slice(json).map_err(|e| ChainError::Deployment(e.to_string()))?;
        if file.schema_version != DEPLOYMENT_SCHEMA_VERSION {
            return Err(ChainError::Deployment(format!(
                "schemaVersion {} is not supported",
                file.schema_version
            )));
        }
        let deployment = Self::new(
            file.chain_id,
            file.identity_key_registry,
            file.proof_registry,
        )?;
        if network_name(file.chain_id) != Some(file.network.as_str()) {
            return Err(ChainError::Deployment(format!(
                "network {:?} does not belong to chain {}",
                file.network, file.chain_id
            )));
        }
        let expected: BTreeMap<String, B256> = AlgorithmId::ALL
            .into_iter()
            .map(|a| (a.as_str().to_owned(), algorithm_hash(a)))
            .collect();
        if file.algorithm_hashes != expected {
            return Err(ChainError::Deployment(
                "algorithmHashes is not the Genesis allowlist".into(),
            ));
        }
        Ok(deployment)
    }

    /// Reads and parses a deployment record from a file.
    pub fn load(path: &Path) -> Result<Self, ChainError> {
        let file = std::fs::File::open(path)
            .map_err(|e| ChainError::Deployment(format!("{}: {e}", path.display())))?;
        let mut json = Vec::new();
        file.take(MAX_DEPLOYMENT_BYTES + 1)
            .read_to_end(&mut json)
            .map_err(|e| ChainError::Deployment(format!("{}: {e}", path.display())))?;
        if json.len() as u64 > MAX_DEPLOYMENT_BYTES {
            return Err(ChainError::Deployment(format!(
                "{}: larger than {MAX_DEPLOYMENT_BYTES} bytes",
                path.display()
            )));
        }
        Self::parse(&json)
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }
    /// "testnet" or "local".
    pub fn network(&self) -> &'static str {
        network_name(self.chain_id).expect("checked at construction")
    }
    pub fn identity_key_registry(&self) -> Address {
        self.identity_key_registry
    }
    pub fn proof_registry(&self) -> Address {
        self.proof_registry
    }
}

/// The value of Solidity `block.number` when a record was written. On Robinhood Chain this
/// is the parent chain's block number (see the crate documentation); it is deliberately
/// not a plain integer so it cannot be mixed up with [`Head::number`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RecordedBlock(pub u64);

/// How settled the block to read from must be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Finality {
    /// The newest block the endpoint knows. On Robinhood Chain: sequenced, not yet settled.
    #[default]
    Latest,
    /// Posted to the parent chain.
    Safe,
    /// Finalized on the parent chain.
    Finalized,
}

impl Finality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Safe => "safe",
            Self::Finalized => "finalized",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Latest, Self::Safe, Self::Finalized]
            .into_iter()
            .find(|f| f.as_str() == s)
    }
}

/// One block of the chain itself (its own number and hash, as the RPC reports them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Head {
    pub number: u64,
    pub hash: B256,
    /// Unix seconds.
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub controller: Address,
    /// Key versions are `1..=key_count`.
    pub key_count: u64,
    /// The one key that may authorize new anchors, if any.
    pub active_version: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRecord {
    pub version: u64,
    /// SHA-256 of the provider's serialized public key (QLP-001 `key.id`).
    pub pub_key_hash: B256,
    /// keccak256 of the AlgorithmId string, as stored.
    pub algorithm_hash: B256,
    /// The algorithm that hash stands for; always known for a Genesis registry.
    pub algorithm: Option<AlgorithmId>,
    pub registered: RecordedBlock,
    pub revoked: Option<RecordedBlock>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorRecord {
    pub qid: B256,
    pub key_version: u64,
    pub recorded: RecordedBlock,
    /// The identity's controller at the time; the only account the registry lets anchor.
    pub submitter: Address,
}

fn checked_url(rpc_url: &str) -> Result<reqwest::Url, ChainError> {
    let url = reqwest::Url::parse(rpc_url).map_err(|e| ChainError::Url(e.to_string()))?;
    let loopback = match url.host_str() {
        Some("localhost") => true,
        // An IPv6 host is written in brackets.
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    };
    match url.scheme() {
        "https" => {}
        // Plain HTTP can be rewritten in transit, which would let a network attacker
        // forge every answer. It is accepted for this machine only (a local dev chain).
        "http" if loopback => {}
        "http" => {
            return Err(ChainError::Url(
                "plain http is accepted for localhost only; use https".into(),
            ));
        }
        other => return Err(ChainError::Url(format!("unsupported scheme {other:?}"))),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ChainError::Url(
            "credentials in the URL are not accepted".into(),
        ));
    }
    Ok(url)
}

/// A checked connection to one deployment of the registries.
pub struct ChainReader {
    provider: DynProvider,
    deployment: Deployment,
}

impl std::fmt::Debug for ChainReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainReader")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl ChainReader {
    /// Connects and checks, at the latest block, that the endpoint is on the deployment's
    /// chain and that the recorded addresses hold the two registries, wired together, with
    /// exactly the Genesis algorithm allowlist.
    pub async fn connect(rpc_url: &str, deployment: Deployment) -> Result<Self, ChainError> {
        let url = checked_url(rpc_url)?;
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| ChainError::Rpc(format!("HTTP client: {e}")))?;
        // No fillers and no wallet: this provider can only ask questions.
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_reqwest(client, url)
            .erased();
        let reader = Self {
            provider,
            deployment,
        };

        let actual = reader
            .provider
            .get_chain_id()
            .await
            .map_err(rpc("eth_chainId"))?;
        if actual != reader.deployment.chain_id {
            return Err(ChainError::WrongChain {
                expected: reader.deployment.chain_id,
                actual,
            });
        }

        let head = reader.head(Finality::Latest).await?;
        let view = reader.at(&head);
        for (name, address) in [
            (
                "identityKeyRegistry",
                reader.deployment.identity_key_registry,
            ),
            ("proofRegistry", reader.deployment.proof_registry),
        ] {
            let code = reader
                .provider
                .get_code_at(address)
                .block_id(view.block)
                .await
                .map_err(rpc("eth_getCode"))?;
            if code.is_empty() {
                return Err(ChainError::Contract(format!(
                    "no contract code at {name} {address}"
                )));
            }
        }
        let wired = view
            .proofs()
            .identities()
            .block(view.block)
            .call()
            .await
            .map_err(|e| ChainError::Contract(format!("proofRegistry.identities(): {e}")))?;
        if wired != reader.deployment.identity_key_registry {
            return Err(ChainError::Contract(format!(
                "proofRegistry is wired to {wired}, not to the recorded identityKeyRegistry"
            )));
        }
        for algorithm in AlgorithmId::ALL {
            let allowed = view
                .registry()
                .algorithmAllowed(algorithm_hash(algorithm))
                .block(view.block)
                .call()
                .await
                .map_err(|e| ChainError::Contract(format!("algorithmAllowed(): {e}")))?;
            if !allowed {
                return Err(ChainError::Contract(format!(
                    "the registry does not allow {}",
                    algorithm.as_str()
                )));
            }
        }
        Ok(reader)
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// The newest block of the requested finality.
    pub async fn head(&self, finality: Finality) -> Result<Head, ChainError> {
        let tag = match finality {
            Finality::Latest => BlockNumberOrTag::Latest,
            Finality::Safe => BlockNumberOrTag::Safe,
            Finality::Finalized => BlockNumberOrTag::Finalized,
        };
        let block = self
            .provider
            .get_block_by_number(tag)
            .await
            .map_err(rpc("eth_getBlockByNumber"))?
            .ok_or_else(|| {
                ChainError::Rpc(format!("the endpoint has no {} block", finality.as_str()))
            })?;
        Ok(Head {
            number: block.header.number,
            hash: block.header.hash,
            timestamp: block.header.timestamp,
        })
    }

    /// Reads as of `head`. Every call of the returned view names that block's hash and
    /// requires it to be canonical, so a reorganized block is an error, not stale data.
    pub fn at(&self, head: &Head) -> View<'_> {
        View {
            reader: self,
            block: BlockId::Hash(RpcBlockHash::from_hash(head.hash, Some(true))),
        }
    }
}

/// The registries as of one block.
#[derive(Clone, Copy)]
pub struct View<'a> {
    reader: &'a ChainReader,
    block: BlockId,
}

type Registry<'a> = IQIdentityKeyRegistry::IQIdentityKeyRegistryInstance<&'a DynProvider>;
type Proofs<'a> = IQProofRegistry::IQProofRegistryInstance<&'a DynProvider>;

impl<'a> View<'a> {
    fn registry(&self) -> Registry<'a> {
        IQIdentityKeyRegistry::new(
            self.reader.deployment.identity_key_registry,
            &self.reader.provider,
        )
    }

    fn proofs(&self) -> Proofs<'a> {
        IQProofRegistry::new(self.reader.deployment.proof_registry, &self.reader.provider)
    }

    /// The identity, or `None` if no such QID was created.
    pub async fn identity(&self, qid: B256) -> Result<Option<Identity>, ChainError> {
        let id = self
            .registry()
            .identity(qid)
            .block(self.block)
            .call()
            .await
            .map_err(rpc("identity()"))?;
        if id.controller.is_zero() {
            return Ok(None);
        }
        if id.activeVersion != 0 && id.activeVersion != id.keyCount {
            return Err(ChainError::Rpc(
                "identity(): active version is not the newest key".into(),
            ));
        }
        Ok(Some(Identity {
            controller: id.controller,
            key_count: id.keyCount,
            active_version: (id.activeVersion != 0).then_some(id.activeVersion),
        }))
    }

    /// Key `version` of `qid`, or `None` if the identity or the version does not exist.
    pub async fn key(&self, qid: B256, version: u64) -> Result<Option<KeyRecord>, ChainError> {
        let registry = self.registry();
        let key = match registry.keyAt(qid, version).block(self.block).call().await {
            Ok(key) => key,
            Err(e) => {
                return match e.as_decoded_error::<IQIdentityKeyRegistry::UnknownKeyVersion>() {
                    Some(_) => Ok(None),
                    None => Err(rpc("keyAt()")(e)),
                };
            }
        };
        if key.pubKeyHash.is_zero() || key.registeredBlock == 0 {
            return Err(ChainError::Rpc("keyAt(): empty key record".into()));
        }
        Ok(Some(KeyRecord {
            version,
            pub_key_hash: key.pubKeyHash,
            algorithm_hash: key.algorithm,
            algorithm: algorithm_from_hash(key.algorithm),
            registered: RecordedBlock(key.registeredBlock),
            revoked: (key.revokedBlock != 0).then_some(RecordedBlock(key.revokedBlock)),
        }))
    }

    /// The anchor of `commitment`, or `None` if the registry says it is not anchored.
    pub async fn anchor(&self, commitment: B256) -> Result<Option<AnchorRecord>, ChainError> {
        let proofs = self.proofs();
        let anchor = match proofs.getAnchor(commitment).block(self.block).call().await {
            Ok(anchor) => anchor,
            Err(e) => {
                return match e.as_decoded_error::<IQProofRegistry::NotAnchored>() {
                    Some(_) => Ok(None),
                    None => Err(rpc("getAnchor()")(e)),
                };
            }
        };
        if anchor.blockNumber == 0 || anchor.keyVersion == 0 {
            return Err(ChainError::Rpc("getAnchor(): empty anchor record".into()));
        }
        Ok(Some(AnchorRecord {
            qid: anchor.qid,
            key_version: anchor.keyVersion,
            recorded: RecordedBlock(anchor.blockNumber),
            submitter: anchor.submitter,
        }))
    }
}

#[cfg(test)]
mod tests;
