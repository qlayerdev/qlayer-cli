//! Chain access for the CLI. Read-only: everything goes through `qlayer-chain`, which holds
//! no keys and cannot send a transaction. Transactions are sent by the controller's wallet
//! on the site, never from here.
use clap::{Args, ValueEnum};
use qlayer_chain::{
    Address, B256, ChainError, ChainFacts, ChainReader, Deployment, Finality, Head, Identity,
    KeyRecord, ProofClaim, default_rpc_url,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Clone, Copy, ValueEnum)]
pub enum FinalityArg {
    /// Newest block the endpoint knows (sequenced, not yet settled)
    Latest,
    /// Posted to the parent chain
    Safe,
    /// Finalized on the parent chain
    Finalized,
}

impl From<FinalityArg> for Finality {
    fn from(f: FinalityArg) -> Self {
        match f {
            FinalityArg::Latest => Finality::Latest,
            FinalityArg::Safe => Finality::Safe,
            FinalityArg::Finalized => Finality::Finalized,
        }
    }
}

/// The registries on Robinhood Chain testnet (46630), as qlayer-contracts deployed them. Used when
/// neither --deployment nor $QLAYER_DEPLOYMENT names a record; parsed by the same rules as a file.
const TESTNET_RECORD: &[u8] = include_bytes!("../../../deployments/testnet.json");

#[derive(Args)]
pub struct ChainArgs {
    /// Deployment record of the registries, deployments/<network>.json
    /// [default: $QLAYER_DEPLOYMENT, else the built-in Robinhood Chain testnet record]
    #[arg(long)]
    pub deployment: Option<PathBuf>,
    /// JSON-RPC endpoint (https, or http on localhost)
    /// [default: $QLAYER_RPC_URL, else the chain's public endpoint]
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// How settled the block that is read must be [default: latest]
    #[arg(long, value_enum)]
    pub finality: Option<FinalityArg>,
}

impl ChainArgs {
    /// True if any chain option was given on the command line.
    pub fn any(&self) -> bool {
        self.deployment.is_some() || self.rpc_url.is_some() || self.finality.is_some()
    }
}

pub enum OpenError {
    /// The configuration is unusable; nothing was asked of any endpoint.
    Config(String),
    /// The endpoint could not be used. Says nothing about the chain.
    Unavailable(String),
}

impl OpenError {
    pub fn message(self) -> String {
        match self {
            Self::Config(m) | Self::Unavailable(m) => m,
        }
    }
}

/// A checked connection and the one block every read of this run uses.
pub struct Session {
    runtime: tokio::runtime::Runtime,
    reader: ChainReader,
    pub head: Head,
    finality: Finality,
    /// Host of the endpoint. The full URL is not shown: its path may carry an API key.
    endpoint: String,
}

pub fn open(args: &ChainArgs) -> Result<Session, OpenError> {
    let record = args
        .deployment
        .clone()
        .or_else(|| std::env::var_os("QLAYER_DEPLOYMENT").map(PathBuf::from));
    let deployment = match record {
        Some(path) => Deployment::load(&path),
        None => Deployment::parse(TESTNET_RECORD),
    }
    .map_err(|e| OpenError::Config(e.to_string()))?;
    let url = args
        .rpc_url
        .clone()
        .or_else(|| std::env::var("QLAYER_RPC_URL").ok())
        .or_else(|| default_rpc_url(deployment.chain_id()).map(str::to_owned))
        .ok_or_else(|| OpenError::Config("no RPC endpoint: pass --rpc-url".into()))?;
    let finality: Finality = args.finality.unwrap_or(FinalityArg::Latest).into();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| OpenError::Config(format!("async runtime: {e}")))?;
    let (reader, head) = runtime
        .block_on(async {
            let reader = ChainReader::connect(&url, deployment).await?;
            let head = reader.head(finality).await?;
            Ok::<_, ChainError>((reader, head))
        })
        .map_err(|e| match e {
            ChainError::Url(_) | ChainError::Deployment(_) => OpenError::Config(e.to_string()),
            other => OpenError::Unavailable(other.to_string()),
        })?;
    // Only reached with a URL `connect` accepted, so it has a host.
    let endpoint = url
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("")
        .to_owned();
    Ok(Session {
        runtime,
        reader,
        head,
        finality,
        endpoint,
    })
}

impl Session {
    pub fn deployment(&self) -> &Deployment {
        self.reader.deployment()
    }

    pub fn identity(&self, qid: B256) -> Result<Option<Identity>, ChainError> {
        self.runtime
            .block_on(self.reader.at(&self.head).identity(qid))
    }

    pub fn key(&self, qid: B256, version: u64) -> Result<Option<KeyRecord>, ChainError> {
        self.runtime
            .block_on(self.reader.at(&self.head).key(qid, version))
    }

    pub fn facts(&self, claim: &ProofClaim) -> Result<ChainFacts, ChainError> {
        self.runtime
            .block_on(self.reader.at(&self.head).facts(claim))
    }

    /// Which deployment and block the answers of this run come from.
    pub fn context(&self) -> Value {
        let d = self.deployment();
        json!({
            "network": d.network(),
            "chainId": d.chain_id(),
            "identityKeyRegistry": lower(d.identity_key_registry()),
            "proofRegistry": lower(d.proof_registry()),
            "endpoint": self.endpoint,
            "finality": self.finality.as_str(),
            "block": self.head,
        })
    }
}

/// Lowercase 0x form, as QLP-001 and the key request write addresses.
pub fn lower(address: Address) -> String {
    format!("{address:#x}")
}

/// A 32-byte value given as 0x followed by 64 hex digits.
pub fn parse_word(what: &str, s: &str) -> Result<B256, String> {
    let digits = s.strip_prefix("0x").unwrap_or("");
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{what} must be 0x followed by 64 hex digits"));
    }
    B256::from_str(s).map_err(|e| format!("{what}: {e}"))
}

pub fn parse_address(what: &str, s: &str) -> Result<Address, String> {
    let digits = s.strip_prefix("0x").unwrap_or("");
    if digits.len() != 40 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{what} must be 0x followed by 40 hex digits"));
    }
    // Case is not interpreted as a checksum: QLP-001 writes addresses in lowercase.
    Address::from_str(&s.to_ascii_lowercase()).map_err(|e| format!("{what}: {e}"))
}
