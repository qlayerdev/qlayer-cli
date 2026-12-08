//! The registries' events, read from logs, for indexers.
//!
//! Position on the chain comes from the log itself (the chain's own block number, block
//! hash and log index), never from a block number stored by a contract (decision D-13).
//!
//! Rules:
//!
//! * A log from one of the two registries that is not one of the five known events, or that
//!   comes from the wrong registry, is an error: the index would otherwise silently miss
//!   state it does not understand.
//! * A log marked `removed`, or without a block hash, is an error. The caller asks again.
//! * Nothing here decides whether a block is final. An indexer compares block hashes.

use crate::{ChainError, ChainReader, rpc};
use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{Address, B256};
use alloy::providers::Provider;
use alloy::rpc::types::{Filter, Log};
use alloy::sol;
use alloy::sol_types::SolEvent;
use qlayer_types::AlgorithmId;

sol! {
    /// Events of `QIdentityKeyRegistry` and `QProofRegistry`, exactly as declared there.
    interface IRegistryEvents {
        event AlgorithmAllowed(bytes32 indexed algorithm);
        event IdentityCreated(bytes32 indexed qid, address indexed controller, bytes32 salt);
        event KeyRegistered(bytes32 indexed qid, uint64 indexed version, bytes32 pubKeyHash, bytes32 algorithm);
        event KeyRevoked(bytes32 indexed qid, uint64 indexed version);
        event ProofAnchored(bytes32 indexed commitment, bytes32 indexed qid, uint64 keyVersion, address submitter);
    }
}

/// One block of the chain itself, with the link to its parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    /// Unix seconds.
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryEvent {
    /// Emitted by the identity registry's constructor, once per allowed algorithm.
    AlgorithmAllowed {
        algorithm: B256,
    },
    IdentityCreated {
        qid: B256,
        controller: Address,
        salt: B256,
    },
    KeyRegistered {
        qid: B256,
        version: u64,
        pub_key_hash: B256,
        algorithm: B256,
    },
    KeyRevoked {
        qid: B256,
        version: u64,
    },
    ProofAnchored {
        commitment: B256,
        qid: B256,
        key_version: u64,
        submitter: Address,
    },
}

/// A registry event at its position on the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryLog {
    pub block_number: u64,
    pub block_hash: B256,
    pub tx_hash: B256,
    pub log_index: u64,
    pub event: RegistryEvent,
}

fn malformed(what: &str) -> ChainError {
    ChainError::Rpc(format!("eth_getLogs: {what}"))
}

impl ChainReader {
    /// The block with this number, or `None` if the chain is shorter than that.
    pub async fn block(&self, number: u64) -> Result<Option<BlockHeader>, ChainError> {
        let block = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Number(number))
            .await
            .map_err(rpc("eth_getBlockByNumber"))?;
        let Some(block) = block else {
            return Ok(None);
        };
        if block.header.number != number {
            return Err(ChainError::Rpc(format!(
                "eth_getBlockByNumber: asked for block {number}, got {}",
                block.header.number
            )));
        }
        Ok(Some(BlockHeader {
            number,
            hash: block.header.hash,
            parent_hash: block.header.parent_hash,
            timestamp: block.header.timestamp,
        }))
    }

    fn decode(&self, log: &Log) -> Result<RegistryLog, ChainError> {
        use IRegistryEvents::{
            AlgorithmAllowed, IdentityCreated, KeyRegistered, KeyRevoked, ProofAnchored,
        };
        if log.removed {
            return Err(malformed("a log is marked removed (reorganization)"));
        }
        let (Some(block_number), Some(block_hash), Some(tx_hash), Some(log_index)) = (
            log.block_number,
            log.block_hash,
            log.transaction_hash,
            log.log_index,
        ) else {
            return Err(malformed("a log has no position (pending block?)"));
        };
        let address = log.inner.address;
        let registry = self.deployment.identity_key_registry;
        let proofs = self.deployment.proof_registry;
        let topic0 = log.inner.data.topics().first().copied();
        let bad = |e: alloy::sol_types::Error| {
            ChainError::Contract(format!("undecodable registry log at {tx_hash}: {e}"))
        };
        let event = if address == registry && topic0 == Some(AlgorithmAllowed::SIGNATURE_HASH) {
            let e = AlgorithmAllowed::decode_log(&log.inner).map_err(bad)?;
            RegistryEvent::AlgorithmAllowed {
                algorithm: e.algorithm,
            }
        } else if address == registry && topic0 == Some(IdentityCreated::SIGNATURE_HASH) {
            let e = IdentityCreated::decode_log(&log.inner).map_err(bad)?;
            RegistryEvent::IdentityCreated {
                qid: e.qid,
                controller: e.controller,
                salt: e.salt,
            }
        } else if address == registry && topic0 == Some(KeyRegistered::SIGNATURE_HASH) {
            let e = KeyRegistered::decode_log(&log.inner).map_err(bad)?;
            RegistryEvent::KeyRegistered {
                qid: e.qid,
                version: e.version,
                pub_key_hash: e.pubKeyHash,
                algorithm: e.algorithm,
            }
        } else if address == registry && topic0 == Some(KeyRevoked::SIGNATURE_HASH) {
            let e = KeyRevoked::decode_log(&log.inner).map_err(bad)?;
            RegistryEvent::KeyRevoked {
                qid: e.qid,
                version: e.version,
            }
        } else if address == proofs && topic0 == Some(ProofAnchored::SIGNATURE_HASH) {
            let e = ProofAnchored::decode_log(&log.inner).map_err(bad)?;
            RegistryEvent::ProofAnchored {
                commitment: e.commitment,
                qid: e.qid,
                key_version: e.keyVersion,
                submitter: e.submitter,
            }
        } else {
            return Err(ChainError::Contract(format!(
                "unexpected log from {address} in transaction {tx_hash}: not a Genesis registry event"
            )));
        };
        Ok(RegistryLog {
            block_number,
            block_hash,
            tx_hash,
            log_index,
            event,
        })
    }

    /// Every event of the two registries in blocks `from..=to`, in chain order.
    pub async fn logs(&self, from: u64, to: u64) -> Result<Vec<RegistryLog>, ChainError> {
        if from > to {
            return Ok(Vec::new());
        }
        let filter = Filter::new()
            .address(vec![
                self.deployment.identity_key_registry,
                self.deployment.proof_registry,
            ])
            .from_block(from)
            .to_block(to);
        let raw = self
            .provider
            .get_logs(&filter)
            .await
            .map_err(rpc("eth_getLogs"))?;
        let mut logs = Vec::with_capacity(raw.len());
        for log in &raw {
            let log = self.decode(log)?;
            if log.block_number < from || log.block_number > to {
                return Err(malformed("a log lies outside the requested range"));
            }
            logs.push(log);
        }
        logs.sort_by_key(|l| (l.block_number, l.log_index));
        if logs
            .windows(2)
            .any(|w| (w[0].block_number, w[0].log_index) == (w[1].block_number, w[1].log_index))
        {
            return Err(malformed("two logs share one position"));
        }
        Ok(logs)
    }

    /// The block in which the identity registry was created, found from the
    /// `AlgorithmAllowed` logs its constructor emits (nodes without archive state cannot
    /// answer "was there code at block n", but they do serve logs). The proof registry
    /// takes the identity registry's address in its constructor, so it cannot be older.
    ///
    /// `search_from` narrows the search for nodes that refuse wide log ranges; the logs
    /// must still be found, so a value past the real deployment is an error, not a
    /// shortened history.
    pub async fn deployment_block(&self, search_from: u64) -> Result<u64, ChainError> {
        let registry = self.deployment.identity_key_registry;
        let filter = Filter::new()
            .address(registry)
            .event_signature(IRegistryEvents::AlgorithmAllowed::SIGNATURE_HASH)
            .from_block(search_from)
            .to_block(BlockNumberOrTag::Latest);
        let raw = self
            .provider
            .get_logs(&filter)
            .await
            .map_err(rpc("eth_getLogs (deployment search)"))?;
        let mut found = Vec::with_capacity(raw.len());
        for log in &raw {
            found.push(self.decode(log)?);
        }
        let Some(first) = found.first().copied() else {
            return Err(ChainError::Contract(format!(
                "the identity registry's constructor logs were not found from block {search_from}"
            )));
        };
        let mut allowed: Vec<B256> = Vec::with_capacity(found.len());
        for log in &found {
            if log.block_hash != first.block_hash || log.tx_hash != first.tx_hash {
                return Err(ChainError::Contract(
                    "AlgorithmAllowed was emitted outside the registry's creation".into(),
                ));
            }
            match log.event {
                RegistryEvent::AlgorithmAllowed { algorithm } => allowed.push(algorithm),
                _ => return Err(malformed("the node ignored the event filter")),
            }
        }
        let mut expected: Vec<B256> = AlgorithmId::ALL
            .into_iter()
            .map(crate::algorithm_hash)
            .collect();
        allowed.sort();
        expected.sort();
        if allowed != expected {
            return Err(ChainError::Contract(
                "the registry's creation logs are not the Genesis algorithm allowlist".into(),
            ));
        }
        Ok(first.block_number)
    }
}
