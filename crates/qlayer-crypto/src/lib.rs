//! Provider abstraction (BACKEND.md §4.2) and the worker IPC protocol (§4.1).
//! No cryptography and no FFI here: real operations run in `qlayer-crypto-worker`.
pub mod client;
pub mod harden;
pub mod ipc;

use qlayer_types::AlgorithmId;
use serde::{Deserialize, Serialize};

/// Opaque, process-local key handle. Carries no key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyHandle(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub provider: String,
    pub provider_version: String,
    pub abi_version: u32,
    pub algorithms: Vec<AlgorithmId>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationOutcome {
    Valid,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "code", content = "detail", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoError {
    #[error("algorithm not supported by this provider")]
    Unsupported,
    #[error("malformed input: {0}")]
    Malformed(String),
    #[error("signature embeds a different public key")]
    KeyMismatch,
    #[error("unknown key handle")]
    UnknownKey,
    #[error("provider unavailable: {0}")]
    Unavailable(String),
    #[error("operation timed out")]
    Timeout,
    #[error("internal provider error: {0}")]
    Internal(String),
    /// Keystore file, directory, passphrase source or policy problem (protocol 2).
    #[error("keystore: {0}")]
    Keystore(String),
    /// The keystore file did not decrypt: wrong passphrase or modified file (protocol 2).
    #[error("wrong passphrase, or the keystore file was modified")]
    KeystoreAuthentication,
}

pub trait CryptoProvider {
    fn capabilities(&mut self) -> Result<Capabilities, CryptoError>;
    fn generate_key_pair(&mut self, algorithm: AlgorithmId) -> Result<KeyHandle, CryptoError>;
    fn public_key(&mut self, key: KeyHandle) -> Result<Vec<u8>, CryptoError>;
    fn sign(&mut self, key: KeyHandle, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn verify(
        &mut self,
        algorithm: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<VerificationOutcome, CryptoError>;
    fn destroy_key(&mut self, key: KeyHandle) -> Result<(), CryptoError>;
}
