//! Shared identifiers and the orthogonal evidence vocabulary from PRD §9.
use serde::{Deserialize, Serialize};
use std::fmt;

/// Robinhood Chain networks (PRD §8, docs.robinhood.com).
pub const ROBINHOOD_MAINNET_CHAIN_ID: u64 = 4663;
pub const ROBINHOOD_TESTNET_CHAIN_ID: u64 = 46630;

/// Exact algorithm identifier. Never a marketing name: it names the provider,
/// the upstream parameter set and the container encoding actually tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlgorithmId {
    /// Cellframe DAP SDK `DAP_ENC_KEY_TYPE_SIG_DILITHIUM` (DAP MODE_1 parameters,
    /// pre-FIPS-204 Dilithium; NOT ML-DSA), SHA3-256 prehash, `dap_sign_t` container.
    #[serde(rename = "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1")]
    CellframeDilithiumMode1,
    /// Cellframe DAP SDK `DAP_ENC_KEY_TYPE_SIG_FALCON` (upstream default parameters),
    /// SHA3-256 prehash, `dap_sign_t` container.
    #[serde(rename = "cellframe-dap/falcon/sha3-256/dap-sign-v1")]
    CellframeFalcon,
}

impl AlgorithmId {
    pub const ALL: [AlgorithmId; 2] = [Self::CellframeDilithiumMode1, Self::CellframeFalcon];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CellframeDilithiumMode1 => "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1",
            Self::CellframeFalcon => "cellframe-dap/falcon/sha3-256/dap-sign-v1",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }
    pub fn provider(self) -> ProviderId {
        ProviderId::CellframeDap
    }
}
impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderId {
    #[serde(rename = "cellframe-dap")]
    CellframeDap,
}
impl ProviderId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CellframeDap => "cellframe-dap",
        }
    }
}

/// Tri-state check result. `NotChecked`/`Unavailable` never collapse into valid or invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    Pass,
    Fail,
    NotChecked,
    Unavailable,
}

/// Independent evidence fields (PRD §9). There is deliberately no aggregate "secure" flag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub envelope_well_formed: Check,
    pub payload_match: Check,
    pub signature: Check,
    pub key_binding: Check,
    pub anchored: Check,
    pub external_validation: Check,
}
impl Default for Evidence {
    fn default() -> Self {
        Self {
            envelope_well_formed: Check::NotChecked,
            payload_match: Check::NotChecked,
            signature: Check::NotChecked,
            key_binding: Check::NotChecked,
            anchored: Check::NotChecked,
            external_validation: Check::NotChecked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn algorithm_ids_round_trip() {
        for a in AlgorithmId::ALL {
            assert_eq!(AlgorithmId::parse(a.as_str()), Some(a));
            let j = serde_json_like(a);
            assert_eq!(j, a.as_str());
        }
        assert_eq!(AlgorithmId::parse("ML-DSA-65"), None);
    }
    fn serde_json_like(a: AlgorithmId) -> String {
        a.to_string()
    }
}
