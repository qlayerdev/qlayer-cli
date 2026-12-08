//! What the registries say about one proof, and what that means.
//!
//! [`View::facts`] reads; [`assess`] decides. The decision is a pure function of the proof's
//! claim and the records read, so the same rules can later be applied to indexed data, and
//! every rule is unit-tested without a chain.
use crate::{
    Address, AnchorRecord, B256, ChainError, Deployment, Identity, KeyRecord, View, algorithm_hash,
};
use qlayer_types::{AlgorithmId, Check};
use serde::Serialize;

/// Who a proof says it is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimSubject {
    /// A QLAYER identity.
    Qid(B256),
    /// A bare key (for example a one-time key): there is no identity to look up.
    Key,
}

/// The parts of a QLP-001 envelope that can be compared with the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofClaim {
    pub chain_id: u64,
    pub proof_registry: Option<Address>,
    pub subject: ClaimSubject,
    /// SHA-256 of the public key (`key.id`).
    pub key_id: B256,
    pub key_version: u64,
    pub algorithm: AlgorithmId,
    /// keccak256 of the canonical signed envelope.
    pub commitment: B256,
}

/// The records read for one claim, all as of the same block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainFacts {
    pub identity: Option<Identity>,
    /// The identity's key at the claimed version.
    pub key: Option<KeyRecord>,
    pub anchor: Option<AnchorRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// Each field is one independent question; none implies another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    /// The identity's key at the claimed version is the proof's key and algorithm.
    pub key_binding: Check,
    /// The commitment is recorded for the same identity and key version.
    pub anchored: Check,
    /// The recorded blocks agree with the registry's rule that only an active key anchors.
    pub key_active_at_anchor: Check,
    /// The key's status at the block that was read.
    pub key_status: Option<KeyStatus>,
    pub notes: Vec<String>,
}

/// Whether the proof was made for this deployment at all. If not, nothing here can be
/// checked against it; the reason is returned.
pub fn claim_matches_deployment(claim: &ProofClaim, deployment: &Deployment) -> Result<(), String> {
    if claim.chain_id != deployment.chain_id() {
        return Err(format!(
            "the proof is for chain {}; this deployment is on chain {}",
            claim.chain_id,
            deployment.chain_id()
        ));
    }
    match claim.proof_registry {
        Some(named) if named != deployment.proof_registry() => Err(format!(
            "the proof names proof registry {named}; this deployment's is {}",
            deployment.proof_registry()
        )),
        _ => Ok(()),
    }
}

impl View<'_> {
    /// Reads everything [`assess`] needs for `claim`, as of this view's block.
    pub async fn facts(&self, claim: &ProofClaim) -> Result<ChainFacts, ChainError> {
        let (identity, key) = match claim.subject {
            ClaimSubject::Qid(qid) => (
                self.identity(qid).await?,
                self.key(qid, claim.key_version).await?,
            ),
            ClaimSubject::Key => (None, None),
        };
        Ok(ChainFacts {
            identity,
            key,
            anchor: self.anchor(claim.commitment).await?,
        })
    }
}

/// Applies the verification rules to records read for a claim that
/// [`claim_matches_deployment`].
pub fn assess(claim: &ProofClaim, facts: &ChainFacts) -> Assessment {
    let mut notes = vec![];
    if claim.proof_registry.is_none() {
        notes.push(
            "the proof does not name a proof registry; it was not made for one deployment".into(),
        );
    }

    let key_binding = match (claim.subject, &facts.identity, &facts.key) {
        (ClaimSubject::Key, _, _) => {
            notes.push(
                "the proof names a bare key, not a QID; there is no identity to bind it to".into(),
            );
            Check::NotChecked
        }
        (ClaimSubject::Qid(_), None, _) => {
            notes.push("no such identity in the registry".into());
            Check::Fail
        }
        (ClaimSubject::Qid(_), Some(identity), None) => {
            notes.push(format!(
                "the identity has {} key version(s); version {} does not exist",
                identity.key_count, claim.key_version
            ));
            Check::Fail
        }
        (ClaimSubject::Qid(_), Some(_), Some(key)) => {
            if key.pub_key_hash != claim.key_id {
                notes.push(format!(
                    "key version {} of the identity is a different key ({})",
                    claim.key_version, key.pub_key_hash
                ));
                Check::Fail
            } else if key.algorithm_hash != algorithm_hash(claim.algorithm) {
                notes.push("the key is registered under a different algorithm".into());
                Check::Fail
            } else {
                Check::Pass
            }
        }
    };

    let key_status = facts.key.map(|key| match key.revoked {
        None => KeyStatus::Active,
        Some(_) => KeyStatus::Revoked,
    });

    let anchored = match (&facts.anchor, claim.subject) {
        (None, _) => {
            notes.push("the commitment is not anchored in this registry".into());
            Check::Fail
        }
        (Some(anchor), ClaimSubject::Key) => {
            notes.push(format!(
                "the commitment is anchored under identity {}, but the proof names no QID",
                anchor.qid
            ));
            Check::Fail
        }
        (Some(anchor), ClaimSubject::Qid(qid)) => {
            if anchor.qid != qid {
                notes.push(format!(
                    "the commitment is anchored under a different identity ({}); see finding C-F1",
                    anchor.qid
                ));
                Check::Fail
            } else if anchor.key_version != claim.key_version {
                notes.push(format!(
                    "the commitment is anchored with key version {}, the proof names version {}",
                    anchor.key_version, claim.key_version
                ));
                Check::Fail
            } else {
                Check::Pass
            }
        }
    };

    let key_active_at_anchor = match (anchored, &facts.anchor, &facts.key) {
        (Check::Pass, Some(anchor), Some(key)) => {
            let registered_before = key.registered <= anchor.recorded;
            let not_revoked_before = key.revoked.is_none_or(|at| at >= anchor.recorded);
            if registered_before && not_revoked_before {
                if key.revoked == Some(anchor.recorded) {
                    notes.push(
                        "the key was revoked in the same recorded block as the anchor; the registry \
                         only accepts an anchor while the key is active, so the anchor came first"
                            .into(),
                    );
                }
                Check::Pass
            } else {
                notes.push(
                    "the recorded blocks contradict the registry's rule that only an active key \
                     can anchor; do not rely on this endpoint"
                        .into(),
                );
                Check::Fail
            }
        }
        _ => Check::NotChecked,
    };

    Assessment {
        key_binding,
        anchored,
        key_active_at_anchor,
        key_status,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LOCAL_CHAIN_ID, RecordedBlock};

    const DILITHIUM: AlgorithmId = AlgorithmId::CellframeDilithiumMode1;
    const FALCON: AlgorithmId = AlgorithmId::CellframeFalcon;

    fn b(n: u8) -> B256 {
        B256::repeat_byte(n)
    }
    fn a(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    fn deployment() -> Deployment {
        Deployment::new(LOCAL_CHAIN_ID, a(1), a(2)).unwrap()
    }

    /// A proof by QID 0x11.., key 0x22.. at version 2, made for the deployment above.
    fn claim() -> ProofClaim {
        ProofClaim {
            chain_id: LOCAL_CHAIN_ID,
            proof_registry: Some(a(2)),
            subject: ClaimSubject::Qid(b(0x11)),
            key_id: b(0x22),
            key_version: 2,
            algorithm: DILITHIUM,
            commitment: b(0x33),
        }
    }

    /// Records under which that proof is bound and anchored.
    fn facts() -> ChainFacts {
        ChainFacts {
            identity: Some(Identity {
                controller: a(9),
                key_count: 2,
                active_version: Some(2),
            }),
            key: Some(KeyRecord {
                version: 2,
                pub_key_hash: b(0x22),
                algorithm_hash: algorithm_hash(DILITHIUM),
                algorithm: Some(DILITHIUM),
                registered: RecordedBlock(100),
                revoked: None,
            }),
            anchor: Some(AnchorRecord {
                qid: b(0x11),
                key_version: 2,
                recorded: RecordedBlock(120),
                submitter: a(9),
            }),
        }
    }

    fn checks(claim: &ProofClaim, facts: &ChainFacts) -> (Check, Check, Check) {
        let r = assess(claim, facts);
        (r.key_binding, r.anchored, r.key_active_at_anchor)
    }

    use Check::{Fail, NotChecked, Pass};

    #[test]
    fn a_bound_and_anchored_proof_passes_everything() {
        let r = assess(&claim(), &facts());
        assert_eq!(
            (r.key_binding, r.anchored, r.key_active_at_anchor),
            (Pass, Pass, Pass)
        );
        assert_eq!(r.key_status, Some(KeyStatus::Active));
        assert!(r.notes.is_empty(), "{:?}", r.notes);
    }

    #[test]
    fn key_binding_fails_only_on_what_the_registry_contradicts() {
        // No identity.
        let mut f = facts();
        f.identity = None;
        f.key = None;
        assert_eq!(checks(&claim(), &f).0, Fail);

        // The identity has no such version.
        let mut f = facts();
        f.key = None;
        assert_eq!(checks(&claim(), &f).0, Fail);

        // Another key at that version.
        let mut f = facts();
        f.key.as_mut().unwrap().pub_key_hash = b(0x23);
        assert_eq!(checks(&claim(), &f).0, Fail);

        // Same key hash, registered under the other algorithm.
        let mut f = facts();
        f.key.as_mut().unwrap().algorithm_hash = algorithm_hash(FALCON);
        assert_eq!(checks(&claim(), &f).0, Fail);
        let mut c = claim();
        c.algorithm = FALCON;
        assert_eq!(checks(&c, &facts()).0, Fail);

        // A key that was revoked later is still the key that was bound.
        let mut f = facts();
        f.key.as_mut().unwrap().revoked = Some(RecordedBlock(150));
        f.identity.as_mut().unwrap().active_version = None;
        let r = assess(&claim(), &f);
        assert_eq!(
            (r.key_binding, r.anchored, r.key_active_at_anchor),
            (Pass, Pass, Pass)
        );
        assert_eq!(r.key_status, Some(KeyStatus::Revoked));
    }

    #[test]
    fn anchored_needs_the_same_identity_and_version() {
        // Not anchored: key binding is unaffected.
        let mut f = facts();
        f.anchor = None;
        assert_eq!(checks(&claim(), &f), (Pass, Fail, NotChecked));

        // Finding C-F1: another identity took the commitment.
        let mut f = facts();
        f.anchor.as_mut().unwrap().qid = b(0x12);
        let r = assess(&claim(), &f);
        assert_eq!(
            (r.key_binding, r.anchored, r.key_active_at_anchor),
            (Pass, Fail, NotChecked)
        );
        assert!(r.notes.iter().any(|n| n.contains("different identity")));

        // Same identity, another key version.
        let mut f = facts();
        f.anchor.as_mut().unwrap().key_version = 1;
        assert_eq!(checks(&claim(), &f), (Pass, Fail, NotChecked));

        // Anchored correctly while the key binding fails: reported separately.
        let mut f = facts();
        f.key.as_mut().unwrap().pub_key_hash = b(0x23);
        assert_eq!(checks(&claim(), &f).0, Fail);
        assert_eq!(checks(&claim(), &f).1, Pass);
    }

    #[test]
    fn a_bare_key_proof_cannot_be_bound_or_anchored() {
        let mut c = claim();
        c.subject = ClaimSubject::Key;
        let none = ChainFacts::default();
        assert_eq!(checks(&c, &none), (NotChecked, Fail, NotChecked));
        // Even if someone anchored its commitment under an identity.
        let f = ChainFacts {
            anchor: facts().anchor,
            ..ChainFacts::default()
        };
        assert_eq!(checks(&c, &f), (NotChecked, Fail, NotChecked));
    }

    #[test]
    fn recorded_blocks_must_agree_with_the_registry_rule() {
        // Revoked in the same recorded block as the anchor: consistent, and explained.
        let mut f = facts();
        f.key.as_mut().unwrap().revoked = Some(RecordedBlock(120));
        let r = assess(&claim(), &f);
        assert_eq!(r.key_active_at_anchor, Pass);
        assert!(r.notes.iter().any(|n| n.contains("same recorded block")));

        // Registered in the same recorded block as the anchor: consistent.
        let mut f = facts();
        f.key.as_mut().unwrap().registered = RecordedBlock(120);
        assert_eq!(checks(&claim(), &f).2, Pass);

        // Records the registry could never produce.
        let mut f = facts();
        f.key.as_mut().unwrap().revoked = Some(RecordedBlock(119));
        assert_eq!(checks(&claim(), &f), (Pass, Pass, Fail));
        let mut f = facts();
        f.key.as_mut().unwrap().registered = RecordedBlock(121);
        assert_eq!(checks(&claim(), &f), (Pass, Pass, Fail));
    }

    #[test]
    fn a_proof_for_another_deployment_is_not_compared() {
        assert_eq!(claim_matches_deployment(&claim(), &deployment()), Ok(()));
        let mut c = claim();
        c.chain_id = 46630;
        assert!(
            claim_matches_deployment(&c, &deployment())
                .unwrap_err()
                .contains("chain 46630")
        );
        let mut c = claim();
        c.proof_registry = Some(a(3));
        assert!(
            claim_matches_deployment(&c, &deployment())
                .unwrap_err()
                .contains("proof registry")
        );
        // A proof that names no registry is compared, and says so.
        let mut c = claim();
        c.proof_registry = None;
        assert_eq!(claim_matches_deployment(&c, &deployment()), Ok(()));
        let r = assess(&c, &facts());
        assert_eq!((r.key_binding, r.anchored), (Pass, Pass));
        assert!(r.notes.iter().any(|n| n.contains("does not name")));
    }
}
