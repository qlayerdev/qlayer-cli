//! Safe wrapper over the Cellframe DAP SDK shim.
//!
//! Safety contract (reviewed against qcf_shim.c and DAP commit 87315f2b):
//! * Every native call is serialized through one process-wide mutex; DAP thread
//!   safety has not been demonstrated.
//! * Native keys are owned by [`NativeKey`] and freed exactly once with
//!   `qcf_key_free` (C allocator). Rust never frees C memory and C never frees Rust memory.
//! * All buffers passed to C are Rust slices whose pointer/length pair is valid for
//!   the duration of the call; outputs are written into Rust-owned buffers with an
//!   explicit capacity and the returned length is checked against that capacity.
//! * Secret key bytes cross the boundary in two places only, both for the encrypted
//!   keystore and both inherent methods (not part of `CryptoProvider`, so no IPC client can
//!   reach them): [`CellframeProvider::export_private_key`] returns them in a buffer that is
//!   wiped on drop, and [`CellframeProvider::import_key`] borrows them for one call.
use cellframe_sys as sys;
use qlayer_crypto::{Capabilities, CryptoError, CryptoProvider, KeyHandle, VerificationOutcome};
use qlayer_types::AlgorithmId;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

/// Pinned upstream revision this adapter was reviewed against.
pub const DAP_SDK_COMMIT: &str = "87315f2ba0c6c3faf2d9d60f94ad465bc79edeb0";
const MAX_SIG: usize = 64 * 1024;
const MAX_PK: usize = 16 * 1024;
const MAX_MSG: usize = 64 * 1024 * 1024;
const MAX_SK: usize = 16 * 1024;

static NATIVE: Mutex<()> = Mutex::new(());
static INIT: OnceLock<Result<(), CryptoError>> = OnceLock::new();

fn native<T>(f: impl FnOnce() -> T) -> T {
    let _g = NATIVE.lock().unwrap_or_else(|p| p.into_inner());
    f()
}

fn ensure_init() -> Result<(), CryptoError> {
    INIT.get_or_init(|| {
        // SAFETY: no arguments; serialized.
        let abi = native(|| unsafe { sys::qcf_abi_version() });
        if abi != sys::QCF_ABI_VERSION {
            return Err(CryptoError::Unavailable(format!(
                "shim ABI {abi}, expected {}",
                sys::QCF_ABI_VERSION
            )));
        }
        // SAFETY: idempotent init, serialized.
        match native(|| unsafe { sys::qcf_init() }) {
            sys::QCF_OK => Ok(()),
            rc => Err(CryptoError::Unavailable(format!("DAP init failed ({rc})"))),
        }
    })
    .clone()
}

fn alg_code(a: AlgorithmId) -> i32 {
    match a {
        AlgorithmId::CellframeDilithiumMode1 => sys::QCF_ALG_DILITHIUM,
        AlgorithmId::CellframeFalcon => sys::QCF_ALG_FALCON,
    }
}

fn map_err(rc: i32) -> CryptoError {
    match rc {
        sys::QCF_ERR_UNSUPPORTED => CryptoError::Unsupported,
        sys::QCF_ERR_MALFORMED => {
            CryptoError::Malformed("signature container failed bounds/canonical checks".into())
        }
        sys::QCF_ERR_KEY_MISMATCH => CryptoError::KeyMismatch,
        sys::QCF_ERR_ARG => CryptoError::Malformed("argument rejected by shim".into()),
        sys::QCF_ERR_CAPACITY => CryptoError::Internal("output exceeded reviewed capacity".into()),
        other => CryptoError::Internal(format!("native error {other}")),
    }
}

/// Owned native key. Not Clone; freed exactly once on drop.
struct NativeKey {
    ptr: *mut sys::qcf_key,
    alg: AlgorithmId,
}
impl Drop for NativeKey {
    fn drop(&mut self) {
        let p = self.ptr;
        // SAFETY: ptr came from qcf_keygen, is non-null, and is freed only here.
        native(|| unsafe { sys::qcf_key_free(p) });
    }
}

pub struct CellframeProvider {
    keys: HashMap<u64, NativeKey>,
    next: u64,
}

impl CellframeProvider {
    pub fn new() -> Result<Self, CryptoError> {
        ensure_init()?;
        Ok(Self {
            keys: HashMap::new(),
            next: 1,
        })
    }
    fn key(&self, h: KeyHandle) -> Result<&NativeKey, CryptoError> {
        self.keys.get(&h.0).ok_or(CryptoError::UnknownKey)
    }
    fn insert(&mut self, ptr: *mut sys::qcf_key, alg: AlgorithmId) -> KeyHandle {
        let h = self.next;
        self.next += 1;
        self.keys.insert(h, NativeKey { ptr, alg });
        KeyHandle(h)
    }

    pub fn algorithm(&self, key: KeyHandle) -> Result<AlgorithmId, CryptoError> {
        Ok(self.key(key)?.alg)
    }

    /// Serialized private key, for sealing into the encrypted keystore and nothing else.
    /// The buffer is wiped when dropped. Callers must not copy it into anything that is
    /// not wiped, and must not send it over IPC or write it anywhere unencrypted.
    pub fn export_private_key(
        &mut self,
        key: KeyHandle,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let k = self.key(key)?;
        let mut buf = Zeroizing::new(vec![0u8; MAX_SK]);
        let mut len = 0usize;
        // SAFETY: k.ptr live (owned by map); buf valid for MAX_SK bytes; len is a local.
        let rc = native(|| unsafe {
            sys::qcf_key_export_private(k.ptr, buf.as_mut_ptr(), buf.len(), &mut len)
        });
        if rc != sys::QCF_OK {
            return Err(map_err(rc));
        }
        if len == 0 || len > buf.len() {
            return Err(CryptoError::Internal(
                "private key length out of range".into(),
            ));
        }
        // Shrinks the length only; the whole allocation is still wiped on drop.
        buf.truncate(len);
        Ok(buf)
    }

    /// Rebuilds a key from a serialized private key and the public key it belongs to.
    /// The shim checks the exact encoding of both and that they form a pair.
    pub fn import_key(
        &mut self,
        algorithm: AlgorithmId,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<KeyHandle, CryptoError> {
        if private_key.is_empty()
            || private_key.len() > MAX_SK
            || public_key.is_empty()
            || public_key.len() > MAX_PK
        {
            return Err(CryptoError::Malformed("key size out of bounds".into()));
        }
        let mut ptr: *mut sys::qcf_key = std::ptr::null_mut();
        // SAFETY: both slices valid for their lengths for the call; out-pointer is a valid local.
        let rc = native(|| unsafe {
            sys::qcf_key_import(
                alg_code(algorithm),
                private_key.as_ptr(),
                private_key.len(),
                public_key.as_ptr(),
                public_key.len(),
                &mut ptr,
            )
        });
        if rc != sys::QCF_OK || ptr.is_null() {
            return Err(match rc {
                sys::QCF_ERR_MALFORMED => {
                    CryptoError::Malformed("stored key failed encoding checks".into())
                }
                sys::QCF_OK => CryptoError::Internal("import returned no key".into()),
                other => map_err(other),
            });
        }
        Ok(self.insert(ptr, algorithm))
    }
}

impl CryptoProvider for CellframeProvider {
    fn capabilities(&mut self) -> Result<Capabilities, CryptoError> {
        Ok(Capabilities {
            provider: "cellframe-dap".into(),
            provider_version: format!("dap-sdk@{DAP_SDK_COMMIT}"),
            abi_version: sys::QCF_ABI_VERSION,
            algorithms: AlgorithmId::ALL.to_vec(),
            notes: vec![
                "Dilithium is DAP MODE_1 (pre-FIPS 204); not ML-DSA and not interoperable with ML-DSA".into(),
                "SPHINCS+ disabled: upstream out-of-bounds read on crafted signatures (R0-F4)".into(),
                "Containers are canonicalized by the shim (R0-F2, R0-F3)".into(),
            ],
        })
    }

    fn generate_key_pair(&mut self, algorithm: AlgorithmId) -> Result<KeyHandle, CryptoError> {
        let mut ptr: *mut sys::qcf_key = std::ptr::null_mut();
        // SAFETY: out-pointer is a valid local; serialized.
        let rc = native(|| unsafe { sys::qcf_keygen(alg_code(algorithm), &mut ptr) });
        if rc != sys::QCF_OK || ptr.is_null() {
            return Err(map_err(rc));
        }
        Ok(self.insert(ptr, algorithm))
    }

    fn public_key(&mut self, key: KeyHandle) -> Result<Vec<u8>, CryptoError> {
        let k = self.key(key)?;
        let mut buf = vec![0u8; MAX_PK];
        let mut len = 0usize;
        // SAFETY: k.ptr live (owned by map); buf valid for MAX_PK bytes; len is a local.
        let rc =
            native(|| unsafe { sys::qcf_public_key(k.ptr, buf.as_mut_ptr(), buf.len(), &mut len) });
        if rc != sys::QCF_OK {
            return Err(map_err(rc));
        }
        if len == 0 || len > buf.len() {
            return Err(CryptoError::Internal(
                "public key length out of range".into(),
            ));
        }
        buf.truncate(len);
        Ok(buf)
    }

    fn sign(&mut self, key: KeyHandle, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if message.len() > MAX_MSG {
            return Err(CryptoError::Malformed("message too large".into()));
        }
        let k = self.key(key)?;
        let algorithm = k.alg;
        let mut buf = vec![0u8; MAX_SIG];
        let mut len = 0usize;
        // SAFETY: as above; message slice valid for its length.
        let rc = native(|| unsafe {
            sys::qcf_sign(
                k.ptr,
                message.as_ptr(),
                message.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        });
        if rc != sys::QCF_OK {
            // Ambiguous failures are not retried (BACKEND.md §4.1).
            return Err(map_err(rc));
        }
        if len == 0 || len > buf.len() {
            return Err(CryptoError::Internal(
                "signature length out of range".into(),
            ));
        }
        buf.truncate(len);
        // A signature leaves the adapter only if it verifies under the key's own public key.
        // The shim's import check is one probe signature: it shows that the two halves belong
        // together, not that the private key is intact (Cellframe adoption review, "Key
        // persistence"). Most one-bit changes to a Dilithium private key pass it, and such a
        // key then signs wrongly some of the time (tests/damaged_keys.rs). A signature that
        // does not verify is useless to its holder and tells an observer about the fault, so
        // it is wiped and withheld.
        let public_key = self.public_key(key)?;
        if self.verify(algorithm, &public_key, message, &buf) != Ok(VerificationOutcome::Valid) {
            buf.zeroize();
            return Err(CryptoError::Internal(
                "the signature did not verify under the key's own public key and was withheld"
                    .into(),
            ));
        }
        Ok(buf)
    }

    fn verify(
        &mut self,
        algorithm: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<VerificationOutcome, CryptoError> {
        if signature.len() > MAX_SIG || public_key.len() > MAX_PK || message.len() > MAX_MSG {
            return Err(CryptoError::Malformed("input exceeds bounds".into()));
        }
        if public_key.is_empty() || signature.is_empty() {
            return Err(CryptoError::Malformed("empty key or signature".into()));
        }
        // SAFETY: all three slices valid for their lengths for the call duration.
        let rc = native(|| unsafe {
            sys::qcf_verify(
                alg_code(algorithm),
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
                public_key.as_ptr(),
                public_key.len(),
            )
        });
        match rc {
            sys::QCF_VALID => Ok(VerificationOutcome::Valid),
            sys::QCF_INVALID => Ok(VerificationOutcome::Invalid),
            other => Err(map_err(other)),
        }
    }

    fn destroy_key(&mut self, key: KeyHandle) -> Result<(), CryptoError> {
        self.keys
            .remove(&key.0)
            .map(drop)
            .ok_or(CryptoError::UnknownKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(alg: AlgorithmId) {
        let mut p = CellframeProvider::new().unwrap();
        let k = p.generate_key_pair(alg).unwrap();
        let k2 = p.generate_key_pair(alg).unwrap();
        let pk = p.public_key(k).unwrap();
        let pk2 = p.public_key(k2).unwrap();
        assert_ne!(pk, pk2, "two keygens must differ (OS entropy)");
        let msg = b"QLAYER:QLP-001:SIGNED\n{}";
        let sig = p.sign(k, msg).unwrap();
        assert_eq!(
            p.verify(alg, &pk, msg, &sig).unwrap(),
            VerificationOutcome::Valid
        );
        assert_eq!(
            p.verify(alg, &pk, b"QLAYER:QLP-001:SIGNED\n{ }", &sig)
                .unwrap(),
            VerificationOutcome::Invalid
        );
        assert_eq!(
            p.verify(alg, &pk2, msg, &sig),
            Err(CryptoError::KeyMismatch)
        );
        let mut bad = sig.clone();
        let n = bad.len();
        bad[n - 40] ^= 0x10;
        assert_ne!(
            p.verify(alg, &pk, msg, &bad),
            Ok(VerificationOutcome::Valid)
        );
        assert!(matches!(
            p.verify(alg, &pk, msg, &sig[..n - 1]),
            Err(CryptoError::Malformed(_))
        ));
        let other = if alg == AlgorithmId::CellframeFalcon {
            AlgorithmId::CellframeDilithiumMode1
        } else {
            AlgorithmId::CellframeFalcon
        };
        assert!(matches!(
            p.verify(other, &pk, msg, &sig),
            Err(CryptoError::Malformed(_))
        ));
        p.destroy_key(k).unwrap();
        assert_eq!(p.sign(k, msg), Err(CryptoError::UnknownKey));
        assert_eq!(p.destroy_key(k), Err(CryptoError::UnknownKey));
    }

    #[test]
    fn dilithium_real_round_trip_and_negatives() {
        roundtrip(AlgorithmId::CellframeDilithiumMode1);
    }
    #[test]
    fn falcon_real_round_trip_and_negatives() {
        roundtrip(AlgorithmId::CellframeFalcon);
    }
    fn export_import(alg: AlgorithmId) {
        let mut p = CellframeProvider::new().unwrap();
        let k = p.generate_key_pair(alg).unwrap();
        let other = p.generate_key_pair(alg).unwrap();
        let pk = p.public_key(k).unwrap();
        let sk = p.export_private_key(k).unwrap();
        let msg = b"QLAYER:QLP-001:SIGNED\n{\"reloaded\":true}";
        // A second provider stands in for a later worker process.
        let mut q = CellframeProvider::new().unwrap();
        let r = q.import_key(alg, &sk, &pk).unwrap();
        assert_eq!(q.algorithm(r).unwrap(), alg);
        assert_eq!(q.public_key(r).unwrap(), pk);
        assert_eq!(*q.export_private_key(r).unwrap(), *sk);
        let sig = q.sign(r, msg).unwrap();
        assert_eq!(
            p.verify(alg, &pk, msg, &sig).unwrap(),
            VerificationOutcome::Valid
        );
        // negatives
        let other_pk = p.public_key(other).unwrap();
        assert_eq!(
            q.import_key(alg, &sk, &other_pk),
            Err(CryptoError::KeyMismatch)
        );
        assert!(matches!(
            q.import_key(alg, &sk[..sk.len() - 1], &pk),
            Err(CryptoError::Malformed(_))
        ));
        let mut bad = sk.to_vec();
        bad[8] ^= 1; // parameter-set field of the serialized header
        assert!(matches!(
            q.import_key(alg, &bad, &pk),
            Err(CryptoError::Malformed(_))
        ));
        let wrong_alg = if alg == AlgorithmId::CellframeFalcon {
            AlgorithmId::CellframeDilithiumMode1
        } else {
            AlgorithmId::CellframeFalcon
        };
        assert!(matches!(
            q.import_key(wrong_alg, &sk, &pk),
            Err(CryptoError::Malformed(_))
        ));
        assert!(matches!(
            q.import_key(alg, &[], &pk),
            Err(CryptoError::Malformed(_))
        ));
        assert_eq!(
            p.export_private_key(KeyHandle(9999)).map(|_| ()),
            Err(CryptoError::UnknownKey)
        );
    }
    #[test]
    fn dilithium_export_import_round_trip() {
        export_import(AlgorithmId::CellframeDilithiumMode1);
    }
    #[test]
    fn falcon_export_import_round_trip() {
        export_import(AlgorithmId::CellframeFalcon);
    }
    #[test]
    fn empty_message_rejected_r0_f5() {
        // Upstream dap_hash_fast() does not hash empty input; the shim refuses it.
        let mut p = CellframeProvider::new().unwrap();
        let k = p
            .generate_key_pair(AlgorithmId::CellframeDilithiumMode1)
            .unwrap();
        let pk = p.public_key(k).unwrap();
        assert!(matches!(p.sign(k, b""), Err(CryptoError::Malformed(_))));
        let s = p.sign(k, b"x").unwrap();
        assert!(matches!(
            p.verify(AlgorithmId::CellframeDilithiumMode1, &pk, b"", &s),
            Err(CryptoError::Malformed(_))
        ));
    }
}
