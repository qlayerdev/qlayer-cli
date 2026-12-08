//! Input formats of the FFI fuzz targets. The test that keeps the seeds valid
//! (crates/cellframe-adapter/tests/fuzz_seeds.rs) includes this file, so a seed is always
//! written in the format the targets read.
use qlayer_types::AlgorithmId;

/// Bit 0 of a selector byte picks the algorithm, so every byte value means something.
pub fn algorithm(selector: u8) -> AlgorithmId {
    if selector & 1 == 0 {
        AlgorithmId::CellframeDilithiumMode1
    } else {
        AlgorithmId::CellframeFalcon
    }
}

fn selector(algorithm: AlgorithmId) -> u8 {
    match algorithm {
        AlgorithmId::CellframeDilithiumMode1 => 0,
        AlgorithmId::CellframeFalcon => 1,
    }
}

/// Where a `dap_sign_t` container embeds the public key: right after its 14-byte header
/// (`type` u32, `hash_type` u8, `padding` u8, `sign_size` u32, `sign_pkey_size` u32).
pub const EMBEDDED_KEY_AT: usize = 14;

/// One input of `ffi_verify`: what a verifier receives from a stranger.
///
/// `[selector][public key length: u16 BE][message length: u16 BE][public key][message][signature]`
///
/// Bit 0 of the selector picks the algorithm. Bit 1 ("mirror") makes the target write the
/// public key into the container as well, where the container embeds it, so that one change
/// reaches both copies. Without it the fuzzer would have to make the same change twice,
/// hundreds of bytes apart, to get past the shim's comparison of the two (M6-F2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyCase<'a> {
    pub algorithm: AlgorithmId,
    pub mirror: bool,
    pub public_key: &'a [u8],
    pub message: &'a [u8],
    pub signature: &'a [u8],
}

impl<'a> VerifyCase<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&selector, rest) = data.split_first()?;
        let (lengths, rest) = rest.split_first_chunk::<4>()?;
        let public_key_len = usize::from(u16::from_be_bytes([lengths[0], lengths[1]]));
        let message_len = usize::from(u16::from_be_bytes([lengths[2], lengths[3]]));
        let (public_key, rest) = rest.split_at_checked(public_key_len)?;
        let (message, signature) = rest.split_at_checked(message_len)?;
        Some(Self {
            algorithm: algorithm(selector),
            mirror: selector & 2 != 0,
            public_key,
            message,
            signature,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let length = |part: &[u8]| u16::try_from(part.len()).expect("part fits in u16");
        let mut out = vec![selector(self.algorithm) | (u8::from(self.mirror) << 1)];
        out.extend_from_slice(&length(self.public_key).to_be_bytes());
        out.extend_from_slice(&length(self.message).to_be_bytes());
        out.extend_from_slice(self.public_key);
        out.extend_from_slice(self.message);
        out.extend_from_slice(self.signature);
        out
    }

    /// The signature bytes the verifier is given: with "mirror", the public key written over
    /// the container's embedded copy (when the container is long enough to hold it).
    pub fn signature_to_verify(&self) -> Vec<u8> {
        let mut signature = self.signature.to_vec();
        let end = EMBEDDED_KEY_AT + self.public_key.len();
        if self.mirror && signature.len() >= end {
            signature[EMBEDDED_KEY_AT..end].copy_from_slice(self.public_key);
        }
        signature
    }
}

/// A change to the serialized key pair that `ffi_keys` imports. Four bytes each:
/// `[kind][position: u16 BE][value]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    XorPrivate { at: u16, with: u8 },
    XorPublic { at: u16, with: u8 },
    ResizePrivate { to: u16, fill: u8 },
    ResizePublic { to: u16, fill: u8 },
}

/// One input of `ffi_keys`. Bit 1 of the selector picks the operation.
///
/// Sign: `[selector][message]`. Import: `[selector][edit]*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeysCase<'a> {
    Sign {
        algorithm: AlgorithmId,
        message: &'a [u8],
    },
    Import {
        algorithm: AlgorithmId,
        edits: Vec<Edit>,
    },
}

impl<'a> KeysCase<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&selector, rest) = data.split_first()?;
        let algorithm = algorithm(selector);
        if selector & 2 == 0 {
            return Some(Self::Sign {
                algorithm,
                message: rest,
            });
        }
        let edits = rest
            .chunks_exact(4)
            .map(|e| {
                let (position, value) = (u16::from_be_bytes([e[1], e[2]]), e[3]);
                match e[0] & 3 {
                    0 => Edit::XorPrivate {
                        at: position,
                        with: value,
                    },
                    1 => Edit::XorPublic {
                        at: position,
                        with: value,
                    },
                    2 => Edit::ResizePrivate {
                        to: position,
                        fill: value,
                    },
                    _ => Edit::ResizePublic {
                        to: position,
                        fill: value,
                    },
                }
            })
            .collect();
        Some(Self::Import { algorithm, edits })
    }
}

/// How far past its length a key can be resized.
const GROW: usize = 64;

fn xor(bytes: &mut [u8], at: u16, with: u8) {
    if !bytes.is_empty() {
        let at = usize::from(at) % bytes.len();
        bytes[at] ^= with;
    }
}

fn resize(bytes: &mut Vec<u8>, to: u16, fill: u8) {
    let to = usize::from(to) % (bytes.len() + GROW + 1);
    bytes.resize(to, fill);
}

pub fn apply(edits: &[Edit], private: &mut Vec<u8>, public: &mut Vec<u8>) {
    for edit in edits {
        match *edit {
            Edit::XorPrivate { at, with } => xor(private, at, with),
            Edit::XorPublic { at, with } => xor(public, at, with),
            Edit::ResizePrivate { to, fill } => resize(private, to, fill),
            Edit::ResizePublic { to, fill } => resize(public, to, fill),
        }
    }
}
