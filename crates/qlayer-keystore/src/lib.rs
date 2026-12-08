//! Encrypted key file, format `qlayerKeystore` 1 (decision D-10).
//!
//! ```text
//! file       = JCS(document) || "\n"            exact bytes; any other encoding is rejected
//! document   = header fields + "ciphertext"
//! key        = Argon2id v19 (memoryKiB, iterations, parallelism)(passphrase, salt) -> 32 bytes
//! ciphertext = XChaCha20-Poly1305(key, nonce,
//!                  plaintext = serialized private key,
//!                  aad       = "QLAYER:KEYSTORE:v1\n" || JCS(document without "ciphertext"))
//! keyId      = SHA-256(public key)              same value as QLP-001 `key.id`
//! ```
//!
//! Every header field is authenticated as associated data and the file must be byte-for-byte
//! canonical, so changing any single byte of a stored file makes it unreadable.
//!
//! This crate does no signature cryptography and links no native code. It never sees a
//! private key except as the opaque plaintext passed to [`seal`] and returned by [`open`];
//! only `qlayer-crypto-worker` calls those two. [`inspect`] needs no passphrase and is what
//! the CLI uses to list keys.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use qlayer_proof::{b64, is_rfc3339_utc_seconds, jcs, key_id, strict, unb64};
use qlayer_types::AlgorithmId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

pub const FORMAT_VERSION: u64 = 1;
pub const AAD_PREFIX: &[u8] = b"QLAYER:KEYSTORE:v1\n";
pub const FILE_SUFFIX: &str = ".qkey.json";
pub const MAX_FILE_BYTES: usize = 64 * 1024;
pub const MIN_PASSPHRASE_BYTES: usize = 12;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
pub const MAX_LABEL_CHARS: usize = 64;

const KDF_NAME: &str = "argon2id";
const KDF_VERSION: u64 = 0x13;
const CIPHER_NAME: &str = "xchacha20-poly1305";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const KEY_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const MAX_KEY_BYTES: usize = 16 * 1024;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// 64 MiB and 3 passes (the memory and time of RFC 9106's second recommended option),
    /// with one lane: this implementation computes lanes one after another, so more lanes
    /// would help an attacker with parallel hardware and not the user.
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
    };
}

/// Range a file's KDF parameters must fall in before any derivation work is done for it.
/// The lower bound refuses files weaker than OWASP's minimum for Argon2id; the upper bound
/// stops a crafted file from demanding gigabytes of memory.
#[derive(Clone, Copy, Debug)]
pub struct KdfLimits {
    pub min: KdfParams,
    pub max: KdfParams,
}

impl KdfLimits {
    pub const STANDARD: Self = Self {
        min: KdfParams {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        },
        max: KdfParams {
            memory_kib: 1024 * 1024,
            iterations: 16,
            parallelism: 8,
        },
    };
    fn allows(&self, p: KdfParams) -> bool {
        (self.min.memory_kib..=self.max.memory_kib).contains(&p.memory_kib)
            && (self.min.iterations..=self.max.iterations).contains(&p.iterations)
            && (self.min.parallelism..=self.max.parallelism).contains(&p.parallelism)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeystoreError {
    #[error("keystore file is malformed: {0}")]
    Malformed(String),
    #[error("keystore file uses unsupported parameters: {0}")]
    Unsupported(String),
    /// The AEAD tag did not verify. A wrong passphrase and a modified file are
    /// indistinguishable here by design.
    #[error("wrong passphrase, or the keystore file was modified")]
    Authentication,
    #[error("passphrase must be {MIN_PASSPHRASE_BYTES} to {MAX_PASSPHRASE_BYTES} bytes")]
    Passphrase,
    #[error("invalid key metadata: {0}")]
    Metadata(String),
    #[error("OS entropy unavailable")]
    Entropy,
    #[error("key derivation or encryption failed")]
    Crypto,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    name: String,
    version: u64,
    #[serde(rename = "memoryKiB")]
    memory_kib: u64,
    iterations: u64,
    parallelism: u64,
    salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cipher {
    name: String,
    nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Document {
    qlayer_keystore: u64,
    key_id: String,
    algorithm: String,
    public_key: String,
    label: String,
    created_at: String,
    kdf: Kdf,
    cipher: Cipher,
    ciphertext: String,
}

/// Public description of a stored key. Nothing here is secret. Values returned by
/// [`inspect`] are self-consistent (`key_id` matches `public_key`) but are authenticated
/// against the private key only once the file has been opened with its passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub key_id: String,
    pub algorithm: AlgorithmId,
    pub public_key: Vec<u8>,
    pub label: String,
    pub created_at: String,
    pub kdf: KdfParams,
}

/// Metadata for a key about to be sealed.
#[derive(Clone, Copy, Debug)]
pub struct NewKey<'a> {
    pub algorithm: AlgorithmId,
    pub public_key: &'a [u8],
    pub label: &'a str,
    /// `YYYY-MM-DDTHH:MM:SSZ`
    pub created_at: &'a str,
}

/// File name for a key id (`0x` + 64 hex): `<64 hex>.qkey.json`.
pub fn file_name(key_id: &str) -> Option<String> {
    let hex = key_id.strip_prefix("0x")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| format!("{hex}{FILE_SUFFIX}"))
}

pub fn validate_label(label: &str) -> Result<(), KeystoreError> {
    if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
        return Err(KeystoreError::Metadata(format!(
            "label must be at most {MAX_LABEL_CHARS} characters with no control characters"
        )));
    }
    Ok(())
}

fn malformed<T>(msg: impl Into<String>) -> Result<T, KeystoreError> {
    Err(KeystoreError::Malformed(msg.into()))
}

fn canonical(doc: &Document) -> Result<String, KeystoreError> {
    let v = serde_json::to_value(doc).map_err(|e| KeystoreError::Malformed(e.to_string()))?;
    jcs::canonicalize(&v).map_err(|e| KeystoreError::Malformed(e.to_string()))
}

/// Associated data: every field except the ciphertext itself.
fn associated_data(doc: &Document) -> Result<Vec<u8>, KeystoreError> {
    let mut v = serde_json::to_value(doc).map_err(|e| KeystoreError::Malformed(e.to_string()))?;
    match &mut v {
        Value::Object(m) => {
            m.remove("ciphertext");
        }
        _ => return malformed("document is not an object"),
    }
    let mut out = AAD_PREFIX.to_vec();
    out.extend_from_slice(
        jcs::canonicalize(&v)
            .map_err(|e| KeystoreError::Malformed(e.to_string()))?
            .as_bytes(),
    );
    Ok(out)
}

/// Decodes base64url and insists on the one canonical spelling of those bytes.
fn decode(field: &str, s: &str) -> Result<Vec<u8>, KeystoreError> {
    match unb64(s) {
        Ok(bytes) if b64(&bytes) == s => Ok(bytes),
        _ => malformed(format!("{field} is not canonical base64url")),
    }
}

fn derive(
    passphrase: &[u8],
    salt: &[u8],
    p: KdfParams,
) -> Result<Zeroizing<[u8; KEY_BYTES]>, KeystoreError> {
    let params = Params::new(p.memory_kib, p.iterations, p.parallelism, Some(KEY_BYTES))
        .map_err(|_| KeystoreError::Crypto)?;
    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|_| KeystoreError::Crypto)?;
    Ok(out)
}

/// Encrypts `private_key` under `passphrase` and returns the complete file bytes.
/// Salt and nonce come from the OS CSPRNG; nothing is written to disk here.
pub fn seal(
    key: &NewKey<'_>,
    private_key: &[u8],
    passphrase: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut salt).map_err(|_| KeystoreError::Entropy)?;
    getrandom::fill(&mut nonce).map_err(|_| KeystoreError::Entropy)?;
    seal_with(
        key,
        private_key,
        passphrase,
        KdfParams::DEFAULT,
        &salt,
        &nonce,
    )
}

fn seal_with(
    key: &NewKey<'_>,
    private_key: &[u8],
    passphrase: &[u8],
    params: KdfParams,
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, KeystoreError> {
    if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&passphrase.len()) {
        return Err(KeystoreError::Passphrase);
    }
    validate_label(key.label)?;
    if !is_rfc3339_utc_seconds(key.created_at) {
        return Err(KeystoreError::Metadata(
            "createdAt must be YYYY-MM-DDTHH:MM:SSZ".into(),
        ));
    }
    if key.public_key.is_empty() || key.public_key.len() > MAX_KEY_BYTES {
        return Err(KeystoreError::Metadata(
            "public key size out of range".into(),
        ));
    }
    if private_key.is_empty() || private_key.len() > MAX_KEY_BYTES {
        return Err(KeystoreError::Metadata(
            "private key size out of range".into(),
        ));
    }
    let mut doc = Document {
        qlayer_keystore: FORMAT_VERSION,
        key_id: key_id(key.public_key),
        algorithm: key.algorithm.to_string(),
        public_key: b64(key.public_key),
        label: key.label.to_owned(),
        created_at: key.created_at.to_owned(),
        kdf: Kdf {
            name: KDF_NAME.into(),
            version: KDF_VERSION,
            memory_kib: params.memory_kib.into(),
            iterations: params.iterations.into(),
            parallelism: params.parallelism.into(),
            salt: b64(salt),
        },
        cipher: Cipher {
            name: CIPHER_NAME.into(),
            nonce: b64(nonce),
        },
        ciphertext: String::new(),
    };
    let aad = associated_data(&doc)?;
    let k = derive(passphrase, salt, params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&k[..]).map_err(|_| KeystoreError::Crypto)?;
    let ct = cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: private_key,
                aad: &aad,
            },
        )
        .map_err(|_| KeystoreError::Crypto)?;
    doc.ciphertext = b64(&ct);
    let mut file = canonical(&doc)?.into_bytes();
    file.push(b'\n');
    Ok(file)
}

struct Parsed {
    info: KeyInfo,
    doc: Document,
    salt: Vec<u8>,
    nonce: [u8; NONCE_BYTES],
    ciphertext: Vec<u8>,
}

fn parse(file: &[u8], limits: KdfLimits) -> Result<Parsed, KeystoreError> {
    if file.len() > MAX_FILE_BYTES {
        return malformed(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    let v = strict::parse(file).map_err(|e| KeystoreError::Malformed(e.to_string()))?;
    let doc: Document =
        serde_json::from_value(v).map_err(|e| KeystoreError::Malformed(e.to_string()))?;
    // Byte-exact canonical form: one spelling per document, so whitespace, key order,
    // escapes and the trailing newline cannot vary.
    let mut expected = canonical(&doc)?.into_bytes();
    expected.push(b'\n');
    if expected != file {
        return malformed("not in canonical form");
    }
    if doc.qlayer_keystore != FORMAT_VERSION {
        return Err(KeystoreError::Unsupported(format!(
            "format version {}",
            doc.qlayer_keystore
        )));
    }
    let Some(algorithm) = AlgorithmId::parse(&doc.algorithm) else {
        return Err(KeystoreError::Unsupported(format!(
            "algorithm {:?}",
            doc.algorithm
        )));
    };
    let public_key = decode("publicKey", &doc.public_key)?;
    if public_key.is_empty() || public_key.len() > MAX_KEY_BYTES {
        return malformed("public key size out of range");
    }
    if key_id(&public_key) != doc.key_id {
        return malformed("keyId is not the SHA-256 of publicKey");
    }
    validate_label(&doc.label).map_err(|_| KeystoreError::Malformed("invalid label".into()))?;
    if !is_rfc3339_utc_seconds(&doc.created_at) {
        return malformed("createdAt must be YYYY-MM-DDTHH:MM:SSZ");
    }
    if doc.kdf.name != KDF_NAME || doc.kdf.version != KDF_VERSION {
        return Err(KeystoreError::Unsupported(format!(
            "kdf {:?} version {}",
            doc.kdf.name, doc.kdf.version
        )));
    }
    let as_u32 = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    let kdf = KdfParams {
        memory_kib: as_u32(doc.kdf.memory_kib),
        iterations: as_u32(doc.kdf.iterations),
        parallelism: as_u32(doc.kdf.parallelism),
    };
    if !limits.allows(kdf) {
        return Err(KeystoreError::Unsupported(
            "kdf cost parameters outside the accepted range".into(),
        ));
    }
    let salt = decode("kdf.salt", &doc.kdf.salt)?;
    if salt.len() != SALT_BYTES {
        return malformed("kdf.salt must be 16 bytes");
    }
    if doc.cipher.name != CIPHER_NAME {
        return Err(KeystoreError::Unsupported(format!(
            "cipher {:?}",
            doc.cipher.name
        )));
    }
    let Ok(nonce) = <[u8; NONCE_BYTES]>::try_from(decode("cipher.nonce", &doc.cipher.nonce)?)
    else {
        return malformed("cipher.nonce must be 24 bytes");
    };
    let ciphertext = decode("ciphertext", &doc.ciphertext)?;
    if ciphertext.len() <= TAG_BYTES || ciphertext.len() > MAX_KEY_BYTES + TAG_BYTES {
        return malformed("ciphertext size out of range");
    }
    Ok(Parsed {
        info: KeyInfo {
            key_id: doc.key_id.clone(),
            algorithm,
            public_key,
            label: doc.label.clone(),
            created_at: doc.created_at.clone(),
            kdf,
        },
        doc,
        salt,
        nonce,
        ciphertext,
    })
}

/// Reads the public description of a key file. Needs no passphrase and decrypts nothing.
pub fn inspect(file: &[u8]) -> Result<KeyInfo, KeystoreError> {
    parse(file, KdfLimits::STANDARD).map(|p| p.info)
}

/// Decrypts a key file. On success the header is authentic and the returned bytes are the
/// private key that was sealed; the buffer is wiped when dropped.
pub fn open(
    file: &[u8],
    passphrase: &[u8],
) -> Result<(KeyInfo, Zeroizing<Vec<u8>>), KeystoreError> {
    open_with(file, passphrase, KdfLimits::STANDARD)
}

fn open_with(
    file: &[u8],
    passphrase: &[u8],
    limits: KdfLimits,
) -> Result<(KeyInfo, Zeroizing<Vec<u8>>), KeystoreError> {
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(KeystoreError::Passphrase);
    }
    let p = parse(file, limits)?;
    let aad = associated_data(&p.doc)?;
    let k = derive(passphrase, &p.salt, p.info.kdf)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&k[..]).map_err(|_| KeystoreError::Crypto)?;
    let plain = cipher
        .decrypt(
            &XNonce::from(p.nonce),
            Payload {
                msg: &p.ciphertext,
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| KeystoreError::Authentication)?;
    Ok((p.info, plain))
}

#[cfg(test)]
mod tests;
