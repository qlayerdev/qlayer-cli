//! Keystore operations (decision D-10). This is the only code outside the native library
//! that ever holds a plaintext private key or a passphrase, and the only file I/O the
//! worker performs. Both secrets live in buffers that are wiped on drop, and neither is
//! ever put into a reply, an error message or stderr.
use cellframe_adapter::CellframeProvider;
use qlayer_crypto::ipc::{Bytes, PassphraseSource, StoredKey};
use qlayer_crypto::{CryptoError, CryptoProvider, KeyHandle};
use qlayer_keystore::{self as ks, KeystoreError};
use qlayer_types::AlgorithmId;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

fn err(msg: impl Into<String>) -> CryptoError {
    CryptoError::Keystore(msg.into())
}

fn ks_err(e: KeystoreError) -> CryptoError {
    match e {
        KeystoreError::Authentication => CryptoError::KeystoreAuthentication,
        other => err(other.to_string()),
    }
}

/// Requests name files by absolute path with no `..`, so the worker never resolves a path
/// against its own working directory.
fn absolute(p: &str) -> Result<&Path, CryptoError> {
    let path = Path::new(p);
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(err("paths must be absolute and must not contain `..`"));
    }
    Ok(path)
}

/// Reads at most `max` bytes of a regular file without following a symlink at `path`.
/// The buffer is allocated once at full size and wiped on drop, so no stray copy of a
/// secret is left behind by reallocation.
fn read_bounded(path: &Path, max: usize, what: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let meta = fs::symlink_metadata(path).map_err(|e| err(format!("{what}: {e}")))?;
    if !meta.is_file() {
        return Err(err(format!("{what} is not a regular file")));
    }
    let mut f = File::open(path).map_err(|e| err(format!("{what}: {e}")))?;
    let mut buf = Zeroizing::new(vec![0u8; max + 1]);
    let mut n = 0;
    loop {
        match f
            .read(&mut buf[n..])
            .map_err(|e| err(format!("{what}: {e}")))?
        {
            0 => break,
            r => n += r,
        }
        if n > max {
            return Err(err(format!("{what} is larger than {max} bytes")));
        }
    }
    buf.truncate(n);
    Ok(buf)
}

fn passphrase_from_file(path: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let path = absolute(path)?;
    let mode = fs::symlink_metadata(path)
        .map_err(|e| err(format!("passphrase file: {e}")))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(err(
            "passphrase file is readable by group or others; restrict it to its owner (chmod 600)",
        ));
    }
    // One trailing line ending is not part of the passphrase.
    let mut buf = read_bounded(path, ks::MAX_PASSPHRASE_BYTES + 2, "passphrase file")?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(buf)
}

fn prompt(text: &str) -> Result<Zeroizing<String>, CryptoError> {
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|e| {
            err(format!(
                "cannot read the passphrase from the terminal ({e}); use a passphrase file when no terminal is attached"
            ))
        })
}

fn check_new_passphrase(len: usize) -> Result<(), CryptoError> {
    if (ks::MIN_PASSPHRASE_BYTES..=ks::MAX_PASSPHRASE_BYTES).contains(&len) {
        Ok(())
    } else {
        Err(ks_err(KeystoreError::Passphrase))
    }
}

/// The passphrase is used exactly as typed or stored (UTF-8 bytes, no normalization).
fn passphrase(
    source: &PassphraseSource,
    prompt_text: &str,
    new: bool,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let pass = match source {
        PassphraseSource::File { path } => passphrase_from_file(path)?,
        PassphraseSource::Tty {} => {
            let first = prompt(prompt_text)?;
            if new {
                check_new_passphrase(first.len())?;
                let second = prompt("Repeat passphrase: ")?;
                if *first != *second {
                    return Err(err("the two passphrases do not match"));
                }
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(first.len()));
            bytes.extend_from_slice(first.as_bytes());
            bytes
        }
    };
    if new {
        check_new_passphrase(pass.len())?;
    }
    Ok(pass)
}

fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    qlayer_proof::rfc3339_utc_seconds(secs)
}

/// Writes `bytes` as a new owner-only file in `dir` and never replaces an existing one:
/// the data goes to a temporary file first and is published with a hard link, which fails
/// if the name is already taken.
fn write_new(dir: &Path, key_id: &str, bytes: &[u8]) -> Result<PathBuf, CryptoError> {
    let io = |what: &str, e: std::io::Error| err(format!("{what}: {e}"));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io("cannot create the keystore directory", e))?;
    let name = ks::file_name(key_id)
        .ok_or_else(|| CryptoError::Internal("unexpected key id form".into()))?;
    let target = dir.join(&name);
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::hard_link(&tmp, &target)
    })();
    let _ = fs::remove_file(&tmp);
    written.map_err(|e| io("cannot write the key file", e))?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(target)
}

fn utf8(path: &Path) -> Result<String, CryptoError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| err("path is not valid UTF-8"))
}

pub fn create(
    p: &mut CellframeProvider,
    algorithm: AlgorithmId,
    dir: &str,
    label: &str,
    source: &PassphraseSource,
) -> Result<StoredKey, CryptoError> {
    let dir = absolute(dir)?;
    ks::validate_label(label).map_err(ks_err)?;
    let pass = passphrase(
        source,
        &format!(
            "New keystore passphrase (at least {} characters): ",
            ks::MIN_PASSPHRASE_BYTES
        ),
        true,
    )?;
    let key = p.generate_key_pair(algorithm)?;
    let stored = seal_and_write(p, key, algorithm, dir, label, &pass);
    if stored.is_err() {
        let _ = p.destroy_key(key);
    }
    stored
}

fn seal_and_write(
    p: &mut CellframeProvider,
    key: KeyHandle,
    algorithm: AlgorithmId,
    dir: &Path,
    label: &str,
    pass: &[u8],
) -> Result<StoredKey, CryptoError> {
    let public_key = p.public_key(key)?;
    let private_key = p.export_private_key(key)?;
    let created_at = now();
    let file = ks::seal(
        &ks::NewKey {
            algorithm,
            public_key: &public_key,
            label,
            created_at: &created_at,
        },
        &private_key,
        pass,
    )
    .map_err(ks_err)?;
    // Decrypt what is about to be written and compare, so a file that cannot be read back
    // is never reported as a stored key.
    let (info, reopened) = ks::open(&file, pass).map_err(ks_err)?;
    if *reopened != *private_key || info.public_key != public_key {
        return Err(CryptoError::Internal(
            "key file did not read back correctly; nothing was stored".into(),
        ));
    }
    drop(reopened);
    drop(private_key);
    let path = write_new(dir, &info.key_id, &file)?;
    Ok(StoredKey {
        key,
        key_id: info.key_id,
        algorithm,
        public_key: Bytes(public_key),
        label: label.to_owned(),
        created_at,
        path: utf8(&path)?,
    })
}

pub fn open(
    p: &mut CellframeProvider,
    path: &str,
    source: &PassphraseSource,
) -> Result<StoredKey, CryptoError> {
    let path = absolute(path)?;
    let file = read_bounded(path, ks::MAX_FILE_BYTES, "key file")?;
    // Reject a malformed file before asking anyone for a passphrase.
    let listed = ks::inspect(&file).map_err(ks_err)?;
    let short_id = listed.key_id.get(..12).unwrap_or(&listed.key_id);
    let pass = passphrase(source, &format!("Passphrase for key {short_id}…: "), false)?;
    let (info, private_key) = ks::open(&file, &pass).map_err(ks_err)?;
    drop(pass);
    // The native shim checks the exact encoding of both halves and that they are a pair.
    let key = p.import_key(info.algorithm, &private_key, &info.public_key)?;
    drop(private_key);
    Ok(StoredKey {
        key,
        key_id: info.key_id,
        algorithm: info.algorithm,
        public_key: Bytes(info.public_key),
        label: info.label,
        created_at: info.created_at,
        path: utf8(path)?,
    })
}
