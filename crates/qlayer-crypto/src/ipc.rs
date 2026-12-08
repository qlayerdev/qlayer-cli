//! Length-prefixed JSON frames: u32 big-endian length, then UTF-8 JSON body.
//! The length is checked against [`MAX_FRAME`] before any allocation.
//!
//! Protocol 2 adds the keystore operations. No frame in either direction can carry a
//! private key or a passphrase: there is no reply type for key material, and a request
//! names only *where* the worker reads the passphrase ([`PassphraseSource`]).
use crate::{Capabilities, CryptoError, KeyHandle, VerificationOutcome};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use qlayer_types::AlgorithmId;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_MESSAGE: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Capabilities {},
    Keygen {
        algorithm: AlgorithmId,
    },
    PublicKey {
        key: KeyHandle,
    },
    Sign {
        key: KeyHandle,
        message: Bytes,
    },
    Verify {
        algorithm: AlgorithmId,
        public_key: Bytes,
        message: Bytes,
        signature: Bytes,
    },
    Destroy {
        key: KeyHandle,
    },
    /// Generate a key, encrypt it and store it in `dir`. The key stays loaded.
    KeystoreCreate {
        algorithm: AlgorithmId,
        dir: String,
        label: String,
        passphrase: PassphraseSource,
    },
    /// Decrypt the key file at `path` and load the key.
    KeystoreOpen {
        path: String,
        passphrase: PassphraseSource,
    },
}

/// Where the worker reads a keystore passphrase. The passphrase is never part of a frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum PassphraseSource {
    /// Ask on the controlling terminal with echo off.
    Tty {},
    /// Read a file the user prepared; it must be readable by its owner only.
    File { path: String },
}

/// A key held in the keystore and loaded in the worker. Public information only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredKey {
    pub key: KeyHandle,
    pub key_id: String,
    pub algorithm: AlgorithmId,
    pub public_key: Bytes,
    pub label: String,
    pub created_at: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub id: u64,
    pub call: Op,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Capabilities(Capabilities),
    Key(KeyHandle),
    Bytes(Bytes),
    Verified(VerificationOutcome),
    Done,
    StoredKey(StoredKey),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    pub id: u64,
    pub result: Result<Reply, CryptoError>,
}

/// Base64 (standard) byte string on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);
impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}
impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(&self.0))
    }
}
impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() > MAX_FRAME {
            return Err(serde::de::Error::custom("byte string too long"));
        }
        B64.decode(s).map(Bytes).map_err(serde::de::Error::custom)
    }
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    w.write_all(&(body.len() as u32).to_be_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Returns Ok(None) on clean EOF before a frame starts.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length out of bounds",
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_round_trip_and_bounds() {
        let req = Request {
            v: 1,
            id: 7,
            call: Op::Sign {
                key: KeyHandle(3),
                message: Bytes(vec![1, 2, 3]),
            },
        };
        let mut buf = vec![];
        write_frame(&mut buf, &req).unwrap();
        let body = read_frame(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Request>(&body).unwrap(), req);
        // exact wire shape the worker receives
        let wire: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wire["call"]["op"], "sign");
        assert_eq!(wire["call"]["message"], "AQID");
        // oversize length prefix rejected before allocation
        let bad = [0xffu8, 0xff, 0xff, 0xff];
        assert!(read_frame(&mut bad.as_slice()).is_err());
        let zero = [0u8; 4];
        assert!(read_frame(&mut zero.as_slice()).is_err());
        assert!(read_frame(&mut [].as_slice()).unwrap().is_none());
        // truncated body
        assert!(read_frame(&mut [0, 0, 0, 9, b'{'].as_slice()).is_err());
    }
    #[test]
    fn unknown_ops_and_fields_rejected() {
        assert!(
            serde_json::from_str::<Request>(
                r#"{"v":1,"id":1,"call":{"op":"export_private_key","key":1}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Request>(r#"{"v":1,"id":1,"call":{"op":"capabilities","x":1}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<Request>(r#"{"v":1,"id":1,"call":{"op":"capabilities"},"x":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<Request>(r#"{"v":1,"id":1,"call":{"op":"capabilities"}}"#)
                .is_ok()
        );
    }
    #[test]
    fn keystore_ops_wire_shape_carries_no_secret_fields() {
        let req = Request {
            v: PROTOCOL_VERSION,
            id: 1,
            call: Op::KeystoreCreate {
                algorithm: AlgorithmId::CellframeFalcon,
                dir: "/keys".into(),
                label: "main".into(),
                passphrase: PassphraseSource::Tty {},
            },
        };
        let wire = serde_json::to_value(&req).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"v": 2, "id": 1, "call": {
                "op": "keystore_create",
                "algorithm": "cellframe-dap/falcon/sha3-256/dap-sign-v1",
                "dir": "/keys", "label": "main", "passphrase": {"from": "tty"}}})
        );
        assert_eq!(serde_json::from_value::<Request>(wire).unwrap(), req);
        let open: Request = serde_json::from_str(
            r#"{"v":2,"id":2,"call":{"op":"keystore_open","path":"/keys/k.qkey.json","passphrase":{"from":"file","path":"/run/pass"}}}"#,
        )
        .unwrap();
        assert!(matches!(open.call, Op::KeystoreOpen { .. }));
        // A passphrase (or anything else) cannot be smuggled into a request.
        for bad in [
            r#"{"v":2,"id":1,"call":{"op":"keystore_open","path":"/k","passphrase":{"from":"tty","value":"hunter2hunter2"}}}"#,
            r#"{"v":2,"id":1,"call":{"op":"keystore_open","path":"/k","passphrase":"hunter2hunter2"}}"#,
            r#"{"v":2,"id":1,"call":{"op":"keystore_open","path":"/k","passphrase":{"from":"inline","value":"x"}}}"#,
            r#"{"v":2,"id":1,"call":{"op":"keystore_open","path":"/k","passphrase":{"from":"tty"},"private_key":"AA"}}"#,
            r#"{"v":2,"id":1,"call":{"op":"keystore_export","key":1}}"#,
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn debug_never_prints_bytes() {
        assert_eq!(format!("{:?}", Bytes(vec![9; 32])), "Bytes(32 bytes)");
    }
}
