//! qlayer-crypto-worker: the only QLAYER process that links native Cellframe code.
//! Protocol: stdin/stdout frames (see qlayer_crypto::ipc). No network and no environment
//! configuration. Keys live in this process and die with it; a key outlives the process
//! only as an encrypted keystore file (see `store`), which is also the worker's only file
//! access. Private keys and passphrases never appear in a frame, in stderr or in an error.
//! Malformed frames terminate the worker (fail closed); the parent restarts it.
mod store;

use cellframe_adapter::CellframeProvider;
use qlayer_crypto::CryptoProvider;
use qlayer_crypto::ipc::{self, Bytes, Op, Reply, Request, Response};
use std::io::{self, BufReader, BufWriter};
use std::process::ExitCode;

fn handle(p: &mut CellframeProvider, op: Op) -> Result<Reply, qlayer_crypto::CryptoError> {
    Ok(match op {
        Op::Capabilities {} => Reply::Capabilities(p.capabilities()?),
        Op::Keygen { algorithm } => Reply::Key(p.generate_key_pair(algorithm)?),
        Op::PublicKey { key } => Reply::Bytes(Bytes(p.public_key(key)?)),
        Op::Sign { key, message } => {
            if message.0.len() > ipc::MAX_MESSAGE {
                return Err(qlayer_crypto::CryptoError::Malformed(
                    "message too large".into(),
                ));
            }
            Reply::Bytes(Bytes(p.sign(key, &message.0)?))
        }
        Op::Verify {
            algorithm,
            public_key,
            message,
            signature,
        } => Reply::Verified(p.verify(algorithm, &public_key.0, &message.0, &signature.0)?),
        Op::Destroy { key } => {
            p.destroy_key(key)?;
            Reply::Done
        }
        Op::KeystoreCreate {
            algorithm,
            dir,
            label,
            passphrase,
        } => Reply::StoredKey(store::create(p, algorithm, &dir, &label, &passphrase)?),
        Op::KeystoreOpen { path, passphrase } => {
            Reply::StoredKey(store::open(p, &path, &passphrase)?)
        }
    })
}

fn main() -> ExitCode {
    // Before anything else: this process will hold private keys and passphrases, and a core
    // dump would write them to disk in the clear.
    if let Err(e) = qlayer_crypto::harden::disable_core_dumps() {
        eprintln!("qlayer-crypto-worker: cannot switch off core dumps: {e}");
        return ExitCode::from(3);
    }
    let mut provider = match CellframeProvider::new() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("qlayer-crypto-worker: provider unavailable: {e}");
            return ExitCode::from(3);
        }
    };
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = BufWriter::new(io::stdout().lock());
    loop {
        let body = match ipc::read_frame(&mut input) {
            Ok(Some(b)) => b,
            Ok(None) => return ExitCode::SUCCESS, // parent closed stdin: keys dropped
            Err(e) => {
                eprintln!("qlayer-crypto-worker: bad frame: {e}");
                return ExitCode::from(2);
            }
        };
        let req: Request = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("qlayer-crypto-worker: bad request: {e}");
                return ExitCode::from(2);
            }
        };
        let result = if req.v != ipc::PROTOCOL_VERSION {
            Err(qlayer_crypto::CryptoError::Unsupported)
        } else {
            handle(&mut provider, req.call)
        };
        if ipc::write_frame(
            &mut output,
            &Response {
                v: ipc::PROTOCOL_VERSION,
                id: req.id,
                result,
            },
        )
        .is_err()
        {
            return ExitCode::from(2);
        }
    }
}
