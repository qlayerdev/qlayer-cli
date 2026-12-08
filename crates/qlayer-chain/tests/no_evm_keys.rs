//! Acceptance rule of the MVP flow: no EVM key in the CLI or on the server. The controller's
//! wallet signs and sends every registry transaction; this workspace only reads the chain.
//!
//! Checked on the workspace itself: no local-signer crate is in the lock file, and no shipped
//! source file (`crates/*/src`) names an API that signs or sends an EVM transaction. Test
//! files are not scanned: they act as the controller through a local dev chain's own
//! unlocked accounts. `alloy-signer` (traits) and
//! `k256` (signature recovery in Alloy's consensus types) are transitive dependencies of the
//! read-only provider and are expected; nothing here constructs a signer from them.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                rust_sources(&path, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_workspace_cannot_hold_an_evm_key_or_send_a_transaction() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let lock = fs::read_to_string(workspace.join("Cargo.lock")).expect("Cargo.lock");
    for crate_name in [
        "alloy-signer-local",
        "alloy-signer-ledger",
        "alloy-signer-trezor",
        "alloy-signer-aws",
        "alloy-signer-gcp",
        "alloy-node-bindings",
        "eth-keystore",
        "coins-bip32",
        "coins-bip39",
        "ethers-signers",
    ] {
        assert!(
            !lock.contains(&format!("name = \"{crate_name}\"")),
            "{crate_name} is in Cargo.lock: the workspace must not be able to hold an EVM key"
        );
    }

    let mut sources = Vec::new();
    rust_sources(&workspace.join("crates"), &mut sources);
    sources.retain(|path| path.components().any(|part| part.as_os_str() == "src"));
    assert!(sources.len() > 20, "expected to scan the workspace sources");
    // Spelled in pieces so this file would not match itself if tests were ever scanned too.
    let needles = [
        ["send_", "transaction"].concat(),
        ["send_raw_", "transaction"].concat(),
        ["eth_send", "Transaction"].concat(),
        ["eth_sendRaw", "Transaction"].concat(),
        ["PrivateKey", "Signer"].concat(),
        ["Local", "Signer"].concat(),
        ["Ethereum", "Wallet"].concat(),
        ["Mnemonic", "Builder"].concat(),
        ["sign_", "transaction"].concat(),
        ["Transaction", "Request"].concat(),
    ];
    for path in sources {
        let text = fs::read_to_string(&path).expect("read source file");
        for needle in &needles {
            assert!(
                !text.contains(needle.as_str()),
                "{} mentions `{needle}`",
                path.display()
            );
        }
    }
}
