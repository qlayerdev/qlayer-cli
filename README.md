# qlayer

The QLAYER command line. It creates post-quantum signing keys (CRYSTALS-Dilithium or Falcon), signs files into QLP-001 proof bundles, and verifies them, offline or against the QLAYER registries on Robinhood Chain testnet.

> **Experimental, not audited.** This is testnet software. The cryptography comes from the Cellframe DAP SDK, run in a separate worker process. Neither the SDK nor this code has had an independent security audit. Do not protect anything of value with it.

- **Keys stay local.** They are encrypted on disk under a passphrase (Argon2id + XChaCha20-Poly1305). Only the worker process holds a decrypted key, and the passphrase never passes through `qlayer` itself.
- **No wallet, no transactions.** The CLI reads the chain but sends nothing. Registering a key or anchoring a proof is done by the identity's controller, with their own wallet, on [qlayer.xyz](https://qlayer.xyz).
- **Every check reported.** `verify` lists each check separately (structure, payload hash, signature, and with `--chain` the key binding and the anchor), so a failure says exactly what failed.

## Install

```sh
npm install -g qlayer
qlayer doctor
```

Prebuilt binaries:

| Platform | Package |
|---|---|
| macOS 13+ on Apple silicon | `qlayer-darwin-arm64` |
| Linux x86_64, glibc 2.35+ (Ubuntu 22.04, Debian 12 and later) | `qlayer-linux-x64` |

npm installs the right one automatically as an optional dependency of `qlayer`. Other platforms, including Intel Macs, Windows and musl-based Linux, need to [build from source](#build-from-source).

To run it without a global install:

```sh
npx qlayer doctor
```

**Without npm.** Each [GitHub release](https://github.com/qlayerdev/qlayer-cli/releases) has a `qlayer-v<version>-<platform>.tar.gz` and a `SHA256SUMS` file. Unpack the archive and keep `qlayer` and `qlayer-crypto-worker` in the same directory on your `PATH`:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf qlayer-v0.1.0-darwin-arm64.tar.gz
sudo install -m 755 qlayer-v0.1.0-darwin-arm64/qlayer qlayer-v0.1.0-darwin-arm64/qlayer-crypto-worker /usr/local/bin/
# macOS marks files downloaded by a browser; the binaries are not notarized:
xattr -d com.apple.quarantine /usr/local/bin/qlayer /usr/local/bin/qlayer-crypto-worker
```

## Quick start

```sh
qlayer doctor                                   # starts the worker and reports what it provides

# one-time key: generated for this signature and destroyed afterwards
echo "hello" > note.txt
qlayer sign --payload note.txt --out note.proof.json --media-type text/plain
qlayer verify note.proof.json --payload note.txt
```

### Stored keys

```sh
qlayer key new --label main                     # asks for a passphrase on the terminal
qlayer key list                                 # no passphrase needed
qlayer key show <key id> --unlock               # checks the passphrase and the key file
qlayer sign --key <key id> --payload note.txt --out note.proof.json
```

A key id can be shortened to any unique prefix of at least 8 hex digits. Keys are stored in `~/.qlayer/keys`, one encrypted file per key (change it with `--keystore` or `$QLAYER_KEYSTORE`). **There is no recovery.** Back up the key file and keep the passphrase; losing either loses the key.

For scripts, `--passphrase-file` reads the passphrase from a file that only its owner can read.

### Identity on Robinhood Chain testnet

A QLAYER identity (QID) is created by a wallet on [qlayer.xyz/identity](https://qlayer.xyz/identity). Its post-quantum keys are registered against it:

```sh
# 1. The key signs a request naming the identity, registry, chain and key version.
qlayer key request --key <key id> --qid <qid> --out main.qkeyreq.json
qlayer key check main.qkeyreq.json --chain

# 2. The identity's controller uploads main.qkeyreq.json on qlayer.xyz/identity and
#    registers it with their wallet. The CLI sends nothing.

# 3. Sign as the identity. The key must be its active key in the registry.
qlayer sign --qid <qid> --key <key id> --payload report.pdf --out report.proof.json

# 4. Anchor the proof on qlayer.xyz/anchor (wallet), then verify against the chain.
qlayer verify report.proof.json --payload report.pdf --chain
```

With `--chain`, `verify` exits with status 0 only if the key binding and the anchor checks pass as well.

The built-in deployment record points at the registries on Robinhood Chain testnet (chain id 46630):

| Contract | Address |
|---|---|
| QIdentityKeyRegistry | `0x4831Ca754ddd299E916b600D47377ae2d90a4df0` |
| QProofRegistry | `0x278e5E1869dA081659f0c24eEE7ca7A5AdC8341a` |

Their source is in [qlayerdev/qlayer-contracts](https://github.com/qlayerdev/qlayer-contracts). To use another deployment, pass `--deployment <record.json>` or set `$QLAYER_DEPLOYMENT`. `--rpc-url` or `$QLAYER_RPC_URL` replaces the public RPC endpoint. `--finality latest|safe|finalized` sets how settled the block that is read must be.

### Other commands

```sh
qlayer bench --iterations 50                    # keygen/sign/verify timings on this machine, as JSON
qlayer <command> --help
```

## Configuration

| Variable | Used for |
|---|---|
| `QLAYER_KEYSTORE` | Keystore directory (default `~/.qlayer/keys`) |
| `QLAYER_DEPLOYMENT` | Deployment record to use instead of the built-in testnet one |
| `QLAYER_RPC_URL` | JSON-RPC endpoint (https, or http on localhost) |
| `QLAYER_WORKER` | Path to `qlayer-crypto-worker` (default: next to the `qlayer` binary) |

## Build from source

You need Rust (the version in `rust-toolchain.toml`, installed by rustup), git, cmake 3.10 or later, a C compiler and xsltproc. These steps are tested on Linux x86_64 and macOS on Apple silicon.

```sh
git clone https://github.com/qlayerdev/qlayer-cli && cd qlayer-cli
./native/build-dap-sdk.sh                       # fetches and builds the pinned Cellframe DAP SDK
cargo build --release --locked -p qlayer-cli -p qlayer-crypto-worker
target/release/qlayer doctor
```

`build-dap-sdk.sh` builds one exact commit of the SDK and checks it. On x86_64 the SDK compiles its Keccak code for the build machine's CPU (`-march=native`). Set `QLAYER_XKCP=plainc` to build the portable C version instead; the releases do this.

`cargo build` without the SDK still builds the CLI and libraries, but then `qlayer doctor` reports the worker as unavailable. No other provider is substituted.

### Tests and checks

```sh
cargo test --workspace --locked                 # the chain tests need anvil and cast (Foundry) on PATH
./native/cellframe-shim/run-harness.sh          # the C shim under ASan + UBSan
cargo audit && cargo deny check                 # advisories, licences, banned crates
./native/build-dap-sdk-fuzz.sh && ./fuzz.sh ipc_frames 600   # fuzzing (nightly + clang)
```

### Releases

Pushing a tag `v<version>` that matches the version in `Cargo.toml` runs `.github/workflows/release.yml`. The workflow:

1. Builds and tests both platforms.
2. Creates a GitHub release with the archives and `SHA256SUMS`.
3. Publishes the npm packages with provenance.

`npm/scripts/package.mjs` assembles the packages.

The Linux build is required. If GitHub has no macOS runner for the macOS job, the release still goes out with the Linux package and the `qlayer` launcher. The macOS package is then added from a Mac with Apple silicon: check out the tag and run `npm/scripts/publish-darwin.sh`. The script runs the same tests and install check as CI. It then publishes `qlayer-darwin-arm64` and adds the macOS archive to the release and to `SHA256SUMS`. A package published this way has no npm provenance attestation.

## Licence

GPL-3.0-or-later; see [LICENSE](LICENSE). The binaries statically link the Cellframe DAP SDK, which is GPL-3.0-or-later. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists everything else they contain and where its corresponding source is. Every release archive and npm package also includes the licence texts and `THIRD_PARTY_LICENSES.txt`, which lists every Rust crate compiled in.

QLAYER is not affiliated with or endorsed by Robinhood or Cellframe.
