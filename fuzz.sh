#!/usr/bin/env bash
# Runs one cargo-fuzz target for a fixed time and prints libFuzzer's summary.
#
#   ./fuzz.sh ipc_frames [seconds]    worker IPC frames and messages (Rust only)
#   ./fuzz.sh ffi_verify [seconds]    untrusted public key, message, signature -> native verify
#   ./fuzz.sh ffi_keys   [seconds]    sign/verify round trips and import of changed key pairs
#
# Needs a nightly toolchain and cargo-fuzz (cargo install cargo-fuzz). The FFI targets also
# need the instrumented SDK copy: native/build-dap-sdk-fuzz.sh (clang).
#
# The targets run without AddressSanitizer by default (QLAYER_FUZZ_SANITIZER=none): on
# macOS 26.5 the sanitizer runtime of the nightly toolchain does not get past start-up. Set
# QLAYER_FUZZ_SANITIZER=address where it works. The C code of the FFI targets carries its own
# trapping checks either way (see native/build-dap-sdk-fuzz.sh).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:?usage: fuzz.sh <ipc_frames|ffi_verify|ffi_keys> [seconds]}"; SECONDS_TO_RUN="${2:-3600}"
SANITIZER="${QLAYER_FUZZ_SANITIZER:-none}"
case "$TARGET" in
  ipc_frames) CRATE="$HERE/crates/qlayer-crypto"; MAX_LEN=4096 ;;
  ffi_verify|ffi_keys)
    CRATE="$HERE/crates/cellframe-adapter"; MAX_LEN=8192
    DAP="$HERE/native/.dap-fuzz"
    [ -f "$DAP/cflags" ] || { echo "run native/build-dap-sdk-fuzz.sh first" >&2; exit 1; }
    export QLAYER_DAP_DIR="$DAP"
    CFLAGS="$(cat "$DAP/cflags")"; export CFLAGS
    ;;
  *) echo "unknown target $TARGET" >&2; exit 1 ;;
esac
cd "$CRATE"
mkdir -p "fuzz/corpus/$TARGET"
exec cargo +nightly fuzz run -s "$SANITIZER" "$TARGET" "fuzz/corpus/$TARGET" "fuzz/seeds/$TARGET" -- \
  -max_total_time="$SECONDS_TO_RUN" -max_len="$MAX_LEN" -timeout=20 -rss_limit_mb=2048 -print_final_stats=1
