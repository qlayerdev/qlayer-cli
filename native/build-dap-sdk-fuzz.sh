#!/usr/bin/env bash
# Builds a second copy of the pinned DAP SDK for the cargo-fuzz FFI targets
# (crates/cellframe-adapter/fuzz), from the sources that build-dap-sdk.sh fetched.
#
# The C code is compiled with libFuzzer's coverage counters, so the fuzzer is guided by the
# paths taken inside the SDK and not only by the Rust adapter, and with a set of
# undefined-behaviour checks that stop the process on the spot (out-of-bounds index into an
# array of known size, object-size overflow, shift by an invalid amount, null dereference).
# Requires clang. The result is used only by the fuzz targets, never by a release build:
#
#   QLAYER_DAP_DIR="$PWD/native/.dap-fuzz" CFLAGS="$(cat native/.dap-fuzz/cflags)" \
#     cargo +nightly fuzz run ffi_verify ...
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$HERE/.dap/src"; OUT="$HERE/.dap-fuzz"
[ -d "$SRC/.git" ] || { echo "run build-dap-sdk.sh first" >&2; exit 1; }
FLAGS="-g -fno-omit-frame-pointer -fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp"
FLAGS="$FLAGS -fsanitize=bounds,object-size,shift-exponent,vla-bound,null,unreachable,builtin"
FLAGS="$FLAGS -fsanitize-trap=bounds,object-size,shift-exponent,vla-bound,null,unreachable,builtin"
mkdir -p "$OUT"
ln -sfn ../.dap/src "$OUT/src"
cmake -S "$SRC" -B "$OUT/build" -DDAPSDK_MODULES="core crypto" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_C_COMPILER="$HERE/fuzz-cc.sh" >/dev/null
QLAYER_FUZZ_CFLAGS="$FLAGS" cmake --build "$OUT/build" --target dap_crypto \
  -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)" >/dev/null
printf '%s\n' "$FLAGS" > "$OUT/cflags"
echo "instrumented DAP SDK built in $OUT/build"
