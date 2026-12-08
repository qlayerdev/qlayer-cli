#!/usr/bin/env bash
# Builds and runs the native R0 harness against the pinned DAP SDK under ASan + UBSan.
# Linux (x86_64) and macOS (arm64) are supported; the XKCP archive name depends on the target.
# Set CC to pick the compiler. On macOS, use a compiler whose ASan runtime matches the OS: Apple
# clang 17 (Xcode 26.0) hangs inside ASan start-up on macOS 26.5, Homebrew GCC works (CC=gcc-16).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; DAP="${QLAYER_DAP_DIR:-$HERE/../.dap}"; S="$DAP/src"; B="$DAP/build"
[ -f "$B/crypto/libdap_crypto.a" ] || { echo "run ../build-dap-sdk.sh first" >&2; exit 1; }
XKCP="$(ls "$B"/crypto/XKCP/xkcp_build_src/bin/libdap-XKCP-*.a 2>/dev/null | head -n 1)"
[ -n "$XKCP" ] || { echo "XKCP archive not found under $B/crypto/XKCP" >&2; exit 1; }
INC=(-I"$S/core/include" -I"$S/core/src/unix" -I"$S/crypto/include" -I"$S/crypto/src" -I"$B/core/json-c" -I"$B/core"
     -I"$S/3rdparty/json-c" -I"$S/3rdparty/uthash/src" -I"$XKCP.headers")
LIBS=("$B/crypto/libdap_crypto.a" "$B/crypto/src/Kyber/crypto_kem/kyber512/optimized/libdap_crypto_kyber512.a"
      "$XKCP" "$B/core/libdap_core.a" "$B/core/src/unix/libdap_core_unix.a" "$B/core/json-c/libdap_json-c.a")
if [ "$(uname -s)" = "Darwin" ]; then
  LINK=("${LIBS[@]}" -lpthread -lm)          # ld64 resolves archive back-references itself
else
  LINK=(-Wl,--start-group "${LIBS[@]}" -Wl,--end-group -lpthread -lm -ldl)
fi
OUT="${TMPDIR:-/tmp}/qlayer-r0-harness"; LOG="$OUT.build.log"
"${CC:-cc}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer "${INC[@]}" \
   "$HERE/harness.c" "$HERE/qcf_shim.c" "${LINK[@]}" -o "$OUT" 2>"$LOG" || { cat "$LOG" >&2; exit 1; }
"$OUT"
