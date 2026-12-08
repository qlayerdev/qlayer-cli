#!/usr/bin/env bash
# Fetch and build the pinned Cellframe DAP SDK (core + crypto only) for cellframe-sys.
# Requires: git, cmake >= 3.10, a C compiler, xsltproc (XKCP build).
#
# Environment:
#   QLAYER_DAP_DIR            where to fetch and build (default: native/.dap); cellframe-sys reads the same variable.
#   QLAYER_XKCP=plainc        build Keccak from portable C instead of the SDK default. On x86_64 the default
#                             is compiled with -march=native, which ties the binary to the build machine's
#                             CPU, so release builds that run on other machines must set this.
#   MACOSX_DEPLOYMENT_TARGET  passed to CMake so the SDK objects match the Rust binaries.
set -euo pipefail
DAP_REPO="https://github.com/demlabs-cellframe/dap-sdk.git"
DAP_COMMIT="87315f2ba0c6c3faf2d9d60f94ad465bc79edeb0"   # 2026-11-23; the shim contract was reviewed against this commit
ROOT="${QLAYER_DAP_DIR:-$(cd "$(dirname "$0")" && pwd)/.dap}"
mkdir -p "$ROOT"
if [ ! -d "$ROOT/src/.git" ]; then
  git init -q "$ROOT/src"
  git -C "$ROOT/src" remote add origin "$DAP_REPO"
fi
git -C "$ROOT/src" fetch -q --depth 1 origin "$DAP_COMMIT"
git -C "$ROOT/src" checkout -q --detach FETCH_HEAD
test "$(git -C "$ROOT/src" rev-parse HEAD)" = "$DAP_COMMIT" || { echo "commit mismatch" >&2; exit 1; }
case "${QLAYER_XKCP:-default}" in
  plainc) XKCP_PLAINC=ON ;;
  default) XKCP_PLAINC=OFF ;;
  *) echo "QLAYER_XKCP must be plainc or unset" >&2; exit 1 ;;
esac
cmake -S "$ROOT/src" -B "$ROOT/build" -DDAPSDK_MODULES="core crypto" -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DDAP_CRYPTO_XKCP_PLAINC="$XKCP_PLAINC" \
  ${MACOSX_DEPLOYMENT_TARGET:+-DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET"} >/dev/null
# One XKCP archive only: cellframe-sys links whichever it finds, so drop one left by an earlier variant.
rm -rf "$ROOT/build/crypto/XKCP/xkcp_build_src/bin"
cmake --build "$ROOT/build" --target dap_crypto -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)" >/dev/null
echo "DAP SDK $DAP_COMMIT built in $ROOT/build (XKCP: $(cd "$ROOT/build/crypto/XKCP/xkcp_build_src/bin" && ls lib*.a))"
