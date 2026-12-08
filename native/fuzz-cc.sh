#!/bin/sh
# C compiler wrapper used by build-dap-sdk-fuzz.sh. It adds the flags in QLAYER_FUZZ_CFLAGS to
# compile steps only, and only while that variable is set: CMake configures the SDK with the
# plain compiler (so its feature probes see the real platform) and then builds it instrumented.
if [ -n "${QLAYER_FUZZ_CFLAGS:-}" ]; then
  for arg in "$@"; do
    if [ "$arg" = "-c" ]; then
      # shellcheck disable=SC2086  # the flags are a space-separated list
      exec "${QLAYER_FUZZ_CC:-cc}" "$@" $QLAYER_FUZZ_CFLAGS
    fi
  done
fi
exec "${QLAYER_FUZZ_CC:-cc}" "$@"
