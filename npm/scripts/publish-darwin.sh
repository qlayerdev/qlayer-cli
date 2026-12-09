#!/usr/bin/env bash
# Builds, tests and publishes the macOS (Apple silicon) package of a release from a Mac, for a
# release whose workflow found no macOS runner. Run it after the release workflow has published
# the Linux packages, from a clean checkout of the release tag:
#
#   git checkout v0.1.0 && npm/scripts/publish-darwin.sh
#
# Needs: rustup, cmake, xsltproc, Foundry (anvil, cast) for the tests, cargo-about 0.8.4, Node,
# `gh` logged in with write access to the repository, and `npm login` as a publisher.
# It runs the same checks as ci.yml before publishing anything.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

die() { echo "publish-darwin: $*" >&2; exit 1; }

[ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "run this on a Mac with Apple silicon"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
tag="v$version"
pkg="qlayer-darwin-arm64"
archive="qlayer-v$version-darwin-arm64.tar.gz"

[ "$(git rev-parse HEAD)" = "$(git rev-parse "$tag^{commit}" 2>/dev/null)" ] || die "check out $tag first"
[ -z "$(git status --porcelain)" ] || die "the checkout has local changes"
gh release view "$tag" >/dev/null 2>&1 || die "release $tag does not exist; let the release workflow create it first"
npm view "qlayer@$version" version >/dev/null 2>&1 || die "qlayer@$version is not on npm yet; let the release workflow publish it first"
if npm view "$pkg@$version" version >/dev/null 2>&1; then die "$pkg@$version is already published"; fi
npm whoami >/dev/null 2>&1 || die "not logged in to npm: run npm login"

export MACOSX_DEPLOYMENT_TARGET=13.0
unset QLAYER_XKCP QLAYER_DAP_DIR
./native/build-dap-sdk.sh

log="$(mktemp)"
cargo test --workspace --locked -- --nocapture 2>&1 | tee "$log"
if grep -q 'SKIPPED:' "$log"; then grep 'SKIPPED:' "$log" | sort | uniq -c; die "tests were skipped"; fi

cargo build --release --locked -p qlayer-cli -p qlayer-crypto-worker
for f in target/release/qlayer target/release/qlayer-crypto-worker; do
  otool -l "$f" | grep -A4 LC_BUILD_VERSION | grep -q 'minos 13.0' || die "$f does not target macOS 13.0"
done

cargo about generate --locked about.hbs -o THIRD_PARTY_LICENSES.txt
node npm/scripts/package.mjs platform darwin-arm64
rm -f "dist/$pkg-"*.tgz
(cd dist && npm pack "./npm/$pkg")

# Install it next to the published qlayer package and run it, as ci.yml does.
try="$(mktemp -d)"
(
  cd "$try"
  npm init -y >/dev/null
  npm install --no-audit --no-fund "$ROOT/dist/$pkg-$version.tgz" "qlayer@$version"
  npx qlayer --version
  npx qlayer doctor
  echo "hello" > note.txt
  npx qlayer sign --payload note.txt --out note.proof.json --media-type text/plain
  npx qlayer verify note.proof.json --payload note.txt
  echo "changed" > note.txt
  if npx qlayer verify note.proof.json --payload note.txt; then die "a changed payload verified"; fi
)

npm publish "$ROOT/dist/$pkg-$version.tgz" --access public

# Add the archive to the GitHub release and list it in SHA256SUMS.
sums="$(mktemp -d)"
gh release download "$tag" --pattern SHA256SUMS --dir "$sums"
grep -v " $archive\$" "$sums/SHA256SUMS" > "$sums/SHA256SUMS.new" || true
(cd dist && shasum -a 256 "$archive") >> "$sums/SHA256SUMS.new"
mv "$sums/SHA256SUMS.new" "$sums/SHA256SUMS"
cat "$sums/SHA256SUMS"
gh release upload "$tag" "dist/$archive" "$sums/SHA256SUMS" --clobber

echo "published $pkg@$version and added $archive to the $tag release"
