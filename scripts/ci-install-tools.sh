#!/usr/bin/env bash
# Make the pinned SBF tools available on a CI runner, reusing a restored tool cache when it
# still validates. A restored cache is never trusted on its own: the cargo-build-sbf version is
# checked, and platform-tools must carry a marker with the pinned archive checksum and run.
# Anything that fails validation is removed and installed again from the pinned source.
set -euo pipefail

: "${PLATFORM_TOOLS_SHA256:?set the pinned platform-tools archive checksum}"
sbf_version=4.5.0
pt_dir="$HOME/.cache/solana/v1.58/platform-tools"
marker="$pt_dir/.archive-sha256"

installed=$(command -v cargo-build-sbf >/dev/null && cargo-build-sbf --version 2>&1 || true)
if [[ "$installed" != *"$sbf_version"* ]]; then
  echo "installing cargo-build-sbf $sbf_version"
  cargo install cargo-build-sbf --version "$sbf_version" --locked --force
else
  echo "cargo-build-sbf $sbf_version already present"
fi

if [ -x "$pt_dir/rust/bin/rustc" ] && [ "$(cat "$marker" 2>/dev/null || true)" = "$PLATFORM_TOOLS_SHA256" ] \
  && "$pt_dir/rust/bin/rustc" --version >/dev/null 2>&1; then
  echo "platform-tools v1.58 already present and validated"
else
  echo "installing platform-tools v1.58"
  rm -rf "$pt_dir"
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/pt.tar.bz2" https://github.com/anza-xyz/platform-tools/releases/download/v1.58/platform-tools-linux-x86_64.tar.bz2
  echo "$PLATFORM_TOOLS_SHA256  $tmp/pt.tar.bz2" | sha256sum -c -
  mkdir -p "$pt_dir"
  tar xjf "$tmp/pt.tar.bz2" -C "$pt_dir"
  printf '%s' "$PLATFORM_TOOLS_SHA256" >"$marker"
  rm -rf "$tmp"
fi
