#!/usr/bin/env bash
# Build the Linux release binary against an old glibc, so it starts on older
# distributions too (a plain build on a CI runner needs that runner's glibc)
#
# usage: scripts/build-linux.sh <x86_64|aarch64>-unknown-linux-gnu
set -euo pipefail

TARGET="$1"
# Debian 10, Ubuntu 20.04, and RHEL 8 or newer
GLIBC=2.28

python3 -m venv target/zig-venv
target/zig-venv/bin/pip install --quiet cargo-zigbuild==0.25.1 ziglang==0.15.2
export PATH="$PWD/target/zig-venv/bin:$PATH"
rustup target add "$TARGET"
cargo zigbuild --release --locked --bin can --target "$TARGET.$GLIBC"

BIN="target/$TARGET/release/can"
NEEDS=$(readelf -V "$BIN" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1 | cut -d_ -f2)
echo "$BIN needs glibc $NEEDS"
if [ "$(printf '%s\n' "$NEEDS" "$GLIBC" | sort -V | tail -1)" != "$GLIBC" ]; then
  echo "error: expected glibc $GLIBC or older" >&2
  exit 1
fi
