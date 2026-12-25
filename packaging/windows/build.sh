#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds Windows x64 release binaries in Docker (MinGW-w64, x86_64-pc-windows-gnu).
# Output: target/windows/amd64/{vserv,vgent,vpilot}.exe
#
#   packaging/windows/build.sh
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE=virca-windows-build
T=x86_64-pc-windows-gnu
VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"

npm --prefix "$ROOT/web" ci
npm --prefix "$ROOT/web" run build

# The image and toolchain (rust-toolchain.toml) are pinned so a rebuild of the same commit uses the
# same tools. VSERV_SOURCE_URL / VSERV_SOURCE_REV / VSERV_OFFICIAL_RELEASE and SOURCE_DATE_EPOCH, if
# set, reach the build.
docker build -q -t "$IMAGE" - >/dev/null <<'DOCKERFILE'
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler gcc-mingw-w64-x86-64 \
 && rustup toolchain install 1.99.1 --profile minimal -c rustfmt,clippy -t x86_64-pc-windows-gnu \
 && rustup default 1.99.1 \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE

docker run --rm -v "$ROOT":/src -w /src \
  -v virca-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/src/target/windows-build \
  -e VSERV_REQUIRE_WEB=1 -e VSERV_SOURCE_URL -e VSERV_SOURCE_REV -e VSERV_OFFICIAL_RELEASE -e SOURCE_DATE_EPOCH \
  "$IMAGE" cargo build --release --locked --target "$T" -p vserv -p vgent -p vpilot
mkdir -p "$ROOT/target/windows/amd64"
cp "$ROOT/target/windows-build/$T/release/vserv.exe" "$ROOT/target/windows-build/$T/release/vgent.exe" "$ROOT/target/windows-build/$T/release/vpilot.exe" "$ROOT/target/windows/amd64/"
node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$ROOT/target/windows/amd64/vserv.exe" "$VER"
echo "$ROOT/target/windows/amd64"
