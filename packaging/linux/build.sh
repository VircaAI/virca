#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds Linux release binaries for amd64 and arm64 in Docker (cargo-zigbuild, glibc 2.17 so they
# run on old distributions too). Output: target/linux/<arch>/{vserv,vgent,vpilot}.
#
# The image, toolchain (rust-toolchain.toml), zig and cargo-zigbuild versions are pinned so a rebuild of
# the same commit uses the same tools. VSERV_SOURCE_URL / VSERV_SOURCE_REV / VSERV_OFFICIAL_RELEASE and
# SOURCE_DATE_EPOCH, if set, reach the build.
#
#   packaging/linux/build.sh [amd64] [arm64]      (default: both)
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/lib.sh"
release_official_check
ARCHES="${*:-amd64 arm64}"
IMAGE=virca-linux-build
GLIBC=2.17
VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"

npm --prefix "$ROOT/web" ci
npm --prefix "$ROOT/web" run build

docker build -q -t "$IMAGE" - >/dev/null <<'DOCKERFILE'
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler python3-pip \
 && pip3 install --break-system-packages ziglang==0.13.0 \
 && cargo install --locked cargo-zigbuild --version 0.25.0 \
 && rustup toolchain install 1.99.1 --profile minimal -c rustfmt,clippy -t x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu \
 && rustup default 1.99.1 \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE

for a in $ARCHES; do
  case "$a" in
    amd64) T=x86_64-unknown-linux-gnu ;;
    arm64) T=aarch64-unknown-linux-gnu ;;
    *) echo "unknown arch: $a (amd64 or arm64)" >&2; exit 2 ;;
  esac
  # Made here first: Docker on Linux would create them as root, and the cp below could not write.
  mkdir -p "$ROOT/target/linux-build" "$ROOT/target/linux/$a"
  docker run --rm -v "$ROOT":/src -w /src \
    -v virca-cargo-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/src/target/linux-build \
    -e VSERV_REQUIRE_WEB=1 -e VSERV_SOURCE_URL -e VSERV_SOURCE_REV -e VSERV_OFFICIAL_RELEASE -e SOURCE_DATE_EPOCH \
    "$IMAGE" cargo zigbuild --release --locked --target "$T.$GLIBC" -p vserv -p vgent -p vpilot
  cp "$ROOT/target/linux-build/$T/release/vserv" "$ROOT/target/linux-build/$T/release/vgent" "$ROOT/target/linux-build/$T/release/vpilot" "$ROOT/target/linux/$a/"
  node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$ROOT/target/linux/$a/vserv" "$VER"
  echo "$ROOT/target/linux/$a"
done
