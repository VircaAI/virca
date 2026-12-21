#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Local and CI verification entry point for VIRCA.
# VSERV_REQUIRE_WEB defaults to 1: vserv must embed a Web UI built from the current sources.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export VSERV_REQUIRE_WEB="${VSERV_REQUIRE_WEB:-1}"

echo "[1/8] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "[2/8] web/src/api/generated matches the Rust types (read-only)"
# Reinstall when web/node_modules is missing or older than web/package-lock.json (npm writes
# node_modules/.package-lock.json on every install).
if [ ! -f "$ROOT/web/node_modules/.package-lock.json" ] ||
  [ "$ROOT/web/package-lock.json" -nt "$ROOT/web/node_modules/.package-lock.json" ]; then
  npm --prefix "$ROOT/web" ci --no-audit
fi
# vserv's build script embeds web/dist, so even its tests need a current bundle.
node "$ROOT/web/scripts/web-fingerprint.mjs" check 2>/dev/null || npm --prefix "$ROOT/web" run build
# Before the Web UI checks, so `tsc` never passes against stale bindings.
cargo test --locked -p vserv ts_bindings_are_up_to_date

echo "[3/8] npm --prefix web run check"
npm --prefix "$ROOT/web" run check

# repo_policy reads `cargo metadata --offline` for every platform, so the crates other platforms
# use must be in the local registry too; a Linux build alone does not download them.
cargo fetch --locked

echo "[4/8] VSERV_REQUIRE_WEB=$VSERV_REQUIRE_WEB cargo clippy --locked --workspace --all-targets -- -D warnings"
cargo clippy --locked --workspace --all-targets -- -D warnings

echo "[5/8] VSERV_REQUIRE_WEB=$VSERV_REQUIRE_WEB cargo test --locked --workspace"
cargo test --locked --workspace

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[6/8] THIRD_PARTY_NOTICES matches Cargo.lock and web/package-lock.json; SBOMs are valid"
node "$ROOT/scripts/generate-third-party-notices.mjs" --target all --out "$TMP/THIRD_PARTY_NOTICES" --licenses "$TMP/LICENSES" >/dev/null
if ! cmp -s "$TMP/THIRD_PARTY_NOTICES" "$ROOT/THIRD_PARTY_NOTICES"; then
  diff -u "$ROOT/THIRD_PARTY_NOTICES" "$TMP/THIRD_PARTY_NOTICES" | head -40 >&2 || true
  echo "THIRD_PARTY_NOTICES is stale: run 'node scripts/generate-third-party-notices.mjs' and commit it" >&2
  exit 1
fi
# LICENSES/ holds exactly the texts the notice names, plus VIRCA's own AGPL-3.0 and Apache-2.0 and
# CC-BY-3.0 for the vendored SPDX schema (NOTICE).
want="$( (ls "$TMP/LICENSES"; echo AGPL-3.0-only.txt; echo Apache-2.0.txt; echo CC-BY-3.0.txt) | sort -u)"
have="$(ls "$ROOT/LICENSES" | sort)"
if [ "$want" != "$have" ]; then
  diff <(echo "$have") <(echo "$want") >&2 || true
  echo "LICENSES/ is stale: run 'node scripts/generate-third-party-notices.mjs' and commit it" >&2
  exit 1
fi
for f in "$TMP"/LICENSES/*; do
  cmp -s "$f" "$ROOT/LICENSES/$(basename "$f")" || { echo "LICENSES/$(basename "$f") differs from the package's file" >&2; exit 1; }
done
echo "      SPDX 2.3 SBOMs for vserv and vgent are valid"
for prog in vserv vgent; do
  node "$ROOT/scripts/generate-sbom.mjs" --target "$prog" --out "$TMP/$prog.spdx.json" >/dev/null
done
node "$ROOT/scripts/validate-spdx.mjs" "$TMP/vserv.spdx.json" "$TMP/vgent.spdx.json" >/dev/null
node --test "$ROOT"/scripts/*.test.mjs

if [ "$VSERV_REQUIRE_WEB" = "1" ]; then
  echo "[7/8] vserv embeds the Web UI of the current sources"
  node "$ROOT/web/scripts/web-fingerprint.mjs" check
  cargo build --locked -p vserv
  VSERV_BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/vserv"
  # Capture first: `grep -q` closing the pipe early would make `version` die of SIGPIPE under pipefail.
  VSERV_VER_OUT="$("$VSERV_BIN" version)"
  printf '%s\n' "$VSERV_VER_OUT" | grep -qx 'web-ui: embedded' || { echo "$VSERV_BIN does not embed the Web UI" >&2; exit 1; }
  VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"
  node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$VSERV_BIN" "$VER"
else
  echo "[7/8] VSERV_REQUIRE_WEB is not 1; Web UI embedding not checked"
fi

# CI sets VIRCA_REQUIRE_CARGO_DENY=1 after installing the pinned cargo-deny.
if command -v cargo-deny >/dev/null 2>&1; then
  echo "[8/8] cargo deny check licenses"
  cargo deny check licenses
elif [ "${VIRCA_REQUIRE_CARGO_DENY:-0}" = "1" ]; then
  echo "[8/8] VIRCA_REQUIRE_CARGO_DENY=1 but cargo-deny is not installed" >&2
  exit 1
else
  echo "[8/8] cargo-deny not installed; license policy already verified by repo_policy test"
fi
