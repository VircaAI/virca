#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the two macOS packages from release binaries, after checking that vserv embeds the Web UI
# of the current sources and that both carry the workspace version and source line (needs Node.js):
#   virca-vserv-<ver>-darwin-arm64.tar.gz   VSERV (server, with VPILOT: bin/vpilot)
#   virca-vgent-<ver>-darwin-arm64.tar.gz   VGENT (runs functions on a host)
# plus an SPDX 2.3 SBOM (<package>.spdx.json) per package and SHA256SUMS in the output directory
# (not with --no-sha256sums: a release writes one SHA256SUMS over every platform's files).
# Set the same VSERV_SOURCE_URL / VSERV_SOURCE_REV / VSERV_OFFICIAL_RELEASE as for the build, if any.
#
# Archives are reproducible: the same sources, binaries and SOURCE_DATE_EPOCH (default: the last
# commit time) give byte-identical files.
#
#   packaging/macos/package.sh [--bin DIR] [--out DIR] [--no-sha256sums]
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/lib.sh"
release_official_check
release_epoch
BIN="$ROOT/target/release"
OUT="$ROOT/target/packages"
SUMS=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-sha256sums) SUMS=; shift ;;
    --bin)
      [ $# -ge 2 ] || { echo "missing value for --bin" >&2; exit 2; }
      BIN="$2"; shift 2 ;;
    --out)
      [ $# -ge 2 ] || { echo "missing value for --out" >&2; exit 2; }
      OUT="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"
# Capture first: `grep -q` closing the pipe early would make `vserv version` die of SIGPIPE.
VSERV_VER_OUT="$("$BIN/vserv" version)"
printf '%s\n' "$VSERV_VER_OUT" | grep -q '^web-ui: embedded$' || {
  echo "$BIN/vserv was built without embedded web UI: run 'npm --prefix web ci && npm --prefix web run build' and rebuild with 'cargo build --release --locked -p vserv'" >&2
  exit 1
}
node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$BIN/vserv" "$VER"
# The VPILOT console (web/dist-pilot) is embedded in vpilot; a release build refuses to build without it.
VPILOT_VER_OUT="$("$BIN/vpilot" version)"
printf '%s\n' "$VPILOT_VER_OUT" | grep -q '^console-web: embedded$' || {
  echo "$BIN/vpilot was built without the VPILOT console: run 'npm --prefix web run build' and rebuild with 'cargo build --release --locked -p vpilot'" >&2
  exit 1
}
# macOS packages are Apple silicon only.
ARCH=arm64
for p in vserv vgent vpilot; do
  file "$BIN/$p" | grep -q arm64 || { echo "$BIN/$p is not an arm64 binary: build with the arm64 toolchain" >&2; exit 1; }
  release_check_version "$BIN/$p" "$p" "$VER" macos/aarch64
  release_check_source "$BIN/$p"
done
mkdir -p "$OUT"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# make <prog> <title> <what> <readme extra>
# The archive unpacks to a directory named after the program; that directory is its home.
make() {
  prog="$1"; title="$2"; what="$3"; extra="$4"
  name="virca-$prog-$VER-darwin-$ARCH"
  rm -rf "$STAGE/$prog"
  d="$STAGE/$prog"
  mkdir -p "$d/bin" "$d/doc/LICENSES"
  install -m 0755 "$BIN/$prog" "$d/bin/$prog"
  # VPILOT (the AI runner) ships in the vserv package and runs from the same home.
  [ "$prog" != vserv ] || install -m 0755 "$BIN/vpilot" "$d/bin/vpilot"
  install -m 0755 "$ROOT/packaging/unix/virca.sh" "$d/bin/"
  install -m 0644 "$ROOT/packaging/macos/INSTALL.md" "$d/doc/"
  install -m 0644 "$ROOT/LICENSE" "$ROOT/COMMERCIAL.md" "$ROOT/NOTICE" "$d/doc/"
  install -m 0644 "$ROOT/LICENSES/Apache-2.0.txt" "$d/doc/LICENSES/"
  "$BIN/$prog" version > "$d/doc/VERSION"
  release_notices "$prog" "$d/doc"
  cat > "$d/README.txt" <<EOF
$title $VER for macOS ($ARCH)

This directory is $prog's home: the program, its settings, data and logs all stay here.

  bin/$prog$(printf '%*s' $((14 - ${#prog})) '')$what
  bin/virca.sh      start [--vserv ADDR] | stop | restart | status   (runs as you, no sudo)
  doc/INSTALL.md    full guide
  doc/              LICENSE, COMMERCIAL.md, NOTICE, THIRD_PARTY_NOTICES, LICENSES/, VERSION

Start
  tar xzf $name.tar.gz        (creates ./$prog)
  $prog/bin/virca.sh start
$extra
Start at login (launchd): doc/INSTALL.md.
Upgrade: bin/virca.sh stop, unpack the new package over this directory, bin/virca.sh start; settings and data stay.
License: AGPL-3.0-only, or a commercial license from Whatap Global Inc. (doc/LICENSE, doc/COMMERCIAL.md, doc/NOTICE).
Third-party licenses: doc/THIRD_PARTY_NOTICES.
EOF
  release_tar "$STAGE" "$prog" "$OUT/$name.tar.gz"
  echo "$OUT/$name.tar.gz"
  release_sbom "$prog" "$name" "$OUT" aarch64-apple-darwin
}

make vserv "VIRCA VSERV" "server: Web UI http://127.0.0.1:7801, VGENT port 7800" \
"To choose ports, folders, start at login and the first admin first, run
  vserv/bin/virca.sh setup   (asks in the terminal, then offers to start VSERV)
Then open http://127.0.0.1:7801 and create the first admin if setup did not, with the
setup code: grep 'Setup code' vserv/logs/vserv.out (launchd writes there too). Help -> Getting started
shows how to connect Claude Code with a 24-hour ai-setup management token
(Create setup token), or create personal tokens in Account -> My AI tokens (Create token).
Next: install VGENT on each host (virca-vgent package).
"
make vgent "VIRCA VGENT" "connects to VSERV and runs approved functions on this host" \
"  (server elsewhere: vgent/bin/virca.sh start --vserv HOST:7800)
New hosts are accepted automatically on connect by default (vgent.auto.register=true)
and appear in the Web UI under Hosts.
"
[ -z "$SUMS" ] || release_sha256sums "$OUT"
