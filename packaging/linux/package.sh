#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the Linux packages from the binaries that build.sh left in target/linux/<arch>/, after
# checking that each vserv embeds the Web UI of the current sources and that both programs carry the
# workspace version, architecture and source line (needs Node.js):
#   virca-vserv-<ver>-linux-<arch>.tar.gz   VSERV (server)
#   virca-vgent-<ver>-linux-<arch>.tar.gz   VGENT (runs functions on a host)
#   virca-vpilot-<ver>-linux-<arch>.tar.gz  VPILOT (AI runner)
# plus an SPDX 2.3 SBOM (<package>.spdx.json) per package and SHA256SUMS in the output directory
# (not with --no-sha256sums: a release writes one SHA256SUMS over every platform's files).
# Set the same VSERV_SOURCE_URL / VSERV_SOURCE_REV / VSERV_OFFICIAL_RELEASE as for build.sh, if any.
#
# Archives are reproducible: the same sources, binaries and SOURCE_DATE_EPOCH (default: the last
# commit time) give byte-identical files.
#
#   packaging/linux/package.sh [--out DIR] [--no-sha256sums] [amd64] [arm64]   (default: every built arch)
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/lib.sh"
release_official_check
release_epoch
OUT="$ROOT/target/packages"
ARCHES=""
SUMS=1
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --no-sha256sums) SUMS=; shift ;;
    amd64|arm64) ARCHES="$ARCHES $1"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$ARCHES" ] || ARCHES="$(ls "$ROOT/target/linux" 2>/dev/null | grep -E '^(amd64|arm64)$' | tr '\n' ' ')"
[ -n "$ARCHES" ] || { echo "no binaries in target/linux/<arch>: run packaging/linux/build.sh first" >&2; exit 1; }

VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"
# cpu_of <arch>: the Rust name of a package architecture.
cpu_of() {
  case "$1" in amd64) echo x86_64 ;; arm64) echo aarch64 ;; esac
}

for a in $ARCHES; do
  node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$ROOT/target/linux/$a/vserv" "$VER"
  for p in vserv vgent vpilot; do
    release_check_version "$ROOT/target/linux/$a/$p" "$p" "$VER" "linux/$(cpu_of "$a")"
    release_check_source "$ROOT/target/linux/$a/$p"
  done
done
mkdir -p "$OUT"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# make <arch> <prog> <title> <what> <readme extra>
# The archive unpacks to a directory named after the program; that directory is its home.
make() {
  arch="$1"; prog="$2"; title="$3"; what="$4"; extra="$5"
  cpu="$(cpu_of "$arch")"
  bin="$ROOT/target/linux/$arch/$prog"
  [ -x "$bin" ] || { echo "missing $bin" >&2; exit 1; }
  name="virca-$prog-$VER-linux-$arch"
  rm -rf "$STAGE/$prog"
  d="$STAGE/$prog"
  mkdir -p "$d/bin" "$d/doc/LICENSES"
  install -m 0755 "$bin" "$d/bin/$prog"
  install -m 0755 "$ROOT/packaging/unix/virca.sh" "$d/bin/"
  install -m 0644 "$ROOT/packaging/linux/INSTALL.md" "$d/doc/"
  install -m 0644 "$ROOT/LICENSE" "$ROOT/COMMERCIAL.md" "$ROOT/NOTICE" "$d/doc/"
  install -m 0644 "$ROOT/LICENSES/Apache-2.0.txt" "$d/doc/LICENSES/"
  printf '%s\n' "$prog $VER (linux/$cpu)" \
    "VIRCA Copyright (c) 2026 Whatap Global Inc." \
    "License: AGPL-3.0-only, or a commercial license from Whatap Global Inc. See COMMERCIAL.md or https://virca.ai." \
    "$(release_source_line)" > "$d/doc/VERSION"
  release_notices "$prog" "$d/doc"
  {
    echo "$title $VER for Linux ($arch)"
    echo ""
    echo "This directory is $prog's home: the program, its settings, data and logs all stay here."
    echo ""
    echo "  bin/$prog$(printf '%*s' $((14 - ${#prog})) '')$what"
    echo "  bin/virca.sh      start [--vserv ADDR] | stop | restart | status   (runs as you, no sudo)"
    echo "  doc/INSTALL.md    full guide"
    echo "  doc/              LICENSE, COMMERCIAL.md, NOTICE, THIRD_PARTY_NOTICES, LICENSES/, VERSION"
    echo ""
    echo "Start"
    echo "  tar xzf $name.tar.gz        (creates ./$prog)"
    echo "  $prog/bin/virca.sh start"
    printf '%s' "$extra"
    echo "Start at boot (systemd): doc/INSTALL.md."
    echo "Upgrade: bin/virca.sh stop, unpack the new package over this directory, bin/virca.sh start; settings and data stay."
    echo "License: AGPL-3.0-only, or a commercial license from Whatap Global Inc. (doc/LICENSE, doc/COMMERCIAL.md, doc/NOTICE)."
    echo "Third-party licenses: doc/THIRD_PARTY_NOTICES."
  } > "$d/README.txt"
  release_tar "$STAGE" "$prog" "$OUT/$name.tar.gz"
  echo "$OUT/$name.tar.gz"
  release_sbom "$prog" "$name" "$OUT" "$cpu-unknown-linux-gnu"
}

for a in $ARCHES; do
  make "$a" vserv "VIRCA VSERV" "server: Web UI http://127.0.0.1:7801, VGENT port 7800" \
"To choose ports, folders, start at boot and the first admin first, run
  vserv/bin/virca.sh setup   (asks in the terminal, then offers to start VSERV)
Then open http://127.0.0.1:7801 (on the server, or through an SSH tunnel) and create the first
admin if setup did not, with the setup code: grep 'Setup code' vserv/logs/vserv.out
(under systemd it is in the journal: journalctl -u vserv, with sudo, or --user for a user service).
Getting started shows how to connect Claude Code with a 24-hour setup token.
Next: install VGENT on each host (virca-vgent package).
"
  make "$a" vgent "VIRCA VGENT" "connects to VSERV and runs approved functions on this host" \
"  (server elsewhere: vgent/bin/virca.sh start --vserv HOST:7800)
Then the host appears in the Web UI (Hosts).
"
  make "$a" vpilot "VIRCA VPILOT" "AI runner: VSERV sends it AI work (pilot API port 7802)" \
"  First start writes conf/vpilot.conf with a new pilot.secret. Put the same value in
VSERV's conf/vserv.conf as pilot.secret, add pilot.addrs=127.0.0.1:7802, and restart VSERV.
Then set the AI provider and key in the Web UI (Settings -> AI).
"
done
[ -z "$SUMS" ] || release_sha256sums "$OUT"
