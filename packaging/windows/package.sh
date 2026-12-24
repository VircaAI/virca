#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the Windows packages from the binaries that build.sh left in target/windows/amd64/, after
# checking that vserv.exe embeds the Web UI of the current sources and that both programs carry the
# workspace version and source line (needs Node.js):
#   virca-vserv-<ver>-windows-amd64.zip   VSERV (server)
#   virca-vgent-<ver>-windows-amd64.zip   VGENT (runs functions on a host)
# plus an SPDX 2.3 SBOM (<package>.spdx.json) per package and SHA256SUMS in the output directory.
# Set the same VSERV_SOURCE_URL / VSERV_SOURCE_REV / VSERV_OFFICIAL_RELEASE as for build.sh, if any.
#
# Archives are reproducible: the same sources, binaries and SOURCE_DATE_EPOCH (default: the last
# commit time) give byte-identical files.
#
#   packaging/windows/package.sh [--out DIR]
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/lib.sh"
release_official_check
release_epoch
OUT="$ROOT/target/packages"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
ARCH=amd64
command -v zip >/dev/null 2>&1 || { echo "zip not found" >&2; exit 1; }
VER="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"
node "$ROOT/web/scripts/web-fingerprint.mjs" check-binary "$ROOT/target/windows/$ARCH/vserv.exe" "$VER"
for p in vserv vgent vpilot; do
  release_check_version "$ROOT/target/windows/$ARCH/$p.exe" "$p" "$VER" windows/x86_64
  release_check_source "$ROOT/target/windows/$ARCH/$p.exe"
done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# make <prog> <title> <what> <readme extra>
# The archive unpacks to a directory named after the program; that directory is its home.
make() {
  prog="$1"; title="$2"; what="$3"; extra="$4"
  bin="$ROOT/target/windows/$ARCH/$prog.exe"
  [ -f "$bin" ] || { echo "missing $bin: run packaging/windows/build.sh first" >&2; exit 1; }
  name="virca-$prog-$VER-windows-$ARCH"
  rm -rf "$STAGE/$prog"
  d="$STAGE/$prog"
  mkdir -p "$d/bin" "$d/doc/LICENSES"
  cp "$bin" "$d/bin/"
  # VPILOT (the AI runner) ships in the vserv package and runs from the same home.
  [ "$prog" != vserv ] || cp "$ROOT/target/windows/$ARCH/vpilot.exe" "$d/bin/"
  cp "$ROOT/packaging/windows/virca.ps1" "$d/bin/"
  cp "$ROOT/packaging/windows/INSTALL.md" "$d/doc/"
  cp "$ROOT/LICENSE" "$ROOT/COMMERCIAL.md" "$ROOT/NOTICE" "$d/doc/"
  cp "$ROOT/LICENSES/Apache-2.0.txt" "$d/doc/LICENSES/"
  printf '%s\r\n' "$prog $VER (windows/x86_64)" \
    "VIRCA Copyright (c) 2026 Whatap Global Inc." \
    "License: AGPL-3.0-only, or a commercial license from Whatap Global Inc. See COMMERCIAL.md or https://virca.ai." \
    "$(release_source_line)" > "$d/doc/VERSION"
  release_notices "$prog" "$d/doc"
  {
    echo "$title $VER for Windows ($ARCH)"
    echo ""
    echo "This folder is $prog's home: the program, its settings, data and logs all stay here."
    echo ""
    echo "  bin\\$prog.exe$(printf '%*s' $((10 - ${#prog})) '')$what"
    echo "  bin\\virca.ps1      start [-Vserv ADDR] | stop | restart | status   (runs as you, no administrator)"
    echo "  doc\\INSTALL.md     full guide"
    echo "  doc\\               LICENSE, COMMERCIAL.md, NOTICE, THIRD_PARTY_NOTICES, LICENSES\\, VERSION"
    echo ""
    echo "Start (PowerShell)"
    echo "  Expand-Archive $name.zip C:\\virca        (creates C:\\virca\\$prog)"
    echo "  Get-ChildItem -Recurse C:\\virca\\$prog | Unblock-File"
    echo "  powershell -ExecutionPolicy Bypass -File C:\\virca\\$prog\\bin\\virca.ps1 start"
    printf '%s' "$extra"
    echo "Start at boot (scheduled task): doc\\INSTALL.md."
    echo "Upgrade: bin\\virca.ps1 stop, unpack the new package over this folder, bin\\virca.ps1 start; settings and data stay."
    echo "License: AGPL-3.0-only, or a commercial license from Whatap Global Inc. (doc\\LICENSE, doc\\COMMERCIAL.md, doc\\NOTICE)."
    echo "Third-party licenses: doc\\THIRD_PARTY_NOTICES."
  } | sed 's/$/\r/' > "$d/README.txt"
  release_zip "$STAGE" "$prog" "$OUT/$name.zip"
  echo "$OUT/$name.zip"
  release_sbom "$prog" "$name" "$OUT" x86_64-pc-windows-gnu
}

make vserv "VIRCA VSERV" "server: Web UI http://127.0.0.1:7801, VGENT port 7800" \
"To choose ports, folders, start at logon and the first admin first, run
  vserv\\bin\\virca.ps1 setup   (asks in the terminal, then offers to start VSERV)
Then open http://127.0.0.1:7801 and create the first admin if setup did not
(setup code: vserv\\logs\\vserv.out). Getting started shows how to
connect Claude Code with a 24-hour setup token. Next: install VGENT on each host.
"
make vgent "VIRCA VGENT" "connects to VSERV and runs approved functions on this host" \
"  (server elsewhere: ... virca.ps1 start -Vserv HOST:7800)
Then the host appears in the Web UI (Hosts).
"
release_sha256sums "$OUT"
