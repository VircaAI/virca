#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Checks a release directory: it holds exactly the 12 release files of VERSION (release_files in
# lib.sh: vserv and vgent .tar.gz and .spdx.json for linux-amd64, linux-arm64 and darwin-arm64) and
# the EXTRA names, and SHA256SUMS, when among them, lists exactly those 12 files with their hashes.
# --write-sums first writes SHA256SUMS over a directory holding exactly the 12 files, then checks it.
# --collect checks that SRC holds one directory per platform with exactly that platform's 4 files
# (one build artifact each), then copies them into the new directory DEST and checks the 12 there.
#
#   packaging/release-check.sh [--write-sums] DIR VERSION [EXTRA...]
#   packaging/release-check.sh --collect SRC DEST VERSION
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/packaging/lib.sh"
usage() {
  echo "usage: packaging/release-check.sh [--write-sums] DIR VERSION [EXTRA...]" >&2
  echo "       packaging/release-check.sh --collect SRC DEST VERSION" >&2
  exit 2
}
if [ "${1:-}" = --collect ]; then
  [ $# -eq 4 ] || usage
  release_collect "$2" "$3" "$4"
  echo "$3 holds exactly the 12 release files of $4, each from its platform's build in $2"
  exit 0
fi
WRITE=
[ "${1:-}" != --write-sums ] || { WRITE=1; shift; }
[ $# -ge 2 ] || usage
if [ -n "$WRITE" ]; then
  [ $# -eq 2 ] || { echo "--write-sums takes no EXTRA names" >&2; exit 2; }
  release_check_dir "$1" "$2"
  release_sha256sums "$1" >/dev/null
  set -- "$1" "$2" SHA256SUMS
fi
release_check_dir "$@"
dir="$1"; ver="$2"; shift 2
echo "$dir holds exactly the 12 release files of $ver${*:+ and $*}"
