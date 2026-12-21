# SPDX-License-Identifier: AGPL-3.0-only
#
# Helpers shared by the packaging and release scripts in packaging/. Source it after setting ROOT.
# Needs Node.js, cargo (for `cargo metadata`) and web/node_modules.

DEFAULT_SOURCE_URL=https://github.com/VircaAI/virca
# The platforms of a release, as they appear in the archive names.
RELEASE_PLATFORMS="linux-amd64 linux-arm64 darwin-arm64"

# release_official_url <url>: succeeds for an official source URL as given (nothing trimmed):
# https://, a host of ASCII letters, digits, dots and hyphens, then optionally a path, query or
# fragment, all printable ASCII without spaces. Same rule as official_url in
# crates/virca-proto/src/source.rs. Runs in a subshell so LC_ALL=C stays local.
release_official_url() (
  LC_ALL=C
  case "$1" in https://*) ;; *) exit 1 ;; esac
  case "$1" in *[![:graph:]]*) exit 1 ;; esac
  rest="${1#https://}"
  host="${rest%%[/?#]*}"
  case "$host" in '' | *[!A-Za-z0-9.-]*) exit 1 ;; esac
)

# release_official_rev <rev>: succeeds for exactly 40 lowercase hex digits as given (a trailing
# newline included in the value fails). Same rule as official_rev in source.rs.
release_official_rev() (
  LC_ALL=C
  case "$1" in '' | *[!0-9a-f]*) exit 1 ;; esac
  [ "${#1}" -eq 40 ]
)

# release_official_check: in an official release (VSERV_OFFICIAL_RELEASE exactly 1) fails unless
# VSERV_SOURCE_URL and VSERV_SOURCE_REV pass release_official_url and release_official_rev and
# SOURCE_DATE_EPOCH is set, the same rules as crates/virca-proto/src/source.rs. Other builds, forks
# included, keep the defaults. Call it before release_epoch, which fills in SOURCE_DATE_EPOCH.
release_official_check() {
  case "${VSERV_OFFICIAL_RELEASE:-}" in
    '' | 0) return 0 ;;
    1) ;;
    *) echo "VSERV_OFFICIAL_RELEASE must be 1, 0 or unset, got '$VSERV_OFFICIAL_RELEASE'" >&2; exit 2 ;;
  esac
  release_official_url "${VSERV_SOURCE_URL:-}" ||
    { echo "an official release (VSERV_OFFICIAL_RELEASE=1) needs VSERV_SOURCE_URL=https://<host>[/path], got '${VSERV_SOURCE_URL:-}'" >&2; exit 2; }
  release_official_rev "${VSERV_SOURCE_REV:-}" ||
    { echo "an official release (VSERV_OFFICIAL_RELEASE=1) needs VSERV_SOURCE_REV set to the full 40-character lowercase commit id, got '${VSERV_SOURCE_REV:-}'" >&2; exit 2; }
  [ -n "${SOURCE_DATE_EPOCH:-}" ] || { echo "an official release (VSERV_OFFICIAL_RELEASE=1) needs SOURCE_DATE_EPOCH (the commit time)" >&2; exit 2; }
}

# release_epoch: exports SOURCE_DATE_EPOCH (default: the last commit time, else 2026-01-01). Every
# timestamp in the archives and SBOMs comes from it, so the same commit packs to the same bytes.
release_epoch() {
  if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || true)"
    [ -n "$SOURCE_DATE_EPOCH" ] || SOURCE_DATE_EPOCH=1767225600
  fi
  case "$SOURCE_DATE_EPOCH" in
    '' | *[!0-9]*) echo "SOURCE_DATE_EPOCH must be whole seconds, got '$SOURCE_DATE_EPOCH'" >&2; exit 2 ;;
  esac
  export SOURCE_DATE_EPOCH
}

# release_stamp <dir>: fixed modes (0755 directories and executables, 0644 other files) and every
# timestamp set to SOURCE_DATE_EPOCH, independent of umask and build time.
release_stamp() {
  find "$1" -type d -exec chmod 0755 {} +
  find "$1" -type f -perm -u+x -exec chmod 0755 {} +
  find "$1" -type f ! -perm -u+x -exec chmod 0644 {} +
  # BSD date takes -r SECONDS; GNU date takes -d @SECONDS.
  stamp="$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null || date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)"
  find "$1" -exec env TZ=UTC touch -h -t "$stamp" {} +
}

# release_tar <stage> <dir> <out.tar.gz>: a reproducible tar.gz of <stage>/<dir>: sorted entries,
# ustar format, root:root owners, stamped times and a gzip header without name or time.
# GNU tar and bsdtar (macOS) take different options; --no-mac-metadata exists only on macOS.
release_tar() {
  stage="$1"; dir="$2"; out_tar="$3"
  release_stamp "$stage/$dir"
  list="$stage/.entries-$dir"
  (cd "$stage" && find "$dir" -print | LC_ALL=C sort > "$list")
  if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    set -- --format=ustar --owner=root:0 --group=root:0 --mtime="@$SOURCE_DATE_EPOCH"
  else
    set -- --format ustar --uid 0 --gid 0 --uname root --gname root --no-xattrs
    [ "$(uname -s)" != Darwin ] || set -- "$@" --no-mac-metadata
  fi
  # No pipe: plain sh has no pipefail, and a failed tar must stop the script.
  (cd "$stage" && COPYFILE_DISABLE=1 tar "$@" --no-recursion -cf "$stage/.$dir.tar" -T "$list")
  gzip -n -9 -c "$stage/.$dir.tar" > "$out_tar"
  rm -f "$list" "$stage/.$dir.tar"
}

# release_zip <stage> <dir> <out.zip>: a reproducible zip (sorted entries, stamped times in UTC, no
# extra attributes). <out.zip> must be an absolute path.
release_zip() {
  release_stamp "$1/$2"
  rm -f "$3"
  (cd "$1" && find "$2" -print | LC_ALL=C sort | TZ=UTC zip -q -X -D -@ "$3")
}

# release_source_line: the `Source:` line the binaries print, from the same build variables.
release_source_line() {
  url="$(printf '%s' "${VSERV_SOURCE_URL:-}" | tr -d '[:space:]')"
  [ -n "$url" ] || url="$DEFAULT_SOURCE_URL"
  rev="$(printf '%s' "${VSERV_SOURCE_REV:-}" | tr -d '[:space:]')"
  if [ -n "$rev" ]; then echo "Source: $url (revision $rev)"; else echo "Source: $url"; fi
}

# release_check_source <binary>: fails when the binary was built for another source URL or revision
# than the one this packaging run would write into doc/VERSION. The binaries embed their `Source:`
# line between newlines (SOURCE_NOTICE_LINE in crates/virca-proto/src/about.rs), so a prefix of the
# URL or a missing or extra revision does not match.
release_check_source() {
  want="$(release_source_line)"
  node -e 'process.exit(require("fs").readFileSync(process.argv[1]).includes(Buffer.from("\n" + process.argv[2] + "\n")) ? 0 : 1)' "$1" "$want" || {
    echo "$1 does not carry the line '$want': rebuild with the same VSERV_SOURCE_URL and VSERV_SOURCE_REV" >&2
    exit 1
  }
}

# release_check_version <binary> <prog> <ver> <os/arch>: fails when the binary is another program,
# version or platform than the package it goes into. It reads the first line of `<prog> version` from
# the binary, where the build script put it as one constant (VSERV_VERSION_LINE, VGENT_VERSION_LINE),
# so binaries built for other platforms can be checked too.
release_check_version() {
  want="$2 $3 ($4)"
  node -e 'process.exit(require("fs").readFileSync(process.argv[1]).includes(Buffer.from(process.argv[2])) ? 0 : 1)' "$1" "$want" || {
    echo "$1 is not '$want': rebuild it from the current sources" >&2
    exit 1
  }
}

# release_notices <prog> <docdir>: <docdir>/THIRD_PARTY_NOTICES for vserv (with the Web UI) or vgent,
# and <docdir>/LICENSES/ with every license text it names.
release_notices() {
  node "$ROOT/scripts/generate-third-party-notices.mjs" --target "$1" --out "$2/THIRD_PARTY_NOTICES" --licenses "$2/LICENSES" >/dev/null
}

# release_sbom <prog> <name> <outdir> <triple>: <outdir>/<name>.spdx.json, an SPDX 2.3 SBOM for the
# program as built for that Rust target. The generator validates it against the SPDX 2.3 schema;
# --release then checks it describes the program, version and platform its name says.
release_sbom() {
  sbom="$3/$2.spdx.json"
  node "$ROOT/scripts/generate-sbom.mjs" --target "$1" --platform "$4" --name "$2" --out "$sbom" >/dev/null
  node "$ROOT/scripts/validate-spdx.mjs" --release "$sbom" >/dev/null
  echo "$sbom"
}

# release_sha256sums <outdir>: SHA256SUMS over every package and SBOM in <outdir>, sorted by name.
# Check with: (cd <outdir> && sha256sum -c SHA256SUMS)   or   shasum -a 256 -c SHA256SUMS
release_sha256sums() {
  (
    cd "$1"
    # shellcheck disable=SC2046 # package names have no spaces
    set -- $(ls virca-*.tar.gz virca-*.zip virca-*.spdx.json 2>/dev/null | LC_ALL=C sort)
    [ $# -gt 0 ] || { echo "no packages in $PWD to checksum" >&2; exit 1; }
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$@" > SHA256SUMS.tmp
    else
      shasum -a 256 "$@" > SHA256SUMS.tmp
    fi
    mv SHA256SUMS.tmp SHA256SUMS
  )
  echo "$1/SHA256SUMS"
}

# release_files <ver> [platform...]: the release files of <ver>, sorted bytewise: the vserv and
# vgent archive and SBOM of each platform (default: all RELEASE_PLATFORMS, 12 files).
release_files() {
  rf_ver="$1"; shift
  # shellcheck disable=SC2086 # RELEASE_PLATFORMS is a space-separated list
  [ $# -gt 0 ] || set -- $RELEASE_PLATFORMS
  for rf_prog in vserv vgent; do
    for rf_plat in "$@"; do
      printf 'virca-%s-%s-%s.%s\n' "$rf_prog" "$rf_ver" "$rf_plat" tar.gz "$rf_prog" "$rf_ver" "$rf_plat" spdx.json
    done
  done | LC_ALL=C sort
}

# release_check_exact <dir> <want> <what>: succeeds when <dir> holds exactly the names listed,
# sorted bytewise, in the file <want>, each a non-empty regular file (not a link). Otherwise it
# prints the difference (- missing, + unexpected) and returns 1.
release_check_exact() {
  ce_have="$(ls -A "$1" | LC_ALL=C sort)"
  if [ "$ce_have" != "$(cat "$2")" ]; then
    echo "$1 does not hold exactly $3 (- missing, + unexpected):" >&2
    printf '%s\n' "$ce_have" | diff "$2" - | sed -n 's/^< /  - /p; s/^> /  + /p' >&2
    return 1
  fi
  while read -r ce_f; do
    [ -f "$1/$ce_f" ] && [ ! -L "$1/$ce_f" ] && [ -s "$1/$ce_f" ] || { echo "$1/$ce_f is not a non-empty regular file" >&2; return 1; }
  done < "$2"
}

# release_check_dir <dir> <ver> [extra...]: fails unless <dir> holds exactly the release files of
# <ver> plus the extra names, each a non-empty regular file. With SHA256SUMS among the extras, it
# must list exactly the release files, in release_files order, and every hash must match.
release_check_dir() {
  dir="$1"; ver="$2"; shift 2
  lists="$(mktemp -d)"
  { release_files "$ver"; for x in "$@"; do echo "$x"; done; } | LC_ALL=C sort > "$lists/want"
  release_check_exact "$dir" "$lists/want" "the release files of $ver" || { rm -rf "$lists"; exit 1; }
  case " $* " in
    *" SHA256SUMS "*)
      release_files "$ver" > "$lists/files"
      cut -c67- "$dir/SHA256SUMS" > "$lists/listed"
      if ! cmp -s "$lists/files" "$lists/listed" || grep -Evq '^[0-9a-f]{64}  virca-[A-Za-z0-9._-]+$' "$dir/SHA256SUMS" ||
        [ "$(tail -c 1 "$dir/SHA256SUMS" | od -An -c | tr -d ' ')" != '\n' ]; then
        echo "$dir/SHA256SUMS must list exactly the release files of $ver, sorted, as '<sha256>  <name>' lines" >&2
        rm -rf "$lists"
        exit 1
      fi
      if command -v sha256sum >/dev/null 2>&1; then
        (cd "$dir" && sha256sum -c SHA256SUMS) || { rm -rf "$lists"; exit 1; }
      else
        (cd "$dir" && shasum -a 256 -c SHA256SUMS) || { rm -rf "$lists"; exit 1; }
      fi
      ;;
  esac
  rm -rf "$lists"
}

# release_collect <src> <dest> <ver>: <src> holds one directory per RELEASE_PLATFORMS, each one
# build's downloaded artifact with exactly the 4 files of that platform. Copies them into <dest>,
# a new directory, which then holds exactly the 12 release files. Checking each build on its own
# means a file two builds both produced, or one build's stray file, cannot hide in a merge.
release_collect() {
  src="$1"; dest="$2"; ver="$3"
  [ ! -e "$dest" ] || { echo "$dest already exists; collect into a new directory" >&2; exit 1; }
  lists="$(mktemp -d)"
  # shellcheck disable=SC2086 # RELEASE_PLATFORMS is a space-separated list
  printf '%s\n' $RELEASE_PLATFORMS | LC_ALL=C sort > "$lists/platforms"
  [ "$(ls -A "$src" | LC_ALL=C sort)" = "$(cat "$lists/platforms")" ] ||
    { echo "$src must hold exactly one directory per platform: $RELEASE_PLATFORMS" >&2; rm -rf "$lists"; exit 1; }
  for plat in $RELEASE_PLATFORMS; do
    [ -d "$src/$plat" ] && [ ! -L "$src/$plat" ] || { echo "$src/$plat is not a directory" >&2; rm -rf "$lists"; exit 1; }
    release_files "$ver" "$plat" > "$lists/want"
    release_check_exact "$src/$plat" "$lists/want" "the 4 release files of $ver for $plat" || { rm -rf "$lists"; exit 1; }
  done
  mkdir "$dest"
  for plat in $RELEASE_PLATFORMS; do
    release_files "$ver" "$plat" > "$lists/want"
    while read -r f; do
      [ ! -e "$dest/$f" ] || { echo "$f comes from more than one build" >&2; rm -rf "$lists"; exit 1; }
      cp "$src/$plat/$f" "$dest/$f"
    done < "$lists/want"
  done
  rm -rf "$lists"
  release_check_dir "$dest" "$ver"
}
