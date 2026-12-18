#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fails unless APPROVED_RELEASE_SPEC names exactly this run's repository, tag and commit. The
# release-security reviewer records the value in the `release` environment of the repository
# (launch-runbook G3-1), where the code of a tag can neither set nor change it:
#
#   APPROVED_RELEASE_SPEC='<owner>/<repo> <tag> <commit>'    e.g. 'VircaAI/virca v0.1.0 <40 hex digits>'
#
# One space between the three parts, nothing before or after them, a vX.Y.Z tag and the full
# 40-character lowercase commit id. All of these must hold, or it exits 1 before anything is
# signed or published:
#   <owner>/<repo> is GITHUB_REPOSITORY;
#   <tag> is GITHUB_REF_NAME and the version in Cargo.toml [workspace.package];
#   <commit> is GITHUB_SHA and the HEAD of this checkout.
# A missing or empty value fails too, so the release stops until the reviewer records it.
#
#   APPROVED_RELEASE_SPEC=... GITHUB_REPOSITORY=... GITHUB_REF_NAME=... GITHUB_SHA=... \
#     packaging/verify-approved-release.sh
#
# `vars.APPROVED_RELEASE_SPEC` in a job of the `release` environment falls back to a repository,
# then an organization variable of that name when the environment has none. A job without an
# environment sees only those two, so it runs this with --outside-environment, which fails
# unless the value it was given is empty:
#
#   APPROVED_RELEASE_SPEC=... packaging/verify-approved-release.sh --outside-environment
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() {
  echo "verify-approved-release: $*" >&2
  exit 1
}

if [ $# -eq 1 ] && [ "$1" = --outside-environment ]; then
  [ -z "${APPROVED_RELEASE_SPEC-}" ] ||
    fail "a repository or organization variable APPROVED_RELEASE_SPEC exists and would stand in for the release environment's value: delete it, only the release environment may hold it (launch-runbook G3-1)"
  echo "no repository or organization APPROVED_RELEASE_SPEC"
  exit 0
fi
[ $# -eq 0 ] || fail "usage: verify-approved-release.sh [--outside-environment]"

spec="${APPROVED_RELEASE_SPEC-}"
[ -n "$spec" ] ||
  fail "APPROVED_RELEASE_SPEC is not set in the release environment: the release-security reviewer records '<owner>/<repo> <tag> <commit>' there (launch-runbook G3-1)"
[[ "$spec" =~ ^([A-Za-z0-9-]+/[A-Za-z0-9._-]+)\ (v([0-9]+\.[0-9]+\.[0-9]+))\ ([0-9a-f]{40})$ ]] ||
  fail "APPROVED_RELEASE_SPEC must be exactly '<owner>/<repo> vX.Y.Z <40 lowercase hex digits>', got $(printf '%q' "$spec")"
approved_repo="${BASH_REMATCH[1]}"
approved_tag="${BASH_REMATCH[2]}"
approved_version="${BASH_REMATCH[3]}"
approved_sha="${BASH_REMATCH[4]}"

[ "$approved_repo" = "${GITHUB_REPOSITORY-}" ] ||
  fail "approved repository $approved_repo is not this repository '${GITHUB_REPOSITORY-}'"
[ "$approved_tag" = "${GITHUB_REF_NAME-}" ] ||
  fail "approved tag $approved_tag is not this run's tag '${GITHUB_REF_NAME-}'"
cargo_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")"
[ "$approved_version" = "$cargo_version" ] ||
  fail "approved tag $approved_tag is not the version in Cargo.toml [workspace.package] ($cargo_version)"
[ "$approved_sha" = "${GITHUB_SHA-}" ] ||
  fail "approved commit $approved_sha is not this run's commit '${GITHUB_SHA-}'"
head="$(git -C "$ROOT" rev-parse --verify HEAD)" || fail "cannot read the HEAD commit of $ROOT"
[ "$approved_sha" = "$head" ] ||
  fail "approved commit $approved_sha is not the HEAD of this checkout ($head)"
echo "approved release: $approved_repo $approved_tag $approved_sha"
