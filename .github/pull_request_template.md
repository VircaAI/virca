<!--
For now we accept issues first: pull requests from outside the maintainer team are opened only
after the CLA service is live (see CONTRIBUTING.md). Open an issue to discuss a change before you
write it.
-->

## What and why

<!-- The problem this solves and how. Link the issue: Fixes #123 -->

## How it was tested

<!-- Commands you ran, e.g. `bash scripts/check.sh`, and what you checked by hand. -->

## Security self-check

- [ ] This changes nothing under `/library/`, or each changed file keeps its Apache-2.0 SPDX header and adds no third-party code without its license.
- [ ] This changes nothing under `/.github/`, or no workflow gains permissions, secrets, unpinned actions or untrusted-input handling.
- [ ] This changes no dependency in `Cargo.lock`, or each new or updated crate is needed and passes `cargo deny check`.
