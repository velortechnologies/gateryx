# Gateryx SQLite driver patch

Source: sqlx-sqlite 0.8.6 from crates.io, copied from the existing EVA
vendor patch on 2026-11-11. MIT and Apache-2.0 licenses are retained.

Changes from upstream: mark the crate non-publishable and update
libsqlite3-sys from 0.30.1 to 0.39.1 (bundled SQLite 3.54.1), addressing
RUSTSEC-2026-0459 / CVE-2026-119375. Rust sources are unchanged.
The original manifest is preserved as Cargo.toml.orig.

The patch is self-contained in this repository, with no sibling-checkout
path dependencies. Remove it when the supported upstream SQLx driver
uses libsqlite3-sys >=0.39.0. Do not substitute bundled-sqlcipher.

Verification in Gateryx after relocation (2026-11-11):
- cargo check --locked --all-targets --all-features: passed.
- cargo audit --deny warnings: no vulnerabilities or warnings.
