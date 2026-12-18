# dreamav-etw third-party notices

`dreamav-etw` is part of DreamAV and is distributed under the MIT license.

It uses a locally vendored copy of **ferrisetw 1.2.0**:

- Upstream: https://crates.io/crates/ferrisetw
- License: MIT OR Apache-2.0 (users may choose either)
- Copyright 2021-2022, authors of ferrisetw
- The full license text is in `vendor/ferrisetw/License.md`.

Local patches to the vendored copy:

1. `src/schema.rs`: exposes `property_names()` / `property_types()` so the
   sidecar can enumerate arbitrary EventData fields.
2. `src/native/time.rs`: fixes `FileTime::as_quad()` dropping the low 32 bits.

These patches do not change the upstream license terms.

Other direct dependencies (`serde`, `serde_json`, `time`, and the `windows`
crate) are used under their respective MIT/Apache-2.0 licenses; see
`Cargo.lock` for exact versions.
