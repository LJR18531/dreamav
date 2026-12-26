# dreamav-core third-party notices

`dreamav-core` is part of DreamAV and is distributed under the MIT license.

It links the following direct third-party crates (exact locked versions in `Cargo.lock`):

| Crate | Version | License |
|-------|---------|---------|
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |
| base64 | 0.22.1 | MIT OR Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| aes-gcm | 0.10.3 | Apache-2.0 OR MIT |
| hkdf | 0.12.4 | MIT OR Apache-2.0 |
| getrandom | 0.4.4 | MIT OR Apache-2.0 |
| x25519-dalek | 2.0.1 | BSD-3-Clause |
| ml-kem | 0.3.8 | Apache-2.0 OR MIT |
| ml-dsa | 0.1.3 | Apache-2.0 OR MIT |

Transitive dependencies are listed in `Cargo.lock`; each is used under the license
declared in its crate manifest (predominantly MIT OR Apache-2.0, with BSD-3-Clause
for `curve25519-dalek` / `subtle` / `x25519-dalek`, and MIT for `generic-array` /
`zmij`). Users may select either license where a dual license applies.

Upstream sources and full license texts:

- https://crates.io/crates/serde
- https://crates.io/crates/serde_json
- https://crates.io/crates/base64
- https://crates.io/crates/sha2
- https://crates.io/crates/aes-gcm
- https://crates.io/crates/hkdf
- https://crates.io/crates/getrandom
- https://crates.io/crates/x25519-dalek
- https://crates.io/crates/ml-kem
- https://crates.io/crates/ml-dsa

`curve25519-dalek` / `x25519-dalek` / `subtle` are Copyright (c) 2017-2021
Isis Agora Lovecruft, Henry de Valence and contributors, used under BSD-3-Clause.