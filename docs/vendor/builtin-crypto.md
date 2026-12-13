<!-- derived from: crates.io API, docs.rs, RustCrypto and dalek repositories, OpenSSL 3.5.10 on ga42 and its manual pages, FIPS 203/204/205, IETF datatracker @ 2026-12-12; sections 1, 6.3, 7 re-checked against crates.io, docs.rs, crate sources and OSV @ 2026-12-13 -->

# Built-in cryptography: Rust crates and OpenSSL command line

Facts for the only cryptography pqp itself contains: verifying signatures made with the
OpenSSL command line (Ed25519, ML-DSA-65, SLH-DSA-SHA2-128s), and protecting connections
between nodes (X25519, ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305, handshake signatures).
No Rust code was built or run for this file; every statement about crate behaviour comes
from published metadata, documentation or source.

## Standing of each fact

Each table or list names its standing. The sources are abbreviated:

| Tag        | Meaning                                                                          |
| ---------- | -------------------------------------------------------------------------------- |
| `[run]`    | checked: command run on ga42 with `OpenSSL 3.5.10 1 Dec 2026`, shown in the file |
| `[man]`    | checked: OpenSSL 3.5.10 manual pages installed on ga42 (`/usr/share/man`)        |
| `[cio]`    | checked: `https://crates.io/api/v1/crates/<name>` and `/<version>/dependencies`  |
| `[up]`     | checked: upstream document read on 2026-12-12 or 2026-12-13; URL given beside it |
| `[2nd]`    | secondary: a source that is not upstream; URL given                              |
| `[memory]` | not verified                                                                     |

## 1. Crates

### 1.1 Versions

Standing `[cio]` for every cell except "Audit", which is `[up]` (section 1.4). "Line" says
whether the latest version carries a pre-release tag; none does. A `0.x` number is the
maintainers' own signal that the API is not yet declared stable.

Re-checked on 2026-12-13 `[cio]` (`max_stable_version`, `rust_version`, licence) for
`ed25519-dalek`, `x25519-dalek`, `curve25519-dalek`, `ml-dsa`, `slh-dsa`, `ml-kem`,
`x-wing`, `hpke`, `chacha20poly1305`, `poly1305`, `hkdf`, `sha2`, `sha3`, `getrandom`,
`zeroize`, `base64ct`. Only `ml-kem` (0.3.7 to 0.3.8) and `hpke` (0.15.2 to 0.15.3)
changed; `poly1305` is new to the table. Every one of these 16 versions is the version
named in `rust-crates-safety-audit.md`, "Identities". Other rows are as of 2026-12-12.

| Crate              | Latest | Released   | Line                                 | Licence           | MSRV | Audit      |
| ------------------ | ------ | ---------- | ------------------------------------ | ----------------- | ---- | ---------- |
| `ed25519-dalek`    | 3.0.0  | 2026-07-06 | stable 3.x                           | BSD-3-Clause      | 1.85 | see 1.4    |
| `x25519-dalek`     | 3.0.0  | 2026-07-06 | stable 3.x                           | BSD-3-Clause      | 1.85 | see 1.4    |
| `curve25519-dalek` | 5.1.0  | 2026-11-29 | stable 5.x (dependency of the two)   | BSD-3-Clause      | 1.85 | see 1.4    |
| `ml-dsa`           | 0.1.3  | 2026-12-09 | 0.1.x; first non-rc 0.1.0 2026-05-17 | Apache-2.0 OR MIT | 1.87 | none       |
| `slh-dsa`          | 0.2.0  | 2026-12-03 | 0.2.x; first non-rc 0.2.0 2026-12-03 | Apache-2.0 OR MIT | 1.87 | none       |
| `ml-kem`           | 0.3.8  | 2026-12-12 | 0.3.x; first non-rc 0.3.0 2026-04-28 | Apache-2.0 OR MIT | 1.89 | none       |
| `x-wing`           | 0.1.1  | 2026-10-01 | 0.1.x; first non-rc 0.1.0 2026-07-09 | Apache-2.0 OR MIT | 1.85 | none       |
| `hpke`             | 0.15.3 | 2026-12-13 | 0.15.x                               | MIT/Apache-2.0    | 1.87 | review 0.8 |
| `chacha20poly1305` | 0.11.0 | 2026-06-28 | 0.11.x; previous 0.10.1 2022-08-10   | Apache-2.0 OR MIT | 1.85 | NCC 2020   |
| `poly1305`         | 0.9.1  | 2026-07-08 | 0.9.x (dependency of the AEAD)       | Apache-2.0 OR MIT | 1.85 | NCC 2020   |
| `hkdf`             | 0.13.0 | 2026-03-30 | 0.13.x                               | MIT OR Apache-2.0 | 1.85 | none found |
| `sha2`             | 0.11.3 | 2026-11-30 | 0.11.x                               | MIT OR Apache-2.0 | 1.88 | none found |
| `sha3`             | 0.12.0 | 2026-05-15 | 0.12.x                               | MIT OR Apache-2.0 | 1.85 | none found |
| `rand_core`        | 0.10.1 | 2026-04-13 | 0.10.x                               | MIT OR Apache-2.0 | 1.85 | none found |
| `getrandom`        | 0.4.4  | 2026-12-07 | 0.4.x                                | MIT OR Apache-2.0 | 1.85 | none found |
| `zeroize`          | 1.9.2  | 2026-11-17 | stable 1.x                           | Apache-2.0 OR MIT | 1.85 | none found |
| `spki`             | 0.8.1  | 2026-10-05 | 0.8.x                                | Apache-2.0 OR MIT | 1.85 | none found |
| `pkcs8`            | 0.11.0 | 2026-04-27 | 0.11.x                               | Apache-2.0 OR MIT | 1.85 | none found |
| `der`              | 0.8.3  | 2026-10-25 | 0.8.x                                | Apache-2.0 OR MIT | 1.85 | none found |
| `base64`           | 0.23.1 | 2026-08-04 | 0.23.x                               | MIT OR Apache-2.0 | 1.71 | none found |
| `base64ct`         | 1.8.3  | 2026-01-12 | stable 1.x                           | Apache-2.0 OR MIT | 1.85 | none found |
| `subtle`           | 2.6.1  | 2024-06-24 | stable 2.x; no release since 2024    | BSD-3-Clause      | none | see 1.4    |
| `signature`        | 3.0.0  | 2026-05-02 | stable 3.x (trait crate)             | Apache-2.0 OR MIT | 1.85 | not looked |
| `kem`              | 0.3.0  | 2026-04-03 | 0.3.x (trait crate)                  | Apache-2.0 OR MIT | 1.85 | not looked |

Release history `[cio]`, newest first, non-yanked versions only:

- `ml-dsa`: 0.1.3 (2026-12-09), 0.1.2 (2026-10-31), 0.1.1 (2026-06-05), 0.1.0
  (2026-05-17), then `0.1.0-rc.11` down to rc.0.
- `slh-dsa`: 0.2.0 (2026-12-03), `0.2.0-rc.5` (2026-04-28) down to rc.0 (2025-09-13),
  0.0.3 (2025-04-10), 0.1.0 (2024-08-18).
- `ml-kem`: 0.3.8 (2026-12-12), 0.3.7 (2026-12-09), 0.3.6 and 0.3.5 (2026-12-08), 0.3.4
  (2026-10-31), 0.3.3 (2026-10-17), 0.3.2 (2026-05-10), 0.3.0 (2026-04-28).
- `x-wing`: 0.1.1 (2026-10-01), 0.1.0 (2026-07-09), `0.1.0-rc.0` (2026-02-05).
- `hpke`: 0.15.3 (2026-12-13), 0.15.2 (2026-11-26), 0.15.1 (2026-10-28), 0.15.0
  (2026-10-25), 0.14.1 (2026-09-06), 0.14.0 (2026-07-09), 0.13.0 (2025-02-19).
- Release dates are crates.io publication dates (UTC). The `hpke` and `ml-kem`
  changelogs date 0.15.3 and 0.3.8 both 2026-12-12. `[up]`

What changed in the two new releases, standing `[up]` (`CHANGELOG.md` in the published
archives `https://static.crates.io/crates/hpke/hpke-0.15.3.crate` and
`https://static.crates.io/crates/ml-kem/ml-kem-0.3.8.crate`):

- `hpke` 0.15.3: "Fixed panic when performing `setup_sender`/`setup_receiver` with
  `ExportOnlyAead` and either SHAKE or TurboSHAKE KDFs." Nothing else. 0.15.2 added
  `kem::XWingRejectNonContrib`.
- `ml-kem` 0.3.8: AVX2 NTTs and NTT-domain products, selected at run time on x86 and
  x86-64; NEON NTTs on little-endian AArch64; parallel Keccak states for matrix and
  noise sampling; faster key import; "Raise the MSRV to Rust 1.89 for `keccak` v0.2.3".
  Fixed: 12-bit ciphertext coefficients in custom parameter sets. No entry is marked
  "Security".

### 1.2 Standards implemented by the post-quantum crates

Standing `[up]`: each crate's `README.md` and `CHANGELOG.md` at `HEAD` of
`https://github.com/RustCrypto/KEMs` and `https://github.com/RustCrypto/signatures`.

| Crate     | README statement                                           | Final standard since                          | Test vectors in the repository                 |
| --------- | ---------------------------------------------------------- | --------------------------------------------- | ---------------------------------------------- |
| `ml-kem`  | "as described in FIPS 203 (final)"                         | 0.2.0 (2024-08-16) "Update to FIPS 203 final" | NIST ACVP (`tests/encap-decap.rs`), Wycheproof |
| `ml-dsa`  | "as described in the FIPS 204 (final)"                     | changelog starts at 0.0.4 (2025-04-10)        | NIST ACVP (`tests/sig-ver.rs`), Wycheproof     |
| `slh-dsa` | "Implemented based on the FIPS-205 Standard"               | 0.1.0 (2024-08-18) "FIPS 205 Final"           | NIST ACVP (`tests/acvp_ver.rs`), SPHINCS+ KATs |
| `x-wing`  | "matches the draft RFC version 06" (draft, not a standard) | 0.1.0                                         | not looked                                     |

### 1.3 Feature flags

Standing `[cio]`. Features in **bold** are in the crate's `default` set. Rows for
`ed25519-dalek`, `ml-dsa`, `slh-dsa`, `ml-kem`, `x-wing`, `hpke`, `chacha20poly1305`,
`poly1305`, `sha2`, `getrandom`, `zeroize` and `base64ct` were re-checked against the
latest versions on 2026-12-13.

| Crate              | Features                                                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `ed25519-dalek`    | **`fast`**, **`zeroize`**, `alloc`, `pkcs8`, `pem` (= `alloc` + `pkcs8`), `rand_core`, `digest`, `batch`, `hazmat`, `serde`,   |
|                    | `legacy_compatibility`. No verify-only flag and no `std` flag.                                                                 |
| `x25519-dalek`     | **`precomputed-tables`**, **`zeroize`**, `getrandom`, `static_secrets`, `reusable_secrets`, `serde`                            |
| `ml-dsa`           | **`alloc`**, **`getrandom`**, **`pkcs8`**, `rand_core`, `zeroize`. `zeroize` is off by default.                                |
| `slh-dsa`          | **`alloc`**, `zeroize`; `default` also turns on `pkcs8/alloc`. `pkcs8` and `rand_core` are unconditional dependencies.         |
| `ml-kem`           | **`alloc`**, `getrandom`, `pkcs8`, `pem`, `zeroize`, `hazmat`                                                                  |
| `x-wing`           | `getrandom`, `zeroize`, `hazmat`; default set is empty                                                                         |
| `hpke`             | **`getrandom`**, **`alloc`**, **`x25519`**, **`mlkem`** (pulls `ml-kem`, `x-wing`, `shake`), **`chacha`**, `aes`, `hkdfsha2`,  |
|                    | `nistp`, `shake`, `kat`                                                                                                        |
| `chacha20poly1305` | **`alloc`**, **`getrandom`**, `rand_core`, `zeroize`, `arrayvec`, `bytes`, `reduced-round`. `zeroize` forwards to              |
|                    | `chacha20/zeroize` only; it does not turn on `poly1305`'s `zeroize`.                                                           |
| `poly1305`         | no `[features]` table; `zeroize` exists as the implicit feature of the optional `zeroize` dependency (`Cargo.toml` of 0.9.1)   |
| `hkdf`             | none                                                                                                                           |
| `sha2`             | **`alloc`**, **`oid`**, `zeroize`                                                                                              |
| `sha3`             | **`alloc`**, **`oid`**, `zeroize`                                                                                              |
| `rand_core`        | none                                                                                                                           |
| `getrandom`        | `std`, `sys_rng` (pulls `rand_core`), `wasm_js`; default set is empty                                                          |
| `zeroize`          | **`alloc`**, `std`, `derive` (pulls `zeroize_derive`), `simd`, `aarch64`                                                       |
| `spki`             | `alloc`, `std`, `pem`, `base64`, `fingerprint` (pulls `sha2`), `arbitrary`; default set is empty                               |
| `pkcs8`            | `alloc`, `std`, `pem`, `encryption`, `getrandom`, `3des`, `des-insecure`, `sha1-insecure`; default set is empty                |
| `der`              | `alloc`, `std`, `pem`, `oid`, `derive`, `ber`, `bytes`, `real`, `arbitrary`; default set is empty                              |
| `base64`           | **`std`**, **`simd-unsafe`**, `alloc`                                                                                          |
| `base64ct`         | `alloc`, `std`; default set is empty                                                                                           |
| `subtle`           | **`std`**, **`i128`**, `const-generics`, `core_hint_black_box`, `nightly`                                                      |

Features `hpke` 0.15.3 turns on in its own dependencies `[cio]`: `chacha20poly1305`
(`zeroize`), `ml-kem` (`zeroize`), `x-wing` (`hazmat`, `zeroize`), `x25519-dalek`
(`static_secrets`, `zeroize`), `sha3`, `shake`, `turboshake` (`zeroize`), `zeroize`
(`zeroize_derive`), `getrandom` (`sys_rng`). It turns on no `pkcs8` feature. Feature
`x25519` pulls `hkdfsha2`, so the default set includes HKDF-SHA256.

The `zeroize` features the safety audit's "Prerequisites", item 1, asks for exist in the
latest versions `[cio]`: `ml-dsa` 0.1.3 `zeroize`, `slh-dsa` 0.2.0 `zeroize`, `sha2`
0.11.3 `zeroize` (forwards to `digest/zeroize`), `poly1305` 0.9.1 `zeroize` (implicit).
`ml-dsa` has `pkcs8` in its `default` set, so leaving it off needs
`default-features = false`; `ed25519-dalek` and `ml-kem` have it off by default;
`slh-dsa` cannot leave it off.

### 1.4 Pure Rust, dependencies, audits, advisories

Pure Rust, standing `[cio]`: none of the crates in 1.1, and none of their direct
dependencies listed below, declares a build dependency on `cc`, `cmake` or `bindgen`. The
only build dependency found is `rustc_version` in `curve25519-dalek`. `getrandom` and
`cpufeatures` call the operating system through `libc`. Whether a crate contains inline
assembly or CPU intrinsics was not examined, except that the `ml-kem` 0.3.8 changelog
announces AVX2 and NEON code paths (1.1). `[up]`

Direct non-optional dependencies of the latest versions, standing `[cio]` (`?` marks an
optional dependency that matters here):

| Crate              | Dependencies                                                                                              |
| ------------------ | --------------------------------------------------------------------------------------------------------- |
| `ed25519-dalek`    | `curve25519-dalek`, `ed25519`, `sha2`, `subtle`, `signature`?, `rand_core`?, `zeroize`?                   |
| `x25519-dalek`     | `curve25519-dalek`, `rand_core`, `getrandom`?, `zeroize`?                                                 |
| `curve25519-dalek` | `cfg-if`, `cpufeatures`, `curve25519-dalek-derive`, `fiat-crypto`, `subtle`, `zeroize`?                   |
| `ml-dsa`           | `crypto-common`, `ctutils`, `hybrid-array`, `module-lattice`, `shake`, `signature`, `pkcs8`?, `zeroize`?  |
| `slh-dsa`          | `const-oid`, `digest`, `hmac`, `hybrid-array`, `pkcs8`, `rand_core`, `sha2`, `shake`, `signature`,        |
|                    | `typenum`, `zerocopy`, `zeroize`?                                                                         |
| `ml-kem`           | `cpufeatures`, `hybrid-array`, `keccak` (`parallel`), `kem`, `module-lattice`, `rand_core`, `sha3`,       |
|                    | `shake`, `pkcs8`?, `zeroize`? (0.3.8)                                                                     |
| `x-wing`           | `kem`, `ml-kem`, `sha3`, `shake`, `x25519-dalek`, `zeroize`?                                              |
| `hpke`             | `aead`, `hybrid-array`, `rand_core`, `subtle`, `zeroize`; optional per feature: `chacha20poly1305`,       |
|                    | `x25519-dalek`, `curve25519-dalek`, `hkdf`, `sha2`, `ml-kem`, `x-wing`, `sha3`, `shake`, `turboshake`     |
| `chacha20poly1305` | `aead`, `chacha20`, `cipher`, `poly1305`, `zeroize`?                                                      |
| `poly1305`         | `cpufeatures`, `universal-hash`, `zeroize`?                                                               |
| `hkdf`             | `hmac`                                                                                                    |
| `sha2`             | `cfg-if`, `cpufeatures`, `digest`                                                                         |
| `sha3`             | `digest`, `keccak`, `sponge-cursor`                                                                       |

- No crate in these lists depends on `aws-lc-rs`, `aws-lc-sys` or `ring`. `[cio]`
- Procedural macros: `curve25519-dalek` depends unconditionally on
  `curve25519-dalek-derive` 0.1.1 (2023-10-31), a procedural-macro crate (`proc-macro2`,
  `quote`, `syn`) used inside `curve25519-dalek`, not by its callers. `[cio]` That its
  macro is an attribute macro (`unsafe_target_feature`) is `[memory]`. `zeroize_derive`
  is pulled only by the `derive` feature of `zeroize`; `der_derive` only by the `derive`
  feature of `der`. `[cio]`

Audit statements, standing `[up]` (each crate's `README.md` at `HEAD`):

| Crate                                 | Statement                                                                                         |
| ------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `ml-dsa`, `slh-dsa`, `ml-kem`,        | "The implementation contained in this crate has never been independently audited!" / "USE AT YOUR |
| `x-wing`                              | OWN RISK!"                                                                                        |
| `chacha20poly1305`, `chacha20`        | "This crate has received one security audit by NCC Group, with no significant findings." Funded   |
|                                       | by MobileCoin; report dated February 2020, when the crate was at 0.3.x; the audited commit was    |
|                                       | not mapped to a release.                                                                          |
| `poly1305`                            | Same NCC sentence, plus "the audit predates the AVX2 and NEON backends, which have not yet been   |
|                                       | audited."                                                                                         |
| `hpke`                                | "To the authors' knowledge, nobody has performed a paid audit of this crate. However, Cloudflare  |
|                                       | did a security review of version 0.8"                                                             |
| `curve25519-dalek`, `ed25519-dalek`,  | The dalek READMEs carry neither an audit statement nor a warning; the `subtle` README says "a     |
| `x25519-dalek`, `subtle`              | best-effort attempt to protect against some software side-channels" and "USE AT YOUR OWN RISK".   |
|                                       | Neither mentions the following audit. Quarkslab audited `subtle`,                                 |
|                                       | `curve25519-dalek` and `bulletproofs` for Tari Labs (posted 2019-08-26, "No critical              |
|                                       | vulnerability was found") and "took a quick look" at `x25519-dalek` and `ed25519-dalek`; audited  |
|                                       | versions not stated. `[up]` https://blog.quarkslab.com/security-audit-of-dalek-libraries.html     |
| `hkdf`, `hmac`, `sha2`, `sha3`,       | The README mentions neither an audit nor a warning.                                               |
| `spki`, `pkcs8`, `der`, `base64ct`,   |                                                                                                   |
| `zeroize`, `rand_core`, `getrandom`,  |                                                                                                   |
| `base64`                              |                                                                                                   |

NCC report: https://research.nccgroup.com/2020/02/26/public-report-rustcrypto-aes-gcm-and-chacha20poly1305-implementation-review/
(linked from the READMEs; the report text itself was not read).

Advisories that touch the current lines, standing `[up]`
(`https://github.com/rustsec/advisory-db` and the repositories' GitHub security
advisories):

| Crate              | ID                                 | Fixed in      | Summary                                                              |
| ------------------ | ---------------------------------- | ------------- | -------------------------------------------------------------------- |
| `curve25519-dalek` | RUSTSEC-2026-0620 (2026-11-29)     | 5.1.0         | "Scalar Multiplication Arithmetic Bug in AVX-512 Backend"; x86_64    |
|                    |                                    |               | only; X25519 unaffected; an Ed25519 verification "may" wrongly fail  |
| `curve25519-dalek` | RUSTSEC-2024-0344                  | 4.1.3         | timing variability in scalar subtraction                             |
| `ed25519-dalek`    | RUSTSEC-2022-0093                  | 2.0           | double public key signing oracle                                     |
| `ml-dsa`           | RUSTSEC-2025-0144 / CVE-2026-22705 | `0.1.0-rc.3`  | "Timing side-channel in ML-DSA decomposition"                        |
| `ml-dsa`           | GHSA-5x2r-hc65-25f9 /              | `0.1.0-rc.4`  | "ML-DSA Signature Verification Accepts Signatures with Repeated Hint |
|                    | CVE-2026-24850 (2026-01-27)        |               | Indices"                                                             |
| `ml-dsa`           | GHSA-h37v-hp6w-2pp8 (2026-01-31)   | `0.1.0-rc.5`  | "UseHint function has off by two error when r0 equals zero"          |
| `sha2`             | GHSA-3wc7-wpgp-g7qq (2026-12-04)   | 0.11.3        | 0.11.2 only: RV32 `riscv-zknh` backend corrupts SHA-384/SHA-512      |

- Changelog entries marked "Security" without an advisory ID `[up]`: `ml-kem` 0.3.7 and
  0.3.5 (2026-12-08, timing on RV32I and Cortex-M3), `ml-kem` 0.3.3 (2026-10-17,
  "Eliminate secret-dependent CBD table lookups"), `ml-dsa` 0.1.3 (2026-12-09, timing on
  Cortex-M3), `ml-dsa` 0.1.2 (2026-10-31, "Fixed constant time issues").
- OSV (`https://api.osv.dev/v1/querybatch`, 2026-12-13) returns no advisory for the
  latest versions of `hpke`, `ml-kem`, `x-wing`, `ml-dsa`, `slh-dsa`, `ed25519-dalek`,
  `x25519-dalek`, `curve25519-dalek`, `sha2`, `zeroize`, `getrandom`, `base64ct`,
  `poly1305`, `chacha20poly1305`. `[up]`
- No RustSec entry exists for `x25519-dalek`, `slh-dsa`, `ml-kem`, `x-wing`, `hpke`,
  `chacha20poly1305`, `hkdf`, `sha3`, `getrandom`, `zeroize`, `spki`, `pkcs8`, `der`,
  `base64ct`, `subtle`. `[up]`

## 2. OpenSSL 3.5.10 command line on ga42

All commands in this section were run in `tmp/builtin-crypto/` on ga42 with
`OpenSSL 3.5.10 1 Dec 2026`; standing `[run]` unless marked.

### 2.1 Commands

Only the `-algorithm` name differs between the three; every other command is the same.

| Step             | Command                                                                         |
| ---------------- | ------------------------------------------------------------------------------- |
| Private key      | `openssl genpkey -algorithm ED25519 -out k.pem`                                 |
|                  | `openssl genpkey -algorithm ML-DSA-65 -out k.pem`                               |
|                  | `openssl genpkey -algorithm SLH-DSA-SHA2-128s -out k.pem`                       |
| Public key (PEM) | `openssl pkey -in k.pem -pubout -out p.pem`                                     |
| Public key (DER) | `openssl pkey -in k.pem -pubout -outform DER -out p.der`                        |
| Sign a file      | `openssl pkeyutl -sign -inkey k.pem -rawin -in FILE -out FILE.sig`              |
| Verify           | `openssl pkeyutl -verify -pubin -inkey p.pem -rawin -in FILE -sigfile FILE.sig` |

- `-rawin` is optional for all three in 3.5: signatures made without it verify with it
  and the reverse. `[run]` `openssl-pkeyutl(1)`, HISTORY: "The `-rawin` option is no
  longer required when signing or verifying with a key type that does not support a
  prehash digest, such as Ed25519, Ed448, ML-DSA, or SLH-DSA. For these key types,
  `-digest` is not supported." `[man]` Before 3.5 `-rawin` was required for Ed25519.
- `openssl dgst -sign k.pem -out FILE.sig FILE` with the ML-DSA-65 key produced a
  signature that `pkeyutl -verify` accepted. `[run]`
- The input must be a regular file. From standard input, signing fails for Ed25519 and
  ML-DSA-65 with exit status 1 and
  `Error: unable to determine file size for oneshot operation`. `[run]`
  `openssl-pkeyutl(1)`: "the entire file to be signed/verified must be read into memory
  before processing it." `[man]`
- Verification success prints `Signature Verified Successfully` on standard output, exit
  status 0. Failure (changed message, or wrong context) prints
  `Signature Verification Failure` and an error line ending
  `EVP_DigestVerify:provider signature failure`, exit status 1. `[run]`

Trial transcript (the three algorithms are `ed25519`, `mldsa65`, `slhdsa`):

```
$ openssl genpkey -algorithm ED25519 -out ed25519.key.pem
$ openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key.pem
$ openssl genpkey -algorithm SLH-DSA-SHA2-128s -out slhdsa.key.pem
$ openssl pkey -in $a.key.pem -pubout -out $a.pub.pem
$ openssl pkey -in $a.key.pem -pubout -outform DER -out $a.pub.der
$ openssl pkey -in $a.key.pem -outform DER -out $a.key.der
$ printf 'pqp fleet statement test\n' > msg.txt
$ openssl pkeyutl -sign -inkey $a.key.pem -rawin -in msg.txt -out msg.$a.sig
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt -sigfile msg.$a.sig
Signature Verified Successfully
$ wc -c *
   48 ed25519.key.der
  119 ed25519.key.pem
   44 ed25519.pub.der
  113 ed25519.pub.pem
 4098 mldsa65.key.der
 5604 mldsa65.key.pem
 1974 mldsa65.pub.der
 2726 mldsa65.pub.pem
   84 slhdsa.key.der
  168 slhdsa.key.pem
   50 slhdsa.pub.der
  122 slhdsa.pub.pem
   64 msg.ed25519.sig
 3309 msg.mldsa65.sig
 7856 msg.slhdsa.sig
```

### 2.2 Signature files

The signature file is the raw signature of the standard with no wrapping: 64 bytes for
Ed25519, 3309 for ML-DSA-65, 7856 for SLH-DSA-SHA2-128s. `[run]`

### 2.3 Public key files (SubjectPublicKeyInfo)

`[run]` (`openssl asn1parse -inform DER -in $a.pub.der`, `od -A d -t x1`):

| Algorithm         | OID                     | DER size | Fixed DER prefix (hex)                           | Prefix | Raw key |
| ----------------- | ----------------------- | -------- | ------------------------------------------------ | ------ | ------- |
| Ed25519           | 1.3.101.112             | 44       | `30 2a 30 05 06 03 2b 65 70 03 21 00`            | 12     | 32      |
| ML-DSA-65         | 2.16.840.1.101.3.4.3.18 | 1974     | `30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 | 22     | 1952    |
|                   |                         |          | 12 03 82 07 a1 00`                               |        |         |
| SLH-DSA-SHA2-128s | 2.16.840.1.101.3.4.3.20 | 50       | `30 30 30 0b 06 09 60 86 48 01 65 03 04 03 14 03 | 18     | 32      |
|                   |                         |          | 21 00`                                           |        |         |
| X25519            | 1.3.101.110             | 44       | `30 2a 30 05 06 03 2b 65 6e 03 21 00`            | 12     | 32      |
| ML-KEM-768        | 2.16.840.1.101.3.4.4.2  | 1206     | `30 82 04 b2 30 0b 06 09 60 86 48 01 65 03 04 04 | 22     | 1184    |
|                   |                         |          | 02 03 82 04 a1 00`                               |        |         |

- Layout: `SEQUENCE { SEQUENCE { OID }, BIT STRING }`. The AlgorithmIdentifier has no
  parameters field (not even NULL). The BIT STRING content is one `00` byte (unused
  bits) followed by the raw public key of the standard. `[run]`
- The dotted OIDs were decoded by hand from the OID bytes in the prefix; OpenSSL prints
  only the names `ED25519`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`, `X25519`, `ML-KEM-768`.
- The PEM file is the base64 of this DER between `-----BEGIN PUBLIC KEY-----` and
  `-----END PUBLIC KEY-----`.
- Raw key from the PEM: convert to DER, then drop the fixed prefix. Both ways below gave
  bytes identical to `openssl pkey -pubin -in p.pem -noout -text` `[run]`:

```
$ openssl pkey -pubin -in mldsa65.pub.pem -outform DER -out mldsa65.pub.der
$ dd if=ed25519.pub.der of=ed25519.pub.raw bs=1 skip=12
$ dd if=mldsa65.pub.der of=mldsa65.pub.raw bs=1 skip=22
$ dd if=slhdsa.pub.der  of=slhdsa.pub.raw  bs=1 skip=18
$ openssl asn1parse -inform DER -in ed25519.pub.der -strparse 9 -noout -out ed25519.pub.raw2
$ wc -c *.pub.raw
  32 ed25519.pub.raw
1952 mldsa65.pub.raw
  32 slhdsa.pub.raw
```

### 2.4 Private key files (PKCS#8)

`[run]` (`openssl asn1parse`, `openssl pkey -noout -text`):

| Algorithm         | DER size | Content of the PKCS#8 `privateKey` OCTET STRING                                |
| ----------------- | -------- | ------------------------------------------------------------------------------ |
| Ed25519           | 48       | nested OCTET STRING of 32 bytes (the seed)                                     |
| ML-DSA-65         | 4098     | `SEQUENCE { OCTET STRING seed (32), OCTET STRING expanded key (4032) }`        |
| SLH-DSA-SHA2-128s | 84       | 64 raw bytes, not nested                                                       |
| X25519            | 48       | nested OCTET STRING of 32 bytes                                                |
| ML-KEM-768        | 2498     | `SEQUENCE { OCTET STRING seed (64), OCTET STRING expanded key (2400) }`        |

- ML-DSA output format is chosen with `-provparam ml-dsa.output_formats=<list>`; values
  `seed-priv` (default first choice), `seed-only`, `priv-only`, and the legacy
  `oqskeypair`, `bare-seed`, `bare-priv`. `[man]` `EVP_PKEY-ML-DSA(7)`.
  `openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only`
  wrote a 128-byte PEM. `[run]`

### 2.5 Randomness, context, encoding defaults

| Property                | Ed25519                                   | ML-DSA-65                              | SLH-DSA-SHA2-128s                      |
| ----------------------- | ----------------------------------------- | -------------------------------------- | -------------------------------------- |
| Two signatures, same    | identical (deterministic)                 | differ (hedged)                        | differ (hedged)                        |
| key and file `[run]`    |                                           |                                        |                                        |
| Make deterministic      | not applicable                            | `-pkeyopt deterministic:1`             | `-pkeyopt deterministic:1`             |
| `[run]`                 |                                           |                                        |                                        |
| Default context `[man]` | none; instance `Ed25519` forbids one      | empty string                           | empty string                           |
| Set context `[run]`     | only with `-pkeyopt instance:Ed25519ctx`  | `-pkeyopt context-string:TEXT` or      | same as ML-DSA-65                      |
|                         | `[man]`, not run                          | `-pkeyopt hexcontext-string:HEX`       |                                        |
| Default message         | pure Ed25519 (RFC 8032)                   | `message-encoding` 1: pure, message    | `message-encoding` 1: pure, same       |
| encoding `[man]`        |                                           | framed as `00, len(ctx), ctx, M`       | framing                                |
| Pre-hash variant        | `Ed25519ph` instance exists               | "OpenSSL does not support Pre Hash     | "OpenSSL does not support Pre Hash     |
| `[man]`                 |                                           | ML-DSA Signature Generation"           | SLH-DSA Signature Generation"          |
| External mu `[man]`     | not applicable                            | `-pkeyopt mu:1`; default 0             | none                                   |

Manual page text, `[man]`:

- `EVP_SIGNATURE-ML-DSA(7)`: "The normal signing process (called Pure ML-DSA Signature
  Generation) encodes the message internally as 0x00 || len(ctx) || ctx || message. where
  ctx is some optional value of size 0x00..0xFF." "\"context-string\" ... A string of
  octets with length at most 255. By default it is the empty string." "\"deterministic\"
  ... The default value of 0 causes the per message randomness to be randomly generated
  using a DRBG. Setting this to 1 causes the per message randomness to be set to 32 bytes
  of zeros." "\"mu\" ... The default value of 0 causes sign and verify operations to
  process a raw message. Setting this to 1 causes those operations to assume the input is
  the mu value from FIPS 204 Algorithm 7 step 6 and Algorithm 8 step 7."
- `EVP_SIGNATURE-SLH-DSA(7)`: the same pure-encoding and `context-string` sentences;
  "\"deterministic\" ... The default value of 0 generates a random value (using a DRBG)
  ... Setting this to 1 causes the private key seed to be used instead."
- `EVP_SIGNATURE-ED25519(7)`: "For the Ed25519 instance, a nonempty context-string is not
  permitted."

Trials that pin the defaults, `[run]`, for `a` in `mldsa65`, `slhdsa` (same result for
both):

```
$ openssl pkeyutl -sign -inkey $a.key.pem -rawin -in msg.txt -pkeyopt deterministic:1 -out d1.$a.sig
$ openssl pkeyutl -sign -inkey $a.key.pem -rawin -in msg.txt -pkeyopt deterministic:1 \
    -pkeyopt message-encoding:1 -pkeyopt hexcontext-string: -out e.$a.sig
$ cmp e.$a.sig d1.$a.sig                    # identical: default = pure mode, empty context
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt -sigfile d1.$a.sig
Signature Verified Successfully             # deterministic signature, default verifier
$ openssl pkeyutl -sign -inkey $a.key.pem -rawin -in msg.txt -pkeyopt deterministic:1 \
    -pkeyopt message-encoding:0 -out r.$a.sig
$ cmp r.$a.sig d1.$a.sig                    # differ
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt -sigfile r.$a.sig
Signature Verification Failure              # exit 1
$ openssl pkeyutl -sign -inkey $a.key.pem -rawin -in msg.txt -pkeyopt context-string:pqp -out c.$a.sig
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt -sigfile c.$a.sig
Signature Verification Failure              # exit 1: verifier used the empty context
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt \
    -pkeyopt context-string:pqp -sigfile c.$a.sig
Signature Verified Successfully
$ openssl pkeyutl -verify -pubin -inkey $a.pub.pem -rawin -in msg.txt \
    -pkeyopt hexcontext-string:707170 -sigfile c.$a.sig
Signature Verified Successfully
```

### 2.6 Wall time

`[run]`, `time openssl pkeyutl ...`, whole process including start-up, five runs each on
ga42 (8 virtual CPUs, QEMU guest), 25-byte message:

| Algorithm         | Key generation | Sign            | Verify          | Sign, 8 MiB file | Verify, 8 MiB file |
| ----------------- | -------------- | --------------- | --------------- | ---------------- | ------------------ |
| Ed25519           | 0.009 s        | 0.008 – 0.009 s | 0.008 – 0.012 s | 0.053 s          | 0.032 s            |
| ML-DSA-65         | 0.009 s        | 0.010 – 0.015 s | 0.007 – 0.009 s | 0.053 s          | 0.052 s            |
| SLH-DSA-SHA2-128s | 0.243 s        | 1.398 – 1.604 s | 0.009 – 0.011 s | 1.401 s          | 0.045 s            |

`time openssl version` on the same machine took 0.006 s, so most of each Ed25519 and
ML-DSA-65 figure is process start-up. `[run]`

### 2.7 What a verifier must assume

For a signature made by the default command in 2.1 (no `-pkeyopt`):

| Algorithm         | Verifier assumption                                 | Crate call that makes that assumption (`[up]`, source at the release tag)        |
| ----------------- | --------------------------------------------------- | -------------------------------------------------------------------------------- |
| Ed25519           | pure Ed25519 (RFC 8032), no context, no pre-hash    | `ed25519-dalek` 3.0.0 `VerifyingKey::verify` or `verify_strict`                  |
| ML-DSA-65         | pure ML-DSA (`ML-DSA.Verify`, FIPS 204 Algorithm 3) | `ml-dsa` 0.1.3 `Verifier::verify`, which calls                                   |
|                   | with the empty context; not HashML-DSA, not         | `raw_verify_with_context(msg, &[], signature)`; or                               |
|                   | external mu, not `verify_internal`                  | `verify_with_context(msg, &[], &sig)`                                            |
| SLH-DSA-SHA2-128s | pure SLH-DSA (`slh_verify`, FIPS 205 Algorithm 24)  | `slh-dsa` 0.2.0 `Verifier::verify`, which calls                                  |
|                   | with the empty context; not HashSLH-DSA             | `raw_try_verify_with_context(msg, &[], signature)`; or                           |
|                   |                                                     | `try_verify_with_context(msg, &[], &sig)`                                        |

- Evidence on the OpenSSL side: the manual text and the byte-identical deterministic
  signatures in 2.5. `[man]` `[run]`
- Evidence on the crate side `[up]`, read directly at the release tags (`ml-dsa`
  `verifying.rs` line 207, `slh-dsa` `verifying_key.rs` lines 117 and 192):
  `https://raw.githubusercontent.com/RustCrypto/signatures/refs/tags/ml-dsa/v0.1.3/ml-dsa/src/verifying.rs`
  and `.../refs/tags/slh-dsa/v0.2.0/slh-dsa/src/verifying_key.rs`. The `slh-dsa` framing
  in source is `[&[&[0], &ctx_len_bytes, ctx], msg]`, the same `00, len(ctx), ctx, M` as
  OpenSSL documents.
- Hedged signing does not concern the verifier: "Signatures generated with either mode
  are compatible and a verifier cannot tell them apart." `[up]` RFC 9881,
  https://www.rfc-editor.org/rfc/rfc9881.txt (ML-DSA). On ga42 the deterministic and the
  hedged signatures of both algorithms verified with the same default command. `[run]`
- If the signer sets `-pkeyopt context-string:X`, the verifier must pass the same bytes
  as `ctx`; with the empty context the signature is rejected (2.5). `[run]`
- Inputs the crates take `[up]` (docs.rs method lists and source at the tags above):

| Crate           | Public key from raw bytes                         | Public key from SPKI DER                              | Signature from raw bytes             |
| --------------- | ------------------------------------------------- | ----------------------------------------------------- | ------------------------------------ |
| `ed25519-dalek` | `VerifyingKey::from_bytes(&[u8; 32])`, or         | `from_public_key_der`, feature `pkcs8`;               | `Signature::from_bytes(&[u8; 64])`,  |
|                 | `TryFrom<&[u8]>`                                  | `from_public_key_pem`, feature `pem`; neither is a    | `from_slice(&[u8])`, or              |
|                 |                                                   | default feature                                       | `TryFrom<&[u8]>`                     |
| `ml-dsa`        | `VerifyingKey::decode(&EncodedVerifyingKey<P>)`;  | `TryFrom<SubjectPublicKeyInfoRef>` and                | `Signature::try_from(&[u8])`, or     |
|                 | no `TryFrom<&[u8]>`                               | `from_public_key_der`, feature `pkcs8` (default); the | `Signature::decode`                  |
|                 |                                                   | crate has no `pem` feature                            |                                      |
| `slh-dsa`       | `VerifyingKey::try_from(&[u8])`, length 2N = 32   | `TryFrom<SubjectPublicKeyInfoRef>` and                | `Signature::try_from(&[u8])`, exact  |
|                 |                                                   | `from_public_key_der`; `pkcs8` is always present      | length                               |

- Both post-quantum crates check the algorithm OID when reading SubjectPublicKeyInfo, and
  `ml-dsa` rejects an AlgorithmIdentifier that carries parameters. `[up]` OpenSSL writes
  none (2.3). `[run]`
- Private keys: `ml-dsa` 0.1.3 reads a PKCS#8 private key with
  `SeedString::decode_implicit(..., SEED_TAG_NUMBER)` then `SigningKey::from_seed`.
  Inference from that source, not tested: it accepts only the seed-only form, so the
  OpenSSL default `seed-priv` file (2.4) would not parse and
  `-provparam ml-dsa.output_formats=seed-only` would be needed. `slh-dsa` reads the raw
  4N-byte key, which is what OpenSSL writes. `[up]`
- No Rust crate was run against the OpenSSL signatures (no Rust builds on ga42). Neither
  crate's repository mentions an interoperability test against OpenSSL; both test against
  NIST ACVP vectors, and `ml-dsa` also against Wycheproof. `[up]`

## 3. Sizes

Bytes. Standing `[run]` where OpenSSL 3.5.10 on ga42 produced an object of that size
(sections 2.1 to 2.4, and for ML-KEM-768 `openssl pkeyutl -encap -pubin -inkey p.pem -out
ct -secret ss` followed by `-decap`, which returned the same 32-byte secret); the X-Wing
row is `[up]`, section 6.

| Algorithm         | Public key | Private key                    | Signature | Ciphertext | Shared secret |
| ----------------- | ---------- | ------------------------------ | --------- | ---------- | ------------- |
| Ed25519           | 32         | 32 (seed)                      | 64        | –          | –             |
| ML-DSA-65         | 1952       | 32 (seed) or 4032 (expanded)   | 3309      | –          | –             |
| SLH-DSA-SHA2-128s | 32         | 64                             | 7856      | –          | –             |
| X25519            | 32         | 32                             | –         | 32 (a key) | 32            |
| ML-KEM-768        | 1184       | 64 (seed) or 2400 (expanded)   | –         | 1088       | 32            |
| X-Wing            | 1216       | 32 (seed)                      | –         | 1120       | 32            |

X25519 has no ciphertext; what one side sends is its own 32-byte public key.

## 4. Post-quantum key exchange in rustls

Standing `[up]` unless marked. Sources: `[cio]`; rustls release notes
(`https://github.com/rustls/rustls/releases`); source at tag `v/0.23.49`
(`https://raw.githubusercontent.com/rustls/rustls/v/0.23.49/rustls/...`: `Cargo.toml`,
`src/crypto/aws_lc_rs/mod.rs`, `src/crypto/ring/kx.rs`, `src/crypto/mod.rs`,
`src/conn.rs`, `src/webpki/verify.rs`); `https://docs.rs/rustls/0.23.49/rustls/`.

### 4.1 rustls itself

| Fact                                                                                                         |
| ------------------------------------------------------------------------------------------------------------ |
| Latest stable 0.23.49 (2026-12-11); 0.23.48 (2026-12-03). Licence Apache-2.0 OR ISC OR MIT.                  |
| Pre-release line 0.24.0-dev.3 moves the providers into separate crates `rustls-aws-lc-rs` and `rustls-ring`  |
| (both 0.24.0-dev.3, 2026-11-12); on `main` rustls has no built-in provider features.                         |
| `X25519MLKEM768` entered the aws-lc-rs provider in 0.23.22 (2025-01-30); `prefer-post-quantum` became a      |
| default feature in 0.23.27 (2025-05-05); since 0.23.48 the provider prefers it "regardless of crate          |
| features" and `prefer-post-quantum` "now has no effect beyond enabling `aws_lc_rs`".                         |
| 0.23.49 aws-lc-rs `DEFAULT_KX_GROUPS`: X25519MLKEM768, SECP384R1, X25519, SECP256R1. `ALL_KX_GROUPS` adds    |
| SECP256R1MLKEM768, SECP384R1MLKEM1024, MLKEM768, MLKEM1024.                                                  |
| The separate crate `rustls-post-quantum` (0.2.4, 2025-09-23) says its function "became part of the core      |
| rustls crate from the 0.23.22 release".                                                                      |
| The built-in `ring` provider offers X25519, SECP256R1, SECP384R1 only. `ring` 0.17.14 (2025-03-11) has no    |
| ML-KEM item in its docs.rs index. 0.23.48 deprecates `rustls::crypto::ring::default_provider()` "because     |
| *ring* does not support post-quantum algorithms".                                                            |
| `aws_lc_rs` is an optional feature, so rustls builds without aws-lc.                                         |
| `CryptoProvider.kx_groups` is a public `Vec<&'static dyn SupportedKxGroup>`. That a `ring`-based provider    |
| can therefore carry a hybrid group taken from another crate is an inference; no such build was read or run.  |

### 4.2 Providers

| Provider                     | Version, date                 | `X25519MLKEM768`                              | Uses aws-lc | Maturity statement of the project                          |
| ---------------------------- | ----------------------------- | --------------------------------------------- | ----------- | ---------------------------------------------------------- |
| aws-lc-rs (built in)         | rustls 0.23.49; `aws-lc-rs`   | yes, first preference                         | yes         | none read                                                  |
|                              | 1.20.0 (2026-12-12)           |                                               |             |                                                            |
| `ring` (built in)            | `ring` 0.17.14 (2025-03-11)   | no                                            | no          | `default_provider()` deprecated in 0.23.48                 |
| `rustls-rustcrypto`          | 0.1.0-pre.0 (2026-11-09);     | no (inferred: `Cargo.toml` at `HEAD` has no   | no          | "USE THIS AT YOUR OWN RISK! DO NOT USE THIS IN PRODUCTION" |
|                              | before it 0.0.2-alpha (2024)  | ML-KEM dependency)                            |             |                                                            |
| `rustls-graviola`            | 0.4.6 (2026-12-04)            | yes (item in docs.rs index; default order not | no          | graviola README: "This project is very new, so exercise    |
|                              |                               | checked)                                      |             | due caution."; "no C compiler, assembler or other tooling" |
| `rustls-openssl`             | 0.4.2 (2026-10-02)            | yes, first by default (feature                | no; links   | none in README                                             |
|                              |                               | `prefer-post-quantum`)                        | OpenSSL     |                                                            |
| `boring-rustls-provider`     | 5.0.1 (2026-06-18)            | yes, behind feature `mlkem`                   | no; links   | none found                                                 |
|                              |                               |                                               | BoringSSL   |                                                            |
| `rustls-symcrypt`            | 0.2.3 (2026-05-05)            | no                                            | no          | none found                                                 |
| `rustls-mbedcrypto-provider` | 0.1.2 (2026-10-23)            | no (inferred: no ML-KEM string in README or   | no          | none found                                                 |
|                              |                               | `lib.rs`)                                     |             |                                                            |
| `rustls-wolfcrypt-provider`  | not on crates.io              | no ML-KEM string in README                    | no          | "This is in an alpha stage"                                |

- Provider sources: `https://raw.githubusercontent.com/RustCrypto/rustls-rustcrypto/HEAD/README.md`,
  `https://raw.githubusercontent.com/ctz/graviola/HEAD/README.md`,
  `https://docs.rs/rustls-graviola/latest/rustls_graviola/all.html`,
  `https://raw.githubusercontent.com/tofay/rustls-openssl/HEAD/README.md`,
  `https://raw.githubusercontent.com/janrueth/boring-rustls-provider/HEAD/Readme.md`,
  `https://raw.githubusercontent.com/microsoft/rustls-symcrypt/HEAD/README.md`.
- `graviola` depends only on `cfg-if` and `getrandom`. `[cio]` The "Uses aws-lc" column
  for the other third-party providers was not checked against their dependency lists.
- No published audit was found for any third-party provider; only READMEs were searched.

### 4.3 Raw public keys and keying-material export

| Fact                                                                                                         | Standing   |
| ------------------------------------------------------------------------------------------------------------ | ---------- |
| RFC 7250 raw public keys since 0.23.16 (2024-10-28): "Add support for RFC 7250 raw public keys".             | `[up]`     |
| API in 0.23.49: `client::AlwaysResolvesClientRawPublicKeys`, `server::AlwaysResolvesServerRawPublicKeys`,    | `[up]`     |
| `ResolvesServerCert::only_raw_public_keys`, `ResolvesClientCert::only_raw_public_keys`,                      |            |
| `ServerCertVerifier::requires_raw_public_keys(&self) -> bool`, and the same method on the client-certificate |            |
| verifier; `CertifiedKey` "is also used to represent an RFC 7250 raw public key".                             |            |
| Verification helper `verify_tls13_signature_with_raw_key(msg, spki: &SubjectPublicKeyInfoDer, dss,           | `[up]`     |
| supported_schemes: &WebPkiSupportedAlgorithms)`.                                                             |            |
| Raw public keys work only in TLS 1.3.                                                                        | `[memory]` |
| `SignatureScheme::ML_DSA_44/65/87` exist; the aws-lc-rs provider at 0.23.49 has ML-DSA verification          | `[up]`     |
| algorithms and signing keys. Release 0.23.44 says ML-DSA certificates are "now enabled by default in the     |            |
| aws-lc-rs crypto provider" (read through a summarising fetch).                                               |            |
| An ML-DSA raw public key works end to end with aws-lc-rs.                                                    | inferred   |
| The `ring` provider has no ML-DSA.                                                                           | `[memory]` |
| 0.23.49: `ConnectionCommon::export_keying_material<T: AsMut<[u8]>>(&self, output: T, label: &[u8],           | `[up]`     |
| context: Option<&[u8]>) -> Result<T, Error>`; fails before the handshake completes; cites RFC 5705.          |            |
| 0.24 (`main`, 0.24.0-dev.3 docs): replaced by `exporter() -> Result<KeyingMaterialExporter, Error>` and      | `[up]`     |
| `KeyingMaterialExporter::derive(label, context, output)`.                                                    |            |
| RFC 9266 `tls-exporter` is the exporter with label `EXPORTER-Channel-Binding`, empty context, 32 bytes;      | `[memory]` |
| rustls has no dedicated helper for it.                                                                       |            |

## 5. Crates that provide a whole secure channel

Standing `[up]` unless marked: `[cio]` for versions, each project's `README.md`,
`Cargo.toml` and docs.rs pages. Download counts are from crates.io on 2026-12-12.

### 5.1 `snow`, `clatter`, `libcrux-psq`

| Attribute             | `snow`                                    | `clatter`                                       | `libcrux-psq`                                   |
| --------------------- | ----------------------------------------- | ----------------------------------------------- | ----------------------------------------------- |
| Version, date         | 0.10.3 (2026-12-01)                       | 2.3.0 (2026-08-30); `main` is 3.0.0, unreleased | 0.0.13 (2026-12-09)                             |
| Line                  | 0.x                                       | stable 2.x                                      | 0.0.x; README badge "pre-verification"          |
| Licence               | Apache-2.0 OR MIT                         | MIT                                             | Apache-2.0                                      |
| Crypto backends       | RustCrypto and dalek by default; `ring`   | RustCrypto, `x25519-dalek`; 2.3.0 default also  | `libcrux-*` crates; optional                    |
|                       | optional; no aws-lc                       | pulls `pqcrypto-mlkem`; no aws-lc               | `classic-mceliece-rust`; no aws-lc              |
| Audit                 | Trail of Bits, 2024-03 (linked in README) | "This library has not received any formal       | none found in README                            |
|                       |                                           | audit"                                          |                                                 |
| API shape             | synchronous, buffers in and out, no       | synchronous, `no_std`, buffers in and out, no   | no async runtime dependency; types `Responder`, |
|                       | socket                                    | socket                                          | `RegistrationInitiator`, `Session`, `Transport` |
| Post-quantum, hybrid  | feature `hfs`, "unstable HFS extension";  | `PqHandshake`, `HybridHandshake`,               | named suites such as                            |
|                       | the only KEM is `Kyber1024` through       | `HybridDualLayerHandshake`,                     | `X25519_MLKEM768_X25519_CHACHA20POLY1305_`      |
|                       | `pqcrypto-kyber`; no ML-KEM               | `DualLayerHandshake`; hybrid NN, NK, NX, XN,    | `HKDFSHA256`; authentication by X25519,         |
|                       |                                           | XK, XX, KN, KK, KX, IN, IK, IX, psk variants    | Ed25519 or ML-DSA-65                            |
| X25519 + ML-KEM-768,  | no                                        | primitives `X25519`, `MlKem768`, `ChaChaPoly`,  | yes, as the named suite above                   |
| ChaCha20-Poly1305,    |                                           | `Sha256` exist; protocol name format            |                                                 |
| SHA-256               |                                           | `Noise_hybrid<pattern>_<DH>+<KEM>_<c>_<h>`      |                                                 |
| Handshake hash        | `HandshakeState::get_handshake_hash(&self)| `TransportState::get_handshake_hash()` after    | `SessionBinding` type exists; whether the       |
| exposed               | -> &[u8]`                                 | `finalize`                                      | transcript is exported was not confirmed        |
| Application payload   | `write_message(&mut self, payload: &[u8], | `write_message(&mut self, payload: &[u8], out:  | `registration_payload` / `response_payload`     |
| in handshake messages | message: &mut [u8])`                      | &mut [u8])`                                     |                                                 |

- Sources: `https://raw.githubusercontent.com/mcginty/snow/main/README.md` (also
  `Cargo.toml`, `src/params/mod.rs`, `src/handshakestate.rs`);
  `https://raw.githubusercontent.com/jmlepisto/clatter/main/README.md`,
  `https://docs.rs/clatter/2.3.0/clatter/`;
  `https://raw.githubusercontent.com/cryspen/libcrux/HEAD/libcrux-psq/README.md`,
  `https://docs.rs/libcrux-psq/0.0.13/libcrux_psq/all.html`.
- `snow` advisories published 2026-12-01: GHSA-hxgq-9wwm-g797 (moderate; AEAD key and
  nonce reuse on a retried `write_message`; affects 0.10.1 and earlier; fixed in 0.10.2
  and 0.9.7), and two low-severity ones fixed in 0.10.3 (read through a summarising
  fetch). https://github.com/mcginty/snow/security/advisories
- That `clatter` composes `Noise_hybridXX_X25519+MLKEM768_ChaChaPoly_SHA256` is inferred
  from the listed types; no example was read. That `pqcrypto-mlkem` wraps C code is
  `[memory]`.
- Signatures over the handshake: neither `snow` nor `clatter` signs anything itself. Both
  carry an application payload in every handshake message and expose the handshake hash,
  which are the two hooks an application signature needs; no upstream text describing
  that use was read.

### 5.2 Other crates found

| Crate              | Version, date        | Facts                                                                                           |
| ------------------ | -------------------- | ----------------------------------------------------------------------------------------------- |
| `reishi-handshake` | 0.5.0 (2026-11-17)   | Noise IK without I/O; feature `pq` gives `Noise_hybridIKkc_25519+MLKEM768_ChaChaPoly_SHA512`;   |
|                    |                      | "All primitives come from aws-lc-rs"                                                            |
| `pinc-security`    | 0.1.0 (2026-11-25)   | no I/O; X25519 + ML-KEM-768 handshake; RustCrypto primitives                                    |
| `church-seal`      | 0.8.0 (2026-12-11)   | first published 2026-12-09; 59 downloads; "No sockets, no runtime, no clock"; X25519 and        |
|                    |                      | ML-KEM-768                                                                                      |
| `noise-hybrid`     | 0.3.0 (2026-12-10)   | first published 2026-12-08; 40 downloads; draft `mlkem` Noise modifier; ML-KEM-768/1024 with    |
|                    |                      | X448, P-384 or P-521; AES-GCM with SHA-512 only; no X25519                                      |
| `hiss`             | 0.5.4 (2026-12-07)   | "pre-1.0: unstable API, not independently audited"; post-quantum handshakes are "pure ML-KEM,   |
|                    |                      | with no hybrid mode"                                                                            |
| `ant-quic`         | 0.38.0 (2026-12-10)  | QUIC with ML-KEM-768 and ML-DSA-65, "no hybrid modes"; depends on `aws-lc-rs`, `rustls`, tokio  |
| `saorsa-pqc`       | 0.5.2 (2026-09-23)   | primitives library, not a channel                                                               |
| `rosenpass`        | 0.2.3 (2026-08-03)   | uses liboqs (not pure Rust); supplies a pre-shared key to WireGuard                             |
| `noise-protocol`   | 0.2.1 (2026-03-11)   | X25519, AES-256-GCM, ChaCha20-Poly1305, SHA-2, BLAKE2; no post-quantum                          |

Sources: each crate's `README.md` at `HEAD` of the repository named on crates.io.


## 6. X-Wing and HPKE

### 6.1 X-Wing specification

Standing `[up]`: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ and
https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt

| Item            | Value                                                                               |
| --------------- | ----------------------------------------------------------------------------------- |
| Document        | `draft-connolly-cfrg-xwing-kem-11`, 2026-09-23, active, expires 2027-03-27          |
| Status          | not an RFC; individual draft on the Independent Submission (ISE) stream, intended   |
|                 | status Informational; discussed on the CFRG list but not a CFRG document            |
| Public key      | 1216 bytes = ML-KEM-768 key (1184), then X25519 key (32)                            |
| Private key     | 32-byte seed, expanded with `SHAKE256(sk, 96*8)`                                    |
| Ciphertext      | 1120 bytes = ML-KEM-768 ciphertext (1088), then X25519 ephemeral key (32)           |
| Shared secret   | 32 bytes                                                                            |
| Label           | 6 ASCII bytes `\.//^\`, hex `5c2e2f2f5e5c`                                          |
| Requested code  | 25722 = `0x647a`, as HPKE KEM id and TLS group                                      |

Combiner, verbatim from section 5.3:

```
def Combiner(ss_M, ss_X, ct_X, pk_X):
  return SHA3-256(concat(
    ss_M,
    ss_X,
    ct_X,
    pk_X,
    XWingLabel
  ))
```

### 6.2 Difference from the TLS hybrid

Standing `[up]`: RFC 9954 (was `draft-ietf-tls-hybrid-design-16`; Informational, July
2026), https://www.rfc-editor.org/rfc/rfc9954.txt, and RFC 10024 (was
`draft-ietf-tls-ecdhe-mlkem-05`; Standards Track, August 2026),
https://www.rfc-editor.org/rfc/rfc10024.txt

| Property                       | X-Wing (draft 11)                             | TLS `X25519MLKEM768` (RFC 10024, code `0x11EC`)       |
| ------------------------------ | --------------------------------------------- | ----------------------------------------------------- |
| Wire order                     | ML-KEM part first, X25519 part second         | same: client share 1216 bytes, server share 1120      |
| Output                         | 32 bytes: SHA3-256 of the inputs below        | 64 bytes: "the concatenation of the ML-KEM shared     |
|                                |                                               | secret and the X25519 shared secret"                  |
| Combining step                 | inside the KEM, one SHA3-256 call             | none; the 64 bytes go to `HKDF-Extract` of the TLS    |
|                                |                                               | 1.3 key schedule as the (EC)DHE input                 |
| Bound into the secret          | `ss_M`, `ss_X`, X25519 ciphertext `ct_X`,     | only the two secrets; the key shares are bound later  |
|                                | X25519 public key `pk_X`, the label           | by the TLS transcript hash, not by the combiner       |
| ML-KEM ciphertext, public key  | not hashed by the combiner                    | not hashed by the combiner                            |
| Hash                           | SHA3-256                                      | the cipher suite's HKDF hash                          |

- RFC 9954 section 3.3: "The two shared secrets are concatenated together and used as the
  shared secret in the existing TLS 1.3 key schedule." `[up]`
- RFC 10024: "The group name X25519MLKEM768 does not adhere to the naming convention
  outlined in Section 3.2 of [RFC9954]. Specifically, the order of shares in the
  concatenation has been reversed." `[up]`
- The row "the key shares are bound later by the TLS transcript hash" is an inference
  from how the TLS 1.3 key schedule works, not a quotation.

### 6.3 Rust availability

| Crate      | Version, date       | What it offers                                                                  | Standing |
| ---------- | ------------------- | ------------------------------------------------------------------------------- | -------- |
| `x-wing`   | 0.1.1, 2026-10-01   | README: "Current implementation matches the draft RFC version 06." Label and    | `[up]`   |
|            |                     | sizes in source match draft 11 (label `\.//^\`, 1216, 32, 1120). Two types:     |          |
|            |                     | `DecapsulationKey` and `DecapsulationKeyRejectNonContrib`, differing on an      |          |
|            |                     | all-zero X25519 secret: "Until the corresponding RFC is published, this crate   |          |
|            |                     | supports both". Never audited.                                                  |          |
| `hpke`     | 0.15.3, 2026-12-13  | RFC 9180 with X-Wing as a KEM, on by default (`x25519` + `mlkem` features):     | `[up]`   |
|            |                     | "MLKEM768-X25519, aka X-Wing", KEM id `0x647a`; also ML-KEM-768 (`0x0041`),     |          |
|            |                     | ML-KEM-1024 (`0x0042`), MLKEM768-P256, MLKEM1024-P384 (`nistp` + `mlkem`).      |          |
|            |                     | README: implements "draft-ietf-hpke-pq-04", "draft-connolly-cfrg-xwing-kem-10", |          |
|            |                     | "draft-irtf-cfrg-concrete-hybrid-kems-03", "draft-irtf-cfrg-hybrid-kems-11";    |          |
|            |                     | source comments in `src/kem/xwing.rs` cite `draft-ietf-hpke-pq-03`. Two X-Wing  |          |
|            |                     | KEMs, both id `0x647a`: `kem::XWing` accepts an all-zero X25519 secret,         |          |
|            |                     | `kem::XWingRejectNonContrib` refuses to decapsulate it. No Kyber draft KEM. No  |          |
|            |                     | paid audit. Depends on `x-wing`, `ml-kem`, `x25519-dalek`, `chacha20poly1305`,  |          |
|            |                     | `hkdf`, `sha2` (1.4). Interface below.                                          |          |
| `hpke-rs`  | 0.8.2, 2026-12-09   | Features `draft-ietf-hpke-pq`, `draft-connolly-cfrg-hpke-mlkem`, `libcrux`,     | `[up]`   |
|            |                     | `rustcrypto`; `hpke-rs-crypto` 0.8.1 lists KEMs `XWingDraft06`, `MlKem768`,     |          |
|            |                     | `MlKem1024`, `MlKem768P256`, `MlKem1024P384`. Which backend provides which KEM  |          |
|            |                     | was not checked.                                                                |          |

Sources: https://raw.githubusercontent.com/RustCrypto/KEMs/refs/tags/x-wing/v0.1.1/x-wing/README.md,
https://raw.githubusercontent.com/rozbb/rust-hpke/main/README.md,
https://static.crates.io/crates/hpke/hpke-0.15.3.crate (`README.md`, `src/kem/xwing.rs`),
https://crates.io/api/v1/crates/hpke-rs/0.8.2,
https://docs.rs/hpke-rs-crypto/0.8.1/hpke_rs_crypto/types/enum.KemAlgorithm.html

`hpke` 0.15.3 interface, standing `[up]` (https://docs.rs/hpke/0.15.3/hpke/, the item
pages under it, and `src/kem/xwing.rs` in the published archive). Read, not run.

| Need                       | Item in `hpke` 0.15.3                                                         |
| -------------------------- | ----------------------------------------------------------------------------- |
| KEM X-Wing                 | `kem::XWing` (features `mlkem` + `x25519`), `KEM_ID = 0x647a`                 |
| KDF HKDF-SHA256            | `kdf::HkdfSha256` (feature `hkdfsha2`, pulled by `x25519`)                    |
| AEAD ChaCha20-Poly1305     | `aead::ChaCha20Poly1305` (feature `chacha`)                                   |
| Base mode                  | `OpModeS::Base`, `OpModeR::Base`; the post-quantum KEMs accept only `Base` or |
|                            | `Psk`, and `setup_sender`/`setup_receiver` panic otherwise                    |
| Single-shot seal           | `single_shot_seal<A, Kdf, Kem>(mode: &OpModeS<'_, Kem>, pk_recip:             |
|                            | &Kem::PublicKey, info: &[u8], plaintext: &[u8], aad: &[u8]) ->                |
|                            | Result<(Kem::EncappedKey, Vec<u8>), HpkeError>`; features `alloc` +           |
|                            | `getrandom`; panics if `getrandom::SysRng` fails. Also `..._with_rng` and     |
|                            | `single_shot_seal_inout_detached`                                             |
| Single-shot open           | `single_shot_open<A, Kdf, Kem>(mode: &OpModeR<'_, Kem>, sk_recip:             |
|                            | &Kem::PrivateKey, encapped_key: &Kem::EncappedKey, info: &[u8], ciphertext:   |
|                            | &[u8], aad: &[u8]) -> Result<Vec<u8>, HpkeError>`; feature `alloc`            |
| Sender context             | `setup_sender(mode, pk_recip, info) -> Result<(Kem::EncappedKey,              |
|                            | AeadCtxS<A, Kdf, Kem>), HpkeError>` (feature `getrandom`);                    |
|                            | `AeadCtxS::seal(&mut self, plaintext: &[u8], aad: &[u8]) ->                   |
|                            | Result<Vec<u8>, HpkeError>` (feature `alloc`); `seal_inout_detached`          |
| Receiver context           | `setup_receiver(mode, sk_recip, encapped_key, info) ->                        |
|                            | Result<AeadCtxR<A, Kdf, Kem>, HpkeError>`; `AeadCtxR::open(&mut self,         |
|                            | ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, HpkeError>`                 |
| Exported secret            | `AeadCtxS::export` and `AeadCtxR::export(&self, info: &[u8], out_buf: &mut    |
|                            | [u8]) -> Result<(), HpkeError>`                                               |
| Key pairs                  | `Kem::gen_keypair()` (feature `getrandom`), `gen_keypair_with_rng`,           |
|                            | `derive_keypair(ikm)`, `sk_to_pk(sk)`                                         |
| Key and encapsulation size | `Serializable`/`Deserializable`: X-Wing `PrivateKey` 32 bytes (wraps          |
|                            | `x_wing::DecapsulationKey`), `PublicKey` 1216, `EncappedKey` 1120             |

HPKE drafts `[up]` (datatracker):

| Document                         | State                                                                             |
| -------------------------------- | --------------------------------------------------------------------------------- |
| `draft-ietf-hpke-pq-05`          | 2026-07-06, HPKE working group, active, Standards Track; registers `0x0040` to    |
|                                  | `0x0042` (ML-KEM), `0x0050`, `0x0051` (ML-KEM with NIST curves) and asks IANA to  |
|                                  | replace `0x647a` with `MLKEM768-X25519` (Nsecret 32, Nenc 1120, Npk 1216, Nsk 32) |
| `draft-connolly-cfrg-hpke-mlkem` | revision 04, 2024-10-19, expired                                                  |
| `draft-ietf-hpke-hpke-06`        | revision of RFC 9180, in the RFC Editor queue                                     |

## 7. FIPS 204 and FIPS 205 interoperability details

The FIPS 204 and FIPS 205 PDFs were not read as text; statements are taken from RFC 9881
(ML-DSA in X.509, Standards Track, October 2025), RFC 9909 (SLH-DSA in X.509, Standards
Track, December 2025), the NIST FAQ and the OpenSSL manual, each of which cites the FIPS
section. Standing `[up]` unless marked.

| Detail          | What the standard defines                                                    | Standing and source                              |
| --------------- | ---------------------------------------------------------------------------- | ------------------------------------------------ |
| Context string  | 0 to 255 bytes, default empty (FIPS 204 section 5.2, FIPS 205 section 10.2); | RFC 9881; RFC 9909; `EVP_SIGNATURE-ML-DSA(7)`    |
|                 | part of the signed data, so signer and verifier must use the same bytes      |                                                  |
| Pure framing    | signed message is `0x00, len(ctx), ctx, M` (FIPS 204 Algorithm 2 step 10,    | `EVP_SIGNATURE-ML-DSA(7)`, `-SLH-DSA(7)` `[man]` |
|                 | Algorithm 3 step 5; FIPS 205 Algorithms 22 and 24)                           |                                                  |
| Pre-hash        | HashML-DSA (FIPS 204 section 5.4) and HashSLH-DSA (FIPS 205 Algorithms 23    | RFC 9881 section 8.3; RFC 9909                   |
|                 | and 25) are separate algorithms: "ML-DSA and HashML-DSA are incompatible     |                                                  |
|                 | algorithms that require different Verify() routines."                        |                                                  |
| Pre-hash        | `0x01, len(ctx), ctx, OID(hash), PH(M)`                                      | `[memory]`                                       |
| framing         |                                                                              |                                                  |
| Internal        | `ML-DSA.Sign_internal` (Algorithm 7) and `Verify_internal` (Algorithm 8)     | RFC 9881; NIST FAQ                               |
| functions       | take the already framed message; FIPS 204 section 6 says they "should not    | (URL below the table)                            |
|                 | be made available to applications"                                           |                                                  |
| External mu     | ML-DSA only. `mu = H(H(pk, 64), 0x00, len(ctx), ctx, M)` truncated to 64     | RFC 9881 appendix D; `EVP_SIGNATURE-ML-DSA(7)`   |
|                 | bytes (SHAKE256) may be computed outside the module and passed to signing    |                                                  |
|                 | or verification (FIPS 204 Algorithm 7 step 6, Algorithm 8 step 7). That the  |                                                  |
|                 | result is byte-compatible with a pure ML-DSA signature is an inference from  |                                                  |
|                 | the formula, which equals the internal computation of mu.                    |                                                  |
| Hedged signing, | `rnd` is 32 random bytes; the deterministic variant sets it to 32 zero       | RFC 9881; `EVP_SIGNATURE-ML-DSA(7)`              |
| ML-DSA          | bytes. "Signatures generated with either mode are compatible and a verifier  |                                                  |
|                 | cannot tell them apart."                                                     |                                                  |
| Hedged signing, | an n-byte random value (`addrnd` / `opt_rand`); the deterministic variant    | FIPS wording `[memory]`; behaviour `[man]` and   |
| SLH-DSA         | uses a value from the key instead                                            | `slh-dsa` source `[up]`                          |

Sources: https://www.rfc-editor.org/rfc/rfc9881.txt,
https://www.rfc-editor.org/rfc/rfc9909.txt,
https://csrc.nist.gov/projects/post-quantum-cryptography/faqs (the FIPS 204 section 6
question, last revised 2025-03-19).

Defaults of each implementation. `ml-dsa` 0.1.3 and `slh-dsa` 0.2.0 are still the latest
versions on 2026-12-13 `[cio]`, so the crate columns stand as read on 2026-12-12.

| Property              | OpenSSL 3.5.10 `pkeyutl`             | `ml-dsa` 0.1.3                                   | `slh-dsa` 0.2.0                                    |
| --------------------- | ------------------------------------ | ------------------------------------------------ | -------------------------------------------------- |
| Mode                  | pure `[man]` `[run]`                 | pure                                             | pure                                               |
| Context               | empty `[man]` `[run]`                | empty in `Signer`, `Verifier`,                   | empty in `Signer`, `Verifier`                      |
|                       |                                      | `RandomizedSigner`                               |                                                    |
| Set a context         | `-pkeyopt context-string:TEXT`,      | `verify_with_context(msg, ctx, &sig) -> bool`;   | `try_verify_with_context(msg, ctx, &sig)`;         |
|                       | `-pkeyopt hexcontext-string:HEX`     | `sign_randomized(msg, ctx, rng)`,                | `try_sign_with_context(msg, ctx, opt_rand)`        |
|                       | `[run]` for both algorithms          | `sign_deterministic(msg, ctx)`                   |                                                    |
| Signing randomness    | hedged; `-pkeyopt deterministic:1`   | `Signer::sign` is deterministic ("uses the       | `Signer::sign` is deterministic (falls back to     |
|                       | for deterministic `[run]`            | optional deterministic variant"); hedged through | `pk_seed`); hedged through `RandomizedSigner`      |
|                       |                                      | `RandomizedSigner` or `sign_randomized`          |                                                    |
| Pre-hash variant      | not supported `[man]`                | no API                                           | no API in the docs.rs method list                  |
| External mu           | `-pkeyopt mu:1`, off by default      | `verify_mu(&B64, &sig)`, `compute_mu`,           | not applicable                                     |
|                       | `[man]`                              | `sign_mu_deterministic`, `sign_mu_randomized`    |                                                    |
| Internal (unframed)   | `-pkeyopt message-encoding:0`, test  | `verify_internal`, `sign_internal`               | `slh_verify_internal`, hidden from the docs        |
|                       | only `[man]` `[run]`                 |                                                  |                                                    |

- Crate columns: standing `[up]`, source at the tags
  `https://raw.githubusercontent.com/RustCrypto/signatures/refs/tags/ml-dsa/v0.1.3/ml-dsa/src/{verifying,signing}.rs`
  and `.../refs/tags/slh-dsa/v0.2.0/slh-dsa/src/{verifying_key,signing_key}.rs`, and
  https://docs.rs/ml-dsa/0.1.3/ml_dsa/struct.VerifyingKey.html
- In `ml-dsa` the context-taking signing functions are on `ExpandedSigningKey`, per the
  docs.rs method list. `[up]`
- `ml-dsa` `verify_with_context` returns `false` when `ctx` is longer than 255 bytes.
  `[up]`
- `ed25519-dalek` 3.0.0: `verify` follows RFC 8032; `verify_strict` adds checks against
  signature malleability and weak public keys and is "technically non-RFC8032 compliant".
  `[up]` https://raw.githubusercontent.com/dalek-cryptography/curve25519-dalek/main/ed25519-dalek/src/verifying.rs
- A mismatch in any one row (context, pure versus pre-hash, framed versus internal) makes
  verification fail; a mismatch in signing randomness does not. `[run]` (2.5)

## Not verified

- No Rust crate was built or run. That `ml-dsa` 0.1.3 and `slh-dsa` 0.2.0 accept the
  signatures and public key files OpenSSL 3.5.10 produced on ga42 rests on matching
  documentation and source on both sides (2.7), not on a trial.
- FIPS 204 and FIPS 205 were not read as text (PDF only). The pre-hash framing, the
  SLH-DSA randomisation rule and FIPS section numbers are from RFC 9881, RFC 9909, the
  OpenSSL manual, or `[memory]` as marked in section 7. The NIST FAQ answer on external
  mu was not read, only the question.
- `ml-dsa` 0.1.3 parsing only seed-only PKCS#8 private keys is an inference from source.
- Whether any crate contains inline assembly or CPU intrinsics; "pure Rust" in 1.4 means
  only "no C build dependency declared" for the crates and direct dependencies listed.
- The kind of macro `curve25519-dalek-derive` provides (attribute macro) is `[memory]`.
- Audits: the NCC Group report text and the Quarkslab report were not read, so the
  audited versions are not established. The search for third-party audits of `ml-kem`,
  `ml-dsa`, `slh-dsa`, `x-wing` was a single web query plus the READMEs. No audit search
  was made for `signature`, `kem`, the rustls providers, `libcrux-psq` or the crates in
  5.2 beyond their READMEs.
- `x-wing` 0.1.1 says it matches draft 06; drafts 06 and 11 were not compared beyond the
  label and sizes.
- The `hpke` 0.15.3 interface in 6.3 was read from docs.rs and the published source, not
  compiled or run; that its X-Wing suite interoperates with another HPKE implementation
  was not checked.
- The `ml-kem` 0.3.8 AVX2 and NEON code (1.1) was not read; it is one day old.
- Which X-Wing draft revision `hpke` 0.15.3 implements on the wire: its README names
  draft 10, its source comments `draft-ietf-hpke-pq-03`, and `x-wing` 0.1.1 says draft
  06; these were not compared.
- `hpke-rs`: which backend implements which KEM, and whether a pure-Rust build offers
  X-Wing. No search was made for other pure-Rust HPKE crates.
- rustls: raw public keys being TLS 1.3 only; an ML-DSA raw public key working end to
  end; a `ring`-based provider carrying a hybrid group from another crate; the default
  group order of `rustls-graviola`; whether `mlkem` is a default feature of
  `boring-rustls-provider`; the RFC 9266 label.
- `clatter`: the exact hybrid protocol string for X25519 with ML-KEM-768, and whether
  2.3.0's default `pqcrypto-mlkem` dependency compiles C code. `libcrux-psq`: transcript
  export and I/O model.
- Ed25519 with a context (`-pkeyopt instance:Ed25519ctx`) was not run.
- Wall times are single-machine process timings, not benchmarks of the algorithms.


