<!-- derived from: crates.io API (crate, owners, reverse dependencies, version dependencies), RustSec advisory-db, GitHub API, docs.rs, doc.rust-lang.org @ 2026-12-13 -->

# Rust crates: quality check of the crates `../spec/crate.md` lists

Each crate in `crate.md` "Dependencies", checked against the `code` skill's dependency
rules (few-dependencies, fast-builds, sanctioned-stack) and the owner's direction of
2026-12-13: "mature crate is also preferred over some random oss guy's weekend project".
Facts are checked at the source above unless marked `memory`. Nothing was compiled, so
dependency counts come from crates.io metadata and are approximate.

## Summary

| Crate           | Latest (date)          | Owners on crates.io                          | Reverse deps | Verdict                                             |
|-----------------|------------------------|----------------------------------------------|--------------|-----------------------------------------------------|
| `clap`          | 4.6.10 (2026-11-24)    | kbknapp, rust-cli and clap-rs teams          | 53.8k        | fits (sanctioned)                                   |
| `serde`         | 1.0.230 (2026-12-08)   | dtolnay, serde-rs team                       | 152k         | fits (sanctioned)                                   |
| `toml`          | 1.2.3 (2026-11-25)     | epage, toml-rs team                          | 24k          | fits (sanctioned)                                   |
| `serde_json`    | 1.0.157 (2026-12-07)   | dtolnay, serde-rs team                       | 135k         | fits only at `>=1.0.157` (three advisories)         |
| `thiserror`     | 2.0.21 (2026-09-23)    | dtolnay alone                                | 86k          | concern: one person; sanctioned                     |
| `tempfile`      | 3.27.0 (2026-03-11)    | Stebalien alone                              | 46k          | concern: one person; sanctioned                     |
| `assert_cmd`    | 2.2.2 (2026-05-11)     | epage, rust-cli team                         | 5.8k         | fits (sanctioned, development only)                 |
| `predicates`    | 3.1.4 (2026-02-11)     | nastevens, epage                             | 4.6k         | concern: pulls `difflib` (unreleased since 2018)    |
| `base64ct`      | 1.8.3 (2026-01-12)     | RustCrypto formats team                      | 528          | fits                                                |
| `time`          | 0.3.55 (2026-08-01)    | jhpratt alone, helpers too                   | 7.8k         | concern: one person; heavy for RFC 3339 only        |
| `getrandom`     | 0.4.4 (2026-12-07)     | rust-random team                             | 7.6k         | fits                                                |
| `sha2`          | 0.11.3 (2026-11-30)    | RustCrypto hashes team                       | 29.5k        | fits                                                |
| `zeroize`       | 1.9.2 (2026-11-17)     | RustCrypto utils team                        | 6.9k         | fits                                                |
| `hpke`          | 0.15.3 (2026-12-13)    | rozbb alone                                  | 117          | concern: one person, pre-1.0, no paid audit         |
| `ed25519-dalek` | 3.0.0 (2026-07-06)     | dalek ed25519 team, isislovecruft            | 4.1k         | fits                                                |
| `ml-dsa`        | 0.1.3 (2026-12-09)     | RustCrypto signatures team, tarcieri         | 296          | concern: unaudited, three 2026 advisories           |
| `slh-dsa`       | 0.2.0 (2026-12-03)     | RustCrypto signatures team, tarcieri         | 69           | concern: young, unaudited, `pkcs8` always on        |
| `rustix`        | 1.1.6 (2026-10-27)     | sunfishcode alone (repo: bytecodealliance)   | 2.9k         | concern: one publisher; pin `>=1.1.6`               |
| `signal-hook`   | 0.4.6 (2026-10-31)     | vorner, rust-bus team as backup              | 1.6k         | concern: one person, pre-1.0                        |

No crate's main API is a function-like or attribute proc-macro; derive macros come in
through `clap`, `serde`, `thiserror`, `zeroize` (via `hpke`), `curve25519-dalek`, and
`slh-dsa` (`zerocopy-derive`). `syn`, `quote`, and `proc-macro2` are the main compile
cost. No path pulls `aws-lc-rs`, `aws-lc-sys`, `ring`, `cc`, `cmake`, or `bindgen`. All
licenses are MIT and/or Apache-2.0 except `ed25519-dalek` (BSD-3-Clause).

## Findings that change something

1. **Controlling terminal needs `unsafe`.** Making a pty the child's controlling
   terminal (`setsid` then `TIOCSCTTY` in the child) needs a step between fork and exec.
   Stable std offers that only through `CommandExt::pre_exec`, which is `unsafe`;
   `CommandExt::setsid` is nightly-only (rust-lang/rust#105376). rustix's `setsid` and
   `ioctl_tiocsctty` are safe but must run in the child. `crate.md` forbids `unsafe` and
   slice 9 needs this. Everything else slice 9 needs is safe in rustix 1.1.6 on Linux and
   macOS: `pty::openpt`, `grantpt`, `unlockpt`, `ptsname`; `termios::tcgetattr`,
   `Termios::make_raw`, `tcsetattr`, `tcsetwinsize`, `tcgetwinsize`;
   `process::kill_process`. SIGWINCH is learned safely through
   `signal_hook::iterator::Signals` or `signal_hook::flag::register`.
2. **`slh-dsa` cannot leave out `pkcs8`.** `pkcs8`, `spki`, `der`, `const-oid`, and
   `zerocopy` are always on, so `shipped-algorithms.md`'s "leave `pkcs8` off" cannot hold
   for this crate.
3. **`ml-dsa` advisories.** RUSTSEC-2025-0144, GHSA-5x2r-hc65-25f9 (accepted invalid
   signatures, the operation pqp uses it for), and GHSA-h37v-hp6w-2pp8, all fixed before
   0.1.0; 0.1.2 and 0.1.3 carry further constant-time fixes. README: "never been
   independently audited!" Both `ml-dsa` and `slh-dsa` test against NIST ACVP vectors
   (`ml-dsa` also Wycheproof). `libcrux-ml-dsa` (Cryspen) may be a more mature
   alternative (`memory`, not checked).
4. **`hpke`.** X-Wing is released (`kem::XWing`, features `x25519` and `mlkem`, both
   default), backed by `ml-kem` 0.3.8, `x-wing` 0.1, `x25519-dalek` 3, `curve25519-dalek`
   5. `mlkem` forces `sha3`, `shake`, `turboshake`. One owner and publisher (234 commits;
   next contributor 4); Cloudflare reviewed 0.8 internally, no paid audit. `hpke-rs` is
   team-owned but offers X-Wing only behind `experimental` or on 0.0.x libcrux crates.
5. **`serde_json` floor.** RUSTSEC-2026-0659, -0649, -0650 (stack overflow parsing
   untrusted `Value`) are fixed in 1.0.157; require `>=1.0.157`.
6. **`rustix` floor.** RUSTSEC-2026-0486 affects 1.0.0 to 1.1.5; require `>=1.1.6`.
7. **`curve25519-dalek` floor.** Require `>=5.1.0` for RUSTSEC-2026-0620.
8. **`time` alternatives (not decided).** `time` with `formatting`, `parsing`, no
   `macros` is 5 crates, one publisher for all. `jiff` 1.1.1 (BurntSushi alone) is 2
   crates with `std` only. `humantime` is unmaintained (RUSTSEC-2026-0542). std has no
   RFC 3339; a UTC-only parser is roughly 60 to 100 lines (`memory` estimate).
9. **Toolchain floor.** `ml-kem` 0.3.8 (via `hpke`) raises the tree's MSRV to 1.89;
   `sha2` and `time` need 1.88.
10. **One `getrandom` major.** Every RustCrypto and dalek crate here uses `rand_core`
    0.10 and, where it uses `getrandom`, 0.4. pqp uses `getrandom` 0.4.
11. **Trimming.** `clap` with `default-features = false` and `std`, `derive`, `help`,
    `usage`, `error-context` is about 10 crates instead of 17 and drops colour output.
    `predicates` with default features off drops `regex`, `float-cmp`,
    `normalize-line-endings`. `sha2` defaults pull `const-oid`, unneeded for SHA-256.

## Stale in `builtin-crypto.md`

Corrected there on 2026-12-13: `hpke` is 0.15.3, not 0.15.2, and `ml-kem` is 0.3.8,
not 0.3.7, with new SIMD code and MSRV 1.89. `shipped-algorithms.md` still names 0.15.2
and 0.3.7.
