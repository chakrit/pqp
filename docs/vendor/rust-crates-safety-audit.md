<!-- derived from: crates.io registry and API, static.crates.io crate archives, GitHub commit archives (codeload) and API, OSV querybatch, GitHub advisory database @ 2026-12-13 -->

# Rust crates: safety audit of pqp's planned dependency tree

Static audit at standard depth (the `safety-audit` skill), 2026-12-13, of every crate
`../spec/crate.md` lists and everything they pull in. No crate code was built or run.
Quality and maturity of the same crates: `rust-crates.md`.

## Verdict

**GO**, for exactly the 111 crate versions listed under "Identities", with the features
in "Target", on Linux x86_64/aarch64 and macOS aarch64, provided pqp meets the
prerequisites below. No harmful behavior, integrity failure, or advisory was found. This is
not proof the software is harmless; the residual limits are listed at the end.

### Prerequisites (pqp's side)

1. Enable `zeroize` on `ml-dsa`, `slh-dsa`, and `sha2`, and depend on `poly1305` with
   `zeroize`. Without them, ML-DSA and SLH-DSA signing keys, HMAC/HKDF keyed states, and
   Poly1305 one-time keys are not wiped on drop.
2. Never format a `slh-dsa` `SigningKey` with `Debug`: it derives `Debug` and prints the
   secret seed and PRF key (`slh-dsa-0.2.0/src/signing_key.rs:27,49,72`).
3. Wrap secret byte arrays the crates return (`hybrid_array::Array<u8,_>` for ML-KEM seeds
   and shared keys, `to_bytes`/`to_seed` exports, ed25519 `to_bytes`/`to_scalar`,
   curve25519 `Scalar`) in `Zeroizing` and never `Debug` them: they are `Copy`, print
   their bytes, and are not wiped.
4. Set mode 0700 on any `tempfile::TempDir` holding secrets (it follows the umask), and
   never `Debug` a `SpooledTempFile` (prints its contents).
5. Version floors: `serde_json >= 1.0.157`, `rustix >= 1.1.6`, `curve25519-dalek >= 5.1.0`
   (fixes advisories in earlier versions).
6. Build only in an environment whose `RUSTC`, `RUSTC_WRAPPER`, and
   `RUSTC_WORKSPACE_WRAPPER` are trusted: build scripts of proc-macro2, quote, autocfg,
   rustc_version, serde, serde_core, zmij, thiserror, libc, rustix, cpufeatures, and
   zerocopy run that compiler.
7. A version change of any crate is a new audit target (release triage against these
   versions as the trusted baseline).

## Target

- Manifest used to resolve (`cargo generate-lockfile` only):
  `clap` 4.6.10 (no defaults; std, derive, help, usage, error-context), `serde` 1.0.230
  (derive), `toml` 1.2.3, `serde_json` 1.0.157, `thiserror` 2.0.21, `base64ct` 1.8.3,
  `time` 0.3.55 (no defaults; std, formatting, parsing), `getrandom` 0.4.4, `sha2`
  0.11.3 (no defaults), `hpke` 0.15.3, `ed25519-dalek` 3.0.0 (zeroize), `ml-dsa` 0.1.3,
  `slh-dsa` 0.2.0, `zeroize` 1.9.2, `tempfile` 3.27.0, `rustix` 1.1.6 (pty, termios,
  process), `signal-hook` 0.4.6; development: `assert_cmd` 2.2.2, `predicates` 3.1.4
  (no defaults). Prerequisite 1 adds features to this set; the crates stay the same
  except for adding `poly1305` as a direct dependency.
- Intended use: a CLI and daemon holding private keys; built in Dagu jobs on Macs.
  Compile-time code runs on the build Macs; runtime code runs in the key-holding process.

## Coverage and methods

- **Acquisition:** each crate downloaded as bytes from
  `static.crates.io/crates/<name>/<name>-<version>.crate`, SHA-256 compared with
  `Cargo.lock` (all 111 match; crates.io reports the same), listed and extracted with
  Python `tarfile` (`filter="data"`, path, link, special-file, size, and count checks;
  nothing rejected).
- **Environment:** ga42 (Debian 13), crates read as data with grep, sed, file, diff,
  `python3 -I`; no sandbox beyond a scratch directory; no execution of any crate code.
- **Lanes:** seven parallel auditors: compile-time (16), serde and data (17), CLI, test,
  and time (19), system (16), signatures (17), HPKE/KEM/hash (26), advisories and
  provenance (all 111). Each read every build.rs and proc-macro entry point in full,
  searched the capability patterns of the skill's 4.1 (network, process, env, fs,
  secrets paths, dynamic loading, FFI, asm, blobs, long lines, globals, logging), and
  compared every published crate with the commit in its `.cargo_vcs_info.json`
  (`diff -r` against the GitHub commit archive).
- **Excluded, with reason:** `windows-sys`, `windows-link` (only under `cfg(windows)`),
  `r-efi` (UEFI only), `fiat-crypto` (needs a RUSTFLAGS cfg pqp does not set),
  `signal-hook`'s `extract.c` (only with feature `extended-siginfo-raw`; `cc` absent),
  `time-macros` (only with `time/macros`, not selected). `indexmap`, `hashbrown`,
  `equivalent` are likely not compiled (weak features) but were audited.

## Findings by lane

### Lane A (compile-time: proc-macros, build helpers): 16 crates
Result: no CONCERN. All byte-identical to vcs commit; commits tied to release tags (signed for proc-macro2, quote, syn x2, unicode-ident, autocfg, rustc_version) or trusted publishing (zeroize_derive, zerocopy-derive, time-macros).
build.rs/probes: proc-macro2 and quote ($RUSTC --version; proc-macro2 compiles src/probe/*.rs to OUT_DIR and deletes); autocfg ($RUSTC -vV, probes --emit=llvm-ir into OUT_DIR, deletes); rustc_version ($RUSTC -vV). All honor RUSTC_WRAPPER: Dagu job env decides which binary runs.
Proc-macros read in full: serde_derive, thiserror-impl, clap_derive, zeroize_derive, zerocopy-derive, curve25519-dalek-derive, time-macros: token-only, no fs/net/process/env beyond CARGO_PKG_* env!.
time-macros NOT compiled: only via time's optional `macros` feature; formatting/parsing reference it weakly; lockfile lists it anyway (not cargo-verified).
GAP (minor): heck 0.5.0 repo has no tags; commit on master + byte-identical.
4.3/4.4: NO FINDING (unicode-ident tables generated, identical).

### Lane B (serde, toml, data): 17 crates
Result: no CONCERN. All byte-identical to vcs commit (serde src/core symlink copy verified); all commits on default branch; none yanked; signed commits for serde, serde_json, itoa, zmij, memchr, indexmap, equivalent, thiserror, base64ct.
build.rs: serde, serde_core ($RUSTC --version, write OUT_DIR/private.rs); serde_json (OUT_DIR only, no spawn); zmij ($RUSTC --version); thiserror ($RUSTC --version + compiles build/probe.rs to metadata via configured wrapper, removes it). No net, no outside writes.
zmij: dtolnay's pure-Rust float formatter (port of vitaut/zmij), replaced ryu in serde_json (PR #1304); asm! are comment-only optimization barriers.
4.1/4.3/4.4: NO FINDING. No FFI in shipped code; no global holding input data.
GAP: indexmap/hashbrown/equivalent probably not compiled (weak feature), inferred not cargo-checked; audited anyway.

### Lane C (clap, test-only, time): 19 crates
Result: no CONCERN. All 19 published crates byte-identical to their .cargo_vcs_info.json commit, except difflib 0.4.0 (no vcs info; identical to master HEAD f035fb8e 2018-07-22: inferred, not attested -> partial GAP).
build.rs: assert_cmd (writes OUT_DIR/current_target.txt, no spawn/net); num-traits (autocfg probe -> depends on lane A's autocfg result).
4.1 hits explained: clap reads args only (env features off); assert_cmd spawns subprocesses by purpose; wait-timeout installs SIGCHLD handler + UnixStream self-pipe (tests only); time FFI only under local-offset (not selected).
4.3: bstr .dfa tables loaded via validating DFA::from_bytes, identical upstream. No native/asm/binaries.
4.4: NO FINDING for all.
Notes dir: tmp/audit/lane-c/ (cmp.log, caps2.txt, vcs.txt, owners/, scripts/).

### Lane D (system/OS): 16 crates
Result: no blocking CONCERN. All reachable crates identical to vcs commit (rustix, libc, linux-raw-sys fully compared, not sampled).
rustix: Linux linux_raw backend; asm! = syscall (x86_64) / svc 0 (aarch64) wrappers only; execve/clone/socket only in uncompiled runtime/net modules; macOS dlsym of fixed libc symbols; build.rs spawns $RUSTC probes to OUT_DIR, deletes them.
libc build.rs: $RUSTC --version (freebsd-version/emcc only on those targets). cpufeatures build.rs: $RUSTC --print target-features, writes macro file to OUT_DIR.
signal-hook extract.c: only compiled under feature extended-siginfo-raw via optional cc; not selected, cc absent from lockfile -> never compiled.
getrandom: Linux dlsym("getrandom") with /dev/urandom fallback; macOS CCRandomGenerateBytes; curl lines are cross-CI metadata, not executed.
Excluded (unreachable on Linux/macOS): windows-sys, windows-link (cfg(windows)), r-efi (uefi only).
GAPs: windows-sys/windows-link not source-compared (unreachable); getrandom sys_rng feature enablement unresolved (55-line forwarder).
Low CONCERNs (pqp usage): tempfile TempDir mode follows umask, not 0700 -> pqp sets perms itself; SpooledTempFile Debug prints in-memory contents.
Limit: crates.io offers checksum agreement only; no publisher signatures.

### Lane E (signatures): 17 crates
Supply chain: all 17 byte-identical to vcs commit (only cargo-excluded files differ); 13 via crates.io Trusted Publishing (commit matches); curve25519-dalek, ed25519-dalek, subtle, fiat-crypto published from personal accounts. 4.4 NO FINDING all. No networking indicators in inspected scope.
build.rs: curve25519-dalek (reads CARGO_CFG_*, emits cfg, calls rustc_version -> lane A); zerocopy (reads own Cargo.toml, runs $RUSTC --version, emits cfg; no writes/net).
asm: zeroize barrier.rs:67 (empty asm comment as optimization barrier); cmov x86/aarch64 register-only cmov/csel (pure,nomem,nostack). curve25519-dalek: intrinsics only, no asm; 258KB basepoint table identical upstream. fiat-crypto not compiled (cfg needs RUSTFLAGS).
CONCERN 1: slh-dsa SigningKey derives Debug (src/signing_key.rs:27,49,72); hybrid-array Debug prints contents -> {:?} leaks secret seed and PRF key.
CONCERN 2: ml-dsa and slh-dsa wipe secrets on drop only with feature "zeroize"; planned features omit it (lockfile confirms) -> fix: enable features=["zeroize"].
Minor: curve25519-dalek Scalar Copy + Debug prints bytes; ed25519-dalek to_bytes()/to_scalar() return unwiped copies. Other secret types hide Debug and zeroize.
GAP (optional): default-branch check of commits not run (GitHub rate limit).

### Lane F (HPKE, KEM, hash, AEAD): 26 crates
Result: no harmful behavior; all identical to vcs commit, commits on default branch; 22 trusted-published (commit matches); hpke 0.15.3 (rozbb), x25519-dalek 3.0.0 (rozbb via team), typenum (paholg), chacha20poly1305 (tarcieri) published by personal tokens. No build.rs or proc-macro in lane. No networking indicators; randomness only via getrandom::SysRng. asm only sha2 loongarch/riscv (off-platform); SIMD via core::arch intrinsics.
Deltas: hpke 0.15.2->0.15.3 NO FINDING (split_at, X-Wing key import, Go KATs). ml-kem 0.3.7->0.3.8 NO supply-chain finding (new AVX2/NEON montgomery + parallel Keccak; runtime AVX2 detect via cpufeatures; trusted-published from master).
C1: sha2 and hmac resolve without zeroize -> HMAC/HKDF ipad/opad states (key-equivalent) not wiped. Fix: pqp enables sha2 features=["zeroize"].
C2: poly1305 zeroize off (chacha20poly1305 zeroize doesn't propagate) -> per-message one-time key state not wiped. Fix: depend on poly1305 with zeroize.
C3: hpke one_stage_kdf.rs:138 stack buffer not zeroized (SHAKE/TurboSHAKE KDFs only; pqp suite uses HKDF-SHA256 -> unreachable for pqp).
C4: ml-kem 0.3.8 parallel.rs:184-215 leaves secret-derived stack data unwiped (low).
C5: hybrid-array Array<u8> is Copy, Debug prints bytes, no zeroize-on-drop; used for ml-kem Seed/SharedKey, shared keys, to_bytes exports -> pqp wraps in Zeroizing and never Debug-prints.

### Lane G (advisories and provenance, all 111)
- OSV querybatch (2026-12-13 06:34 UTC) and GitHub advisory database: no advisory for
  any exact version; positive controls (`time@0.1.43`, `curve25519-dalek@4.1.2`,
  `ed25519-dalek@1.0.1`) returned their known advisories. `curve25519-dalek` 5.1.0 is
  the first version fixed for RUSTSEC-2026-0620.
- None yanked. All from the crates.io registry; all 67 repositories exist, none a fork;
  `rust-lang/cfg-if` archived. No typosquat or namesake risk seen.
- Ownership: 37 crates have a sole individual owner (see `rust-crates.md`); one recent
  owner change (`regex-automata`, now `rust-lang-owner` only). `hpke` 0.15.3 was
  published the day of this audit; 20 more versions within the prior 14 days.

## Integrity and provenance

- Checksums: 111/111 match `Cargo.lock` and crates.io. crates.io offers no publisher
  signatures; checksum agreement shows consistency with the registry, not safety.
- Source equivalence: every reachable crate byte-identical to its recorded commit
  (packaging differences classified: cargo-excluded files, symlinks copied, normalized
  `Cargo.toml`). Trusted Publishing commit equals the recorded commit wherever used.
- Not tied to an attested commit: `difflib` 0.4.0 (no vcs info; identical to master
  `f035fb8e`, 2018-07-22), `heck` 0.5.0 (repository has no tags; commit on master).

## Execution

No crate code was built, compiled, or run. No behavioral check was performed.

## Residual limits

- Static reading classifies `unsafe` blocks by purpose; it is not a memory-safety or
  cryptographic-correctness review. `hpke`, `ml-dsa`, and `slh-dsa` have no independent
  audit.
- Absence of advisories does not establish safety; coverage of releases from the last
  few days may lag.
- `windows-sys` and `windows-link` were not source-compared (unreachable on pqp's
  platforms).
- Feature reachability was read from manifests, not confirmed with `cargo tree`.

## Identities

| Crate | Version | SHA-256 (matches Cargo.lock and crates.io) |
|-------|---------|---------------------------------------------|
| aead | 0.6.1 | `1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99` |
| anstyle | 1.0.15 | `6c7a9e344b352bef7873e51ff425c2f90d5aa2a252db2b84289c93ff30beb3d7` |
| assert_cmd | 2.2.2 | `2aa3a22042e45de04255c7bf3626e239f450200fd0493c1e382263544b20aea6` |
| autocfg | 1.5.1 | `f2032f911046de80f0a198e0901378627c33f59ea0ac00e363d481118bd70a53` |
| base64ct | 1.8.3 | `2af50177e190e07a26ab74f8b1efbfe2ef87da2116221318cb1c2e82baf7de06` |
| bitflags | 2.13.2 | `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06` |
| block-buffer | 0.12.2 | `b0f73270c90b44a606fe795a9343b4dcdde2ba004e100a2657480afc6c70dfd7` |
| bstr | 1.14.0 | `a680398c10c7bc0488067c4612226ea905a85f607134b69f3068d505d58c4214` |
| cfg-if | 1.0.5 | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` |
| chacha20 | 0.10.2 | `65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06` |
| chacha20poly1305 | 0.11.0 | `9b89e1c441e926b9c82a8d023f6e1b7ae0adcfaa7d621814e4d60789bac751cb` |
| cipher | 0.5.2 | `e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c` |
| clap | 4.6.10 | `50066ca966813ca8957ee15361752f19424a8ff620dbe9c8993d9f99d99b04b3` |
| clap_builder | 4.6.10 | `a0ed97c96ef4efb3cc84e09fa388df4463e7cc3224ec38d7b1d9e45749333590` |
| clap_derive | 4.6.9 | `b4c174f11f949b9ca8c60580925e282b9cbd5454750e506f08648b2038080cd7` |
| clap_lex | 1.1.2 | `e0921b3876b3a1df8a1c9f912e7f94342458022c2e84288015893d83c4d62a79` |
| cmov | 0.5.4 | `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a` |
| const-oid | 0.10.3 | `be95d4a884358a21a199689323c29e9256b4a1b315e22f183d155422041d3a9a` |
| cpufeatures | 0.3.2 | `792875f53bfca91efff5671af88fdc4e2522c9f2252002f23045316c3aaaba4f` |
| crypto-common | 0.2.2 | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` |
| ctutils | 0.4.9 | `46e5308b8efe0682b61acf9a49226e64aadfad52dfe9d6e21566550b0bc3ae13` |
| curve25519-dalek | 5.1.0 | `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f` |
| curve25519-dalek-derive | 0.1.1 | `f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3` |
| der | 0.8.3 | `6a996a108feb8b427a6e12fcf6af4aa83409b79d72c15337d7741368131ee004` |
| deranged | 0.5.9 | `9e9de72ce2ad1f90dc62fa25f0f430ef85eb4b0d8fa0be4f30373bc40a21d28e` |
| difflib | 0.4.0 | `6184e33543162437515c2e2b48714794e37845ec9851711914eec9d308f6ebe8` |
| digest | 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` |
| ed25519 | 3.0.0 | `29fcf32e6c73d1079f83ab4d782de2d81620346a5f38c6237a86a22f8368980a` |
| ed25519-dalek | 3.0.0 | `6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de` |
| equivalent | 1.0.3 | `00d174d5400e5e8fd687ad1049e2f578285fa914201b1af7e8b112a4546bd826` |
| errno | 0.3.15 | `e35d6e78f4cebb90e51d543db8fe41528851d6deeef6ef21ebd4bfdc1e784776` |
| fastrand | 2.5.0 | `da7c62ceae207dd37ea5b845da6a0696c799f85e97da1ab5b7910be3c1c80223` |
| fiat-crypto | 0.3.0 | `64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24` |
| getrandom | 0.4.4 | `5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f` |
| hashbrown | 0.17.2 | `735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc` |
| heck | 0.5.0 | `2304e00983f87ffb38b55b444b5e3b60a884b5d30c0fca7d82fe33449bbe55ea` |
| hkdf | 0.13.0 | `4aaa26c720c68b866f2c96ef5c1264b3e6f473fe5d4ce61cd44bbe913e553018` |
| hmac | 0.13.0 | `6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f` |
| hpke | 0.15.3 | `3b4701beb608543585b5bfe6bb8e8b3cad9ed9164146917f438d40bd02878b38` |
| hybrid-array | 0.4.16 | `bddab54b28b8a2c2c8b5c976a5a325b3f166910cf5b0f64f0a415e9317072a89` |
| indexmap | 2.15.0 | `79f7d9f3c5adb32b20c91a75e49ba642d67cf8a0c3df7432e685f2bfefa14b78` |
| inout | 0.2.6 | `3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9` |
| itoa | 1.0.19 | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` |
| keccak | 0.2.3 | `6e02f1e37c90b7e3bbc99980de74d43c7e4c926069ab6265c66237d9b1e90fa8` |
| kem | 0.3.0 | `01737161ba802849cfd486b5bd209d38ba4943494c249a8126005170c7621edd` |
| libc | 0.2.191 | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` |
| linux-raw-sys | 0.12.1 | `32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53` |
| memchr | 2.8.4 | `4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36` |
| ml-dsa | 0.1.3 | `38e28827319205698f363692c269e81a627ed8a4817b0e2e94e26a062c39614f` |
| ml-kem | 0.3.8 | `9925a4d0a6f32ee14147ecbc92a268e7caf4d763225c7c71241d2bae0ac61d4c` |
| module-lattice | 0.2.7 | `c396ab437b035a3a853cb605424c527a62400ce0388cdd6391c2167b3e1e54b4` |
| num-conv | 0.2.2 | `521739c6d2bac4aa25192232afe6841231376b2b26d4d9fae5ecf8ca5772e441` |
| num-traits | 0.2.19 | `071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841` |
| once_cell | 1.21.4 | `9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50` |
| pkcs8 | 0.11.0 | `451913da69c775a56034ea8d9003d27ee8948e12443eae7c038ba100a4f21cb7` |
| poly1305 | 0.9.1 | `6e2d0073b297041425c7c3df6eb4792d598a15323fe63346852b092eca02904c` |
| powerfmt | 0.2.1 | `4a6394b9e965e73d0a289ee54f589087e2c676aedf60885baf52c76b771e4958` |
| predicates | 3.1.4 | `ada8f2932f28a27ee7b70dd6c1c39ea0675c55a36879ab92f3a715eaa1e63cfe` |
| predicates-core | 1.0.10 | `cad38746f3166b4031b1a0d39ad9f954dd291e7854fcc0eed52ee41a0b50d144` |
| predicates-tree | 1.0.13 | `d0de1b847b39c8131db0467e9df1ff60e6d0562ab8e9a16e568ad0fdb372e2f2` |
| proc-macro2 | 1.0.107 | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` |
| quote | 1.0.47 | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` |
| r-efi | 7.2.0 | `985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4` |
| rand_core | 0.10.1 | `63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69` |
| regex-automata | 0.4.19 | `41d60ef07df457506a0a1a2073112eb4aae5733dbd2813c3da77d1b0fd441158` |
| rustc_version | 0.4.1 | `cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92` |
| rustix | 1.1.6 | `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa` |
| semver | 1.0.28 | `8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd` |
| serde | 1.0.230 | `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` |
| serde_core | 1.0.230 | `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28` |
| serde_derive | 1.0.230 | `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e` |
| serde_json | 1.0.157 | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` |
| serde_spanned | 1.1.3 | `9c187e0a369471c550af028cba56d4f4fa2a489ad28151ae95a4d340a2a8b782` |
| sha2 | 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` |
| sha3 | 0.12.0 | `bc9bad02c26382724b2d2692c6f179285e4b54eeecd7968f52a50059c3c11759` |
| shake | 0.1.0 | `09057cb2149ad4cbd2da1e26b351f9a4c354219421229c69c3063e6f61947c4a` |
| signal-hook | 0.4.6 | `49f7447afd772ca79ad17ae0a3972a6b0df0cb4b80990fd82707593e9e012a74` |
| signal-hook-registry | 1.4.9 | `e8688983a5d291cd2220e0f2823aa7b29a2c221ae7066b5815408ea3a3808a34` |
| signature | 3.0.0 | `28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5` |
| slh-dsa | 0.2.0 | `0dd7976c8380341ee0de5d3f492465e8dd7d4f8a8d77819676346de9143313a8` |
| spki | 0.8.1 | `7ef958a98b9d5da290cfc78946e9f3e61e1e62a18db0d92cac0b83cc161491a9` |
| sponge-cursor | 0.1.0 | `3a0219bd7d979d58245a4f41f695e1ac9f8befdffadd7f61f1bae9e39abc6620` |
| subtle | 2.6.1 | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` |
| syn | 2.0.119 | `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297` |
| syn | 3.0.10 | `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79` |
| tempfile | 3.27.0 | `32497e9a4c7b38532efcdebeef879707aa9f794296a4f0244f6f69e9bc8574bd` |
| termtree | 0.5.1 | `8f50febec83f5ee1df3015341d8bd429f2d1cc62bcba7ea2076759d315084683` |
| thiserror | 2.0.21 | `09e52cb86a36cede5cb101bf8908837b3e4c6e5e59fe7fd85c23fb56200d189e` |
| thiserror-impl | 2.0.21 | `fe5197923287db20a58125f0bc85c062f7f2c892de97b18c356f9efb14b28524` |
| time | 0.3.55 | `cdb87b95ec50ddfa440816d227a17b2ccbdda963a316a727fda0fc4334f7d134` |
| time-core | 0.1.9 | `9e1c906769ad99c88eaa54e728060edef082f8e358ff32030cb7c7d315e81109` |
| time-macros | 0.2.32 | `7e689342a48d2ea927c87ea50cabf8594854bf940e9310208848d680d668ed85` |
| toml | 1.2.3+spec-1.1.0 | `26b1f26e9485c1fa43ee89fe76e9f3fb9e2e52bb227f8594b4d687496b83d073` |
| toml_datetime | 1.1.3+spec-1.1.0 | `173f25c883cd2176a2d8212155638c0a60d484a9d84546d270866f40f56b6e49` |
| toml_parser | 1.1.7+spec-1.1.0 | `0bb28d6e049a9766c3bd91a8326e6179f5b132dec87906bb97018ef7a2f3431a` |
| toml_writer | 1.2.0+spec-1.1.0 | `009dbb7700f11c55ef83aebbe4c0e9cf1f1ac0844bd8d6f00dc38f302026e13a` |
| turboshake | 0.7.1 | `f892c6904b0bd5a9241eac848347abcbbbd2b9f3892bad23ac3e6efab8d6f06a` |
| typenum | 1.20.1 | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` |
| unicode-ident | 1.0.27 | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` |
| universal-hash | 0.6.1 | `f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96` |
| wait-timeout | 0.2.1 | `09ac3b126d3914f9849036f826e054cbabdc8519970b8998ddaf3b5bd3c65f11` |
| windows-link | 0.2.1 | `f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5` |
| windows-sys | 0.61.2 | `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc` |
| winnow | 1.0.5 | `8c3b93199df0ab874cdf0c6a94f0a0dc3423fe41f1cafb62b8bd7b1deb277aef` |
| x-wing | 0.1.1 | `01576e56599d01d75c5efcd5b30fa5de29e776f5a225e43fbf8c92c7302d4c8b` |
| x25519-dalek | 3.0.0 | `e7e8131a03190127fb2263afc72b322ecadae46b6ff8c6f399ff5d02f5559af6` |
| zerocopy | 0.8.66 | `cba8a86aee14fc8cc6c208af60854b3d4ab7185a9a369a12c648faa2716ff42a` |
| zerocopy-derive | 0.8.66 | `f89bca3b96ceb3cfcb4572790402f977442270d252b9a8504ebc258760c55f94` |
| zeroize | 1.9.2 | `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` |
| zeroize_derive | 1.5.0 | `3c50655cbb0fe3fc43170059e702f1ce5e19b84cec58dc87b037a09935c2f328` |
| zmij | 1.0.23 | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` |
