# pqp: build plan

Status: draft. The skeleton and initial algorithm work landed. Each remaining slice
is small enough to finish and prove before the next begins, and each ends with something
that runs.

## How to work a slice

1. Read `philosophy.md`, `architecture.md`, `crate.md`, `testing.md`, and the spec files
   the slice names. The spec is the contract. Where it is wrong or silent, stop the
   affected work, raise it with the owner, and amend the spec in the same change as the
   code; do not build around it.
2. Re-check the third-party facts the slice depends on against `../vendor/` and, where a
   vendor file says "not verified", verify first and correct the vendor file.
3. Write the slice's tests from the spec before the code, see them fail on an assertion,
   then build until they pass (`testing.md`).
4. Run the Dagu jobs in `testing.md`. Report test results, clippy, and compile time.
5. Mark the slice done in the table below, with the commit.

A slice adds only what it names. Later slices are not prepared for.

## Slices

| #  | Slice                         | Done    |
|----|-------------------------------|---------|
| 0  | Skeleton and jobs             | c9b8eb4 |
| 1  | Shipped algorithms            | c7969a1 |
| 1a | Key loading and test hygiene  | 439500b |
| 2  | Fleet log                     | 95c81c2 |
| 3  | Connections                   | 19792d3 |
| 4  | Gossip and the key table      | ca2a6d0 |
| 5  | Requests, policy, the record  | a6eeb71 |
| 6  | GnuPG key steps               | 4535562 |
| 7  | Approval and asker keys       | 2ae2ed9 |
| 8  | OpenSSH key steps             | 967996e |
| 9  | Streams                       |         |
| 10 | Key management and the switch |         |

### Zero-trust backlog

Target work in dependency order. Each entry adds acceptance checks to the matching
slice below. Close it only with the implementing commit and test evidence. The
historical slice 1 result predates these checks.

- [x] **1a — 439500b.** Split structural key loading from activation. Parsing must
  perform no private operation. Use an explicit eligible key set in unit tests.
  Verify no inactive version signs, an inconsistent active key fails, and a valid
  remaining version works. Remove secret-bearing diagnostics and test assertions,
  protect temporary directories and wipe exported test secrets. Keep the existing
  test budget. Report the measured runtime and any remaining overrun.
  Dagu `pqp-1220-1a-test` passed 63 unit tests, five integration tests and Clippy.
  Unit tests took 0.69 s, 0.68 s over budget. Integration tests took 0.00 s.
  `pqp-1220-1a-contract` passed reverse OpenSSL verification for all three algorithms.
  `pqp-1220-1a-build` built all three Linux binaries.
- [x] **2 — authority and recovery, 95c81c2.** Connect activation to the verified fleet log.
  Implement writer and receiver validation, inherited grant reporting, exclusive
  state ownership and recovery from held statements and forks. Derive version IDs
  from handles. Test replacement identities and restart after a ban.
  Dagu `pqp-1220-1a-s2test4` compiled in 7m53s. All 85 unit tests passed in
  1.64 s (1.63 s over budget), five integration tests in 0.00 s. Clippy passed.
  `pqp-1220-1a-s2contract4` compiled in 4m55s and passed both OpenSSL tests
  with image sha256:3e4e812e22fa892c65f33d01edb7e6801adffe598531b824e8a0d90a4f50d985.
  `pqp-1220-1a-s2build4` built all three Linux binaries in 2m58s. The linker
  ignored a deprecated optimization setting. These runs omitted tool versions.
- [x] **3 — peers, 19792d3.** Verify complete allowed signature sets for enrolled nodes.
  Bound exchange work. Test catch-up across multiple connections, no service while
  suspended and fresh authentication after a position change.
  Dagu `pqp-1220-1a-s3test2` compiled in 7m10s with Rust and Cargo 1.100.0.
  All 95 unit tests (1.16 s), four mesh tests (4.65 s), five other integration
  tests (0.00 s) and Clippy 0.1.100 passed. The reported test times total
  5.81 s, 5.80 s above budget.
  `pqp-1220-1a-s3contract2` compiled in 5m11s with Rust and Cargo 1.100.1.
  Both OpenSSL 3.5.10 checks passed with image
  sha256:3e4e812e22fa892c65f33d01edb7e6801adffe598531b824e8a0d90a4f50d985.
  `pqp-1220-1a-s3build2` compiled all three Linux binaries in 6m09s with Rust
  and Cargo 1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated
  optimization setting.
- [x] **4 — local and custody boundaries, ca2a6d0.** Separate control endpoints before
  exposing any mutations. Derive current signing versions from writer history.
  Test missing advertisements, unauthorized local access and recovery after restart.
  Dagu `pqp-1220-1a-s4test3` compiled in 6m03s with Rust and Cargo 1.100.0.
  Clippy 0.1.100 and 122 tests passed. Unit tests took 1.12 s, mesh tests
  5.25 s and other integrations 0.00 s, a total of 6.37 s (6.36 s over budget).
  `pqp-1220-1a-s4contract3` compiled in 4m27s with Rust and Cargo 1.100.1
  and OpenSSL 3.5.10. Four tests passed, including the socket lifecycle and
  two real agent processes listing both nodes on ports 8031 and 8032. Image
  sha256:3e4e812e22fa892c65f33d01edb7e6801adffe598531b824e8a0d90a4f50d985.
  `pqp-1220-1a-s4build3` built the three Linux binaries in 5m19s with Rust and
  Cargo 1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated
  optimization setting.
- [x] **5 — request lifetime, a6eeb71.** Import a remote public seal key from enrollment.
  Enforce receiver policy, atomic acceptance, dispatch and release checks. Test
  concurrent duplicates, lost replies, failed sync and unauthorized delivery.
  Dagu `pqp-1220-1a-s5test4` compiled in 3m12s. All 130 unit and 15 integration
  tests passed in 7.27 s (7.26 s over budget) with Rust and Cargo 1.100.0.
  Clippy 0.1.100 passed. Before the last test-only additions,
  `pqp-1220-1a-s5contract2` compiled in 4m32s and passed five contract tests with
  Rust and Cargo 1.100.1 and OpenSSL 3.5.10 in image
  sha256:3e4e812e22fa892c65f33d01edb7e6801adffe598531b824e8a0d90a4f50d985.
  `pqp-1220-1a-s5build2` built the Linux binaries in 5m14s with Rust and
  Cargo 1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated
  optimization setting.
- [x] **6 — 4535562.** Bind each tool call to its live local session. Exercise
  missing and expired tokens and separation from the key-side home.
  Dagu `pqp-1220-1a-s6test5` compiled in 6m57s with Rust and Cargo 1.100.0.
  All 164 tests passed in 7.09 s (7.08 s over budget). Clippy 0.1.100 passed.
  `pqp-1220-1a-s6contract7` compiled in 4m52s with Rust and Cargo 1.100.1.
  All 12 contract tests passed with OpenSSL 3.5.10, GnuPG 2.4.7, Git 2.47.3
  and git-crypt 0.7.0, including binary decryption and remote Git signing.
  Algorithm coverage is limited to names this package lists and can generate.
  Image sha256:be236926b8ffd6dba805b84e5d29045820585dd58fa0e0c10497ac30e103272a.
  `pqp-1220-1a-s6build3` built Linux binaries in 1m25s with Rust and Cargo
  1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated setting.
- [x] **7 — consent, 2ae2ed9.** Verify complete pinned signature sets. Exercise owner-only
  prompts, changed bytes, cancellation and revocation while waiting.
  Dagu `pqp-1220-1a-s7test3` compiled in 5m34s with Rust and Cargo 1.100.0.
  All 175 tests passed in 7.30 s (7.29 s over budget). Clippy 0.1.100 passed.
  `pqp-1220-1a-s7contract3` compiled in 6m42s with Rust and Cargo 1.100.1.
  All 17 contract tests passed with OpenSSL 3.5.10 and GnuPG 2.4.7 including
  gpgv. A scripted terminal exercised denial, approval and an algorithm ban
  during the prompt. Both OpenSSH and OpenPGP signatures verified across nodes.
  Image sha256:9ea2d1e43e89ba2927781adfc261cd7a97a6ca4361e18bc440b096b30ead434f.
  `pqp-1220-1a-s7build` built Linux binaries in 1m37s with Rust and Cargo
  1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated setting.
- [x] **8 — OpenSSH, 967996e.** Enforce standing socket grants and per-session separation.
  Check framed aggregate sizes at the supported boundary.
  Dagu `pqp-1220-1a-s8test2` compiled in 7m26s with Rust and Cargo 1.100.0.
  All 187 tests passed in 7.51 s (7.50 s over budget). Clippy 0.1.100 passed.
  `pqp-1220-1a-s8contract3` compiled in 4m59s with Rust and Cargo 1.100.1.
  All 21 contracts passed with OpenSSL 3.5.10 and Debian OpenSSH 10.0p1.
  Coverage includes five software key types, restricted login, host signing,
  jump hosts, SCP, SFTP, Git transfers and SSH-format signing.
  Image sha256:f92a0c5d4ccf6808781992b2632345d75a961eb40d01d0341ff2c9362bfa4e3b.
  `pqp-1220-1a-s8build2` built Linux binaries in 1m37s with Rust and Cargo
  1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated setting.
- [ ] **9 — streams.** Enforce isolated tool profiles, exact destinations and
  recipients, resource bounds and separate consent for each nested operation.
  Verify OS isolation before advertising service. Test refusal, cancellation and
  cleanup with real adapters. Disable serving on unsupported platforms.

  Partial implementation in 6c6c480. Both fronts request streams. The serving
  node refuses them until an isolation provider can verify the operator's profile.
  Substitute processes exercise signed exits, cutoff, cleanup and terminal resize.
  Real tool tests cover refusal without isolation. An interactive SSH login and
  signing input larger than memory through isolated streams remain unverified.

  Dagu `pqp-1220-1a-s9test4` compiled in 2m38s with Rust and Cargo 1.100.0.
  All 220 tests passed in 7.15 s (7.14 s over budget). Clippy 0.1.100 passed.
  `pqp-1220-1a-s9contract4` compiled in 5m16s with Rust and Cargo 1.100.1.
  All 35 contracts passed with OpenSSL 3.5.10, including restoration after SIGTERM.
  Image sha256:f92a0c5d4ccf6808781992b2632345d75a961eb40d01d0341ff2c9362bfa4e3b.
  `pqp-1220-1a-s9build` built Linux binaries in 1m32s with Rust and Cargo
  1.100.0 and cargo-zigbuild 0.22.1. The linker ignored a deprecated setting.
- [ ] **10 — lifecycle.** Serialize management per name. Check simultaneous
  rotations, replica retirement, unavailable writers, offline handoff and migration
  reports that distinguish unresolved names from completed ones.

### 0. Skeleton and jobs

Specs: `crate.md`, `testing.md`.

Build: the Cargo package with the library and three binaries that print their version
and exit; the module files from `crate.md`, empty; the `name` module with its validated
types; the three Dagu jobs.

Done when: `chakrit-pqp-test` passes with the `name` tests; `chakrit-pqp-build` puts
three binaries on `ga42` that run; the test job's run time is written into `testing.md`
as the budget.

### 1. Shipped algorithms

Specs: `shipped-algorithms.md`. Vendor: `builtin-crypto.md`.

Build: `shipped` (verify under the three signature algorithms, node key creation and
signing, sealing and opening through HPKE) and `signed`; `write_node_key`;
`scripts/make-openssl-fixtures.sh` and its fixtures.

Done when: layer 2 of `testing.md` passes, and the four points under
`shipped-algorithms.md`, "What the first build slice must prove", hold: OpenSSL's
signatures verify in pqp, pqp's verify in OpenSSL, the `hpke` crate offers what sealing
and the handshake need, and `Cargo.lock` has no `aws-lc`. If any fails, stop and raise
it before anything else is built on it.

### 1a. Key loading and test hygiene

Use `shipped-algorithms.md` and `testing.md` layers 1 and 2. Keep the fleet parser
in slice 2. Prove the loading boundary with generated keys and the existing OpenSSL
fixtures before integrating fleet state. Include the reverse OpenSSL contract job.

### 2. Fleet log

Specs: `fleet.md`, `policy.md` (types only), `agent.md` (file locations, `init`, and the
`fleet` commands that work on files).

Build: `fleet`; `config` (the file locations); `command` for `pqp-agent init` and
`pqp-agent fleet new | payload | attach | found | join | log`, which read and write the
node's files directly; `make_state_directories`, `write_anchor`,
`append_fleet_statement`, `hold_fleet_statement`, `write_statement_draft`. `fleet submit`
and `fleet status` need the running program and come in slice 4.

Done when: the unit tests for every statement check and every worked signature case
pass, and an ignored test walks the operator's workflow with the real OpenSSL command
line from founding a fleet through a ban, appending the later statements by calling
the library.

### 3. Connections

Specs: `link.md` (reaching a node, the handshake, frames, the fleet log exchange).

Build: `link` up to an opened conversation; `listen_for_nodes`, `dial_node`; the
in-memory pipe harness of `testing.md` layer 3.

Done when, in the mesh harness: two enrolled nodes open a conversation; a node that is
behind receives the missing statements before it is asked who it is; a node that is not
enrolled gets the log and is then refused; a changed byte anywhere in the handshake
fails it; a node enrolled under two algorithms connects after one is banned.

The mesh checks passed at `19792d3`. The two-machine timing check in `link.md`
passed on 2026-12-20. Opening a conversation including catch-up took 116.04 ms.

### 4. Gossip and the key table

Specs: `link.md` (advertisements, gossip, routing), `keys.md` (claims, the custody log,
the key table), `engines.md` (inventory), `agent.md` (`run`, `status`, `nodes`, `keys`,
`engines`, the control socket's read-only messages).

Build: `gossip`, `key`, `route`, `control`, `daemon`, the rest of `config`
(`agent.toml`), `engine` with the fake engine, `command` for the reports and for `fleet
submit`, `fleet status`, and `key adopt`;
`append_custody_event`, `bind_local_socket`, `remove_local_socket`.

Done when, in the mesh harness: three nodes each end with the same table; a claim that
policy does not permit is ignored and reported; a node that stops is dropped from the
table after the expiry in `link.md`. And by hand: two `pqp-agent run` processes on one
machine show each other in `pqp-agent nodes`.

### 5. Requests, policy, the record

Specs: `requests.md`, `policy.md`, `shipped-algorithms.md` (sealing).

Build: `request`, `policy` judging, `record`, `perform` without approval, the `request`
and `deliver` conversations; `append_record_entry`; `pqp-agent record`. The asker is the
node.

Done when the mesh harness passes every item of `testing.md` layer 3 that needs neither
approval, a stream, nor management, including one test per reason code reachable so far.

### 6. GnuPG key steps

Specs: `gpg.md`, `engines.md`, `agent.md` (sessions, the tool socket). Vendor:
`gnupg.md`.

Build: `engine::gpg` duties 1 to 6; `front`, `front::gpg` for the local shape;
`call_gpg_agent`, `start_tool`, `stop_tool`.

Done when: `testing.md` layer 4 passes for GnuPG, including the algorithm test; layer 5
passes for the `git` and `git-crypt` command lines in the local shape; and end to end,
`git commit -S` on one node is signed by a software key held on another. From this
slice pqp can replace the owner's present relay between `ga42` and the Macs.

### 7. Approval and asker keys

Specs: `requests.md` (approval), `agent.md` (the approval surface, `approve`, signing
for the asker), `gpg.md` and `openssh.md` (the mesh signature forms). Vendor:
`openssh.md`.

Build: `approval`; the `approve` operation in `perform`; duty 9 in both adapters;
pinned askers signing through the front; `write_scratch_file`.

Done when: the approval items of layer 3 pass; an ignored test signs a request with a
real OpenSSH key and with a real GnuPG key and verifies each on another node; by hand,
a request waits in `pqp-agent approve`, is approved, and completes.

### 8. OpenSSH key steps

Specs: `openssh.md`. Vendor: `openssh.md`.

Build: `engine::openssh` duties 1 to 6; `front::ssh` for the local shape; the standing
socket; `call_ssh_agent`.

Done when: layers 4 and 5 pass for OpenSSH; end to end, `ssh` through `pqssh` logs in to
a real `sshd` with a key held on another node, `git` signs a commit in SSH format
through the standing socket, and a real `sshd` serves with a host key held through
`pqp-agent`.

### 9. Streams

Specs: `link.md` (the stream conversation), `gpg.md` and `openssh.md` (option lists,
the fronts' stream shape), `policy.md` (stream rules).

Build: duty 8 in both adapters; the stream client in `front`; nested key steps; streams
with a terminal (`link.md`, "A terminal"); `make_stream_directory`, `write_stream_file`,
`remove_stream_directory`, `write_output_file`, `resize_tool_terminal`,
`make_terminal_raw`. First confirm the terminal crates as `crate.md` says.

Done when: the stream items of layer 3 pass; layer 5 passes through the stream shape,
the interactive login included; end to end, input larger than memory is signed through
a stream and the cut-off case exits distinctly.

### 10. Key management and the switch

Specs: `keys.md` (the verbs, adopt, migrate), `gpg.md` and `openssh.md` (the tool
commands).

Build: duty 7 in both adapters; `pqp-agent key generate | rotate | retire | publish`,
`pqp-agent migrate`; the reports' "banned" and "algorithm not admitted" marks.

Done when: the management items of layer 3 pass; the end-to-end switch test in
`testing.md` passes; `pqp-agent engines` and `pqp-agent keys` show where the
replacement algorithm is available and which names remain.

## After the last slice

Run the hardware checklist with the owner (`testing.md` layer 7). Then the things
`architecture.md` lists as not designed are open for design, on the owner's word.

## Decisions derived here

1. The order goes from what pqp contains (algorithms, fleet log, connections) outward to
   the tools, so each slice stands on proven ground and nothing is stubbed.
2. GnuPG key steps come before approval and before OpenSSH, because they are the first
   point where pqp does something the owner uses daily.
3. Streams and management come last; nothing earlier depends on them.
