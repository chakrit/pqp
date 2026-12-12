<!-- not spec because: written before the philosophy was locked; superseded by docs/spec/, kept for its checked facts and sources -->

# pqp: initial design draft

**Superseded.** The owner's replies to this draft changed its basis. The locked
philosophy is `../spec/philosophy.md` and the design that replaced this draft is
`../spec/architecture.md` with the files it indexes. Nothing below is current design.

Draft of 2026-12-12. It turns `2026-12-12-requirements-draft.md` (same folder) and the
owner's direction of the same day into a first design. Nothing here is built. The section
"Open issues" lists what the owner still has to decide; "Choices made by inference" lists
what this draft decided on its own and the owner may strike.

## Direction from the owner

chakrit, 2026-12-12, verbatim:

- "this will be a multi-binary crate."
- "this will be implemented in rust."
- "it requires a lot of compatibility tests/work w ssh and gpg"
- "pqp is the gpg counterpart"
- "pqssh is the ssh counterpart"
- "it must be mesh-native as in : expect programs and operations to be split onto network
  components sitting on different machines etc."
- "the post-quantum part is kinda a nice-to-have the higher level philosophy is to bring
  new tooling into the new era first and divorce the key algorithms required from the
  operational software also so that for example, if i work with pqp today, i can plug in
  a post-quantum key algorithm later without having to replace every tooling in my setup
  (i.e. replace gpg replace ssh etc.)"

## Principles

1. **One algorithm seam.** Code that knows a specific key algorithm lives in two places
   only: the backend that does the private-key math, and the codec that writes that
   algorithm into an OpenPGP, SSH, or age artifact. Routing, policy, approval, logging,
   transport, configuration, and both command lines carry an algorithm as a tag plus
   bytes. Adding an algorithm adds one module on each side of the seam and changes
   nothing between them.
2. **Roles, not machines.** The design is written in terms of four roles (below). Any
   role can sit on any machine, and no operation assumes two roles share one. A
   single-machine setup is the same message path with every role on one node.
3. **Bulk data stays at the point of use.** Only key-sized values cross the mesh: a
   digest or a short message to sign, a wrapped key to unwrap, a signature, a PIN. Files,
   commits, and ciphertext bodies are hashed, encrypted, and decrypted where the request
   starts.
4. **The holder enforces.** The node with custody of a key decides whether an operation
   runs. A consumer node is believed only up to the ceiling the holder's policy gives
   that node.
5. **Standard artifacts, proven against the real tools.** pqp produces OpenPGP, SSH, and
   age artifacts that GnuPG, OpenSSH, git, git-crypt, and GitHub accept, and accepts
   theirs. Compatibility is a tested contract, not a claim.
6. **Post-quantum is a later plug-in.** No milestone depends on a post-quantum algorithm.
   The design is correct when one can be added through the seam in principle 1.

The limit of principle 1: the owner's side stays unchanged when an algorithm is added,
but the other end still has to accept it. GitHub must verify the new signature type and
an SSH server must accept the new key type.

## Programs

One Cargo package, one library, several binaries.

| Binary           | Counterpart of                         | Runs where              |
|------------------|----------------------------------------|-------------------------|
| `pqp`            | `gpg`; also hosts the node daemon      | every node              |
| `pqssh`          | `ssh-agent`, `ssh-add`, `ssh-keygen -Y` | consumer nodes          |
| `age-plugin-pqp` | an age identity plugin                 | consumer nodes (later)  |

`pqp` accepts the `gpg` arguments that git and git-crypt pass, so `gpg.program = pqp`
works, and carries pqp's own management commands (keys, nodes, policy, log) as
subcommands. The front-end binaries hold no secrets and talk only to the node daemon on
their own machine through a Unix socket.

## Roles

| Role      | What it does                                                   | Holds                |
|-----------|----------------------------------------------------------------|----------------------|
| Front-end | Speaks a tool's protocol or file format at the point of use    | nothing secret       |
| Consumer  | Node daemon that accepts front-end requests and routes them    | node identity key    |
| Holder    | Node daemon with backends attached; enforces policy; signs, unwraps | custody of keys |
| Approver  | Node where the owner answers approval prompts and types PINs   | node identity key    |

Example with all roles apart: an AI agent on `ga42` commits; `pqp` on `ga42` hashes the
commit and asks its local daemon to sign; the daemon routes to `lz49`, where the YubiKey
is; `lz49` needs approval and a PIN, and asks the approvers; the owner answers on `gz44`;
`lz49` signs and returns the signature; `pqp` on `ga42` writes the OpenPGP signature.

## Keys and the algorithm seam

- A **key** is a logical identity with a name (`personal-signing`). It has one declared
  usage (OpenPGP signing, OpenPGP decryption, SSH authentication, SSH signing, age
  decryption). One key, one usage: this is what lets a holder enforce "this principal may
  authenticate SSH but not sign commits" without seeing what is being signed.
- A key has **versions**. Each version is one public key with an algorithm tag. New
  signatures use the current version; old versions stay usable for decryption and
  verification until retired. Rotation adds a version; a new algorithm is a new version
  under the same name.
- A key version has **faces**: its public half encoded for a protocol (an OpenPGP
  certificate, an SSH public key line, an age recipient).
- The **key registry** is a plain file the owner keeps in dotfiles: names, usages,
  versions, and public material. It holds nothing secret. Which holder has a version
  right now is never written down; holders report it live.
- An **algorithm module** declares its tag, what it can do (sign, unwrap), whether it
  signs a digest or a whole message, and its encodings per face. The table of modules is
  the only list of algorithms in the program.

## Operations

Two private-key operations and one public one cross the mesh. All three are opaque bytes
to everything except the algorithm module and the backend.

| Operation | Input                                         | Output                |
|-----------|-----------------------------------------------|-----------------------|
| `sign`    | a digest plus its hash name, or a short message | signature bytes     |
| `unwrap`  | an encapsulated or encrypted key, or a peer's ephemeral public key | the shared secret or unwrapped key |
| `public`  | a key name and version                        | algorithm tag and public bytes |

`unwrap` covers RSA decryption, ECDH agreement, and KEM decapsulation: each takes bytes
and returns secret bytes using the private key. The front-end does the key derivation and
symmetric work around it, as smart cards and gpg-agent already split it.

Every request carries: key name, usage, principal, originating node, and a deadline.

## Mesh

- **Node identity.** Each node generates its own software identity key on first start.
  It is separate from every key pqp serves, because the transport cannot depend on keys
  that are reached through the transport.
- **Enrollment.** The owner adds a node's name, address, public identity key, and
  allowed roles to the node table in the configuration file. That file is the only root
  of trust: no certificate authority, no trust-on-first-use.
- **Transport.** One mutually authenticated, encrypted connection per pair of nodes,
  carrying requests and events in both directions. Any node may dial; a laptop dials the
  always-on nodes. The tailnet supplies reachability only; pqp does not rely on it for
  authentication. The concrete protocol is open issue 3.
- **Presence.** A holder tells its peers which key versions it can serve and their state
  (ready, needs PIN, needs touch, absent) and updates them when a hardware key is plugged
  in or pulled. A consumer keeps that table in memory.
- **Routing.** The consumer picks a holder from the presence table: a ready holder
  first, then one that can be unlocked, then the order nodes appear in the configuration.
  No holder present means an immediate error naming the reason.
- **Deadlines.** A request with no human step fails within a tight machine deadline. A
  request waiting on approval or a PIN reports that it is waiting, where, and fails at a
  separate human deadline.
- **Version skew.** Nodes are upgraded at different times. The handshake exchanges a
  protocol version and the algorithm tags each side knows. Nodes between the two ends
  forward unknown tags unchanged.

## Principals, policy, approval, audit

- **Principal.** The owner, or a named AI agent. A consumer node offers one socket
  directory per principal; whoever starts an agent points `SSH_AUTH_SOCK` and pqp's own
  socket variable at that agent's directory. The principal is therefore the socket the
  request arrived on. Its strength is open issue 2.
- **Policy** is a TOML file. A rule matches node, principal, key, and operation and
  yields deny, allow, approve once per grant period, or approve every time. No matching
  rule means deny. Each holder evaluates its own copy; the owner's dotfiles keep copies
  alike, and the mesh does not synchronize policy.
- **Two layers.** The node ceiling (what any request from `ga42` may ever do) is
  enforced by the holder against the node's identity key. The per-principal rule inside
  that ceiling depends on the consumer node reporting the principal truthfully.
- **Approval.** The holder sends an approval request to every node whose configured role
  includes approver; the first answer wins. Only nodes with the approver role can answer,
  so a process on `ga42` cannot approve its own request. PIN and passphrase entry use the
  same path, so nothing depends on a pinentry tied to a login session.
- **Audit.** Each holder appends one record per decision to a local log: time,
  principal, node, key, version, operation, outcome, approver. The holder's log is the
  authoritative one. `pqp` can read logs from all reachable nodes.

## Front-ends

**`pqp` (OpenPGP).** Implements the OpenPGP message work itself: hashing, signature
packets, session-key packets, armor, verification, encryption to recipients, key
listing, and the `--status-fd` lines git reads. Public-key work happens locally; private
operations go to the mesh. Public certificates of other people live as files in a
keyring directory the owner curates.

**`pqssh` (SSH).** Serves the ssh-agent protocol on a per-principal socket, so OpenSSH's
`ssh`, `git` over SSH, and `ssh-add -l` work unchanged, and provides the `ssh-keygen -Y`
calls git uses for SSH-format commit signatures. A holder can read an SSH authentication
request (user name, and the server's host key when the client sends OpenSSH's session
binding), so policy can limit a principal to named hosts. Whether `pqssh` is also an SSH
client is open issue 1.

**`age-plugin-pqp`.** The age plugin protocol over the same `unwrap` operation. Later.

## Backends

A backend lists the key versions it holds with their state, performs `sign` and `unwrap`,
and accepts an unlock secret. Planned: software key file (encrypted at rest, unlocked
into the holder's memory), YubiKey OpenPGP applet, YubiKey PIV, macOS Secure Enclave. A
software key on a node where untrusted principals share the daemon's Unix user is
protected from none of them; the design does not pretend otherwise.

## Crate layout

```
src/lib.rs
src/bin/pqp.rs  src/bin/pqssh.rs  src/bin/age-plugin-pqp.rs
src/algorithm/   one module per algorithm; the seam's codec side
src/key/         names, usages, versions, faces, the registry file
src/operation/   sign, unwrap, public: request and response types
src/mesh/        node identity, transport, wire messages, presence, routing
src/policy/      rules, evaluation, approval grants
src/audit/       the append-only log
src/backend/     software, openpgp_card, piv, secure_enclave
src/openpgp/     packets, armor, the gpg command-line contract
src/ssh/         agent protocol, SSH signatures
src/age/         plugin protocol
src/actions/     one unit per mutation (write a file, open a socket, call a card)
```

## Compatibility testing

| Layer                | What it proves                                                   | Runs                    |
|----------------------|------------------------------------------------------------------|-------------------------|
| Codec vectors        | Encodings match the published test vectors of each RFC           | every `cargo test`      |
| Mesh                 | Every operation works with consumer, holder, and approver on three separate in-process nodes, with recording fake backends | every `cargo test` |
| Command-line contract | For each call git and git-crypt make, `pqp` and real `gpg` given the same input agree on exit code and status lines | ignored tests, Dagu |
| Artifact interop     | Real `gpg`, `ssh-keygen`, `sshd`, and `age` accept what pqp makes, and pqp accepts theirs, per supported version | ignored tests, Dagu |
| End to end           | `git commit -S`, `git verify-commit`, `git-crypt unlock`, `ssh` to a real `sshd` through `pqssh` | ignored tests, Dagu |
| Hardware             | The same operations against a real YubiKey                       | by hand, on a Mac       |

Tests that start a real external program are ignored by default and run as Dagu jobs on
a Mac worker, with one container image per supported tool version. Rust does not build
on `ga42` (standing ruling), so every build and test run is a Dagu job. The expected
values in the contract layer come from the real tool's output, never from pqp's own.

## How this answers the requirements draft's open questions

| Requirements question    | Answer in this draft                                         |
|--------------------------|--------------------------------------------------------------|
| 1. Transport             | pqp's own authenticated transport; protocol is open issue 3  |
| 2. Telling agents apart  | Per-principal sockets; strength is open issue 2              |
| 3. Approval UX           | Broadcast to approver nodes; the surface is open issue 6     |
| 4. gpg front-end         | Replace the `gpg` binary (inferred from "pqp is the gpg counterpart") |
| 5. Holder selection      | Ready, then unlockable, then configuration order             |
| 6. Trust between nodes   | Identity keys pinned in the owner's configuration file       |
| 7. OpenPGP library       | Open issue 7                                                 |

## Choices made by inference

The owner's words did not settle these; the draft chose. Strike any.

1. `pqp` replaces the `gpg` binary for the calls git and git-crypt make, instead of
   sitting behind real `gpg` as an agent.
2. "Multi-binary crate" is read as one Cargo package with one library and several
   binaries, not a workspace of crates.
3. The node daemon is a subcommand of `pqp`, so no new program name is invented (open
   issue 8 confirms or changes this).
4. One key has one usage.
5. Holder selection order: ready, unlockable, configuration order.
6. Policy and the key registry are synchronized by the owner's dotfiles, not by the mesh.
7. Approval answers are accepted only from nodes with the approver role.
8. Post-quantum algorithms are outside every early milestone.
9. This draft sits at the repository root beside the requirements draft, because the
   repository has no docs folder yet (open issue 9).

## Open issues

Each has one question. The recommendation comes first.

1. **Scope of `pqssh`.** (a) Agent and signing tool beside OpenSSH: OpenSSH keeps the
   connection, `pqssh` supplies the keys. (b) A full SSH client with its own transport,
   argument-compatible with `ssh`. Option (b) frees new SSH key algorithms from the
   installed OpenSSH version but means re-implementing `ssh_config`, jump hosts,
   forwarding, and `known_hosts`. Recommended: (a).
2. **What the agent boundary must withstand.** All AI agents on `ga42` run as one Unix
   user, so one agent can open another's socket. (a) Mistaken agents: per-principal
   sockets identify, the node ceiling protects. (b) Hostile agents: each agent needs its
   own Unix user or sandbox, which changes how agents are started on `ga42`.
   Recommended: (a) now, with the node ceiling set to what any agent may do.
3. **Transport protocol.** (a) Direct TLS 1.3 connections between nodes, authenticated by
   the pinned identity keys. (b) NATS, which the coding rules name for message passing;
   it needs a broker process running somewhere, which is one more thing on the critical
   path beside the single binary. (c) Keep SSH forwards. Recommended: (a); choosing it
   over NATS needs the owner's reason on record.
4. **First slice.** (a) Software key, end to end across two nodes: commit signing through
   the mesh with a new test key, proving the seam, mesh, policy, and the gpg contract
   before hardware. (b) The existing YubiKey OpenPGP key first, so pqp replaces the
   `gpg-agent-relay` early. Recommended: (a).
5. **Compatibility floor.** Which versions must pass. (a) What the owner's machines and
   GitHub run today (`ga42`: GnuPG 2.5.24, OpenSSH 10.0p2, git-crypt 0.7.0, checked
   locally), widened when something breaks. (b) A fixed matrix of older and newer
   releases from the start. Recommended: (a).
6. **Approval surface.** (a) A terminal command the owner keeps running in a pane on the
   machine they are at; prompts and PIN entry appear there. (b) Desktop notifications on
   the Macs. (c) A phone. Recommended: (a) first.
7. **OpenPGP library.** (a) rPGP: pure Rust, MIT or Apache licensed, cross-compiles
   without C libraries. (b) Sequoia: more mature, LGPL, its default cryptography backend
   is a C library. Recommended: (a), after a short trial confirms it can build a
   signature from a signature computed elsewhere and decrypt with an unwrap computed
   elsewhere.
8. **Daemon program.** (a) `pqp daemon`, a subcommand. (b) A third binary with its own
   name. Recommended: (a).
9. **Docs folder.** Scaffold a docs tree with the `ace-docs` skill and move both drafts
   into its spec folder: yes or no. Recommended: yes.

## Later, not designed here

- Showing the owner what is being signed. A holder signing an OpenPGP digest cannot show
  the commit; sending small payloads whole would let the approval prompt display them.
- Secure Enclave from Rust without a signed helper application: unverified, needs a trial.
- A post-quantum key exchange on the mesh transport. rustls offers one only through its
  `aws-lc-rs` provider, which the Rust coding rules exclude in favour of `ring`
  (secondary source).
- A licence for the repository.

## Facts and their standing

| Fact                                                                 | Standing            |
|----------------------------------------------------------------------|---------------------|
| `ga42` runs OpenSSH 10.0p2, GnuPG 2.5.24, age 1.2.1, git-crypt 0.7.0 | checked 2026-12-12  |
| OpenSSH 10.0p2 on `ga42` lists no post-quantum signature key type    | checked (`ssh -Q key`) |
| OpenSSH 10.6 (October 2026) enables the hybrid `ssh-mldsa44-ed25519` signature | secondary source |
| The ssh-agent protocol carries key and signature as opaque blobs     | from memory         |
| `ssh-agent-lib` 0.6.0 is a maintained Rust ssh-agent protocol crate  | secondary source    |
| rPGP (`pgp` 0.19.0) documents hybrid ML-DSA and ML-KEM OpenPGP keys  | secondary source    |
| Sequoia 2.x: post-quantum pre-releases in 2025, OpenSSL backend only then | Sequoia blog, 2025-11 |
| The exact `gpg` calls git makes for signing and verifying            | from memory; the contract tests settle it |

## Sources

- https://www.helpnetsecurity.com/2026/07/06/openssh-10-4-released/
- https://helpnetsecurity.com/2026/10/07/openssh-10-6-released
- https://www.openssh.org/pq.html
- https://docs.rs/crate/pgp/latest/source/docs/openpgp.md
- https://sequoia-pgp.org/blog/2025/11/15/202511-post-quantum-cryptography/
- https://docs.rs/crate/sequoia-openpgp/2.3.0/source/README.md
- https://github.com/wiktor-k/ssh-agent-lib
- https://docs.rs/crate/russh/0.66.0
- https://docs.rs/rustls-post-quantum
- https://iroh.computer/blog/v1
