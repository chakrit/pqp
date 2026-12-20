# pqp: code layout

Status: draft. Read `architecture.md` first. This file says where code goes and which
rules shape it. The PRODIGY9 coding rules (the `code` skill: `core.md` and `rust.md`)
bind all of it; this file only adds what is specific to pqp.

## Package

One Cargo package named `pqp`, edition 2024, stable toolchain: one library and three
binaries. Every crate root starts with `#![deny(warnings)]`. No `unsafe`.

| Target      | Path                    | Contains                                             |
|-------------|-------------------------|------------------------------------------------------|
| library     | `src/lib.rs`            | Everything below                                     |
| `pqp`       | `src/bin/pqp.rs`        | Calls `front::gpg::main` and exits with its status   |
| `pqssh`     | `src/bin/pqssh.rs`      | Calls `front::ssh::main` and exits with its status   |
| `pqp-agent` | `src/bin/pqp-agent.rs`  | Parses the command line and calls `command::*`       |

The binaries hold no logic. A test reaches everything through the library.

## Modules

One module per responsibility, each with one error enum (`thiserror`). The spec file in
the right column is the module's contract; code that needs a rule points at it.

| Module             | Responsibility                                                         | Spec                    |
|--------------------|------------------------------------------------------------------------|-------------------------|
| `name`             | The validated name types: `NodeName`, `KeyName`, `AlgorithmLabel`, `VersionId`, `RequestId`, and the enums `Dialect`, `Operation`, `SignatureForm` | `architecture.md` |
| `signed`           | The signed-bytes rule: building the bytes for a kind; the `MeshSignature` type; "every allowed version signed" | `architecture.md` |
| `shipped`          | The algorithms pqp contains: verifying, node-key signing, sealing and opening through HPKE | `shipped-algorithms.md` |
| `fleet`            | Statements, the signature rule, the chain, deriving `FleetState`       | `fleet.md`              |
| `policy`           | Policy types and the two judging functions                             | `policy.md`             |
| `key`              | Custody claims, the custody log's events, the key table, choosing a version | `keys.md`          |
| `request`          | Request, envelope, outcome, reason codes, the performer's checks       | `requests.md`           |
| `record`           | Record entries and the single-use index                                | `requests.md`           |
| `link`             | Reaching a node, the handshake, protected frames, the four conversations | `link.md`             |
| `gossip`           | Advertisements, the advertisement table, peers                         | `link.md`               |
| `route`            | Choosing a performer                                                   | `link.md`               |
| `perform`          | Carrying out a judged request: approval, the engine, the record, the answer | `requests.md`      |
| `engine`           | `EngineKind` and what both adapters share                              | `engines.md`            |
| `engine::gpg`      | Assuan framing, the asking-side server, the key-side client, inventory, management, the stream option list, the `openpgp` form | `gpg.md` |
| `engine::openssh`  | ssh-agent framing, the asking-side server, the key-side client, inventory, management, the stream option list, the `sshsig` form | `openssh.md` |
| `control`          | The local control socket: messages, the server in `pqp-agent`, the client the fronts and commands use; sessions | `agent.md` |
| `approval`         | Pending approvals and the surface's side of the control socket         | `agent.md`              |
| `front`            | What `pqp` and `pqssh` share: opening a session, choosing the shape, running the tool, the stream client, signing for the asker | `gpg.md`, `openssh.md` |
| `front::gpg`       | `pqp`                                                                  | `gpg.md`                |
| `front::ssh`       | `pqssh`                                                                | `openssh.md`            |
| `daemon`           | `pqp-agent run`: start order, the threads, shared state                | `agent.md`              |
| `command`          | One function per `pqp-agent` command other than `run`                  | `agent.md`              |
| `config`           | `agent.toml` and the file locations                                    | `agent.md`              |
| `actions`          | Every unit of work that changes something outside the process          | below                   |

`engine` dispatches on the `EngineKind` enum. There is no adapter trait: the two adapters
are called through `match`, so a duty added to `engines.md` fails to compile until both
have it.

No module is named for a grab-bag (`util`, `common`, `helpers`). A function two modules
share gets a module named for what it does.

## Units of work

Every change outside the process is made by one unit in `src/actions/`, a struct whose
fields are its parameters and whose only method is `run(&self, context: &Context)`. A
file is named for its unit, verb first. Everything else in the library is pure or only
reads. Before adding a mutation, look here for its owner.

| Unit                       | The one thing it does                                         |
|----------------------------|---------------------------------------------------------------|
| `make_state_directories`   | Creates the state and runtime directories, mode 0700          |
| `write_node_key`           | Creates the node key file                                     |
| `write_anchor`             | Writes the trust anchor, once                                 |
| `append_fleet_statement`   | Adds a verified statement's two files to the fleet log        |
| `hold_fleet_statement`     | Copies a statement into `fleet/fork/` or `fleet/held/` (`fleet.md`) |
| `clear_held_statement`     | Clears a resolved pair from `fleet/held/`, body first          |
| `write_statement_draft`    | Writes a statement skeleton, payload, or attached signature for the operator |
| `append_custody_event`     | Appends one event to the custody log                          |
| `append_record_entry`      | Appends one entry to the record                               |
| `bind_local_socket`        | Creates a Unix socket for the control socket or a tool socket, replacing a dead one |
| `remove_local_socket`      | Removes a Unix socket file the process created                |
| `listen_for_nodes`         | Opens the TCP listener                                        |
| `dial_node`                | Opens a TCP connection to a node's address                    |
| `start_tool`               | Starts a tool's program with given arguments, environment, and streams (pipes, or a new pseudo-terminal of a given size), and returns a handle that waits for it |
| `resize_tool_terminal`     | Sets the size of a started tool's pseudo-terminal and sends the tool `SIGWINCH` |
| `make_terminal_raw`        | Puts the caller's terminal in raw mode, in `pqssh`, and restores its mode when its guard drops |
| `stop_tool`                | Stops a tool that `start_tool` started (a cut-off stream, a command past its limit) |
| `make_stream_directory`    | Creates the directory that holds one stream's files on the serving node |
| `write_stream_file`        | Stores one input file of a stream in that directory           |
| `remove_stream_directory`  | Removes that directory when the stream ends                   |
| `write_output_file`        | Writes a stream's output to the file the caller named, in the front |
| `call_gpg_agent`           | One Assuan exchange with a real `gpg-agent`                   |
| `call_ssh_agent`           | One connection to a real `ssh-agent` carrying the messages of one step or one inventory |
| `write_scratch_file`       | Writes a short-lived file a tool must read (a signature to verify, an allowed-signers list), removed when its guard drops |

`Context` is the loaded configuration and the file locations, built once by each of the
three programs at start. A unit takes nothing else. `pqp-agent`'s shared state is not in
it; it belongs to `daemon`, which passes a unit the values it needs as fields.

## Shared state in `pqp-agent`

`pqp-agent run` is threads and blocking I/O: one thread accepting node connections, one
per admitted connection, one per gossip peer, one listener per permitted local
endpoint and one worker per admitted client. They share:

| State                 | Changed by                                   | Shape                              |
|-----------------------|----------------------------------------------|------------------------------------|
| Fleet state           | A statement being appended                   | An immutable value behind a swap; readers take a snapshot |
| Advertisement table   | Gossip; the node's own inventory             | Same                               |
| Key table             | Derived from the two above and the custody log | Recomputed on change, same shape |
| Single-use index      | A request being accepted                     | A set behind a lock; insert-if-absent is the check |
| Sessions              | Fronts connecting and leaving                | A map behind a lock                |
| Pending approvals     | Performing; the approval surface             | A map behind a lock, with a waiter per entry |

Take a consistent snapshot for each decision. The checked request carries the
fleet position and custody revision used to authorize it. Serialize the final
comparison and dispatch with changes to those inputs. Repeat at release. A stale
decision cannot start work or release bytes (`requests.md`). Never hold these locks
across a prompt, engine call or network wait.

The record writer owns ID reservation and durable acceptance together. Concurrent
submissions wait for its decision. Recovery completes before any dispatch.

## Types that carry the rules

- Names are newtypes that can only be built by the validating constructor, so a name
  inside the program is always well formed.
- `Operation`, `Dialect`, `SignatureForm`, `EngineKind`, the conversation kind, the
  custody state, and the reason code are enums. No string is compared to tell kinds
  apart after parsing.
- A request that has passed the performer's checks is a different type from one that has
  not; only the checked type can be performed or recorded as performed.
- A payload that has only been read far enough to find who claims to have signed it is a
  different type from one whose signatures have counted; only the second can be acted
  on.
- Secrets (node private keys, connection keys, an opened answer) are held in types that
  wipe themselves when dropped and that do not implement `Debug` or `Display`.
- Parsing and validating are separate: `serde` reads the shape, a second pass checks
  names, limits, and references, and returns the validated type.

## Dependencies

Each line is a need and the crate that meets it. A crate is added in the slice that
first needs it (`build-plan.md`), at the then-latest version, after the checks in
`../vendor/builtin-crypto.md` are repeated. `aws-lc-rs` and `aws-lc-sys` must never
appear in `Cargo.lock`.

| Need                                   | Crate                                             |
|----------------------------------------|---------------------------------------------------|
| `pqp-agent` command line               | `clap` (derive)                                   |
| TOML and JSON                          | `serde`, `toml`, `serde_json`                     |
| Error enums                            | `thiserror`                                       |
| Base64                                 | `base64ct`                                        |
| RFC 3339 times                         | `time` (formatting and parsing, no macros)        |
| Random bytes                           | `getrandom`                                       |
| SHA-256                                | `sha2`                                            |
| Key agreement and sealing (HPKE with X-Wing) | `hpke`                                      |
| The shipped signature algorithms       | `ed25519-dalek`, `ml-dsa`, `slh-dsa`              |
| Wiping secrets                         | `zeroize`                                         |
| Scratch files and test sandboxes       | `tempfile`                                        |
| State directories, locking, Linux peer credentials | `rustix`, features `fs`, `process`, `net` |
| macOS peer credentials (`getpeereid`)   | `nix`, features `socket`, `user` (macOS only)       |
| Pseudo-terminals, raw mode, window size, signalling a tool (streams with a terminal) | `rustix`, features `pty`, `termios`, `process` |
| Learning of window changes in `pqssh`  | `signal-hook`                                     |
| Tests of the three programs            | `assert_cmd`, `predicates` (development only)     |

`pqp` and `pqssh` do not use `clap`: their command lines belong to `gpg` and `ssh`.

The two terminal crates are named from memory. Slice 9 confirms, before using them, that
their safe interfaces open a pseudo-terminal, set and restore raw mode, set and read a
window size, send a signal to a child, and deliver `SIGWINCH` to a thread. If one does
not, stop and raise it; do not write `unsafe`.

Not needed, and not to be added without the owner's word: an async runtime, a TLS
library, an HTTP client, an SSH or OpenPGP library, a logging framework. Diagnostics go
to standard error as plain lines.

## Building and testing

Rust does not build on `ga42`. Every build and test run is a Dagu job on a Mac worker,
written per `~/work/control/dagu/guide.md`; binaries for `ga42` are cross-compiled there
for `x86_64-unknown-linux-gnu` and copied back. `testing.md` owns what is run.

A change is done when `cargo test` and `cargo clippy --all-targets --all-features` are
clean and the compile time from Cargo's `Finished` line is reported.

## Decisions derived here

1. The mesh management commands and the daemon share the `pqp-agent` binary; the code
   keeps them apart as `daemon` and `command`.
2. Adapters are reached through an enum, not a trait.
3. Diagnostics are plain lines on standard error; there is no logging crate.
