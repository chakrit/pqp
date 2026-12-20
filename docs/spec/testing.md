# pqp: testing

Status: draft. Read `architecture.md` and `crate.md` first. The owner's direction:
"it requires a lot of compatibility tests/work w ssh and gpg" and "match against the
latest and greatest gpg and ssh, don't base off my machine's".

## Rules for every test

- An assertion traces to a sentence in a spec file or to what a real tool does. Where
  the reason is not obvious from the test's name, the test names the spec file and
  section.
- Expected values never come from pqp's own output. They come from the spec (computed by
  hand in the test), from a published test vector, or from the real tool.
- No snapshot files.
- A test that is not marked `#[ignore]` starts no external program and opens no network
  socket. External things are replaced by recording fakes that are injected, record
  every call, and return prepared answers; tests assert on the recorded sequence.
- A test that starts a real tool or a real `pqp-agent` process is marked `#[ignore]`,
  clears the environment of every process it starts, and sets only `HOME`, `PATH`,
  `XDG_*`, `TERM`, and the variables the test is about.
- Canonicalize temporary directories before assertions. Set mode 0700 before
  storing secrets. Wipe exported secret bytes on drop. Compare private material
  without printing either operand on failure. Verify diagnostics with a marker
  in malformed input and in a valid document's unexpected algorithm label.
- Unit tests sit in an inline `#[cfg(test)] mod tests` at the end of the file they test.
  Tests across modules sit in `tests/`, one file per layer below, with shared helpers in
  `tests/common/mod.rs`.

## Layers

| Layer                 | Proves                                                                  | Runs                    |
|-----------------------|-------------------------------------------------------------------------|-------------------------|
| 1. Unit               | Each pure rule: names, the signed-bytes rule, the statement signature rule, policy judging, version identifiers, the performer's checks, the framing of both tools, the stream option lists | every `cargo test` |
| 2. Shipped algorithms | pqp verifies what the OpenSSL command line signs, and seals and opens correctly | every `cargo test` |
| 3. Mesh in one process | Every operation, refusal, and failure across several nodes with fake engines | every `cargo test` |
| 4. Adapter contract   | Each adapter duty against the real tool; the adapter reads nothing that depends on an algorithm | ignored; Dagu |
| 5. Command-line contract | `pqp` and `pqssh` behave as `gpg` and `ssh` for the calls applications make | ignored; Dagu |
| 6. End to end         | Real applications through real `pqp-agent` processes                   | ignored; Dagu           |
| 7. Hardware           | The same with a real hardware key                                       | by hand, on a Mac       |

### 1. Unit

One test per rule sentence that has a branch. The cases the spec files work through as
examples are tests, with the same numbers: the worked statement-signature cases in
`fleet.md`, the request table in `policy.md`, each row of the reason-code table in
`requests.md` (one test that produces each code).

The framing tests for the two adapters use byte sequences captured from the real tools
and kept in `../vendor/gnupg.md` and `../vendor/openssh.md`. Each fixture names the tool
version it was captured from.

### 2. Shipped algorithms

`tests/fixtures/openssl/` holds, for each shipped signature algorithm: a public key, a
message, a good signature, and a signature over a different message. They are made by
`scripts/make-openssl-fixtures.sh` with the OpenSSL command line, using exactly the
commands in `../vendor/builtin-crypto.md`, and committed. The script is the record of
how they were made and is re-run when the documented commands change. The tests check
that the good signature verifies, the other does not, and a signature under one
algorithm is not accepted as another.

The reverse direction, a signature made by a node key and checked by
`openssl pkeyutl -verify`, starts OpenSSL and is therefore an ignored test, run in the
contract job.

Sealing: an answer sealed to a node opens with that node's key and with no other; a
changed byte in the sealed answer, in its `info`, or in its associated data fails.

### 3. Mesh in one process

The harness builds several nodes in one process. Each has its own temporary directory
and fleet log. `dial_node` and `listen_for_nodes` are replaced by a fake that joins two
nodes with an in-memory pipe, so the real handshake and framing run with no socket.
Engines are recording fakes with prepared keys and answers. Time is a value the harness
sets, so expiry is tested without waiting.

The suite covers, at least:

- a key step asked on one node and performed on another, and on the same node;
- every reason code, by arranging the one condition that produces it;
- approval given, denied, and unanswered;
- a request copied and sent again; sent to a node it does not name;
- a ban arriving: the node that learns it refuses the next request, a node that is
  behind catches up before answering, and a node with a surviving version
  authenticates again on a fresh connection;
- a custody claim from a node that policy does not let hold the name;
- a stream that completes, one whose engine fails, and one cut off before the final
  frame, each seen distinctly by the asking side;
- a stream with a terminal: typed bytes reach the tool, `resize` reaches it as a new
  size, and the caller's terminal mode is restored on each of those three endings;
- a private-key step arising on the serving node of a stream, signed by the stream's
  asker;
- each management verb, and migration over a fleet with one key that cannot rotate.

### Zero-trust cases for layer 3

Use barriers at acceptance, approval, dispatch and release. Advance the fleet at
each boundary. Assert against the engine call log, record and actual delivered
bytes. Before dispatch expect zero calls. After dispatch expect no further
release and no automatic retry. Repeat with local and remote performers.

- Race two copies of one request. Only one reaches the engine. Invalid signatures
  consume no ID. Restart between acceptance and outcome and repeat the request.
- Change only the receiver on a freshly signed request. An enrolled but unlisted
  destination gets nothing. A replacement identity cannot inherit a pending request.
- Expire the writer's advertisement and restart the replica. An old version never
  resumes signing. Retain allowed decryption. Race rotations from one predecessor.
- During approval revoke the asker, change custody or ban the key. Replay a prior
  decision on another connection. No pending decision survives.
- Exercise nested steps with another parent, receiver, operation or closed stream.
  Require fresh consent even for valid steps. Confirm no consent on timeout.
- Exhaust staging and connection budgets. Check bounded resource use, cleanup,
  continued recovery and a fresh successful request after capacity returns.

### 4. Adapter contract

For each adapter, against the real tool in a temporary home: every duty in `engines.md`
is exercised once. A private-key step is captured on the asking side from the real data
side, carried as bytes, replayed to the real key side, and the real data side accepts
the answer.

**The algorithm test.** The same capture-and-replay test runs once for every key
algorithm the installed tool can generate, taken from the tool's own list at run time,
with no list of algorithms in the test or the adapter. A tool version that adds an
algorithm adds a passing case with no code change. This is the test of the property the
whole design rests on.

### 5. Command-line contract

For each command line listed in `gpg.md` and `openssh.md` as one an application makes,
the test runs the real tool and the pqp front on the same input and compares exit
status, standard output where it is deterministic, and the machine-readable status
lines. Where output holds a signature, the test checks that the real tool verifies what
the front produced and the reverse.

Run supported calls through a permitted stream profile on another node. Supply
explicit nested consent on the isolated owner channel. Repeat with no consent,
a disallowed recipient or destination and missing isolation. Expect refusal.

### 6. End to end

Real `pqp-agent` processes on one machine, each with its own directories and a loopback
port, a fleet log made by the real signing workflow, and the real tools:

- `git commit -S` and `git verify-commit`, `git tag -s` and `git verify-tag`, with `git`
  configured to call `pqp`;
- `git-crypt unlock`;
- `ssh` to a real `sshd` through `pqssh`, and the same `sshd` taking its host key
  through `pqp-agent`;
- signing input larger than memory via standard input with the real tool verifying
  the result, separately testing the staged file quota;
- a workload denied the administration, node and approval sockets, a second owner
  connection refused, a stale session rejected and a second state writer excluded;
- the switch: ban the algorithm of a key in use, see the refusal, migrate, and see the
  same command succeed under the new version.

### 7. Hardware

A written checklist, run by the owner on a Mac with a hardware key: custody appears and
disappears with the key; a signature and a decryption; approval by touch. The checklist
lives in this file once the first hardware run has been done.

## Tool versions

GnuPG and OpenSSH are not built from source. The owner's words: "don't build gnupg or
openssh, that's ridiculous, just use a distribution's build or something." Layers 4 to 6
run against a distribution's packaged GnuPG and OpenSSH, the newest release a
distribution packages, installed into one container image per tool version
(`tests/images/<tool>-<version>/Dockerfile`). The versions under test are listed here
and updated when the packages move:

| Tool    | Version under test                                      |
|---------|---------------------------------------------------------|
| GnuPG   | the image's packaged release, named in `../vendor/gnupg.md`   |
| OpenSSH | the image's packaged release, named in `../vendor/openssh.md` |
| git     | the release in the image's base distribution            |

The ignored tests take the tools from `PATH` inside the image. The versions installed on
the owner's machines are not a target.

## Where tests run

Nothing builds on `ga42`. Each of these is a Dagu job on a Mac worker, written as
`~/work/control/dagu/guide.md` says and kept out of the repository:

| Job                     | Does                                                              |
|-------------------------|-------------------------------------------------------------------|
| `chakrit-pqp-test`      | `cargo test` and `cargo clippy --all-targets --all-features`      |
| `chakrit-pqp-contract`  | Run the ignored OpenSSL check in layer 2 and layers 4 to 6 in their images |
| `chakrit-pqp-build`     | Cross-compiles the three binaries for `x86_64-unknown-linux-gnu` and copies them back |

Record the commit, resolved image digest when used, compiler and tool versions
with each result. Require locked dependency resolution. Each job reports Cargo's
compile time. The run time of `chakrit-pqp-test` after the
build is measured in the first slice and written here as the budget; it is not raised
without the owner's word.

Budget, measured in slice 0 (run `pqp-s0-test-5`, 2026-12-13, 17 tests): the tests ran in
0.00 s after the build, as Cargo reports it, so the budget is 0.01 s, Cargo's reporting
resolution. The build before it took 8.19 s; compile time is reported, not budgeted.

## Decisions derived here

1. Fixtures for the shipped algorithms are made by OpenSSL and committed, with the
   script that makes them.
2. The mesh suite runs the real handshake over in-memory pipes, so it needs no socket
   and is not an ignored test.
3. Real tools are tested in containers holding a distribution's packaged build, at the
   newest release a distribution packages.
