# pqp: build plan

Status: draft. Nothing is built yet. This file is the order to build pqp in. Each slice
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
| 0  | Skeleton and jobs             | b1fcef9 |
| 1  | Shipped algorithms            |         |
| 2  | Fleet log                     |         |
| 3  | Connections                   |         |
| 4  | Gossip and the key table      |         |
| 5  | Requests, policy, the record  |         |
| 6  | GnuPG key steps               |         |
| 7  | Approval and asker keys       |         |
| 8  | OpenSSH key steps             |         |
| 9  | Streams                       |         |
| 10 | Key management and the switch |         |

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
the interactive login included; end to end, a file larger than memory is signed through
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
