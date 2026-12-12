<!-- not spec because: a list of points awaiting the owner's ruling on the draft design; each one moves into docs/spec/ or is struck when ruled on -->

# pqp design: what awaits the owner, 2026-12-12

The design in `../spec/` is complete as a draft. Every file there except `philosophy.md`
has status `draft` and ends with a numbered "Decisions derived here" list: the choices
the philosophy did not state. The owner may strike any. This file lists the few that
deserve a look first, because they touch the philosophy's wording or a coding rule, and
what was and was not checked.

## Points to rule on

| # | Point | Where | Why it needs the owner |
|---|-------|-------|------------------------|
| 1 | Each node has its own key, made and held by pqp. It signs the connection handshake, the node's advertisements and outcomes, and requests the node asks as itself, and it opens answers sealed to the node. | `architecture.md` decision 5; `shipped-algorithms.md`, "The node key" | The philosophy says pqp "ships verification for them and the link protection, and nothing else". The design reads the node key as part of link protection; two independent reviewers read it as going further. Without it a machine with no engine can neither ask nor be answered safely. |
| 2 | The first link is direct TCP between nodes; no NATS. | `architecture.md` decision 14; `link.md`, "Links" | The coding rules name NATS for message passing and ask for the owner's reason to deviate. The design took the philosophy's example, "direct connections over a tailnet", as that reason. |
| 3 | A stream gives the tool no terminal. An interactive `ssh` login works only where `ssh` runs on the caller's own machine; through a stream, commands and file transfer work. | `openssh.md`, "Terminals"; `architecture.md`, "Not designed" | The philosophy says a machine with no OpenSSH "streams the session". A terminal needs `unsafe` or a new crate, which the coding rules make the owner's call. |
| 4 | A fleet key version that is lost can only be removed by banning its algorithm for the whole fleet. | `fleet.md` decision 17 | This is the philosophy's own wording ("the other two ban its algorithm and carry on"). It means losing the Ed25519 fleet key bans Ed25519 everywhere. An earlier draft let one version be dropped without a ban; it was removed because it contradicted the locked text. |
| 5 | A statement needs more than half of the fleet key versions allowed before it, in addition to the philosophy's rule. | `fleet.md`, "Who must sign" | Added to close a gap: otherwise one statement banning two algorithms at once would need only the third signature. |
| 6 | Mesh management commands live in `pqp-agent` (`pqp-agent fleet …`, `pqp-agent key …`, `pqp-agent approve`); `pqp` and `pqssh` take only the command lines of `gpg` and `ssh`. | `architecture.md` decision 1; `agent.md`, "Commands" | Sets what the owner types every day. |
| 7 | Keys that sign requests or approvals (askers, approvers) are pinned in the fleet log, so adding an AI agent as its own asker takes a fleet statement. A caller that names no asker asks as its node. | `architecture.md` decision 7; `fleet.md`, "`[[key]]`" | Sets how much ceremony a new asker costs. |
| 8 | Approval is per request; there is no "approve for a while". | `architecture.md`, "Limits"; `requests.md`, "Approval" | A workload that signs many times needs a rule without approval, or many touches. |
| 9 | The philosophy file's pointer paragraph (its lines 8 to 12) was edited when the file moved: it now points at `architecture.md` and the scratch draft. No position changed. | `philosophy.md` | The file is locked; the edit is the owner's to keep or strike. Its "Not verified, from memory" paragraph was left as written, though `../vendor/` now settles those facts. |

## What was checked and what was not

- **Checked on `ga42` with the real tools** (`../vendor/`): `gpg` can be served by a key
  holder that is not its own home's; `gpg` forwards `PINENTRY_USER_DATA` to it; the
  whole private-key step for signing and decrypting, including a post-quantum key, is
  carried as opaque lines; the ssh-agent protocol's signing request and reply; OpenSSL
  3.5 writes raw Ed25519, ML-DSA-65, and SLH-DSA signatures in the mode pqp verifies.
- **Not run: any Rust.** `ga42` cannot build it. That the chosen crates verify OpenSSL's
  signatures, and that the `hpke` crate offers what the handshake needs, are read from
  documentation; `build-plan.md` slice 1 must prove both before anything else is built.
- **Standing of the built-in cryptography.** The post-quantum crates (`ml-dsa`,
  `slh-dsa`, `ml-kem`, `x-wing`) say of themselves that they are unaudited, and the
  connection handshake is pqp's own arrangement of standard parts with no outside
  review (`shipped-algorithms.md`, `link.md`).
- **No hardware.** No card or hardware key was attached; card behaviour is from
  documentation and is listed under "Not verified" in `gpg.md` and `openssh.md`.
- **Review.** Two independent readers, each given only `../spec/`, read all files as an
  implementer would. The first found 25 problems and the second 13; all were fixed. No
  third pass was run after the second round of fixes.

## For the implementer

Start at `../spec/build-plan.md`, slice 0. A port for `pqp-agent` to listen on must be
asked from the org control before the first run on the owner's machines; the design has
no built-in port.
