# pqp: engines and adapters

Status: draft. Read `architecture.md` first. This file says what an engine is to pqp and
what every adapter must do. `gpg.md` and `openssh.md` say how the two first adapters do
it.

## Engines

An engine is an existing tool that pqp drives. pqp knows a fixed set of engine kinds,
one adapter each:

| Kind      | Tool    | Data side (beside the data) | Key side (beside the key)                   |
|-----------|---------|-----------------------------|---------------------------------------------|
| `gpg`     | GnuPG   | the `gpg` program           | a `gpg-agent` with its key store or a card  |
| `openssh` | OpenSSH | the `ssh` program           | an `ssh-agent` with its loaded keys         |

Installing a tool, loading existing keys into it, and plugging in hardware are the
operator's work. A node's configuration (`agent.md`) names, per kind, where the data
side and the key side are; either may be absent. `pqp-agent` never installs, upgrades,
or configures a tool. The one thing it loads into a key side is a key it created there
itself through a management verb, where the tool forgets keys when it restarts
(`openssh.md`).

Compatibility is promised against the latest upstream release of each tool, not against
whatever a machine has (`testing.md`).

## What an adapter knows and does not know

An adapter knows one tool's framing: how its messages are delimited, which verbs exist,
where the key handle sits in a message, and which verbs make up a signing step or a
decrypting step. That is all it reads.

An adapter never reads what depends on an algorithm: digests, signatures, wrapped keys,
key material, and algorithm parameters pass through as bytes. It contains no list of
algorithms. This is the property that keeps pqp unchanged when an algorithm is added to
a tool, and every adapter is tested for it (`testing.md`).

## Duties of an adapter

Each duty is one function of the adapter. The asking and performing duties run on
different nodes in general and never assume they share one.

### On the asking node

1. **Serve the tool's key-holder socket.** Accept the connections the tool's data side
   makes to what it takes for its key side. Collect one private-key step and turn it
   into a step: the dialect label, the key handle, the operation (`sign` or `decrypt`),
   and the input bytes. Hand the step to `pqp-agent`, wait for the answer bytes, and
   give them to the tool in its own language. When the request is refused or fails,
   answer with the tool's own error for "the key holder would not do this", so the tool
   fails the way it does on its own.
2. **Answer key listings.** When the tool asks which private keys exist, answer from the
   custody table: the handles of this dialect that the asker could use under policy.
   Nothing else is revealed.
3. **Run the tool for a front.** Start the tool's program with the caller's arguments,
   standard streams, and environment, changed only as needed for the tool to reach the
   socket of duty 1 and for that connection to be tied to the front's session
   (`agent.md`).

### On the performing node

4. **Check a step before it is judged.** Given a request's dialect, handle, operation,
   and input: confirm that the input is well formed, that every verb in it is on the
   adapter's list for that operation, and that the handle inside the input is the handle
   of the key version the request names. A step that fails any of these is refused
   before policy is consulted. This is what makes the request's `key` and `operation`
   fields true statements about its `input`.
5. **Perform a step.** Replay the input to the key side and return the output bytes
   unchanged. When the key side refuses or fails, return its own error unchanged, marked
   as the engine's (`requests.md`).
6. **Take inventory.** Report the tool's version on each side, the algorithm names the
   tool says it supports, and each private key the key side has now: its handle, the
   tool's own name for its algorithm, its public part in the tool's form, and whether it
   is usable right now (for a card: present). Inventory feeds the node's advertisement
   and its custody (`keys.md`).
7. **Manage keys.** Carry out `generate`, `rotate`, `retire`, and `publish` with the
   tool's own commands (`keys.md` defines what each verb means; the adapter file gives
   the commands).
8. **Serve a stream.** Given a command line: confirm every argument against the
   adapter's list of options that are safe to run for another node, then run the tool
   with it, connecting its inputs and outputs to the stream's channels (`link.md`).
   Each private-key step needs fresh authorization by the stream's asker (`link.md`).

### Mesh signatures

9. **Sign a pqp message with a key the tool holds**, and **verify one against a public
   key from the fleet log.** These produce and check the `sshsig` and `openpgp` forms.
   The message is the signed bytes defined in `architecture.md`, passed to the tool as
   an opaque file. A node that lacks the tool for a form cannot verify that form, and
   refuses requests signed in it with a reason that names the missing engine.

## Algorithm names

A tool has its own names for algorithms. The adapter reports them exactly as the tool
gives them, in one fixed place per tool that the adapter file names, without
interpreting them. The fleet log maps tool names to the fleet's algorithm labels
(`fleet.md`): admitting an algorithm lists, per engine kind, the tool names that count
as that label and the value to give the tool to generate a key under it.

- A key whose tool name maps to an admitted label carries that label.
- A key whose tool name maps to no label has no label. It appears in reports, marked
  "algorithm not admitted", and no request on it is accepted.
- A key whose label is banned appears in reports, marked "banned", and no request on it
  is accepted.

## Step inputs and outputs

A step's input and output are byte strings whose layout the adapter file defines. They
hold the tool's own messages, in the order the tool sent them, with nothing added,
dropped, or re-encoded except the tool's own transport escaping. No other part of pqp
reads them.

## Streams and command lines

A stream runs a tool in an isolated environment on the serving node. Policy names
the exact serving node for the workload. Each serving identity has one access
profile per dialect. Workloads requiring different access use distinct identities
with separate environments, even on one host. The operator supplies the isolation
and the adapter refuses to serve without it. The same rules apply to a local stream.

Give the child only the tool and its runtime, profile-specific public trust data,
the stream's private work directory, its session tool socket and its channels.
Exclude inherited descriptors, private keys, other sessions, standing sockets,
control sockets and agent state. Deny network access except as the dialect
requires. The environment must enforce finite process, memory and storage quotas.
Destroy writable state and terminate remaining child processes on every exit,
including denial after setup or a lost connection.

Each adapter carries a list of the options it
accepts for streams, with the number of arguments each takes; an argument not on the
list is refused. The list also tells both ends which arguments are files, so that file
contents travel on stream channels and no path on the serving node is ever read or
written at the caller's word. The lists are contracts, checked against the real tools
(`testing.md`).

When the tool is run locally for a front (duty 3), nothing is restricted: it is the
caller's own machine.

## Failure

Three kinds are kept apart everywhere, because an application treats them differently:

| Kind             | Meaning                                          | Seen by the caller as                   |
|------------------|--------------------------------------------------|-----------------------------------------|
| Engine's verdict | The tool ran and reported failure                | The tool's own error or exit status, unchanged |
| Refusal          | pqp would not perform it (policy, ban, expiry)   | The tool's "key holder refused" error; the reason on standard error and in the record |
| Mesh failure     | No performer, no connection, cut off, timed out  | The tool's "key holder unavailable" error; the reason on standard error |

Each adapter file names the tool errors it uses. Where a tool's protocol has only one
failure answer, as the ssh-agent protocol does, the tool is told that one answer for a
refusal and a mesh failure alike, and the kinds are told apart by the reason code on the
front's standard error (`requests.md`, "Reason codes").

## Decisions derived here

1. An engine has a data side and a key side, configured separately, because the
   philosophy keeps bulk work beside the data and private keys beside the key.
2. The asking side answers key listings only with keys the asker could use.
3. A step is checked against its request before policy is consulted, so policy judges
   true statements.
4. Stream command lines are accepted by list, option by option.
5. An exact serving identity selects one isolated tool profile per dialect.
   The operator controls the environment. The stream cannot select another profile.
