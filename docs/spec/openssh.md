# pqp: the OpenSSH adapter and `pqssh`

Status: draft. Read `architecture.md`, `engines.md`, and `agent.md` first. This file
says how the `openssh` engine kind does each duty of `engines.md`, and what the `pqssh`
program does. Every fact about OpenSSH itself is from `../vendor/openssh.md`; facts that
file marks unverified, and facts this file adds from memory, are listed under "Not
verified" with what depends on them.

## The cut

OpenSSH's programs never hold a private key in the process that talks to the network
when an `ssh-agent` is in use. They send the `ssh-agent` a signing request over a Unix
socket and get a signature back (RFC 9987). pqp stands on that socket.

| Side      | What it is here                                                            |
|-----------|----------------------------------------------------------------------------|
| Data side | The programs `ssh`, `ssh-keygen`, and `ssh-add` in `program-dir`           |
| Key side  | A real `ssh-agent` the operator runs, with its keys loaded, at `agent-socket` |

Dialects of this adapter (`architecture.md`, "Fixed conventions"): `ssh-agent` for key
steps, `ssh` for streams, `ssh-keygen` for management, and `sshsig` as a mesh signature
form. The only key-step operation is `sign`; OpenSSH has no decrypting step.

## The `[openssh]` table of `agent.toml`

```toml
[openssh]
program-dir  = "/usr/bin"
agent-socket = "~/.local/state/pqp-keys/ssh-agent.sock"
key-dir      = "~/.local/state/pqp-keys/ssh"
```

| Key            | Type | Required                    | Meaning                                         |
|----------------|------|-----------------------------|-------------------------------------------------|
| `program-dir`  | path | yes, when the table exists  | The directory holding `ssh`, `ssh-keygen`, and `ssh-add` of one OpenSSH installation |
| `agent-socket` | path | no; together with `key-dir` | The Unix socket of the real `ssh-agent` that holds this node's keys |
| `key-dir`      | path | no; together with `agent-socket` | The directory where private key files that pqp generates are kept |
| `destinations` | list of tables | no | Exact `host`, integer `port` and `user` triples for streams, using the stream argument grammar. Empty or absent disables serving |

A leading `~/` is the home directory of the user running `pqp-agent`; nothing else is
expanded.

| What is absent                  | The node then                                                    |
|---------------------------------|------------------------------------------------------------------|
| The whole table                 | Has no OpenSSH engine. It serves no OpenSSH tool socket, cannot make or check the `sshsig` form, cannot serve `ssh` streams, and `pqssh` on it always streams |
| `agent-socket` and `key-dir`    | Has the data side only. It asks, can serve authorized streams, and makes and checks `sshsig`. It holds no key of the `ssh-agent` dialect |

`pqp-agent run` stops at start when: the table exists without `program-dir`; one of the
three programs is missing from `program-dir` or not executable; exactly one of
`agent-socket` and `key-dir` is given; or `key-dir` is not an existing directory that
only its owner can read, write, and enter. A real `ssh-agent` that does not answer on
`agent-socket` is not a start failure: every key of this dialect is `absent` until it
answers (`keys.md`).

## What the operator sets up

pqp installs and configures nothing (`engines.md`). For a node with a key side the
operator:

1. Installs OpenSSH. Compatibility is promised for the latest upstream release
   (`testing.md`).
2. Runs one `ssh-agent` from `program-dir`, bound to `agent-socket`
   (`ssh-agent -D -a <agent-socket>` under whatever keeps services running on that
   machine). No program other than `pqp-agent` is pointed at this socket: a program that
   talks to it directly is outside policy and the record.
3. Loads the keys that already exist: `SSH_AUTH_SOCK=<agent-socket> ssh-add <file>`, or
   `ssh-add -s <provider>` for a PKCS#11 token, and repeats this whenever that
   `ssh-agent` restarts. Keys pqp generated are reloaded by `pqp-agent` (below).
4. Gives each loaded key a name with `pqp-agent key adopt NAME --engine openssh
   --handle HANDLE` (`keys.md`), where `HANDLE` is the base64 field of the key's line in
   `ssh-add -L`.

For a node serving `ssh` streams the operator supplies an isolated profile
(`engines.md`) with a read-only known hosts file and an explicit list of allowed
host, port and remote user triples. A stream never adds a host key.

## Handles, public parts, algorithm names

- **Handle.** The SSH public key blob: the second field of a `.pub` line once
  base64-decoded, which is also the `key blob` of the protocol's identities answer and
  signing request. The blob is made of the public key alone, so its bytes are identical
  on every node that holds a copy of the key, and the version identifier (`keys.md`) is
  too.
- **A handle on a command line or in a statement** is the base64 of the blob: the second
  field of the key's `.pub` line, or of its line in `ssh-add -L`, copied as it is. This
  is what `pqp-agent key adopt --handle` takes.
- **Public part.** The same blob. In a custody claim, in the answer to `publish`, and in
  a pinned version of the fleet log, `public` and `handle` hold identical bytes.
- **The tool's algorithm name.** The blob begins with a string (4-byte big-endian
  length, then that many bytes) naming the key type. The adapter reports that string
  exactly: `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`,
  `sk-ssh-ed25519@openssh.com`, `ssh-mldsa44-ed25519`. It reads nothing else in the
  blob. The list of algorithm names the tool supports is the output of
  `<program-dir>/ssh -Q key`, one name per line, in the same vocabulary.
- **Admitting an algorithm for this engine** (`fleet.md` owns the statement):

  ```toml
  [[algorithm]]
  label = "ed25519"
  [algorithm.engine.openssh]
  names    = ["ssh-ed25519", "sk-ssh-ed25519@openssh.com"]
  generate = "ed25519"
  ```

  `names` are key type strings as above. `generate` is `<type>` or `<type>:<bits>`,
  where `<type>` matches `[a-z0-9-]{1,32}` and `<bits>` is a decimal number; they become
  the `-t` and `-b` arguments of `ssh-keygen`. Any other shape counts as no generate
  value, and `generate` and `rotate` refuse it with `algorithm-not-admitted`.
- A certificate held in the `ssh-agent` is a separate identity with its own blob, and so
  a separate key to pqp. A key's size is not in its type name: every `ssh-rsa` key is
  one tool name whatever its length.

## The tool sockets

`pqp-agent` serves the ssh-agent protocol on two kinds of Unix socket (`agent.md` gives
their locations and lifetimes):

| Socket      | Asker                    | Used by                                             |
|-------------|--------------------------|-----------------------------------------------------|
| Per session | The session's asker      | The `ssh` that `pqssh` runs; the `ssh` a node runs to serve a stream |
| Standing    | The node (`node/<name>`) | Programs run without a front: `ssh-keygen -Y sign`, `git` with SSH-format signing, `ssh` with `SSH_AUTH_SOCK` set by hand, `sshd` with `HostKeyAgent` |

Bind the standing socket only with `local.allow-node = true`. Expose it only to
workloads explicitly granted the node role
(`agent.md`). A per-session socket is private to its session. On session end
close existing connections and remove the socket. Neither socket holds a key.

### Framing and limits

A message is a 4-byte big-endian `length`, one `type` byte, and `length - 1` bytes of
contents. The server:

- reads until it has a whole message, however the client split its writes;
- handles the messages of a connection one at a time, in order, and writes each reply
  before reading the next message, so replies are in order by construction;
- accepts `length` from 1 to 262,144, the limit the real `ssh-agent` and OpenSSH's
  clients use; on `length` 0 or above the limit it closes the connection without a
  reply;
- keeps a connection open until the client closes it or its session ends.

### Messages

| Type | Name                             | What the server does                              | Reply |
|------|----------------------------------|---------------------------------------------------|-------|
| 11   | `SSH_AGENTC_REQUEST_IDENTITIES`  | Answers from the custody table (below)            | 12    |
| 13   | `SSH_AGENTC_SIGN_REQUEST`        | Makes a step and waits for its answer (below)     | 14, or 5 |
| 27   | `SSH_AGENTC_EXTENSION`, type `session-bind@openssh.com` | Remembers the message for this connection (below) | 6, or 5 |
| 27   | `SSH_AGENTC_EXTENSION`, any other type, `query` included | Nothing                    | 5     |
| any other, including 17 to 26 (add, remove, lock, unlock) | | Nothing                          | 5     |

5 is `SSH_AGENT_FAILURE`, 6 is `SSH_AGENT_SUCCESS`, 12 is
`SSH_AGENT_IDENTITIES_ANSWER`, 14 is `SSH_AGENT_SIGN_RESPONSE`. A message whose contents
do not parse as its type requires gets 5.

### The identities answer

The keys offered are those `keys.md` ("From a handle to a version") lets this asker see
for the `ssh-agent` dialect, narrowed to versions a `sign` request by this asker would
be accepted for as the asking node sees it: the name's current version, with a policy
rule allowing `sign`. Offering a key that can only be refused would make `ssh` try it
against the server and fail one authentication attempt for nothing.

Each identity is the claim's `handle` as the key blob and the key name as the comment. A
version held by several nodes appears once. Identities are ordered by key name, then
version identifier. At most 2,048 identities are sent and the reply never exceeds
262,144 bytes, the limits of OpenSSH's clients; identities past either limit are left
out from the end of that order.

### `session-bind@openssh.com`

`ssh` sends this extension to tell an `ssh-agent` which server a connection is
authenticating to. A real `ssh-agent` checks it and uses it for keys loaded with
destination limits; the binding lasts for one `ssh-agent` connection.

The server keeps each such message, whole and unparsed beyond its extension name, in the
order received, for the life of the tool connection, and replies 6. It keeps at most
16, the real `ssh-agent`'s own limit; a 17th gets 5 and is not kept. The kept messages
travel inside every step made on that connection and are replayed to the real
`ssh-agent` ahead of the signing request, on one connection, so the real `ssh-agent`
sees what it would have seen from `ssh` itself. Nothing on the asking node checks the
binding's signature; the real `ssh-agent` does.

What this keeps: keys loaded with destination limits work through pqp, and the record
of each authentication holds the server's host key. What is lost: the real `ssh-agent`
refuses a repeated session identifier within one connection; because each step is
replayed on a fresh connection, it cannot notice the same session being bound again in a
later step.

### Making a step

On a signing request the server:

1. Parses the contents as `string key blob`, `string data`, `uint32 flags`, with nothing
   after. Otherwise it replies 5.
2. Takes the key blob as the handle and finds its key name and version (`keys.md`,
   "From a handle to a version"). None: replies 5; the reason is `no-such-key`.
3. Builds the step: dialect `ssh-agent`, that handle, operation `sign`, and the input
   defined below. An input longer than `INPUT_MAX` (`requests.md`) is not sent: the
   server replies 5 and the reason is `step-invalid`.
4. Hands the step to `pqp-agent` with a description: `ssh-agent signing request`;
   followed, when `data` begins with the six bytes `SSHSIG`, by `, sshsig namespace
   <namespace>` (the string that follows those bytes); followed, when a session binding
   was kept, by `, for host key SHA256:<fingerprint>` of the host key in the last one,
   written as OpenSSH writes fingerprints. It is used when the session gave no
   description of its own (`agent.md`, "`session`"). Like every description it is the
   asking side's claim.
5. Waits for the outcome (`requests.md`, "What the asking node does with a reply") and
   replies:

   | Case                                              | Reply to the tool                       |
   |---------------------------------------------------|-----------------------------------------|
   | `done`                                            | The opened answer, as it is: a signing response (14) |
   | The engine's verdict (`engine-failed`)            | The opened answer, as it is: the real `ssh-agent`'s own failure (5) |
   | No such key (`no-such-key`)                       | 5                                       |
   | Refused (any refusal code)                        | 5                                       |
   | Unavailable (any mesh failure code)               | 5                                       |

The ssh-agent protocol has one failure reply and no way to say why, so the tool is told
the same thing in the last three cases and reports each in its own words for a refusal
("agent refused operation"). The connection stays open either way. What tells the cases
apart is the reason code and detail, which go to the session's front as a `notice`
(`agent.md`) and are printed by `pqssh`; for the standing socket, which has no front,
they go to `pqp-agent`'s diagnostics.

## Step input and output

Both are the tool's own messages with their framing, byte for byte.

- **Input.** Zero to sixteen `session-bind@openssh.com` extension messages in the order
  the tool sent them, then exactly one signing request. Each message keeps its 4-byte
  length, type byte, and contents. The whole input is at most `INPUT_MAX`
  (`requests.md`), counting every header and binding. Without bindings the largest
  signing body is 262,140 bytes. Subtract each complete framed binding from that
  budget. A larger legal socket message is refused as in "Making a step".
- **Output.** One reply message from the real `ssh-agent`, with its 4-byte length, type
  byte, and contents: a signing response (14) or a failure (5).

Example, captured from OpenSSH 10.0p2 (`../vendor/openssh.md`, section 3): `ssh-keygen
-Y sign` with an Ed25519 key, no session binding. Input, 164 bytes:

```
00 00 00 a0                                        length = 160
0d                                                 type 13, signing request
00 00 00 33                                        key blob, 51 bytes: the handle
   00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39    "ssh-ed25519": the tool's algorithm name
   00 00 00 20 05 94 b8 c7 … 0c ca 6e 7a           not read by pqp
00 00 00 60                                        data, 96 bytes; not read by pqp, except
   53 53 48 53 49 47                               "SSHSIG" and
   00 00 00 04 66 69 6c 65                         the namespace "file", for the description
   …                                               the rest is not read
00 00 00 00                                        flags; not read by pqp
```

Output, 92 bytes:

```
00 00 00 58                                        length = 88
0e                                                 type 14, signing response
00 00 00 53 …                                      signature, 83 bytes; not read by pqp
```

For an RSA key the request's flags choose the hash and the signature names it; pqp
carries both without reading either.

## The performing side

### Checking a step (duty 4)

Given a request with dialect `ssh-agent`, the performer's adapter confirms each of
these. A failure refuses the request with `step-invalid`, before policy is consulted
(`requests.md`, check 14):

1. The operation is `sign`.
2. The input fits `INPUT_MAX` and splits into whole messages with no trailing bytes,
   each `length` from 1 to
   262,144.
3. Every message but the last has type 27 and the extension name
   `session-bind@openssh.com`, and there are at most sixteen of them.
4. The last message has type 13 and parses as `string`, `string`, `uint32` with nothing
   after.
5. The first string of the last message equals, byte for byte, the handle of the key
   version the request names, as this node's custody has it.

### Performing a step (duty 5)

One unit of work owns the exchange with the real `ssh-agent`. It:

1. Connects to `agent-socket`.
2. Writes each session binding message and reads one reply after each. The replies are
   not acted on: a real `ssh-agent` that rejects a binding will itself refuse the
   signature if the key needs one.
3. Writes the signing request and reads one reply, of `length` 1 to 262,144.
4. Closes the connection.

The whole exchange has `STEP_LIMIT` (`requests.md`); a hardware key that wants a touch
has that long.

| What happened                                        | Result                                           |
|------------------------------------------------------|--------------------------------------------------|
| Reply of type 14                                     | `done`; the reply is the output                  |
| Reply of type 5                                      | `engine-failed`; the reply is the tool's own error |
| Any other reply, a reply that does not frame, a closed connection, or no connection | `engine-failed`; the tool's own error is the protocol's failure message, `00 00 00 01 05`, and the detail says which of these happened |
| No reply within `STEP_LIMIT`                         | `engine-timeout`                                 |

## Inventory (duty 6)

| Item                                 | How it is read                                                |
|--------------------------------------|---------------------------------------------------------------|
| Data side present                    | The `[openssh]` table exists                                  |
| Tool version                         | The first line `<program-dir>/ssh -V` prints on standard error, whole. Reported for both sides: the operator runs the `ssh-agent` from the same installation, and the protocol has no way to ask an `ssh-agent` its version |
| Algorithm names the tool supports    | The lines of `<program-dir>/ssh -Q key`                       |
| Key side present                     | `agent-socket` is configured                                  |
| Keys on the key side                 | One identities request (type 11) to `agent-socket`. Each identity gives the handle and public part (its key blob) and the tool's algorithm name (the blob's first string). A key in the answer is usable; the adapter cannot tell whether a hardware key behind it is attached |

When the real `ssh-agent` does not answer, or is locked, the answer is empty and every
logged key of this dialect is `absent`.

**Keeping generated keys loaded.** After each inventory, for every unretired custody log
entry of this dialect that pqp created (`generated` or `rotated`), whose handle is not
in the identities answer, and whose private key file is in `key-dir`, the adapter loads
that file (the `ssh-add` command under "Management") and takes inventory again. A load
that fails is reported in the diagnostics when it first fails and when its error
changes, not on every round. Adopted keys are never loaded by pqp; loading them is the
operator's step 3.

## Management (duty 7)

The management dialect is `ssh-keygen`. Every command below is run by the one unit that
runs a tool, with an environment holding only `HOME` and, where shown, `SSH_AUTH_SOCK`.
`keys.md` defines what each verb means, its checks, and its answer, which is JSON that
`pqp-agent` builds from what the adapter returns. `generate` and `rotate` have
`MANAGE_LIMIT`; `retire` and `publish` have `STEP_LIMIT` (`requests.md`). A node without
`agent-socket` refuses all four with `no-engine`.

| Verb       | Commands, in order                                                            |
|------------|-------------------------------------------------------------------------------|
| `generate` | `ssh-keygen -q -t <type> [-b <bits>] -f <key-dir>/<request id> -N '' -C <key name>` then `SSH_AUTH_SOCK=<agent-socket> ssh-add <key-dir>/<request id>` |
| `rotate`   | The same two commands, with the `rotate` request's own `id`; the old key is not touched |
| `retire`   | `SSH_AUTH_SOCK=<agent-socket> ssh-add -d <scratch file>`, where the scratch file holds the version's public key line |
| `publish`  | None. The public part is the key blob from inventory; OpenSSH has no place of its own to publish to |

- **Files.** A generated key is the pair `<key-dir>/<request id>` (private, no
  passphrase, readable by its owner only, as `ssh-keygen` writes it) and
  `<key-dir>/<request id>.pub`. The request `id` is on the custody log line that records
  the key, which is how the file is found again. The adapter refuses to generate when
  either file exists.
- **What `generate` and `rotate` return.** The key blob decoded from the second field of
  the `.pub` file, as handle and public part, and its first string as the tool's
  algorithm name. These fill `version`, `public`, and `tool-algorithm` of the answer in
  `keys.md`.
- **Failure.** `ssh-keygen` or `ssh-add` exiting non-zero is `engine-failed`, with the
  tool's standard error as the tool's own error; a command still running at the limit
  is stopped and the result is `engine-timeout`. Files already written stay where they
  are: pqp never deletes key material. A key created but not loaded is on no log and is
  not in the `ssh-agent`; the detail names its file for the operator.
- **`retire`.** The custody log is appended first (`keys.md`). `ssh-add -d` exiting 0
  (removed) or 1 (was not loaded) both complete the verb; exit 2 (the `ssh-agent` did
  not answer) completes it too, with a warning in the diagnostics that the key may still
  be loaded. The private key file stays in `key-dir`, untouched and no longer reloaded;
  removing it is the operator's choice.
- **`publish`.** The adapter returns the blob and the tool's algorithm name from
  inventory. `pqp-agent key publish` prints the answer's `tool-algorithm`, `public`, and
  `key` as one line, `<tool's algorithm name> <base64 of the blob> <key name>`, which is
  the form `authorized_keys`, a `HostKey` public file, and an allowed-signers list take.
- **FIDO keys** (`ed25519-sk`, `ecdsa-sk`) are created by the operator at the machine
  (`ssh-keygen -t ed25519-sk`, which wants a touch), loaded with `ssh-add`, and adopted;
  the fleet gives their algorithm no `generate` value, and `retire` removes them from
  the `ssh-agent` like any other key.
- **PKCS#11 keys** are loaded by the operator with `ssh-add -s <provider>` and adopted;
  pqp never creates them, and `retire` leaves them loaded (OpenSSH removes a token's
  keys only all together), unclaimed and unserved.

## Mesh signatures: the `sshsig` form (duty 9)

An `sshsig` mesh signature is the armored signature file `ssh-keygen -Y sign` writes,
from `-----BEGIN SSH SIGNATURE-----` to the final newline, unchanged. In a mesh
signature object its `value` is the base64 of those bytes. The namespace is always
`pqp`. The message is the signed bytes of `architecture.md` (the kind line and the
payload), given to the tool whole; the tool hashes it.

**A pinned key in the fleet log** (`fleet.md` owns the entry):

```toml
[[key]]
name = "agent-pqp"
[[key.version]]
algorithm = "ed25519"
form      = "sshsig"
public    = "AAAAC3NzaC1lZDI1NTE5AAAAIAWUuMeLBxqNWzazpB5+Ar5CZXDnii4h+FNQan4Mym56"
handle    = "AAAAC3NzaC1lZDI1NTE5AAAAIAWUuMeLBxqNWzazpB5+Ar5CZXDnii4h+FNQan4Mym56"
```

For the `sshsig` form `public` and `handle` hold the same value: the base64 of the key
blob. The operator obtains it as the second field of the key's `.pub` line (for a key
made with `ssh-keygen`), of its line in `ssh-add -L` (for a key that exists only in an
`ssh-agent` or on hardware), or of the line `pqp-agent key publish` prints, and copies
it as it is. `algorithm` is the fleet's label that the key's type string maps to.

**Signing.** The key is named by a reference, a file path:

| Reference                          | Command                                                        |
|------------------------------------|----------------------------------------------------------------|
| A private key file                 | `ssh-keygen -Y sign -q -f <file> -n pqp`                       |
| A public key file (name ends `.pub`) whose private half is in an `ssh-agent` | `SSH_AUTH_SOCK=<that ssh-agent> ssh-keygen -Y sign -q -U -f <file> -n pqp` |

The signed bytes go in on standard input and the signature comes out on standard
output. `-U` makes the tool use the `ssh-agent` or fail; without it the tool would
quietly use a private key file of the same name if one lay beside the public one. Exit 0
with a signature on standard output is success; anything else is failure with the
tool's standard error as text.

- An asker's signature is made in the front's process (`agent.md`, "Asking as a pinned
  key"). Each reference in `PQP_ASKER_KEY` is matched to one of the asker's versions by
  comparing key blobs: the blob of the reference is read from the file itself when its
  name ends in `.pub`, and otherwise from the file of the same name with `.pub` added.
  A version with no matching reference cannot be signed for, and the front answers
  `unsigned`, as it does when the tool fails; the request then fails with
  `asker-signing-failed`. For a public key reference the `ssh-agent` is the one in the
  caller's own `SSH_AUTH_SOCK`, read before `pqssh` changes that variable for the `ssh`
  it runs.
- An approver's signature is made by `pqp-agent` on the node that holds the approver's
  key: it writes the version's public key line to a scratch file and uses the second
  command with `agent-socket`. A hardware key asks for its touch then.

**Verifying** a signature said to be by version V of a pinned key, whose pinned blob is
P:

1. Write two scratch files: the signature (the decoded `value`), and an allowed-signers
   list of the single line `pqp namespaces="pqp" <first string of P> <base64 of P>`.
2. Run `ssh-keygen -Y verify -q -f <list> -I pqp -n pqp -s <signature>` with the signed
   bytes on standard input.
3. Exit 0: the signature verifies for V. Any other exit: it does not
   (`signature-invalid`). The tool's output is not read; it exits 255 for a wrong
   signature, a wrong namespace, and a key that is not P alike.

A node with no `[openssh]` table cannot do this and refuses with `no-engine-for-form`
(`requests.md`, "Checking a signature by a name").

## `pqssh`

`pqssh` takes the command line of `ssh` and has no options of its own. It reads four
environment variables: `PQP_ASKER`, `PQP_ASKER_KEY`, and `PQP_DESCRIPTION` (`agent.md`),
and `PQP_SHAPE`.

1. Connect to the control socket. No answer: print `pqssh: pqp-agent does not answer at
   <path>` and exit 255. `pqssh` never runs `ssh` without `pqp-agent`.
2. Choose the shape:

   | `PQP_SHAPE` | Shape                                                                |
   |-------------|----------------------------------------------------------------------|
   | `key-step`  | Local. Fails when `agent.toml` has no `[openssh]` table              |
   | `stream`    | Stream                                                               |
   | unset       | Local when `agent.toml` has an `[openssh]` table, otherwise stream   |
   | other       | Print the accepted values and exit 255                               |

   `pqssh` reads `program-dir` from `agent.toml` itself.

### The local shape

3. Open a session naming the asker (`agent.md`, "`session`"). Refused: print the reason
   and exit 255.
4. Run `<program-dir>/ssh -o IdentityAgent=<ssh-socket> <the caller's arguments,
   unchanged>`, with the caller's standard streams and environment, and with
   `SSH_AUTH_SOCK` set to the same socket. A value from the command line is the first
   `ssh` obtains, so the option wins over any `IdentityAgent` in a configuration file
   and over one the caller writes later on the line. The variable is set as well
   because the second `ssh` that `ProxyJump` starts does not inherit the option.
5. While `ssh` runs, serve the session: answer each `sign` with the asker's `sshsig`
   signatures, and print each `notice` on standard error as `pqssh: <code>: <detail>`,
   with the reason code and detail of `requests.md`.
6. When `ssh` exits, close the session and exit with its status; 255 when a signal ended
   it.

Nothing about the command line is checked or changed beyond the one option: it is the
caller's own machine. A caller whose own configuration names private key files gets what
`ssh` does with them; `pqssh` neither adds nor removes identities.

### The stream shape

3. Check the command line against the stream option list below, exactly as the serving
   node will. Refused: print `pqssh: command-not-allowed: <the argument and why>` and
   exit 255.
4. Decide whether the stream has a terminal, by `ssh`'s own rule: yes when `pqssh`'s
   standard input is a terminal and either `-t` was given or the command line has no
   remote command, unless `-T` was given; otherwise no. (`ssh -tt`, a terminal without
   one on the caller's side, has no stream equivalent; a second `-t` is read as one.)
5. Open a `stream` conversation on the control socket with dialect `ssh`, the command
   line as `argv`, and the terminal (`agent.md`, "`stream`"). The stream request's
   `input` is the UTF-8 JSON `{"argv": [<arguments>], "terminal": T}`: the caller's
   arguments unchanged, as for the `gpg` dialect (`gpg.md`), and `T` either `null` or
   `{"term": <the caller's TERM>, "rows": R, "cols": C}` with the caller's window size.
   `term` matches `[A-Za-z0-9._+-]{1,64}`; a stream with a terminal and no usable `TERM`
   is sent with `vt100`. `R` and `C` are 1 to 65,535. `pqp-agent` picks the serving node
   and carries the stream (`link.md`).
6. Without a terminal: copy standard input to channel 0 until it ends, then close the
   channel; write channel 1 to standard output and channel 2 to standard error as they
   arrive. With a terminal: put the caller's terminal in raw mode, copy it to channel
   0, write channel 1 to standard output, send `resize` on each `SIGWINCH`, and restore
   the terminal's mode before exiting, whatever the reason (`link.md`, "A terminal").
   Either way, answer `sign` messages as in the local shape.
7. On the final frame, exit with the engine's exit status, or with 255 when the
   outcome's `exit` says a signal ended it. On a refusal, a mesh failure,
   or a stream that ends before its final frame (`cut-off`), print `pqssh: <code>:
   <detail>` and exit 255. Output already written stays written; acting on it is the
   caller's choice.

### What the caller sees

| Case                        | Local shape                                   | Stream shape                          |
|-----------------------------|-----------------------------------------------|---------------------------------------|
| The engine's verdict        | `ssh`'s own messages and exit status          | The serving `ssh`'s standard error and exit status, unchanged |
| No such key                 | Nothing from `pqssh` unless `ssh` asks to sign with a key pqp does not know, then `pqssh: no-such-key: <detail>`; `ssh` goes on to its next key | The same, for a nested step |
| Refused                     | `pqssh: <code>: <detail>`; `ssh` says the `ssh-agent` refused, tries its next key, and ends as it does when no key is accepted | For the stream itself: `pqssh: <code>: <detail>`, exit 255. For a nested step: as the local shape |
| Unavailable                 | The same, with the mesh failure's code        | The same, with the mesh failure's code |

255 is also `ssh`'s own status for an error. A line beginning `pqssh:` is what tells
pqp's refusals and failures from `ssh`'s.

## Serving a stream (duty 8)

The serving node runs `ssh` for a caller on another node. It never hands the caller's
arguments to `ssh` as they came. It parses them against the list, refuses the request
with `command-not-allowed` (before policy is consulted; `requests.md`, check 14) on
anything not listed, and builds a new command line. Resolve the effective user,
host and port (default 22) once. Refuse duplicate user or port specifications.
Require an exact match in this serving identity's isolated profile. Restrict
outbound connections to the approved endpoint and expose only its pinned host
keys to the child. No other user or system host database is available.

```
<program-dir>/ssh -F none -o IdentityAgent=<stream socket> -o IdentityFile=none
    -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no
    -o EscapeChar=none -o RequestTTY=<no, or force on a stream with a terminal>
    <accepted options, in the caller's order> -- <destination> <command words>
```

| Forced part                    | Why                                                            |
|--------------------------------|----------------------------------------------------------------|
| `-F none`                      | No configuration file of the serving user or system is read, so the caller's choice of host cannot select a block that runs a command |
| `-o IdentityAgent=<socket>`    | Keys come only through the tool socket made for this stream; its steps go back down the stream to be signed by the stream's asker (`link.md`) |
| `-o IdentityFile=none`         | The serving user's own key files are never offered for the caller |
| `-o BatchMode=yes`             | Nothing can prompt; there is nobody to answer                  |
| `-o StrictHostKeyChecking=yes`, `-o UpdateHostKeys=no` | The serving node's known hosts are read, never written |
| `-o EscapeChar=none`           | Typed `~` sequences cannot reach the serving `ssh`'s own commands (forwarding, suspending) |
| `-o RequestTTY=`               | A remote terminal exactly when the stream has one, whatever the caller's arguments say (below) |
| `--` before the destination    | Nothing after it is read as an option                          |

The forced options come first, so no later option can replace them. The environment of
the serving `ssh` holds only `HOME`, and on a stream with a terminal also `TERM` from the
request. Standard input, output, and error are stream channels 0, 1, and 2, or the
pseudo-terminal on a stream with a terminal (`link.md`); the `ssh` dialect uses no file
channels.

The serving node's command-line check also reads `terminal`: it is `null` or an object
with exactly `term`, `rows`, and `cols` within the limits of the stream shape, step 5;
otherwise `command-not-allowed`.

### Reading the command line

- Arguments are read left to right up to the destination. An argument beginning with
  `-` is a cluster of one-letter options, as `ssh` reads them: letters are taken in
  turn, and a letter that takes a value uses the rest of the cluster or, when the
  cluster ends there, the next argument.
- `--` ends the options; the next argument is the destination.
- The destination is `<user>@<host>`, or `<host>` when `-l` or `-o User=` gave the user.
  `<host>` matches `[A-Za-z0-9:][A-Za-z0-9._:-]{0,252}`; `<user>` matches
  `[A-Za-z0-9._-]{1,64}`. The `ssh://` form is refused.
- The user must be given. Without one `ssh` would log in as the serving node's user,
  not the caller's.
- Everything after the destination is the remote command. When its first word begins
  with `-` the request is refused: `ssh` would read that word as an option, and the two
  shapes must never disagree on what a command line means.
- Every argument must be valid UTF-8.

### The option list

Anything not in this table is refused.

| Option                         | Value                                  | Why it is accepted                         |
|--------------------------------|----------------------------------------|--------------------------------------------|
| `-p`, `-o Port=`               | 1 to 65535                             | The remote port                            |
| `-l`, `-o User=`               | A user as above                        | The remote user                            |
| `-4`, `-6`, `-o AddressFamily=` | none; `any`, `inet`, `inet6`          | How the host is reached                    |
| `-C`, `-o Compression=`        | none; `yes`, `no`                      | Affects only the connection                |
| `-q`, `-v`, `-o LogLevel=`     | none; `QUIET`, `FATAL`, `ERROR`, `INFO`, `VERBOSE`, `DEBUG`, `DEBUG1`, `DEBUG2`, `DEBUG3` | What reaches standard error |
| `-n`                           | none                                   | Standard input is not read                 |
| `-t`, `-T`                     | none                                   | Read by `pqssh` to decide the terminal; the forced `RequestTTY` decides for the serving `ssh` |
| `-s`                           | none                                   | The command is a subsystem; `sftp` and `scp` need it |
| `-o ConnectTimeout=`           | 1 to 600                               | Timing of the connection                   |
| `-o ServerAliveInterval=`      | 0 to 3600                              | Timing of the connection                   |
| `-o ServerAliveCountMax=`      | 1 to 100                               | Timing of the connection                   |
| `-x`, `-o ForwardX11=`         | none; `no`                             | Turns a local effect off                   |
| `-a`, `-o ForwardAgent=`       | none; `no`                             | Turns a local effect off                   |
| `-o BatchMode=`                | `yes`                                  | Already forced; `scp` and `sftp` pass it   |
| `-o RequestTTY=`               | `no`                                   | `scp` and `sftp` pass it; the forced value wins |
| `-o PermitLocalCommand=`       | `no`                                   | Turns a local effect off; `scp` and `sftp` pass it |
| `-o ClearAllForwardings=`      | `yes`                                  | Turns a local effect off; `scp` and `sftp` pass it |
| `-o RemoteCommand=`            | `none`                                 | Turns a local expansion off; `scp` and `sftp` pass it |
| `-o ControlMaster=`            | `no`                                   | Turns a local effect off; `scp` and `sftp` pass it |
| `-o SendEnv=`                  | `GIT_PROTOCOL`                         | `git` passes it; the serving `ssh` has no such variable, so nothing is sent |

An `-o` argument is split at its first `=`. The keyword is matched without regard to
case and the value exactly as listed. The form with a space instead of `=` is refused.

Refused, among everything else, are all options that the vendor file lists as running a
local program, reading or writing a path the caller names, listening locally, or
changing which credentials or host-trust data are used: `-F`, `-i`, `-J`, `-L`, `-R`,
`-D`, `-W`, `-w`, `-S`, `-M`, `-O`, `-E`, `-A`, `-X`, `-Y`, `-I`, `-f`, `-G`,
`-e`, `-b`, `-B`, `-c`, `-m`, `-P`, `-K`, and every `-o` keyword not in the table,
`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`, `UserKnownHostsFile`,
`IdentityFile`, `IdentityAgent`, `SetEnv`, and `Match`-selecting keywords among them.

The list grows only by an entry whose value cannot act on the serving node, added with
the application command line that needs it (`testing.md`, layer 5).

### Terminals

The `ssh` dialect is the one that may ask for a terminal. `pqssh` decides as `ssh` would
(the stream shape, step 4), and the stream carries the session as `link.md`, "A
terminal", says: the serving `ssh` runs on a pseudo-terminal, requests a remote terminal
because `RequestTTY=force`, and puts its own side in raw mode as it does on any
terminal. An interactive login through a stream therefore behaves as one through `ssh`
on the caller's own machine, with the serving node's known hosts and without `~`
escapes.

Without a terminal the serving `ssh` runs with pipes: a remote command runs and its
output flows; with no command, the remote shell reads commands from standard input
without a prompt. This is what `scp`, `sftp`, `git`, and a script on standard input get.

## `sshd` with a host key held elsewhere

`sshd` can leave its host key's private half to an `ssh-agent`. Pointed at the standing
socket, it gets every host signature through the mesh.

```
HostKey /etc/ssh/ssh_host_ed25519_key.pub
HostKeyAgent <runtime>/ssh-agent.sock
```

- `HostKey` names a public key file: the line `pqp-agent key publish` prints for the
  host key's name. `<runtime>` is written out as the real path (`agent.md`).
- The asker is the node, `node/<name>`, because the standing socket asks as the node.
- Policy needs a custody entry letting the holding node hold the host key's name, and a
  rule with `askers = ["node/<name>"]`, that key, and `operations = ["sign"]`, with no
  approval: a signature is needed for every incoming connection, with nobody watching
  (`policy.md`).
- `sshd` sends only signing requests, never an identities request, and does not check at
  start that the key can be reached.
- **When the holder refuses or cannot be reached**, the step fails, `sshd` gets a
  failure, and that one client connection ends during key exchange. No client can
  complete a connection with that host key until the holder answers again. An operator
  who needs the machine reachable regardless keeps a second `HostKey` line naming a
  private key file on the machine.

## Programs without a front

A program that speaks to an `ssh-agent` works unchanged with `SSH_AUTH_SOCK` set to the
standing socket, and asks as the node: `ssh-keygen -Y sign` with a public key file,
`git` with `gpg.format = ssh`, `ssh-add -l` and `ssh-add -L` (which list the keys the
node may sign with). There is no way for such a program to ask as a pinned key; that
needs a front, and the only front for OpenSSH is `pqssh`.

## Command lines for `testing.md` layer 5

Each is run against the real tool and through pqp, in the local shape and, where marked,
the stream shape. The exact arguments `git`, `scp`, and `sftp` hand to their `ssh`
program are captured by the test from the versions under test, not taken from this list.

| Application use                              | Command line                                                 | Stream |
|----------------------------------------------|--------------------------------------------------------------|--------|
| Remote command                               | `pqssh -p <port> <user>@<host> <command>`                    | yes    |
| Commands on standard input                   | `pqssh <user>@<host> < script`                               | yes    |
| Interactive login                            | `pqssh <user>@<host>` on a terminal                          | yes    |
| A key chosen by its public file              | `pqssh -i <key.pub> <user>@<host> <command>`                 | no     |
| Through a jump host                          | `pqssh -J <user>@<jump> <user>@<host> <command>`             | no     |
| `git` over SSH                               | `GIT_SSH_COMMAND=pqssh GIT_SSH_VARIANT=ssh git clone`, `fetch`, `push` | yes |
| `scp`                                        | `scp -S pqssh <file> <user>@<host>:<path>`, and the reverse  | yes    |
| `sftp`                                       | `sftp -S pqssh -b <batch file> <user>@<host>`                | yes    |
| SSH-format commit signing, standing socket   | `git -c gpg.format=ssh -c user.signingkey=<key.pub> commit -S`, then `git verify-commit` | no |
| File signing, standing socket                | `ssh-keygen -Y sign -f <key.pub> -n file <file>`, then `-Y verify` with the real tool | no |
| Listing, standing socket                     | `ssh-add -l`, `ssh-add -L`                                   | no     |

## Limits

- The serving profile limits destinations and remote accounts. The remote account
  determines which commands can run there. Each nested signature needs explicit
  authorization on the asking side (`link.md`).
- In the stream shape the caller's own `ssh` configuration, host aliases, and known
  hosts play no part; the serving node's known hosts decide which servers are trusted.
- pqp does not read a signing request's flags or data, so it cannot tell an RSA
  signature with SHA-1 from one with SHA-2, or a login from a file signature, except for
  the two words of description above.
- A software key that pqp generated is a file without a passphrase in `key-dir`,
  protected by that directory's owner alone.

## Decisions derived here

1. The `[openssh]` table needs `program-dir` whenever it exists, and `agent-socket` and
   `key-dir` come together or not at all.
2. A step's input and output are the protocol's messages with their length prefixes,
   unchanged, so several messages need no framing of pqp's own.
3. `session-bind@openssh.com` messages are kept per tool connection, carried in each
   step, and replayed to the real `ssh-agent`; the asking side accepts them unchecked.
4. The identities answer holds only versions the asker could sign with now, ordered by
   key name.
5. Refusals and mesh failures both reach the tool as the protocol's one failure reply;
   the reason reaches the caller only through the front or the diagnostics.
6. `pqssh` sets both `-o IdentityAgent=` and `SSH_AUTH_SOCK`, and reads `program-dir`
   from `agent.toml` itself.
7. `pqssh`'s own failures exit 255, the status `ssh` uses for its own errors.
8. A generated key's files are named by the `id` of the request that created them.
9. `pqp-agent` reloads the keys it generated into the real `ssh-agent`; adopted keys are
   the operator's to load.
10. `retire` removes the key from the real `ssh-agent` and leaves its file.
11. The `generate` value for OpenSSH is `<type>` or `<type>:<bits>`.
12. An `sshsig` signature's `value` is the armored file as the tool wrote it; the
    namespace is `pqp` and the allowed-signers principal is the fixed word `pqp`.
13. Signatures and allowed-signers lists are passed to `ssh-keygen` as scratch files,
    not inherited descriptors.
14. A serving node rebuilds the command line with forced options first and `--` before
    the destination, reads no configuration file, and offers none of its own keys.
15. A streamed command line must name the remote user, and may not have a word
    beginning with `-` after the destination.
16. A stream has a terminal exactly when `ssh` on the caller's machine would have
    requested one; the serving `ssh` is forced to match, with `~` escapes off.
17. The description of an OpenSSH step names the sshsig namespace and the bound host
    key, when the step has them.

## Not verified

Each needs checking in the slice that builds it (`build-plan.md`, slices 7 to 9), and
this file corrected where the check disagrees.

- That `ssh` sends `session-bind@openssh.com` on the same `ssh-agent` connection as the
  signing request and before it, and that it carries on when the reply is success
  without the binding having been checked (memory; no bytes were captured). The step
  layout with session bindings, and the limit of sixteen, depend on it.
- That a real `ssh-agent` accepts a replayed binding on a fresh connection and then
  signs with a destination-limited key. If it does not, such keys cannot be used through
  pqp and decision 3 reduces to answering the extension with failure.
- Which socket `ssh` uses when `-o IdentityAgent=` and `SSH_AUTH_SOCK` differ, and that
  a `ProxyJump` child uses `SSH_AUTH_SOCK` (inference and a source reading, not run).
- `ssh-keygen -Y sign -U` with the data on standard input (each part was run; the
  combination was not).
- That `-o IdentityFile=none` stops the default key files being read, that `-F none`
  skips the system-wide file too, and that `BatchMode=yes` with
  `StrictHostKeyChecking=yes` fails an unknown host without writing anything (read
  through a relay, or memory).
- The arguments `scp`, `sftp`, and `git` pass to their `ssh` program, including `git`
  probing an unknown program with `-G` unless `GIT_SSH_VARIANT=ssh` is set, and the
  `ssh-keygen` command lines `git` runs for SSH-format signing and verifying (memory).
  The rows of the option list that name `scp`, `sftp`, or `git` depend on it.
- That `ssh` exits 255 for its own errors and otherwise with the remote command's
  status (memory).
- That `sshd` signs again through the `ssh-agent` on rekey (memory), and that `sshd`,
  running as root, can open a socket in the node user's runtime directory.
- What the real `ssh-agent` does after a `length` of 0 or above its limit: no reply was
  seen; whether it closes the connection was not separated out. This file closes it.
- The option tables behind the refused list were read from OpenBSD-current man pages,
  not compared against 10.6p2.
- That `ssh` started on a pseudo-terminal that is not its controlling terminal requests
  a remote terminal with `RequestTTY=force`, sets raw mode on its standard input, and
  reads the window size again on `SIGWINCH` sent to it directly (memory). If it needs a
  controlling terminal, the serving node must make the pseudo-terminal one; that needs a
  crate whose safe interface does it (`crate.md`) or the owner's word on `unsafe`.
- That `EscapeChar=none` turns off every `~` sequence, and that `RequestTTY=force`
  given first wins over a later `RequestTTY=no` from `scp` or `sftp` (memory; both rest
  on `ssh` taking the first value it obtains).
- The output of `ssh -Q key` on 10.6p2, and the wire form of `ssh-mldsa44-ed25519`
  keys. Nothing here reads either beyond the type string.
