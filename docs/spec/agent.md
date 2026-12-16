# pqp: `pqp-agent`

Status: draft. Read `architecture.md` first. This file owns the node's configuration,
its files, the local control socket, sessions, every `pqp-agent` command, and the
approval surface.

`pqp-agent` is one binary with two uses. `pqp-agent run` is the long-running program on a
node. Every other command is short-lived; most talk to the running program over the
control socket.

## Files

Locations follow the XDG base directories on Linux and macOS alike. Tests and several
nodes on one machine are separated by setting the `XDG_*` variables; there is no other
way to move these.

| Path                                  | What                                                    | Written by               |
|---------------------------------------|---------------------------------------------------------|--------------------------|
| `$XDG_CONFIG_HOME/pqp/agent.toml`     | Node configuration (below)                              | the operator             |
| `$XDG_STATE_HOME/pqp/node.key`        | The node's private keys, mode 0600 (`shipped-algorithms.md`) | `pqp-agent init`    |
| `$XDG_STATE_HOME/pqp/anchor`          | The trust anchor: the digest of the fleet's first statement, one line | `fleet found`, `fleet join` |
| `$XDG_STATE_HOME/pqp/fleet/`          | The fleet log, with its `fork/` and `held/` folders (`fleet.md`) | `fleet found`; then only `run` |
| `$XDG_STATE_HOME/pqp/custody.jsonl`   | The custody log (`keys.md`)                             | only `run`               |
| `$XDG_STATE_HOME/pqp/record/`         | The record (`requests.md`)                              | only `run`               |
| `<runtime>/agent.sock`                | The control socket                                      | `run`                    |
| `<runtime>/ssh-agent.sock`            | The standing OpenSSH tool socket (`openssh.md`)         | `run`                    |
| `<runtime>/sessions/`                 | Per-session tool sockets                                | `run`                    |
| `<runtime>/scratch/`                  | Short-lived files a tool must read                      | `run`, the fronts        |

Defaults: `XDG_CONFIG_HOME` is `~/.config`, `XDG_STATE_HOME` is `~/.local/state`.
`<runtime>` is `$XDG_RUNTIME_DIR/pqp` when that variable is set, otherwise
`$XDG_STATE_HOME/pqp/run`. The state and runtime directories are created with mode 0700.

While `run` is running it is the only writer of the fleet log, the custody log, and the
record. The commands that write state directly (`init`, `fleet found`, `fleet join`)
refuse to run when the control socket answers.

Some commands only read the node's files and need no running `pqp-agent`: `fleet new`,
`fleet payload`, and `fleet attach` read `fleet/` to derive the fleet state a draft is
checked against; `fleet log` reads `fleet/`; `record` reads `record/`. Every other
command talks to `run` over the control socket.

## `agent.toml`

```toml
listen    = "0.0.0.0:8443"
addresses = ["gz44.meerkat-banded.ts.net:8443"]
peers     = ["ga42.meerkat-banded.ts.net:8443", "nv13.meerkat-banded.ts.net:8443"]

[gpg]
program   = "/opt/homebrew/bin/gpg"
home      = "~/.gnupg"
keys-home = "~/.gnupg-keys"

[openssh]
program-dir  = "/usr/bin"
agent-socket = "~/.local/state/pqp-keys/ssh-agent.sock"
key-dir      = "~/.local/state/pqp-keys/ssh"
```

| Key         | Type            | Required | Meaning                                                      |
|-------------|-----------------|----------|--------------------------------------------------------------|
| `listen`    | socket address  | yes      | Where this node accepts connections from other nodes         |
| `addresses` | list of `host:port` | yes  | What other nodes should dial to reach this node; advertised as given |
| `peers`     | list of `host:port` | yes, may be empty | Nodes to keep a gossip connection to               |
| `[gpg]`     | table           | no       | The GnuPG engine on this node; keys defined in `gpg.md`      |
| `[openssh]` | table           | no       | The OpenSSH engine on this node; keys defined in `openssh.md` |

No port is built in: the owner's machines assign ports per project. The node's name is
not configured; a node learns its name by finding its own public keys among the enrolled
nodes in the fleet state. An unknown key, a missing required key, or a value of the wrong
shape stops `run` with the file, the key, and the reason.

In every path value of this file, a leading `~/` is the home directory of the user
running the program that reads it. Nothing else is expanded.

`pqp` and `pqssh` read the same file, only for their own engine's table: whether the
tool's data side is on this machine and where its program is.

## Starting and stopping `run`

`run` does these in order and stops at the first failure with a message naming it:

1. Read and validate `agent.toml`.
2. Read `node.key`. Absent: stop and say to run `pqp-agent init`.
3. Read `anchor`. Absent: stop and say to run `fleet found` or `fleet join`.
4. Read the fleet log from its first statement, checking every statement as `fleet.md`
   says, and derive the fleet state. The first statement must match the anchor. An empty
   log is allowed on a node that has joined and not yet connected.
5. Find this node among the enrolled nodes. Not found: continue as **unenrolled** (below).
6. Read the custody log. Take inventory of each configured engine (`engines.md`).
7. Rebuild the single-use index from the record (`requests.md`).
8. Bind the control socket and the tool sockets, replacing a socket file nothing answers
   on and refusing to start when one answers.
9. Open the listener, start gossip to each peer, and publish the node's first
   advertisement.

Inventory is taken again every 5 seconds, which bounds how long a hardware key that was
plugged in or pulled out goes unnoticed; a change re-issues the advertisement at once.

An unenrolled node connects to peers, receives the fleet log, answers `status` and the
fleet commands, and performs and asks nothing. It becomes enrolled when a statement
enrolling its keys arrives.

`run` has no shutdown procedure: when the process ends, connections drop and the other
ends treat that as the mesh failure it is. Nothing is left half-written because every
file it writes is appended to one line or one statement at a time.

Diagnostics go to standard error, one line each: time, a level (`info`, `warn`,
`error`), and text.

## The control socket

A Unix stream socket, mode 0600, in the runtime directory. Whoever can open it is
treated as the node's own user; there is no further check.

**Framing.** Each frame is a 4-byte big-endian length followed by that many bytes. The
first byte of the body is `J` for a JSON message (the rest is one JSON object with a
`type` field) or `D` for data (then a 2-byte big-endian channel number, then bytes).
Data frames occur only in a stream conversation. A `J` frame is at most 8 MiB, which
holds the largest thing carried here, a fleet statement of 4 MiB in base64 (`fleet.md`);
a `D` frame is at most 65,536 bytes. A longer frame closes the connection.

A connection carries one conversation, chosen by the client's first message. An unknown
`type`, an unknown field, or a message out of place closes the connection.

### `status`, `table`

The client sends `{"type":"status"}` and gets one `status` message with these fields:

| Field         | Type            | Content                                                     |
|---------------|-----------------|-------------------------------------------------------------|
| `node`        | string or null  | This node's name; null while unenrolled                     |
| `fleet`       | object          | `serial` and `digest`: the fleet log position               |
| `anchor`      | digest          | The trust anchor                                            |
| `fleet-keys`  | array           | Per fleet key version: `version`, `algorithm`, `allowed` (boolean) |
| `forks`       | array           | Serials at which a fork was seen (`fleet.md`, "Forks")      |
| `diverged`    | array           | Peers whose log was found diverged (`link.md`, "Fleet exchange"): `address`, `serial`, `digest` |
| `held`        | integer or null | The serial of a held statement this pqp cannot read         |
| `peers`       | array           | Per configured peer: `address`, `node` (string or null), `connected` (boolean) |
| `engines`     | array           | This node's `engines` objects, as in its advertisement (`link.md`) |
| `surface`     | boolean         | Whether an approval surface is attached                     |
| `algorithms`  | array           | The lines of `shipped-algorithms.md`, "What `pqp-agent status` reports", each as `line`, `shows`, and `warning` (string, empty when none) |
| `warnings`    | array           | Every other warning, as strings                             |

The client sends `{"type":"table","of":T}` and gets the rows of that table:

| `of`      | A row holds                                                                  |
|-----------|------------------------------------------------------------------------------|
| `nodes`   | `node`, `addresses`, `fleet` (`serial`, `digest`), `issued`                  |
| `keys`    | The columns of the key report (`keys.md`, "The key report"), under their column names in lower case; then the pinned versions no node claims and this node's `not adopted` keys, each row marked by a `kind` of `claim`, `unclaimed`, or `not-adopted` |
| `engines` | `node`, `kind`, `data`, `keys`, and `algorithms`: an array of `name` (the tool's) and `label` (the fleet's, or empty) |
| `fleet`   | `serial`, `issued`, `note`, `digest`, and `changes`: an array of short strings, one per change |

Rows arrive as `{"type":"rows","rows":[…]}` messages of at most 100 rows each, followed
by `{"type":"end"}`.

A conversation that `pqp-agent` will not hold, here and below, is answered with
`{"type":"refused","code":C,"text":S}` and closed. `code` is a reason code of
`requests.md` where one applies, and otherwise empty with the reason in `text`.

### `session`

A session ties tool connections and requests to an asker.

1. The client sends `{"type":"session","asker":NAME,"description":S}`, with `asker` null
   to ask as the node. `description` is the caller's claim about what its requests are
   for, within the limits `requests.md` gives the field; it may be empty. For a named
   asker, `pqp-agent` checks that the name is a pinned key with at least one allowed
   version; otherwise it replies `refused` with the reason code and closes.
2. `pqp-agent` replies `{"type":"session","token":T,"versions":[…],"ssh-socket":PATH}`.
   `token` is 128 random bits in hex. `versions` lists the asker's allowed versions,
   each an object with `version` (the identifier), `algorithm` (the label), `form`, and
   `public` (base64, as the fleet log pins it); it is empty when asking as the node.
   `ssh-socket` is a per-session OpenSSH tool socket, or null when the node has no
   `[openssh]` table.
3. The session lasts until the connection closes. Then its token stops being accepted
   and its tool socket is removed.

A request made for a session carries the session's `description` when it is not empty.
Otherwise it carries what the adapter composes from the step (`openssh.md` does; the
GnuPG adapter composes nothing), which may be empty.

During a session:

| Direction        | Message                                                    | Meaning                         |
|------------------|------------------------------------------------------------|---------------------------------|
| agent to client  | `{"type":"sign","n":N,"bytes":B}`                          | Sign these bytes as the asker. `B` is the complete signed bytes, prefix included |
| client to agent  | `{"type":"signed","n":N,"signatures":[…]}`                 | One mesh signature per allowed version |
| client to agent  | `{"type":"unsigned","n":N,"text":S}`                       | The client could not sign; the request fails with the reason code for that |
| agent to client  | `{"type":"notice","code":C,"text":S}`                      | A request of this session was refused or failed, with its reason code (`requests.md`); fronts print it on standard error |
| agent to client  | `{"type":"waiting","for":F,"at":NODE}`                     | A request of this session waits for an approval or an engine at that node (`link.md`, "`request`"); fronts print it on standard error |
| client to agent  | `{"type":"ask","n":N,"operation":O,"key":{…},"dialect":D,"input":B,"description":S,"performer":NODE}` | Make a request that does not come from a tool socket (the management verbs); fields below |
| agent to client  | `{"type":"answer","n":N,"outcome":{…},"output":B}`         | Its outcome, parsed, and the opened answer in base64 (absent when there is none). A request that fails before any outcome is answered with a `notice` carrying the same `n` |

`pqp-agent` waits 5 seconds for `signed` (a signature by a local tool takes well under a
second; a hardware key that needs a touch belongs to an approver, not an asker) and then
fails the request.

The fields of `ask`:

| Field         | Content                                                                    |
|---------------|----------------------------------------------------------------------------|
| `operation`   | `generate`, `rotate`, `retire`, or `publish`                               |
| `key`         | `name`, and `version` where the command names one. Without a `version`, `pqp-agent` fills it in: the name's newest unretired version for `rotate`, its current version for `publish` (`keys.md`). `generate` has none; `retire` must give one |
| `dialect`     | The management dialect, `gpg` or `ssh-keygen`. For `generate` the command gives it from `--engine`; for the others it may be null and `pqp-agent` takes it from the claim that holds the version |
| `input`       | The verb's JSON parameters (`keys.md`), base64                             |
| `description` | Text for the request's `description`                                       |
| `performer`   | Normally null: `pqp-agent` routes by key. `pqp-agent key retire` sets it to each holder in turn, because retiring is done by every holder; `pqp-agent` refuses a node that routing would not list as a candidate |

A tool connection belongs to a session when it arrives on that session's tool socket
or, for GnuPG, carries the session's token the way `gpg.md` defines. A tool connection
that belongs to no session asks as the node.

**Sessions for streams served here.** A node that serves a stream makes a session
itself, without the control socket, for the tool it runs: the session's asker is the
stream's asker, whatever it is (a pinned key, or `node/<name>` of the asking node), and
its `sign` messages go down the stream instead of to a local client (`link.md`,
"`stream`"). It ends when the stream ends.

### `stream`

A front that has no local data side runs its command line on another node through this
conversation.

1. The client sends `{"type":"stream","asker":NAME,"description":S,"dialect":D,
   "argv":[…],"terminal":T}`, with `asker` and `description` as in a session, and `T`
   null or the terminal object the adapter file defines (`openssh.md`, "The stream
   shape"; `gpg` streams send null). `pqp-agent` answers
   `{"type":"asker","versions":[…]}`, the same list a session's reply carries, so the
   front can match its key references to versions before it is asked to sign; or
   `refused`.
2. `pqp-agent` picks the serving node (`link.md`, "Routing"), builds the stream's request
   from the command line as the adapter file says, and has it signed: by sending `sign`
   and reading `signed` on this connection for a named asker, or with the node key.
3. `pqp-agent` opens the `stream` conversation to the serving node and sends the
   envelope. If the connection fails before that, it takes the next candidate and
   repeats step 2.
4. From then on every message and data frame of `link.md`'s `stream` conversation passes
   between this socket and the connection unchanged, in both directions: `accepted`,
   data, `close`, `resize`, `sign`, `signed`, `unsigned`, `waiting`, and the final
   `reply`. `pqp-agent` checks a `sign` that comes from the serving node as `link.md`
   says before passing it on, and checks the final `reply`'s signature before passing it
   on.
5. The conversation ends with the `reply`. When there can be none (no serving node
   qualifies, none can be reached, the asker did not sign, the connection is lost, the
   reply does not check), `pqp-agent` sends a `notice` with the reason code and closes.
   The front treats a close without `reply` as a failure, never as a result.

### `surface`

The approval surface; see "Approval" below.

### `submit`, `adopt`

| Client sends                                              | Effect and reply                              |
|-----------------------------------------------------------|-----------------------------------------------|
| `{"type":"submit","body":B,"signatures":B}`               | The two files of a statement, base64. `pqp-agent` checks the statement (`fleet.md`, "Checking a statement"), appends it, and tells its gossip peers. Replies `{"type":"accepted","serial":N,"digest":D}`, or `refused` with an empty `code` and the failed check's name and detail in `text` |
| `{"type":"adopt","key":NAME,"engine":KIND,"handle":B}`    | `handle` is the handle's bytes in base64; the command converts from the form the adapter file gives for a command line. `pqp-agent` records that a key already in a local engine goes by this name (`keys.md`, "`pqp-agent key adopt`"). Replies `{"type":"adopted","key":NAME,"version":V}`, or `refused` with an empty `code` and the reason in `text` |

## Asking as a pinned key

A caller names its asker through the environment of the front or command it runs:

| Variable        | Meaning                                                                        |
|-----------------|--------------------------------------------------------------------------------|
| `PQP_ASKER`     | The pinned key name to ask as. Unset: ask as the node                          |
| `PQP_DESCRIPTION` | The caller's own words about what it is doing, sent as the session's `description` and shown to the owner as the asker's claim. Unset: empty |
| `PQP_ASKER_KEY` | Where the asker's private key is, in the words of the tool that holds it: a private key file, or a public key file whose private half is in the `ssh-agent` named by `SSH_AUTH_SOCK`, for `sshsig`; for `openpgp`, the GnuPG home that holds the key, a slash, and the key's fingerprint (`gpg.md`). One reference per version, separated by `:` |

The front or command opens a session, receives `sign` messages, and makes each mesh
signature with the adapter's signing duty (`engines.md` duty 9), run in its own process
with its own environment. `pqp-agent` never sees the asker's private key. A caller that
can read another asker's key file can ask as that asker; keeping askers apart on one
machine is the operator's arrangement of users or sandboxes.

## Commands

All commands print results on standard output and reasons on standard error. Exit
status: 0 done; 1 refused or failed, with the reason code and text; 2 wrong usage; 3 the
control socket does not answer (for commands that need `run`).

### Setting up a node

| Command                                        | Does                                                        |
|------------------------------------------------|-------------------------------------------------------------|
| `pqp-agent init --name NAME [--sign LABEL]…`   | Creates `node.key` and prints the `[[node]]` table to paste into a fleet statement. `--sign` names the signature algorithms of the node key; the default is in `shipped-algorithms.md`. Refuses when `node.key` exists |
| `pqp-agent fleet found FILE`                   | For the fleet's first node: checks `FILE` and its signatures as a first statement, writes its digest as the anchor, and makes it the log's first entry. Refuses when an anchor exists |
| `pqp-agent fleet join DIGEST`                  | For every later node: writes the anchor. The log arrives from peers. Refuses when an anchor exists |
| `pqp-agent run`                                | Runs the node                                               |

### The fleet log

| Command                                        | Does                                                        |
|------------------------------------------------|-------------------------------------------------------------|
| `pqp-agent fleet new [--first] [--out FILE]`   | Writes the skeleton of the next statement with `serial`, `previous`, and `issued` filled in, for the operator to edit. `--first` writes a first statement's skeleton |
| `pqp-agent fleet payload FILE [--out FILE]`    | Checks the body as far as it can be checked unsigned (`fleet.md`), writes the exact bytes to sign, and prints each fleet key version that must sign, with its identifier and algorithm |
| `pqp-agent fleet attach FILE --version ID SIGNATURE` | Adds a raw signature file to the statement's signatures file, after verifying it |
| `pqp-agent fleet submit FILE`                  | Sends the statement and its signatures to `run`             |
| `pqp-agent fleet log`                          | Lists the statements this node holds: serial, time, note, and changes |
| `pqp-agent fleet status`                       | Position and anchor, the fleet key versions and which are allowed, a warning when fewer than three are, banned labels, any fork or held statement with its serial, and any peer whose log has diverged |

`fleet.md` gives the workflow these serve.

Without `--out`, `fleet new` writes `NNNNNN.toml` in the current directory, using the
six-digit statement serial. `fleet payload` writes beside its input, replacing the
input filename's extension with `.payload` or adding `.payload` if it has no extension.
Both commands refuse to overwrite an existing output path, including one given with
`--out`. `fleet payload` prints the signer list on standard output.

### Reports

| Command                    | Shows                                                                     |
|----------------------------|---------------------------------------------------------------------------|
| `pqp-agent status`         | This node: name, enrolled or not, fleet log position, peers, engines, surface, the shipped-algorithm lines of `shipped-algorithms.md` ("What `pqp-agent status` reports"), and each warning |
| `pqp-agent nodes`          | Every node heard from: name, addresses, fleet log position, age of its advertisement |
| `pqp-agent engines`        | Every node's engines: sides present, tool versions, algorithms supported, with labels. This is the philosophy's report of where plugging is needed |
| `pqp-agent keys [NAME]`    | The key report (`keys.md`)                                                |
| `pqp-agent record [--key NAME] [--asker NAME] [--status STATUS] [--since TIME]` | The record report of `requests.md`, filtered |
| `pqp-agent record --id ID` | One request in full: its envelope, approvals, and outcome |

### Keys

| Command                                                   | Does                                              |
|-----------------------------------------------------------|---------------------------------------------------|
| `pqp-agent key adopt NAME --engine KIND --handle HANDLE`  | Names a key that already exists in a local engine. `HANDLE` is written as the adapter file says |
| `pqp-agent key generate NAME --engine KIND --algorithm LABEL` | Asks for the first version of a name         |
| `pqp-agent key rotate NAME --algorithm LABEL`             | Asks a holder of the name's newest unretired version for a new version |
| `pqp-agent key retire NAME --version ID`                  | Asks every node that holds the version to stop serving it: one request per holder, one result line each |
| `pqp-agent key publish NAME [--version ID]`               | Asks a holder for the public part and prints it in the tool's form; the current version when none is named |
| `pqp-agent migrate --to LABEL`                            | Runs the migration of `keys.md`                   |

The four verbs and `migrate` are requests like any other: asked as `PQP_ASKER` or as the
node, routed by key, judged by policy, approved where policy says, recorded.

### Approval

`pqp-agent approve` attaches this terminal as an approval surface and stays in the
foreground until interrupted.

## Approval

An approval surface is any program that holds the `surface` conversation on the control
socket. While at least one is attached, the node advertises that it has one, and
`approve` requests for approver keys this node holds are routed to it (`requests.md`
gives the flow around this).

| Direction        | Message                                                     | Meaning                         |
|------------------|-------------------------------------------------------------|---------------------------------|
| client to agent  | `{"type":"surface"}`                                        | Attach                          |
| agent to client  | `{"type":"pending","n":N,"request":{…},"algorithm":LABEL,"expires":T}` | A request waits for consent. `request` is the request to approve, as parsed; `algorithm` is the label of its key's version, empty for a stream. It is sent only after the checks `requests.md` puts before the owner is asked |
| client to agent  | `{"type":"decision","n":N,"verdict":"approve"}` or `"deny"` | The owner's answer              |
| agent to client  | `{"type":"settled","n":N,"result":R}`                       | `signed`, `denied`, `expired`, or `failed` with the engine's error |

A pending request goes to every attached surface; the first decision settles it for all.
On `approve`, `pqp-agent` has the approver's key sign through the adapter's signing duty,
on this node's key side. A hardware key asks for its touch or PIN at that moment, in the
tool's own way.

The terminal surface prints, for each pending request, everything `requests.md`,
"Approval", step 5 says a surface must show: the asker, the operation, the key name,
version, and algorithm label, the performer and receiver, the expiry, the description
under the heading "asker's claim (not checked)", and then the SHA-256 of the input for a
key step, the dialect, full command line, and whether it asks for a terminal for a
stream, or the parameters for a management verb. It then asks `approve? [y/N]`.
Anything but `y` denies.

A second kind of surface (a desktop notification, a phone) is another client of the same
conversation. Nothing in `pqp-agent` changes for it.

## Decisions derived here

1. Files follow the XDG base directories on every platform, and several nodes on one
   machine are separated only by those variables.
2. A node's name is not configured; it comes from the enrollment that lists its keys.
3. Founding a fleet and joining one are two commands, each usable once.
4. While `run` is running it is the only writer of the node's state.
5. Whoever can open the control socket is the node's user. Askers are told apart by the
   key they sign with, never by the socket.
6. The approval surface is a client of the control socket, so a new kind of surface is a
   new program, not a change to `pqp-agent`.
7. Inventory is polled every 5 seconds.
8. `run` has no shutdown procedure.
9. Fleet drafts default to the serial in the current directory, and payloads default to
   a sibling file named after the draft. Both commands create a new file.
