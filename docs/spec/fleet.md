# pqp: the fleet log

Status: draft. Read `architecture.md` first. This file owns the statement format, the
rule for who must sign a statement, the fleet state a log adds up to, and what it means
for a node to be behind. The algorithms and the encodings of keys and signatures belong
to `shipped-algorithms.md`; the `[policy]` table belongs to `policy.md`; the frames that
carry statements between nodes belong to `link.md`; the syntax of the `pqp-agent fleet`
commands belongs to `agent.md`.

## What the fleet log is

The fleet log is the ordered list of statements the fleet key has signed, starting at
statement 1. Every node keeps the whole list and derives the fleet state from it by
applying the statements in order. Nothing else changes the fleet state.

A statement is two files:

| File          | Holds                                                                     |
|---------------|---------------------------------------------------------------------------|
| `NNNNNN.toml` | The body. These exact bytes are what is signed, with kind `statement`.    |
| `NNNNNN.sigs` | The fleet key's signatures over the body. Not itself signed.              |

`NNNNNN` is the statement's serial, six decimal digits, zero-padded, starting at
`000001`. The digest of a statement is the SHA-256 of its body file's bytes.

## Directory layout

The fleet log directory is `fleet/` in `pqp-agent`'s state directory. The anchor is the
file `anchor` beside it: one line, the digest of statement 1's body. `agent.md` gives
both paths and says which command writes the anchor.

```
fleet/
  000001.toml     body of statement 1
  000001.sigs     its signatures
  000002.toml
  000002.sigs
  fork/           statements refused as forks, kept as evidence
    000002-<first 16 hex of digest>.toml
    000002-<first 16 hex of digest>.sigs
  held/           staging for one unreadable statement with a verified old-key majority
    000003.toml
    000003.sigs
```

One unit of work appends a statement. It writes both files under temporary names in
`fleet/`, renames the `.sigs` file into place, then renames the body into place. A
statement is in the log when its body file exists. The log and `fork/` evidence are
append-only. Only the units that append, stage, or record fork evidence write under
`fleet/`. The staging lifecycle is under "A statement this pqp cannot read".

## The body

The body is TOML. TOML puts plain keys before the first table, so the lists (`ban`,
`remove-node`, `unpin-key`) come before any `[[…]]` section.

| Field            | Type             | Required        | Meaning and limits                              |
|------------------|------------------|-----------------|-------------------------------------------------|
| `format`         | integer          | yes             | `1`                                             |
| `serial`         | integer          | yes             | 1 for the first statement, then one more each   |
| `previous`       | digest           | serial 2 and up | Digest of the statement before; absent in statement 1 |
| `issued`         | time             | yes             | When the owner wrote it; never earlier than the statement before |
| `note`           | string           | no              | For people; at most 500 bytes                   |
| `ban`            | list of labels   | no              | Algorithm labels banned from this statement on  |
| `remove-node`    | list of names    | no              | Nodes removed                                   |
| `unpin-key`      | list of names    | no              | Pinned keys removed                             |
| `[[algorithm]]`  | tables           | no              | Algorithms admitted, or admitted entries replaced |
| `[[fleet-key]]`  | tables           | no              | Fleet key versions added                        |
| `[[node]]`       | tables           | no              | Nodes enrolled, or enrolled entries replaced    |
| `[[key]]`        | tables           | no              | Keys pinned, or pinned entries replaced         |
| `[policy]`       | table            | no              | When present, replaces the whole policy (`policy.md`) |

An absent list is an empty list. A statement with no change at all is refused.

### `[[algorithm]]`

| Field                 | Type            | Required | Meaning                                         |
|-----------------------|-----------------|----------|-------------------------------------------------|
| `label`               | label           | yes      | The fleet's name for the algorithm              |
| `engine.<kind>.names` | list of strings | no       | The names the tool of that engine kind uses for this algorithm; each 1 to 64 bytes |
| `engine.<kind>.generate` | string       | no       | The value handed to that tool to create a key under this algorithm; empty when the tool is not to be asked |

`<kind>` is an engine kind (`gpg`, `openssh`) and matches `[a-z0-9-]{1,32}`. It is a
value, not a field: a kind this pqp has no adapter for is kept in the state and unused,
so a fleet with mixed pqp versions can name a newer adapter's tool. What a tool's names
look like is in the adapter's file (`gpg.md`, `openssh.md`).

A shipped algorithm (`shipped-algorithms.md`) is admitted like any other and needs no
`engine` table to be used by pqp itself.

### `[[fleet-key]]`

| Field       | Type   | Required | Meaning                                                    |
|-------------|--------|----------|------------------------------------------------------------|
| `algorithm` | label  | yes      | A shipped signature algorithm                              |
| `public`    | base64 | yes      | The raw public key, of the length that algorithm has       |

The version's identifier is derived from `public` by the convention in
`architecture.md`; it is not written in the statement.

### `[[node]]`

| Field              | Type   | Required | Meaning                                                    |
|--------------------|--------|----------|------------------------------------------------------------|
| `name`             | name   | yes      | The node's name. Its key name is `node/<name>`.            |
| `sign[].algorithm` | label  | yes      | A shipped signature algorithm                              |
| `sign[].public`    | base64 | yes      | The raw public key                                         |
| `seal[].algorithm` | string | yes      | `x-wing`, the one seal algorithm (`shipped-algorithms.md`) |
| `seal[].public`    | base64 | yes      | The raw X-Wing public key, 1216 bytes                      |

A node entry has at least one `[[node.sign]]` and exactly one `[[node.seal]]`. The seal
key's `x-wing` is a fixed value, not an algorithm label: it is never admitted and cannot
be banned. Banning `x25519` or `ml-kem-768`, where the fleet has admitted them for tool
keys, leaves every seal key as it is (`shipped-algorithms.md`).

### `[[key]]`

| Field                 | Type   | Required | Meaning                                             |
|-----------------------|--------|----------|-----------------------------------------------------|
| `name`                | name   | yes      | The key name; must not begin with `node/`           |
| `version[].algorithm` | label  | yes      | The fleet's label for the key's algorithm           |
| `version[].form`      | enum   | yes      | The mesh signature form it signs in: `sshsig` or `openpgp` |
| `version[].public`    | base64 | yes      | The public key in the form's own encoding, as the adapter file defines it |
| `version[].handle`    | base64 | yes      | The key's handle in its tool's dialect, as the adapter file defines it |

A pinned key has at least one `[[key.version]]`. The version's identifier is derived
from `handle`, so a custody claim for the same key (`keys.md`) carries the same
identifier and can be matched to the pin.

### Rules that hold for every name

- A name has at most one version under any one algorithm. This holds for the fleet key,
  for a node's sign versions, and for a pinned key.
- Every fleet key version, node sign version, and pinned key version a statement adds is
  under an algorithm that is allowed after the statement.
- An entry in `[[algorithm]]`, `[[node]]`, or `[[key]]` replaces the whole earlier entry
  of the same label or name. There is no partial edit.

At check 8 validate resulting custody under `policy.md` even if policy was omitted.
Limit pinned versions per name to `SIGNATURES_MAX` in `requests.md`. When adding or
replacing a node or pin after founding, require a complete policy in that statement
if the resulting policy grants that identity any access, including wildcard matches,
approval, custody and receiver access. List effective grants and overlapping rules
that waive approval with the signer report. The fleet signers decide whether the
new keys inherit those permissions.

### Example: statement 1

Values in angle brackets stand for complete base64 strings. The tool names and
`generate` values follow `gpg.md` and `openssh.md`, which define their forms.

```toml
format = 1
serial = 1
issued = "2026-12-12T16:00:00Z"
note = "found the fleet"

[[algorithm]]
label = "ed25519"

[algorithm.engine.gpg]
names = ["ed25519"]
generate = "ed25519/cert,sign"

[algorithm.engine.openssh]
names = ["ssh-ed25519", "sk-ssh-ed25519@openssh.com"]
generate = "ed25519"

[[algorithm]]
label = "ml-dsa-65"

[[algorithm]]
label = "slh-dsa-sha2-128s"

[[algorithm]]
label = "rsa"

[algorithm.engine.gpg]
names = ["1/3072", "1/4096", "1"]
generate = "rsa4096/cert,sign"

[algorithm.engine.openssh]
names = ["ssh-rsa"]
generate = "rsa:4096"

[[fleet-key]]
algorithm = "ed25519"
public = "<32 bytes>"

[[fleet-key]]
algorithm = "ml-dsa-65"
public = "<1952 bytes>"

[[fleet-key]]
algorithm = "slh-dsa-sha2-128s"
public = "<32 bytes>"

[[node]]
name = "lz49"

[[node.sign]]
algorithm = "ed25519"
public = "<32 bytes>"

[[node.sign]]
algorithm = "ml-dsa-65"
public = "<1952 bytes>"

[[node.seal]]
algorithm = "x-wing"
public = "<1216 bytes>"
```

### Example: a later statement

It bans `rsa`, admits `nistp256`, enrolls `gz44`, pins the owner's approval key, and
replaces the policy.

```toml
format = 1
serial = 2
previous = "sha256:5d1c0e…"
issued = "2026-12-20T09:30:00Z"
note = "rsa declared unsafe; add gz44; pin owner"
ban = ["rsa"]

[[algorithm]]
label = "nistp256"

[algorithm.engine.gpg]
names = ["nistp256"]
generate = "nistp256/cert,sign"

[algorithm.engine.openssh]
names = ["ecdsa-sha2-nistp256"]
generate = "ecdsa"

[[node]]
name = "gz44"

[[node.sign]]
algorithm = "ed25519"
public = "<32 bytes>"

[[node.sign]]
algorithm = "ml-dsa-65"
public = "<1952 bytes>"

[[node.seal]]
algorithm = "x-wing"
public = "<1216 bytes>"

[[key]]
name = "owner"

[[key.version]]
algorithm = "ed25519"
form = "sshsig"
public = "<the key's public form>"
handle = "<the key's handle>"

[policy]

[[policy.custody]]
key = "owner"
nodes = ["lz49"]

[[policy.rule]]
askers = ["node/*"]
keys = ["owner"]
operations = ["approve"]
```

## The signatures file

```toml
[[signature]]
version = "3f9a2c0d51e84b7790c2a6d1e0b4f582"
value = "<the raw signature, base64>"

[[signature]]
version = "a71e09c4d2b3486fb0e5c7d98a1f3e60"
value = "<the raw signature, base64>"
```

| Field     | Type    | Required | Meaning                                                     |
|-----------|---------|----------|-------------------------------------------------------------|
| `version` | version | yes      | The fleet key version that signed                           |
| `value`   | base64  | yes      | The raw signature over the signed bytes (`architecture.md`, "Signed bytes", kind `statement`) |

A file is malformed when an entry has any other field or lacks one, or when two entries
name one version. Whether each entry's version is one that may sign is judged later, by
the rule under "Who must sign". A signature by a version whose algorithm the statement
bans may be present; it is never required.

## Fleet state

The state after statement N has these parts.

| Part       | Holds                                                                        |
|------------|------------------------------------------------------------------------------|
| Position   | The serial N, the digest of statement N, and its `issued` time               |
| Algorithms | Per label: admitted or banned, and its `engine` tables                       |
| Fleet key  | Its versions: identifier, algorithm, public key                              |
| Nodes      | Per name: its sign versions and its seal key                                 |
| Pinned keys | Per name: its versions with algorithm, form, public key, handle             |
| Policy     | The `[policy]` table of the latest statement that carried one; empty before the first |

The position of an empty log is serial 0 with the anchor as its digest.

How each change alters the state, and when the change is refused:

| Change           | Effect                                           | Refused when                                      |
|------------------|--------------------------------------------------|---------------------------------------------------|
| `[[algorithm]]`  | A new label is admitted; an admitted label's entry is replaced | The label is banned; or a tool name would map to two admitted labels for one engine kind |
| `ban`            | The label becomes banned; its `engine` tables are kept for reports | The label is not admitted now (unknown, or banned already) |
| `[[fleet-key]]`  | The version is added                             | The algorithm is not a shipped signature algorithm; `public` has the wrong length; the fleet key would have two versions under one algorithm |
| `[[node]]`       | The node is enrolled, or its entry is replaced   | The entry breaks a rule under "`[[node]]`" or "Rules that hold for every name" |
| `remove-node`    | The node's entry is removed                      | No such node                                      |
| `[[key]]`        | The key is pinned, or its entry is replaced      | The name begins with `node/`; the entry breaks a rule above |
| `unpin-key`      | The pin is removed                               | No such pinned key                                |
| `[policy]`       | The policy is replaced                           | The table fails `policy.md`, "Validity"           |

All changes of one statement apply together. A statement that names one label in both
`[[algorithm]]` and `ban`, one node in both `[[node]]` and `remove-node`, one key in
both `[[key]]` and `unpin-key`, or one name twice in the same section is refused.

A banned label stays banned. Its tool names stop mapping to an admitted label, so they
may be listed again under a new label; that is the way back from a mistaken ban.

### Allowed

| Thing                         | Allowed when                                                    |
|-------------------------------|-----------------------------------------------------------------|
| An algorithm label            | The state has it as admitted                                    |
| A fleet key version           | The state lists it and its algorithm is allowed                 |
| A node's sign version         | The node is enrolled, its entry lists the version, and the version's algorithm is allowed |
| A node's seal key             | The node is enrolled                                            |
| A pinned key version          | The key is pinned, its entry lists the version, and the version's algorithm is allowed |

A ban does not delete versions. They stay in the state, not allowed, so that reports
can show what the ban cut off. A name with no allowed version cannot sign anything; a
node in that condition cannot identify itself on a connection and is off the mesh until
a statement replaces its entry.

A tool's name for an algorithm resolves to a label in this order: the admitted label
that lists the name for that engine kind; otherwise a banned label that lists it, and
the key is reported as banned; otherwise none, and the key is reported as "algorithm not
admitted" (`engines.md`).

## Who must sign

Judged against the state after statement N, for a candidate statement N+1:

1. Let `old` be the fleet key versions allowed in the state after N.
2. Let `removed` be the versions in `old` whose algorithm the candidate names in `ban`.
   A ban is the only way a fleet key version stops being a signer.
3. Let `kept` be `old` without `removed`. Let `added` be the candidate's
   `[[fleet-key]]` versions.
4. The candidate is validly signed when both hold:
   - the signatures file has no entry for a version outside `old` and `added`; every
     version in `kept` and every version in `added` has an entry that verifies over the
     signed bytes;
   - `kept` has more than half as many versions as `old` (twice the size of `kept` is
     greater than the size of `old`).

Statement 1 has no state before it. It is valid when its digest equals the node's
anchor, it lists exactly one fleet key version under each of the three shipped signature
algorithms, and all three have signed it.

Worked cases, with fleet key versions E (`ed25519`), M (`ml-dsa-65`), and S
(`slh-dsa-sha2-128s`):

| Case                                              | `old`   | `removed` | `kept` | Must sign | Result                         |
|---------------------------------------------------|---------|-----------|--------|-----------|--------------------------------|
| Enroll a node                                     | E, M, S | none      | E, M, S | E, M, S  | Valid when all three sign      |
| Ban `ed25519`                                     | E, M, S | E         | M, S   | M, S      | Valid: 2 of 3 is more than half |
| Someone holding only E bans `ml-dsa-65` and `slh-dsa-sha2-128s` in one statement | E, M, S | M, S | E | E | Refused: 1 of 3 is not more than half |
| The same person bans only `ml-dsa-65`             | E, M, S | M         | E, S   | E, S      | Refused: S has not signed      |
| After the ban of `ed25519`, a further ban         | M, S    | M         | S      | S         | Refused: 1 of 2 is not more than half |

Consequences an implementer can rely on: the fleet key never has fewer than two allowed
versions; with exactly two, both must sign every statement and neither can be removed
until a third is added.

## Checking a statement

A node checks every statement the same way, whether it comes from `pqp-agent fleet
submit`, from another node, or from its own disk at start. The node's log is at serial N.
The checks run in this order and stop at the first failure.

| #  | Check                                                                          | On failure      |
|----|--------------------------------------------------------------------------------|-----------------|
| 1  | The body is at most 4 MiB and the signatures file at most 64 KiB               | `too-large`     |
| 2  | The statement is offered as serial N+1. A serial at or below N with the digest the node already has there is dropped silently; with another digest it goes to "Forks". A serial above N+1 is not checked; the node fetches the ones between first. | `out-of-order` |
| 3  | Statement 1 only: the body's digest equals the anchor                          | `anchor-mismatch` |
| 4  | The signatures file parses and is not malformed                                | `bad-signatures` |
| 5  | Serial 2 and up: among the entries whose version is in `old`, count those whose signature verifies over the signed bytes; an entry that does not verify is not counted. The count is more than half the size of `old`. | `no-majority` |
| 6  | The body parses as TOML, has `format = 1`, has no field this version does not know, has no value outside a fixed set this version knows (a `form`, a policy operation, a policy dialect, the seal algorithm), and names no shipped algorithm this version does not ship where one is required | `unreadable` |
| 7  | `serial` is N+1; `previous` is the digest of statement N (absent for statement 1); `issued` is not earlier than statement N's; every name, label, and version matches its pattern; `note` is within its limit | `bad-field` |
| 8  | Every change passes its row under "Fleet state", and the statement makes at least one change | `bad-change` |
| 9  | The rule under "Who must sign" holds in full                                   | `signature-rule` |

Checks 3 and 5 come before the body is parsed: nothing in a body is read until either
the anchor or more than half of the fleet key has vouched for its bytes.

What a failure does:

| Outcome              | Checks                        | What the node does                                               |
|----------------------|-------------------------------|------------------------------------------------------------------|
| Refused              | all but 6, or 6 for statement 1 | Discards the candidate, keeps its log as it was, writes the check's name and the source to its log output. A later copy of the same statement is checked afresh. |
| Held                 | 6 for serial 2 and up           | See "A statement this pqp cannot read"                           |

A statement that passes is appended, and the state after it takes effect for every
check that starts after the append. Close existing gossip connections with
`moved` so peers exchange logs again. `link.md`, `keys.md` and `requests.md` describe
the checks to repeat when the state changes.

The limits: 4 MiB holds about 900 node enrollments in one statement (a node entry with
two sign versions is 3200 bytes of keys, about 4.4 KiB as TOML); 64 KiB holds the three
signatures (64, 3309, and 7856 bytes, about 15 KiB as base64) four times over. The sizes
are from `../vendor/builtin-crypto.md`, section 3.

### At start

`pqp-agent` reads the anchor, then checks every statement in `fleet/` in serial order
from the empty state, exactly as above. If any fails, it does not start, and names the
statement and the check. A gap in the serials is the same failure. An empty `fleet/` is
not a failure: the node is at serial 0.

## Position and being behind

A node's position is the serial and digest of the last statement in its log. Two
positions compare as:

| Relation  | Meaning                                                                         |
|-----------|---------------------------------------------------------------------------------|
| Same      | Equal serial and digest                                                         |
| Behind    | The other serial is higher                                                      |
| Ahead     | The other serial is lower, and the digest the other gives equals this node's digest at that serial |
| Diverged  | Equal serials with different digests; or ahead with a digest that does not match |

A node at serial 0 gives its anchor as the digest, so a node of another fleet is seen as
diverged.

A node learns another position in three places, and does this with it:

- **On a connection**, before either end is identified (`link.md`). The end that is
  behind fetches the missing statements in serial order and checks each. If a fetch
  fails, a statement is refused, or the positions have diverged, the connection ends
  there. Nothing else happens on a connection until both ends are at the same
  position, or the end that is behind has stopped at a statement it cannot read
  (`link.md`, "Fleet exchange").
- **In a request** (`requests.md`). Require the same serial and digest. A signature
  from an earlier position cannot authorize a replacement receiver or policy.
- **In an advertisement** (`link.md`). A higher serial there is a hint; the node opens a
  connection to that node, which brings the statements.

Only a statement that has been fetched and has passed every check moves a node. A
position that someone merely claims changes nothing, so a stranger cannot stop a node by
claiming a high serial.

### Freshness and recovery

The anchor proves origin. A validated prefix alone cannot prove freshness. Keep
the last accepted serial and digest with the operator's backup inventory outside
the restored state. Before restarting a restored node, compare against this
independent record and reconcile newer history with a known current peer. With
no trustworthy position keep the node offline. Reconcile custody and replay
history too. An undetected rollback of all local state or a partition can hide
revocation. The fleet signing keys can stay offline.

## Forks

A fork is a second statement for a serial the node already has, with a different digest.
When a node is offered one, it checks it against the state before that serial (derived
by reading its own log up to the serial before). If it passes every check, the node
copies it into `fork/`, keeps its own log unchanged, and reports the fork in `pqp-agent
fleet status` from then on. If it fails, it is discarded like any refused statement.

A candidate for serial N+1 whose `previous` is not the digest of statement N fails check
7; when checks 1 to 6 passed, the node also reports it as a sign of a fork.

Diverged nodes do not converse. Only a fully validated competing statement
suspends service. An unverified mismatch is diagnostic. Persist the fork and
suspend new and active operations across restarts. Allow only fleet exchange,
local inspection and recovery. The owner stops affected nodes, archives the
evidence separately, selects the surviving chain and installs its verified log
from the anchor on each. Reconcile custody, replay state and the independent
recovery position before moving active fork evidence to the archive offline.
Restart only on that chain. pqp never selects a branch automatically.

## A statement this pqp cannot read

A statement at serial 2 or later that passes checks 1 to 5 and fails check 6 is eligible for
staging. The anchor allows pqp to parse statement 1, but statement 1 has no prior fleet
key to satisfy the staging rule. An unreadable statement 1 is refused as `unreadable`.
For an eligible statement, the node:

1. Stages both files in `held/`, keeping the existing pair if the slot is occupied.
2. Stops performing: from then on it refuses every request it is asked to perform and
   every stream it is asked to serve, with the condition "this node needs a newer pqp"
   (`requests.md` gives the reason code).
3. Says so in `pqp-agent status` and `pqp-agent fleet status`, with the serial.
4. Does not give the held statement to other nodes; a node only serves statements it has
   checked in full.

Until resolved allow only fleet exchange, local inspection and recovery.
After validating the log at startup, or when the
log reaches the staged serial, pqp reconciles the slot with the log:

- If the log has the staged serial and body digest, clear the slot.
- If the log has a different body at that serial, apply the fork rules before clearing
  the slot.
- Otherwise, check the staged pair under the same rules as a new arrival. Keep a pair
  that still qualifies for staging, append a pair that passes before clearing the
  slot, and report and clear a pair that is refused.

An append or fork-evidence write that fails leaves the pair staged for retry. In
`held/`, publish the signatures first and the body last, as in the log. Clear the body
first and then the signatures. A leftover signatures file can be cleared on startup or
before staging another pair. Only a complete staged pair can stop the node from
performing.

## A new node

1. The operator creates the node's key with `pqp-agent init`, which prints the node's
   `[[node]]` entry, and gives the node the anchor with `pqp-agent fleet join`
   (`agent.md`). The node has an empty log, position serial 0.
2. On its first connection to any peer the node is behind and fetches the log. Statement
   1 must have the anchor as its digest; each later statement is checked against the
   state before it.
3. The node is not enrolled yet, so it cannot identify itself and the connection ends
   after the catch-up (`link.md`). It now holds the fleet's rules.
4. The owner issues a statement carrying the `[[node]]` entry from step 1. The node
   receives it at its next connection and is on the mesh.

Copying the files of another node's `fleet/` directory by hand is equivalent to step 2:
the log proves itself from the anchor.

## Issuing a statement

The fleet key's private parts never touch pqp. The owner signs with a tool outside pqp.
The documented tool is the OpenSSL command line, version 3.5 or later; the commands
below are the ones checked in `../vendor/builtin-crypto.md`, section 2. A statement being
prepared is a body file and a signatures file of the same name with `.sigs`, in any
folder the owner chooses outside `fleet/`. `agent.md` gives each command's arguments.

1. `pqp-agent fleet new` writes a body file with `format`, `serial`, `previous`, and
   `issued` filled in from this node's position.
2. The owner edits the body: adds the changes and a `note`.
3. `pqp-agent fleet payload` reads the body, runs checks 6 to 8 on it, writes the signed
   bytes to a payload file, and prints the fleet key versions that must sign, each with
   its identifier and algorithm.
4. For each of those versions, on the machine that holds its private key, the owner
   signs the payload file, producing one raw signature file:

   ```
   openssl pkeyutl -sign -inkey <private key>.pem -rawin -in <payload file> -out <signature file>
   ```

   The same command serves all three shipped algorithms. Its output is the raw signature
   (64, 3309, or 7856 bytes), which is what `value` holds. The payload must be a regular
   file; OpenSSL refuses standard input here. Moving the payload file to that machine
   and the signature back is the owner's work.
5. `pqp-agent fleet attach` takes one signature file and the version identifier it is
   for, verifies the signature over the payload against that version's public key, and
   writes it into the signatures file. A signature that does not verify is refused.
6. `pqp-agent fleet submit` hands the statement to the running `pqp-agent`, which runs
   every check, appends it to this node's log, and tells its gossip peers. Every other
   node fetches it on its next contact.
7. `pqp-agent fleet status` on any node shows the position it has reached. `pqp-agent
   fleet log` lists the statements with their serial, time, note, and changes.

The body must not change after step 3; any edit means signing again.

### Creating a fleet key version

The owner creates each version with the outside tool and puts its raw public key in a
`[[fleet-key]]` entry. With OpenSSL (`../vendor/builtin-crypto.md`, sections 2.1 and
2.3):

```
openssl genpkey -algorithm ED25519 -out fleet-ed25519.pem
openssl genpkey -algorithm ML-DSA-65 -out fleet-ml-dsa-65.pem
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out fleet-slh-dsa.pem
openssl pkey -in <private key>.pem -pubout -outform DER -out <public key>.der
```

The `.der` file is a SubjectPublicKeyInfo: a fixed prefix of 12 bytes (Ed25519), 22
bytes (ML-DSA-65), or 18 bytes (SLH-DSA-SHA2-128s), then the raw public key. `public` is
the base64 of the file without that prefix.

### Founding a fleet

On the fleet's first node, which has no anchor:

1. `pqp-agent fleet new --first` writes a body for serial 1 with no `previous`.
2. The owner adds the three `[[fleet-key]]` entries, the `[[algorithm]]` entries for
   their labels, and whatever else the fleet starts with, then signs as in steps 3 to 5
   above; all three versions must sign.
3. `pqp-agent fleet found` checks the statement as statement 1, with its own digest
   standing for the anchor in check 3, writes that digest as the node's anchor, and
   makes the statement the log's first entry. It prints the anchor.

That printed digest is what every other node is given with `pqp-agent fleet join`.
Neither command writes an anchor on a node that has one.

## After a ban of a shipped signature algorithm

The fleet key is left with two allowed versions. Both sign every statement, and neither
can be banned. The fleet keeps working as configured and can still be changed.

The count comes back to three with a pqp release that ships another signature algorithm:

1. Every node is upgraded to that release, at leisure. A node on an older release would
   find the next statement unreadable and stop performing.
2. The owner creates a key under the new algorithm with an outside tool.
3. The owner issues one statement that admits the new label and adds the version in
   `[[fleet-key]]`. It is signed by the two old versions and the new one.

A version that is lost, not broken, is handled the same way, as the philosophy says:
the other two ban its algorithm and carry on. That bans the algorithm for every key in
the fleet, so the fleet key's private parts deserve the care that makes this rare.

`pqp-agent fleet status` shows the count of allowed fleet key versions and warns when it
is below three.

## What the fleet log does not hold

| Not in the log                                        | Where it is                              |
|-------------------------------------------------------|------------------------------------------|
| Any private key or secret                             | With its holder, outside pqp             |
| Node addresses                                        | Advertisements (`link.md`)               |
| Which node holds which key version now                | Custody claims (`keys.md`)               |
| Versions of keys that are not pinned                  | Custody claims (`keys.md`)               |
| Which tools a node has and what they support          | Advertisements (`link.md`)               |
| What was asked and what happened                      | Each node's record (`requests.md`)       |
| Approvals                                             | The request's envelope (`requests.md`)   |

The log is public within the fleet's network: a node gives it to anyone who connects.
Nothing may be put in a statement, including in `note`, that must stay secret.

## Reports this file's state must support

`agent.md` owns the commands and their output. From the fleet state alone they can show:
the position and the anchor; the allowed fleet key versions and their count; a fork, with
the serial; a held statement, with the serial; each label as admitted or banned with its
tool names; nodes with no allowed sign version; pinned keys with no allowed version.

## Decisions derived here

1. A name has at most one version under any one algorithm. A second version under the
   same algorithm adds nothing under the "every allowed version signs" rule, and for the
   fleet key it would let one broken algorithm count twice toward the majority.
2. `[[algorithm]]` names tools under `engine.<kind>`, and a kind this pqp has no adapter
   for is carried unused instead of making the statement unreadable.
3. A pinned key version carries its `handle` beside its `public`, so its identifier can
   be derived without interpreting the key and matches the identifier in a custody
   claim.
4. A statement is checked in two passes: more than half of the old fleet key is verified
   over the raw bytes before the body is parsed, then the full rule after.
5. `issued` is only compared with the statement before, never with a clock.
6. Banning a label that is not admitted now is refused, so a mistyped ban fails loudly.
7. A tool name maps to at most one admitted label per engine kind. The names of a banned
   label may be admitted again under a new label.
8. An empty log has position serial 0 with the anchor as its digest, so a node of
   another fleet shows as diverged.
9. Only a fetched and fully checked statement moves a node or stops it; a claimed
   position does neither. "Behind" exists on a connection and against a request's
   `fleet` field, not as a standing condition.
10. Nodes whose logs have diverged do not converse. Ending a fork is the owner's manual
    act on each node; pqp has no command that removes a statement.
11. An unreadable statement can occupy `held/` only with a verified majority of the
    prior fleet key. The staged pair suspends operations. The node can still
    exchange verified statements. Clear the slot once the pair is resolved.
12. A node checks its whole log from the anchor at every start.
13. Limits: 4 MiB for a body, 64 KiB for a signatures file.
14. A signature by a version the statement bans is never required. Before the body is
    read it counts toward the majority if it verifies; after, it is not looked at.
15. The names of the statement checks (`too-large` and the rest) are local diagnostics.
    They are not request reason codes.
16. `pqp-agent fleet payload` prints which versions must sign, so the owner does not
    work the rule out by hand.
17. A fleet key version leaves only by a ban of its algorithm, as the philosophy states.
    There is no way to remove one version and keep its algorithm.

## Not verified

- That a signature made by the OpenSSL command above verifies in the Rust crates pqp
  will use has been read from the documentation of both sides
  (`../vendor/builtin-crypto.md`, section 2.7) and not run; no Rust was built. The first
  test that settles it belongs to `testing.md`.
- The public key lengths this file checks (32, 1952, 32, and 1216 bytes) are as measured
  with OpenSSL 3.5.10 in `../vendor/builtin-crypto.md`, section 3, except the X-Wing
  length, which is from its specification as cited there.
