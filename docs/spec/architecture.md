# pqp: architecture

Status: draft. Nothing here is built. This file turns the locked philosophy
(`philosophy.md`, same folder) into a design, and is the entry point to the other spec
files. Read the philosophy first. Where the philosophy did not state a choice, this
design made it; every such choice is listed under "Decisions derived here" at the end of
the file that makes it, and the owner may strike any of them.

## Spec files

Each fact has one home. A file that needs a fact owned elsewhere links to it and does
not restate it.

| File                   | Owns                                                                  |
|------------------------|-----------------------------------------------------------------------|
| `philosophy.md`        | What pqp is and is not. Locked.                                       |
| `architecture.md`      | The parts, how they fit, the vocabulary, the fixed conventions        |
| `shipped-algorithms.md`| The algorithms pqp contains, their encodings, node keys, sealing      |
| `fleet.md`             | The fleet log: statements, who must sign, the state they produce      |
| `policy.md`            | Rules, custody permissions, how a request is judged                   |
| `keys.md`              | Key names, versions, custody, the management verbs                    |
| `requests.md`          | The request, its signatures, approval, the answer, the record         |
| `link.md`              | Connections between nodes, their protection, gossip, routing, streams |
| `engines.md`           | What an engine is to pqp; dialects; what every adapter must do        |
| `gpg.md`               | The GnuPG adapter and the `pqp` program                               |
| `openssh.md`           | The OpenSSH adapter and the `pqssh` program                           |
| `agent.md`             | `pqp-agent`: configuration, files, local socket, commands, approval   |
| `crate.md`             | Code layout, modules, dependencies                                    |
| `testing.md`           | Test layers and the compatibility contract with the real tools        |
| `build-plan.md`        | The order to build in, one slice at a time, with acceptance checks    |

Verified facts about third-party tools live in `../vendor/` (GnuPG, OpenSSH, the
built-in cryptography crates and OpenSSL, age and key servers).

## Vocabulary

"Agent" alone always means the `pqp-agent` program. An AI is always an "AI agent".

| Term             | Meaning                                                                    |
|------------------|----------------------------------------------------------------------------|
| Fleet            | All the nodes that follow one fleet key                                    |
| Owner            | The person who holds the fleet key and whose key gives approvals           |
| Node             | A machine running `pqp-agent`, enrolled in the fleet                       |
| Fleet key        | The owner's key that signs the fleet's rules; it has several versions      |
| Fleet log        | The append-only chain of statements the fleet key has signed               |
| Fleet state      | What the fleet log adds up to: algorithms, nodes, pinned keys, policy      |
| Key name         | The logical name applications and people use for a key                     |
| Version          | One key under one algorithm, belonging to a name                           |
| Algorithm label  | The fleet's own name for an algorithm, such as `ed25519` or `rsa`          |
| Engine           | An existing cryptography tool that pqp drives: GnuPG, OpenSSH              |
| Adapter          | The code in pqp that knows how to talk to one kind of engine               |
| Dialect          | A label naming one tool language that pqp carries as bytes                 |
| Handle           | The identifier a dialect uses for a key (a keygrip, an SSH public key)     |
| Custody          | A node having a key version in one of its engines right now                |
| Asker            | The key that signs a request                                               |
| Performer        | The node that carries out a request                                        |
| Receiver         | The node a request names to receive the answer                             |
| Mesh signature   | A signature over a pqp message (request, approval, outcome, advertisement) |
| Pinned key       | A key name whose versions are fixed in the fleet log                       |
| Key step         | The operation shape where only a digest or wrapped key crosses the mesh    |
| Stream           | The operation shape where input and output flow across the mesh            |
| Front            | `pqp` or `pqssh`: the program a person or application runs                 |
| Approval surface | A program through which the owner consents to a request                    |
| Record           | Each node's append-only log of the requests it handled and their outcomes  |

## The parts

Three programs are built from one Rust package. `pqp` and `pqssh` are fronts: short-lived
programs with the command lines of `gpg` and `ssh`. `pqp-agent` is the long-running
program on every node; it also carries the commands that manage the mesh.

```
            asking node                                  performing node
 ┌──────────────────────────────────┐          ┌──────────────────────────────────┐
 │ application (git, a job, a shell)│          │                                  │
 │        │ runs                    │          │          key holder              │
 │        ▼                         │          │  (gpg-agent, ssh-agent, a card)  │
 │   pqp / pqssh  (front)           │          │              ▲ the tool's own    │
 │        │ runs the real tool      │          │              │ private-key step  │
 │        ▼                         │          │              │                   │
 │   gpg / ssh  (bulk work here)    │          │                                  │
 │        │ private-key step        │          │                                  │
 │        ▼                         │ request  │                                  │
 │   pqp-agent ─────────────────────┼─────────▶│   pqp-agent                      │
 │   serves the tool's key socket   │◀─────────┼── checks policy, asks approval,  │
 │   routes by key, signs or has    │  sealed  │   replays the step, records      │
 │   the front sign the request     │  answer  │                                  │
 └──────────────────────────────────┘          └──────────────────────────────────┘
```

One node can be both sides at once; then `pqp-agent` runs the performing side on its own
request directly, with every check and no network connection.

On each node an engine has up to two sides, configured separately (`engines.md`):

- **Data side.** The tool's program beside the data (`gpg`, `ssh`). It does the bulk
  work and holds only public keys. A node with a data side can run the tool for its own
  fronts and can serve streams for other nodes.
- **Key side.** The thing that holds private keys and performs the private-key step
  (`gpg-agent` with its key store or a card, `ssh-agent`). A node with a key side can
  have custody.

`pqp-agent` stands on the cut each tool already has between the two sides. On the asking
node it serves the socket the tool's data side expects its key side on. On the performing
node it is a client of the real key side. Between the two nodes it carries the tool's own
messages as bytes, labelled with their dialect.

## What is built in and what is plugged

| Built into pqp                                             | Plugged                                      |
|------------------------------------------------------------|----------------------------------------------|
| Verifying fleet statements (`shipped-algorithms.md`)       | Engines: GnuPG, OpenSSH; later age and others |
| Protecting connections, including each node's own key      | Links: how two nodes reach each other        |
| Framing, gossip, routing, policy, approval flow, the record | Approval surfaces: how the owner consents    |

A plug has code in pqp only for its kind: the GnuPG adapter knows the framing and the
verbs of the `gpg`-to-`gpg-agent` conversation, and nothing about any algorithm. A new
algorithm in an existing tool needs no change in pqp. A new kind of tool needs a new
adapter.

The first link is a direct TCP connection between two nodes that can reach each other,
as on a tailnet. The first approval surface is a terminal command. Each has one
implementation, so neither is behind an interface yet; `link.md` and `agent.md` say
where the second one attaches.

## The fleet log

Everything every node must agree on is in the fleet log: which algorithms are admitted
and which are banned, the fleet key's own versions, the enrolled nodes and their keys,
the pinned keys, and the policy. It is a chain of statements, each naming the one before
it, each signed by the fleet key. A node holds the whole chain and derives the fleet
state by reading it in order.

A statement counts when every fleet key version allowed before it has signed it, except
versions whose algorithm the statement itself bans, and the signers are more than half
of the versions allowed before it. The second condition is what stops someone who has
broken one algorithm from banning all the sound ones in a single statement. `fleet.md`
has the exact rule.

The log is not secret and verifies itself from its first statement, so any node gives it
to anyone who connects, before knowing who they are. A node that learns of a newer
statement fetches and checks it before doing anything else. That is how a ban reaches
every node: no operation proceeds on a node that knows it is behind.

The fleet key signs with tools outside pqp. pqp prints the bytes to sign, accepts the
signatures, verifies them, and spreads the statement.

## Keys

A key name has versions. A version is identified by a digest of its handle, so two
holders can never give the same identifier to different keys. Where a name's versions
come from depends on whether the name is pinned:

| Kind       | Versions come from                                    | Used for                           |
|------------|-------------------------------------------------------|------------------------------------|
| Fleet key  | The fleet log                                         | Signing statements                 |
| Node key   | The fleet log (enrollment); named `node/<node name>`  | Connections, the node's own mesh signatures, sealed answers |
| Pinned key | The fleet log                                         | Any key that signs requests or approvals |
| Other keys | Custody claims by nodes that policy lets hold the name | What applications sign and decrypt with |

Every mesh signature must be checkable against the fleet log alone, so askers and
approvers are pinned keys. For unpinned names, the first custody node in policy
owns generation, rotation and signing. Its durable history determines the current
version. Other holders can serve permitted decryption and publication. Ordinary
rotation still needs no fleet key.

**One rule for all signing names.** A signature by a name counts only when every allowed
version of that name has signed. A version is allowed when the fleet state lists it and
its algorithm is admitted and not banned. A name with one version signs once. A name
with versions under two algorithms survives the break of either, and survives the ban of
either without being re-issued. This is the philosophy's fleet-key rule applied to every
key that signs a mesh message.

Each node reports its custody and its engines in a signed advertisement that spreads
through the fleet (`link.md`). From the advertisements every node knows, without asking,
which nodes hold which key versions, which nodes have which engines, and which
algorithms each engine supports. The reports the philosophy asks for are read from this
table.

## Zero trust

Owner, 2026-12-20: "ok i want zero trust added in where make sense."

The following boundaries are derived design decisions. The owner provisions the
anchor independently and controls the fleet signing keys. Each node trusts its OS
to isolate workloads, the key holder to guard its key and a selected stream host
with the plaintext it processes. Neither a network location nor enrollment grants
permission to perform an operation.

- Expose only the local capabilities a workload needs (`agent.md`). Keep node use,
  administration and owner decisions separate. A request from the same machine
  goes through the same performer checks.
- Authenticate the signed intent independently of the carrier. One policy entry
  must authorize the asker, operation, resource, performer and result destination
  together (`policy.md`). Each nested operation needs its own authorization.
- Use gossip for discovery. An unpinned key's designated writer keeps its signing
  history across outages (`keys.md`). An absent writer means signing is unavailable.
- Apply verified changes at dispatch and release, including during approval and
  streaming (`requests.md`). A partition can hide a new decision. Matching local
  histories prove agreement only up to the position checked (`fleet.md`).
- Keep private inputs within the authorized roles. Preserve the signed evidence
  locally and restrict who may read it. A compromised holder or stream endpoint
  can misuse what it already possesses. Revocation only limits future access.

## Cluster updates

Target behavior. During an update the old and new clusters are separate. Each
node has a thin local proxy that routes work to a controller. The controller
performs the work. Controllers for both clusters may coexist on a node. State
is continuous across the handoff. The new cluster may shut down old clusters.

On each node, the old controller stops accepting requests before giving up the
state lock. The replacement must acquire that lock and complete the startup
checks in `agent.md`, including custody and single-use history, before the proxy
routes work to it. If the handoff breaks, that node stays unavailable until
recovery succeeds. The two controllers never write concurrently. Changing the
custody writer to a different node still requires the handoff in `keys.md`.

The owner's concern about failed security-critical updates was recorded on 2026-12-20.

> what's the best way? consider that interrupted operations may also mean an
> insecure system as well

If the replacement cannot safely take over, mark the affected cluster vulnerable,
alert an operator and refuse new work. An operation already underway may proceed
to a safe stopping point only when the flaw permits those steps. Otherwise
withhold the result, preserve the record and treat any uncertain effect as
unknown. Never retry it automatically. The dispatch and release checks in
`requests.md` still apply.

An outdated returning node updates itself before serving. Its absence does
not block the rest of the cluster. An operation requiring a key available
only on that node remains unavailable.

## A request

A request is a JSON document, signed as the exact bytes that were sent. It carries:

| Field         | Meaning                                                                  |
|---------------|--------------------------------------------------------------------------|
| `id`          | 128 random bits; a performer never accepts the same `id` twice           |
| `asker`       | The key name that asks                                                   |
| `key`         | The key name and version the operation is on (absent for a stream)       |
| `operation`   | `sign`, `decrypt`, `stream`, `approve`, `generate`, `rotate`, `retire`, `publish` |
| `dialect`     | The label of the tool language `input` is written in                     |
| `input`       | The tool's own bytes: a private-key step, a command line, or parameters  |
| `performer`   | The node chosen to carry it out                                          |
| `receiver`    | The node authorized to receive the answer                                |
| `parent`      | Digest of the stream request, present only for a nested key step         |
| `expires`     | When it stops being acceptable                                           |
| `fleet`       | The fleet log position the asking node had                               |
| `description` | The asker's own words about what this is for; always shown as a claim    |

The asking `pqp-agent` picks the performer by key and writes it into the request before
it is signed. An application never names a machine; the request does, so that a copy of
it cannot be performed a second time by another node that holds the same key.

Life of a key step, the common case:

1. An application runs a front (`pqp --detach-sign`, or `git` configured to call `pqp`).
2. The front tells the local `pqp-agent` which key it asks as, then runs the real tool.
3. The tool does its bulk work and sends its private-key step to what it takes for its
   own key holder; that is `pqp-agent`.
4. `pqp-agent` finds the key name and version for the handle in the step, picks a
   performer from the advertisements, and builds the request around the step's bytes.
5. The asker signs the request. When the asker is a pinned key, the front signs it with
   the tool that holds that key. Asking without a named key requires local permission
   to use the node identity.
6. `pqp-agent` connects to the performer and sends the signed request.
7. The performer checks, in this order and refusing at the first failure: the request
   is well formed and addressed to it; its own fleet state is not behind the request's;
   the request is unexpired and unseen; the asker's signature counts; the key is in its
   custody and no algorithm involved is banned; the step's bytes match what the request
   says; a policy rule allows it; and the approval that rule asks for is present.
   `requests.md` has the exact list.
8. Where approval is missing, the performer asks for it: an `approve` request, itself an
   ordinary request, routed to a node that holds the approver's key and has an approval
   surface attached. The owner consents there and the approver's key signs the original
   request. The performer verifies that signature like any other.
9. The performer replays the step to its key side, seals the answer to the receiver's
   node key, writes the request and the outcome to its record, and replies.
10. The receiving `pqp-agent` opens the answer and hands it to the waiting tool, which
    finishes as if its own key holder had answered.

`requests.md` owns the exact format, the checks, and the answer.

## The two shapes, management, and approval

| Operation                     | What crosses                                         | Performer needs            |
|-------------------------------|------------------------------------------------------|----------------------------|
| `sign`, `decrypt` (key step)  | One request with a small input; one sealed answer    | Custody of the key version |
| `stream`                      | The tool's command line, then input and output as they flow, then the tool's own exit status | The tool's data side |
| `generate`, `rotate`, `retire`, `publish` | One request with parameters; one answer    | A key side that holds, or may hold, the name |
| `approve`                     | The request to approve; the approver's signature back | Custody of the approver's key and an attached approval surface |

A front chooses the shape by what the local node has. With the tool's data side present
it runs the tool locally and only key steps cross. Without it, the front sends the same
command line as a stream to a node that has the data side and allows this asker to
stream to it. The application can force either with the environment variable
`PQP_SHAPE` (`gpg.md`, `openssh.md`).

When a tool running for a stream reaches its own private-key step on the serving node,
that step becomes a new request. The asking node checks its parent, obtains separate
local consent and requests the asker's signature on those exact bytes (`link.md`).

Migrating the fleet is a loop over `rotate` requests, run from one command
(`keys.md`).

## Connections, gossip, and routing

Every exchange between two nodes runs on a protected connection (`link.md`): a key
agreement that combines two unrelated algorithms, after which both ends first compare
and complete their fleet logs, and only then prove who they are with their node keys.
A connection carries one conversation:

| Conversation | Lives                 | Carries                                               |
|--------------|-----------------------|-------------------------------------------------------|
| `gossip`     | As long as it can     | Advertisements and news of fleet statements           |
| `request`    | One request           | A signed request, then its outcome and sealed answer  |
| `stream`     | One stream            | A signed request, the flows, nested key steps, the exit status |
| `deliver`    | One answer            | A sealed answer for a receiver that is not the asking node |

Each node keeps gossip connections to the peers its configuration names. Advertisements
carry each node's addresses, so any node can connect directly to any other for a
request. Routing is a lookup in the advertisement table: the nodes that claim what the
request needs, that policy permits, in a fixed order of preference. When no node
qualifies the request fails at once with the reason.

## Reference scenario: a secret store sealed by two operators

Target behavior. A secret store runs on node X. An application runs alongside node Y.
Two operators' phones are nodes Z1 and Z2. The store stays sealed until both operators
provide their cryptographic responses.

1. The application asks the fleet for a secret through node Y. pqp routes the request
   to the store on node X.
2. The sealed store sends an unseal request. Both operators receive an unseal
   notification on their phones and can tap a button to unseal.
3. Each phone sends its cryptographic unseal response back to the store. The store
   uses both responses to derive the key that unseals the secret.
4. The store sends the secret back to node Y over the protected pqp mesh. The
   application receives and uses it.

The application sees one request and one secret returned. The unseal requests, phone
notifications, and key derivation are internal to the flow.

The store owns the two-operator requirement. It binds both distinct responses to
one unseal transaction, store, recipient and expiry, rejects duplicates and releases
nothing on a partial result. A list of alternative policy approvers cannot express
this requirement. The store protocol and phone adapter remain application work.

## The record

A performer writes one entry per request it received and judged: the signed request with
its approvals, and the outcome, signed by the node. Refusals are recorded too. The
record is also what makes an `id` single-use across restarts. `requests.md` owns the
format.

## The switch

| Act     | How it happens here                                                             |
|---------|---------------------------------------------------------------------------------|
| Ban     | The owner issues a fleet statement banning an algorithm label. Each node applies it the moment it has the statement: it performs no operation with a key under that label and counts no signature under it. Custody claims under it stay visible in reports, marked banned. The two things still accepted for such a key are `rotate` and `retire`, which do not use it; they are how a fleet leaves the algorithm. Nothing is installed. |
| Plug    | The operator installs or upgrades tools where needed and admits the replacement algorithm in a statement that names it for each tool. `pqp-agent engines` shows which nodes can now use it. |
| Migrate | `pqp-agent migrate` consults each unpinned name's writer, rotates banned current versions and reports unresolved names (`keys.md`). |

Keys that sign mesh messages (nodes, askers, approvers) are pinned, so replacing theirs
is a fleet statement. An operator who enrolls each of them under two algorithms ahead of
time loses nothing at the ban.

## Fixed conventions

These hold in every spec file.

- **Signed bytes.** A signature is over the ASCII line `pqp-v1 <kind>` followed by a
  newline and then the payload exactly as transmitted or stored. Kinds: `statement`,
  `request`, `approval`, `outcome`, `advert`, `handshake`. A payload is read before its
  signature is checked only to find who claims to have signed it; nothing in it is
  acted on until that signature counts. A payload is never re-encoded to check its
  signature.
- **Mesh signature.** A JSON object with `key` (name), `version`, `form`, and `value`.
  Forms: `pqp` (a raw signature under a shipped algorithm, for node keys), `sshsig`
  (made and checked by OpenSSH's tools), `openpgp` (made and checked by GnuPG's tools).
  `shipped-algorithms.md`, `openssh.md`, and `gpg.md` each define their own form.
- **Encodings.** Messages between programs are JSON. Binary values inside JSON are
  base64 with padding. Files a person writes or signs are TOML. Times are RFC 3339 in
  UTC with second precision. Digests are written `sha256:` followed by lowercase hex.
- **Unknown input is refused.** A signed document with a field this version does not
  know is refused, not skimmed. A node that holds a validly signed fleet statement it
  cannot read stops performing operations and says that it needs a newer pqp.
- **Names.** Node names match `[a-z0-9-]{1,32}`. Key names match
  `[a-z0-9][a-z0-9._/-]{0,63}`; the prefix `node/` is reserved for node keys.
  Algorithm labels match `[a-z0-9-]{1,32}`. A version identifier is the first 32
  lowercase hex characters of the SHA-256 of the version's handle.
- **Dialect labels.**

  | Label        | Engine kind | Used for                               |
  |--------------|-------------|----------------------------------------|
  | `gpg-agent`  | `gpg`       | Key steps                              |
  | `gpg`        | `gpg`       | Streams; management                    |
  | `openpgp`    | `gpg`       | Mesh signature form                    |
  | `ssh-agent`  | `openssh`   | Key steps                              |
  | `ssh`        | `openssh`   | Streams                                |
  | `ssh-keygen` | `openssh`   | Management                             |
  | `sshsig`     | `openssh`   | Mesh signature form                    |
  | `pqp`        | built in    | Mesh signature form of node keys       |

- **No runtime.** `pqp-agent` uses threads and blocking I/O from the standard library.
  It has no async runtime.
- **Limits are constants.** Timeouts, lifetimes, and sizes are fixed values in the spec
  file that owns them, each with its basis. None is configurable.

## Limits, in addition to the philosophy's

- Approval is per request. There is no "approve for a while"; a workload that needs many
  operations is given a rule without approval, or its owner consents many times.
- The front may choose another performer only before any request bytes are sent.
  After transmission begins, a lost reply means completion is unknown. Never retry
  automatically. The performer durably consumes each accepted request ID once.
- The link assumes every node can connect to every other. Reaching a node through a
  third one is not designed.
- The connection handshake is pqp's own arrangement of published parts: HPKE with the
  X-Wing hybrid for the keys, signatures over the transcript for identity (`link.md`).
  The arrangement has had no outside review, and the post-quantum crates it uses say of
  themselves that they have never been audited (`../vendor/builtin-crypto.md`).
- Each node's record is local. Reading all records from one place is not designed.

## Decisions derived here

The philosophy did not state these. Strike any.

1. `pqp` and `pqssh` only take the command lines of `gpg` and `ssh`. Every command that
   manages the mesh belongs to `pqp-agent` (`pqp-agent status`, `pqp-agent fleet …`), so
   no word is ever ambiguous between pqp and the tool it stands in for.
2. Fleet rules are one append-only chain of signed statements, and policy is part of it,
   so every node has the same policy and nothing else needs to be kept in step.
3. A statement needs the signatures of more than half of the fleet key versions allowed
   before it, in addition to the philosophy's rule. Without this, a statement banning
   two algorithms at once would need only the third signature.
4. The fleet key signs with tools outside pqp; pqp only verifies. The documented tool is
   the OpenSSL command line.
5. Link protection includes each node's own key. pqp creates it, signs with it, and
   opens answers sealed to it. This is the only private key pqp ever holds, and it is
   what lets a machine with no engine at all take part. The owner, 2026-12-13, asked
   whether this goes beyond the philosophy's "the link protection, and nothing else":
   "so how does link protection work when nodes have no key again?" and "i'm being
   sarcastic".
6. A signature by any name needs every allowed version of that name. One rule covers the
   fleet key, node keys, askers, and approvers.
7. Keys that sign requests or approvals are pinned in the fleet log. Other keys get
   their versions from holders that policy permits, so rotating them needs no fleet key.
8. A version identifier is derived from the key itself, not counted.
9. A request names its performer and its receiver, both nodes. The asking node chooses
   the performer by key; the application never does.
10. Approval is an operation: the performer asks a node that holds the approver's key,
    and that node's approval surface asks the owner. Each request is approved singly.
11. The asker's signature is made by the front, in the asking process, with the tool
    that holds the asker's key. `pqp-agent` never needs an asker's private key. A caller
    that names no asker needs explicit permission to ask as the node.
12. A private-key step that arises on a node serving a stream is signed by the stream's
    asker only after separate consent for the exact nested request.
13. Nodes connect directly to each other for each request; advertisements spread by
    gossip. There is no relaying of requests through other nodes.
14. The first link is direct TCP, taken from the philosophy's example of "direct
    connections over a tailnet".
15. Connections and sealed answers both use one published construction, HPKE with the
    X-Wing hybrid of ML-KEM-768 and X25519, so pqp writes no key schedule of its own.
    The hybrid is fixed: banning one of its two algorithms changes nothing on the wire
    and is reported as reduced margin until a pqp upgrade restores it.
16. Algorithms are labels that the fleet log defines, together with the names each tool
    uses for them. pqp contains no table of algorithms for engines.
17. The drafts in `../scratch/` are superseded. Their roles (front-end, consumer,
    holder, approver), their per-principal sockets, their in-program OpenPGP
    implementation, and their `age-plugin-pqp` binary are not part of this design.

## Not designed

- An adapter for age, sops, or a key server. `../vendor/age-and-key-servers.md` records
  that their cuts fit the same model.
- Approval surfaces other than the terminal.
- A link for nodes that cannot reach each other directly.
- Reading records across the fleet.
- A licence for the repository.
