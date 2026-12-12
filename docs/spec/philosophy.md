# pqp: philosophy

**Locked by the owner on 2026-12-12:** "Ok i like this. lock this in and /ace-save punt
the full spec/architecture design for next session. lock down the philosophies and
thinking first". This document governs all design work on pqp. Change it only on the
owner's word.

Each position is either the owner's own words (quoted under "The owner's words") or a
decision derived from them and accepted with the lock (listed under "Decisions derived
here"). The specification and architecture derived from it are the other files in this
folder, starting at `architecture.md`. The design draft that predates this philosophy is
kept at `../scratch/2026-12-12-design-draft.md` and is not current.

## Thesis

pqp is the substrate that makes cryptography operationally easy across many machines. It
is not a cryptography tool. Existing implementations (gpg, OpenSSH's tools, age, key
servers, hardware keys) do the cryptographic work; pqp connects whoever needs an
operation to whatever can perform it, and knows who asked, whether they may, and what
happened.

The test it must pass: an algorithm is declared unsafe, on a fleet of hundreds of
machines, and the fleet keeps working and moves to a replacement without reinstalling
software everywhere.

## Three layers

| Layer           | What it is                                                           | Examples                                    |
|-----------------|----------------------------------------------------------------------|---------------------------------------------|
| Applications    | Programs that use pqp to get something done; they decide what to do and how | git, git-crypt, a backup tool, a scheduled job |
| Building blocks | pqp itself                                                           | `pqp`, `pqssh`, `pqp-agent`                 |
| Plugs           | What pqp stands on, each replaceable                                 | engines, links, approval surfaces           |

Where something belongs: a decision about what to do with cryptography is an
application's or the operator's. A capability every application would need is pqp's.
pqp offers capabilities and never chooses among them.

## Building blocks

**Keys have names.** Applications and people refer to a key by a logical name. A name
has versions; each version is one key under one algorithm, held somewhere. Names outlive
algorithms, engines, and machines.

**Every actor is a key.** A node, the owner, and each AI agent is a key. There is no
other kind of identity.

**A request is a signed message.** It names a key, an operation, the input, who is to
receive the answer, and when it expires; it is used once; it is signed by the key of
whoever asks. It is valid wherever it arrives from and whoever carries it. A secret
answer is encrypted to the receiver the request names, so a copied request is useless to
the copier.

**Two shapes of operation.** The application picks.

| Shape    | What crosses the mesh                                   | Fits when                               |
|----------|---------------------------------------------------------|-----------------------------------------|
| Key step | A digest or wrapped key out; a signature or key back    | An engine sits beside the data          |
| Stream   | Input flows to a node with an engine; output flows back as it is produced | The asking machine has no engine |

A stream ends with the engine's own success or failure, passed on unchanged, so cut-off
output is never mistaken for a complete result.

**Routing by key.** A request goes to a node that currently has what it needs: custody of
that key version, or an engine that speaks the request's dialect. Never to a named
machine.

**Enforcement where the operation happens.** The node that performs an operation checks
policy first, and refuses when no rule allows it.

**Approval is a signature.** Where policy asks for the owner's approval, the owner's key
signs the request. Where and how the owner does that (a terminal, a phone, a touch on a
hardware key) is a plug.

**Key management is an operation too.** Generate, rotate, retire, and publish are
addressed to a key name and carried out by whatever holds the key, in its own way.

**A record.** Every node that performs an operation records the signed request and the
outcome.

**Bans.** Which algorithms are allowed is one fleet-wide statement. Every node refuses
any operation under a banned algorithm.

## Plugs

| Plug             | What it does                                                    | Examples                                          |
|------------------|-----------------------------------------------------------------|---------------------------------------------------|
| Engine           | Performs cryptographic operations and key management by driving an existing implementation | gpg, OpenSSH's key tools, age, a key server, a hardware key |
| Link             | Carries requests and streams between nodes                      | direct connections over a tailnet                 |
| Approval surface | Lets the owner's key sign an approval                           | terminal prompt, phone, hardware touch            |

Installing a plug on a machine is operations work, outside pqp. pqp reports which nodes
have which engines and which algorithms each supports, so the operator can see where
plugging is needed.

**pqp does not translate.** An engine is asked in its own tool's language: at the cut the
tool already has between its bulk work and its private-key step (gpg to its agent, age to
a plugin, OpenSSH to `ssh-agent`), or as the tool's own command line for a stream. pqp
carries that as bytes with a label naming the dialect. This is what keeps pqp unchanged
when an algorithm changes: only the engines at the two ends need to know it.

## The switch

| Act     | The operator                                              | The mesh                                                        |
|---------|-----------------------------------------------------------|-----------------------------------------------------------------|
| Ban     | Declares an algorithm unsafe                              | Every node refuses it from then on; nothing needs installing    |
| Plug    | Installs engines for a replacement where needed (not pqp) | Reports where the replacement is now available                  |
| Migrate | Asks the fleet to move                                    | Relays "rotate" to whatever holds each key; each makes a new version under the same name; pqp reports which keys remain |

Telling applications that a key changed, and re-encrypting data they stored, is the
operator's work. What no switch reaches: ciphertext an attacker already copied, and
parties outside the fleet, who must accept the new algorithm themselves.

## What pqp itself must contain

Two jobs cannot be handed to an engine on another node, because they are what makes
talking to another node safe. These are the algorithms pqp ships with.

1. **Checking fleet statements.** Bans, admitting an algorithm, enrolling a node, and
   policy are signed by the owner's fleet key. That key has versions under at least
   three unrelated algorithms, one resting on hash functions alone. A statement counts
   only when every allowed one of them has signed it; a ban may leave out the signature
   of the algorithm it bans. So breaking one algorithm forges nothing, and no one
   holding a broken algorithm can ban the sound ones.
2. **Protecting links.** Each link combines unrelated algorithms so that breaking one
   does not open it.

When one of these algorithms falls, the others still stand: the fleet bans it and keeps
working with no software change. Bringing the count back up to three is a normal pqp
upgrade, done without urgency. That is how pqp survives a break without a whole-system
update.

The fleet key is needed only to change the fleet's rules. Everyday operations (signing,
decrypting, authenticating, streaming) involve the key being used, the asker's key, and
the owner's approval where policy asks for it; the fleet key's versions can stay
offline. Losing one version is recoverable: the other two ban its algorithm and carry
on. Losing two leaves the mesh working exactly as configured, with no way to enroll a
node, change policy, or ban anything.

## `pqp` and `pqssh`

Both are building blocks in the way `gpg` and `ssh` are, and both offer the two shapes.

- **`pqp`** takes the command line `gpg` takes. With a gpg engine on the same machine it
  runs there, and only the private-key step goes to the mesh. Without one, the command is
  streamed to a node that has one.
- **`pqssh`** does the same for OpenSSH. The private-key step is served at the cut
  OpenSSH already has, for user keys on the client and for host keys on the server. A
  machine with no OpenSSH streams the session to a node that has one. `pqssh` is not a
  new remote-access protocol.
- **`pqp-agent`** is the long-running program on each node, named as `gpg-agent` and
  `ssh-agent` are. In this project's documents "agent" alone always means this program;
  an AI is always called an "AI agent".

## Limits, stated plainly

- A new algorithm must be known to two engines: the one beside the key and the one beside
  the data. That is plugging work on every machine that does heavy work.
- The node that holds a key sees a digest or a wrapped key and the asker's own
  description. pqp marks the description as the asker's claim. It cannot check it.
- A node that serves a stream sees the plaintext. Its policy decides who may stream to it.
- AI agents that run as one Unix user can read each other's key files. pqp tells askers
  apart by key; keeping one asker's key from another on the same machine is the
  operator's deployment choice (separate users or sandboxes), not something pqp can add.
- An engine beside the data holds no private keys; a node with a hardware key sees only
  key-sized values. Risk concentrates only where the operator puts both on one node.

## Decisions derived here

The owner's words did not state these; this document decided them, and the owner
accepted them with the lock above.

1. No "ticket" concept. A job that works for an AI agent either has its request signed by
   that AI agent's key, or is its own asker with its own key and its own rules in policy.
   How the job and the AI agent arrange that is the application's business.
2. Every actor is a key, and an approval is the owner's key signing the request.
3. A request is single-use, expires, and names who receives the answer.
4. pqp does not translate between tools; it carries each tool's own language.
5. pqp never delivers engines. It reports where they are.
6. Whether to act on streamed output before the engine reports success is the
   application's choice; pqp passes the engine's verdict on unchanged.
7. The fleet key has versions under at least three unrelated algorithms, all of which
   must sign; pqp ships verification for them and the link protection, and nothing else.
8. `pqssh` serves OpenSSH's own cut for user and host keys, and streams sessions for
   machines without OpenSSH.
9. The long-running program is `pqp-agent`.
10. Key management verbs are generate, rotate, retire, and publish.

Withdrawn from the previous version: the claim that a forged ban is harmless. Someone
holding a broken algorithm could ban the sound ones until only theirs remained. Rule 1
under "What pqp itself must contain" closes that.

Not verified, from memory: OpenSSH's server can take host keys from an agent; gpg can be
pointed at an agent other than its own; rustls offers a post-quantum key exchange only
through a provider the Rust coding rules exclude, which is a conflict to rule on when
link protection is built.

## Reference scenario

The owner's test, 2026-12-12:

> - i'm sitting w my laptop lz49, with a yubikey perhaps a hypothetical 6th version
>   yubikey 6
> - i tailnet-connect to my agent fleet on ga42
> - i told the agent to some heavy cryptographic work, perhaps encrypting a 10GB docker
>   image
> - the agent note that it should send this work to gz44 through dagu
> - the work gets picked up by dagu worker on gz44, connects to pqp mesh node somehow
> - the pqp node is one in a mesh of lz49, gz44, ga42, and a few other machine, but it
>   knows that i have yubikey plugged in lz49
> - the signing somehow is done remotely (and securely) from gz44<->lz49<->yubikey secure
>   enclave.

**Signing.** `pqp-agent` on `lz49` sees the YubiKey and tells the mesh it can serve that
key. The AI agent on `ga42` queues the job through Dagu. On `gz44` the job runs `pqp`,
which runs the gpg engine there on the 10 GB; the engine hashes the file and reaches its
private-key step, which `pqp-agent` on `gz44` turns into a request. The request is signed
by the key the job asks as (decision 1), routed to `lz49`, checked against policy,
approved by the owner's touch, signed by the YubiKey, and recorded. A request, a digest,
and a signature cross the mesh. The 10 GB stays on `gz44`.

**Decrypting.** The engine on `gz44` takes the small wrapped file key out of the file's
header; that goes to `lz49`; the YubiKey unwraps it; the file key returns encrypted to
the receiver the request named; `gz44` decrypts the 10 GB there. What returns is a
secret, so the link's secrecy matters here in a way it does not for a signature, and the
approval cannot be taken back.

**Streaming.** Had `gz44` no engine, the same `pqp` command would stream the file to a
node that has one and stream the result back.

**A newer YubiKey.** Swapping it and running the same job unchanged is the switch in
miniature: the key's name stays, its version and algorithm change, and the engines on
`lz49` and `gz44` must both know the new algorithm.

## The owner's words

chakrit, 2026-12-12, verbatim, in order:

- "this will be a multi-binary crate." "this will be implemented in rust." "it requires a
  lot of compatibility tests/work w ssh and gpg" "pqp is the gpg counterpart" "pqssh is
  the ssh counterpart" "it must be mesh-native as in : expect programs and operations to
  be split onto network components sitting on different machines etc."
- "the post-quantum part is kinda a nice-to-have the higher level philosophy is to bring
  new tooling into the new era first and divorce the key algorithms required from the
  operational software also so that for example, if i work with pqp today, i can plug in
  a post-quantum key algorithm later without having to replace every tooling in my setup
  (i.e. replace gpg replace ssh etc.)"
- "match against the latest and greatest gpg and ssh, don't base off my machine's"
- On approval: "this is just one operation in the mesh. it must be pluggable and
  switchable as much as make sense. think how cryptography work in this case as well."
- "i wonder if we can build this in such a way that the pluggability is extreme and that
  we don't even need pgp implementation in here at all just work the mesh magic"
- "match gpg/ssh style should htat be `pqp agent` instead?"
- "Can pqp the tool itself survive quantum key cracks or the latest frontier model
  cracking rsa or elliptic curve without requiring a whole-system update. Think about if
  pqp is deployed network-wide on 100s of servers. How can we design this in such a way
  that a request to "update all key algorithms" can we done in one simple command. Think
  extermem pluggability and mesh support. Perhaps pqp DO provide some key algorithms to
  start with BUT it perhaps would work more by relaying/relaying commands/implementations
  rather than trying to implement them."
- "i'm more thinking that we might not be able to avoid depending on gpg or ssh binaries.
  think about it like this there are two parts to this: the infrastructure, and the
  actual crpytographic operation. the first is pqp's main selling point, the second is a
  pluggable thing that we could just depend on existing gpg or perhaps age or sops or
  some key server implementation,"
- "key server is both. pluggability remember? that distinction don't really matter"
- "the switch is more like an external event mandating, for example, that rsa keys are no
  longer safe. so i could flip that off in the system, which perhaps would ban it from
  the mesh/network. actually installing a supported plugin is still operational work but
  pqp still help in this rewgard because one could plug a new algorithm into the mesh and
  ask all nodes to re-encrypt or some such you know what i mean? it act as a substrate
  "ether" that make this operationally easy"
- "the mesh must support those on-the-fly streaming decryption as well if possible. can't
  name a use case explicitly right now but tpretty we'll have a few."
- "we must also separate the applications of this (who chooses between the shapes) from
  the building blocks (pqp itself) the same way git-crypt make use of gpg, for example"
- On telling applications about a banned key: "This is operational work, which on my
  first reaction would be to punt this to an operator. But on second thought, it perhaps
  would be good if the pqp plugin could somehow does key management as well (i.e. relay
  "rotate key" command to a key server or a gpg setup somewhere or a remotely plugged
  yubikey etc.)"
- "a ticket does not need to be a concept on pqp isn't it? that feels like an
  application-layer thing to me."
- On whether losing fleet keys stops everyday use: ""say anything" but not to use the
  mesh?" (answered: correct, only changing the fleet's rules needs them).
- "Ok i like this. lock this in and /ace-save punt the full spec/architecture design for
  next session. lock down the philosophies and thinking first"
