# pqp: philosophy draft

Second version, 2026-12-12. An exploration of the design space with the owner, not a
settled position; the owner's words: "we're exploring the design space rather than trying
to pin down everything from the get go. My assumptions could also be wrong or challenged
by a better way." The design draft `2026-12-12-pqp-design.md` (same folder) is on hold
until this settles.

The first version of this file (commit `e6777db`) is withdrawn. It had pqp rely on the
`gpg` and `ssh` installed on every machine, which makes every machine's installed
software the thing to replace when an algorithm falls.

## The test

chakrit, 2026-12-12, verbatim:

> Can pqp the tool itself survive quantum key cracks or the latest frontier model
> cracking rsa or elliptic curve without requiring a whole-system update. Think about if
> pqp is deployed network-wide on 100s of servers. How can we design this in such a way
> that a request to "update all key algorithms" can we done in one simple command. Think
> extermem pluggability and mesh support. Perhaps pqp DO provide some key algorithms to
> start with BUT it perhaps would work more by relaying/relaying commands/implementations
> rather than trying to implement them.

> i'm more thinking that we might not be able to avoid depending on gpg or ssh binaries.
> think about it like this there are two parts to this: the infrastructure, and the
> actual crpytographic operation. the first is pqp's main selling point, the second is a
> pluggable thing that we could just depend on existing gpg or perhaps age or sops or
> some key server implementation,

Earlier the same day, still in force: "the post-quantum part is kinda a nice-to-have the
higher level philosophy is to bring new tooling into the new era first and divorce the
key algorithms required from the operational software"; "match against the latest and
greatest gpg and ssh, don't base off my machine's"; approval "is just one operation in
the mesh. it must be pluggable and switchable as much as make sense. think how
cryptography work in this case as well."

## Two parts

| Part                    | What it is                                                    | Who makes it        |
|-------------------------|---------------------------------------------------------------|---------------------|
| Infrastructure          | The mesh: nodes, naming, routing, who is asking, policy, approval, the record, and the fleet's choice of algorithms | pqp; this is the product |
| Cryptographic operation | Generating a key, signing, verifying, encrypting, decrypting  | an *engine*: a plug that wraps an existing implementation |

An **engine** is a plug that performs cryptographic operations by driving something that
already exists: the `gpg` binary, OpenSSH's key tools, `age`, a key server. pqp may ship
a small engine of its own to start with. pqp writes no cryptography beyond that.

A key server is a plug in both of its senses, a service that holds private keys and
signs on request, and a server that publishes public keys. The owner, 2026-12-12: "key
server is both. pluggability remember? that distinction don't really matter".

## Tenets

1. **pqp is the infrastructure.** Its value is everything around the operation, not the
   operation.
2. **Engines are on some nodes, not on every node.** The mesh relays an operation to a
   node that has a suitable engine, and custody of the key where the operation needs the
   private half. A machine with only pqp installed can still sign, verify, encrypt, and
   decrypt.
3. **Algorithms are not installed fleet-wide; the mesh supplies them.** No machine's
   ability to take part depends on which algorithms its own software knows.
4. **The fleet's algorithm choice is one piece of mesh state.** A single signed statement
   says which algorithms are in force for which purpose. One command changes it. The
   mesh carries out what follows: new versions of each key at the nodes that hold them,
   publishing the new public halves, re-wrapping what was wrapped, retiring the old.
5. **A fallen algorithm is repaired at the engines.** Replace or add an engine on the few
   nodes that have one, then issue the one command. The hundreds of other machines do not
   change.
6. **Names outlive algorithms, engines, and machines.** Tools and people refer to a key
   by a logical name. Which algorithm, which engine, and which machine serve it today
   are the mesh's business.
7. **Everything is a plug**, replaceable without touching the rest: the *front* a tool
   calls at the point of use, the *engine* that does the operation, the *link* between
   nodes, the *surface* where the owner approves.
8. **pqp protects itself with the same engines.** Its own identities and links are keys
   like any other, so the one command moves pqp too. What that cannot cover is under
   "Open tensions", item 4.
9. **The node that performs the operation enforces policy**, deny by default.
10. **Compatible with the latest upstream GnuPG and OpenSSH.** The fronts accept what
    those tools accept at the point of use, and the engines drive the real ones.

Proposed and not yet confirmed by the owner: every actor (node, owner, AI agent) is a
key; a permission is a signature; an approval is the owner's key signing the request,
and the terminal, phone, or hardware touch where that happens is a plug.

## What one command has to reach

An algorithm lives in five places. The command reaches the first three inside the fleet.

| Where the algorithm lives                          | Reached by the one command                  |
|----------------------------------------------------|---------------------------------------------|
| Key material                                       | yes: new key versions under the same names  |
| The code that performs operations                  | yes, because it is only in engines          |
| pqp's own identities and links                     | yes, down to the anchor (tension 4)         |
| Artifacts already made (old signatures, old ciphertext) | partly: re-sign and re-wrap what pqp can find; ciphertext an attacker already copied stays exposed |
| The other side outside the fleet (GitHub, a server pqp is not on) | no: they must accept the new algorithm themselves |

## Reference scenario

Given by the owner on 2026-12-12 as a test that exercises the parts:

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

Four parties are on three machines: the owner and the hardware key on `lz49`, the AI
agent that asks on `ga42`, the work on `gz44`. Traced through the tenets:

1. The pqp node on `lz49` sees the YubiKey and tells the mesh it can serve that key.
2. The owner tells an AI agent on `ga42` to encrypt and sign the image. That agent is a
   named principal.
3. The agent queues the job for `gz44` through Dagu and sends a **ticket** with it: a
   short-lived grant, signed by the agent's own key, saying this one job may ask for one
   signature with that key.
4. On `gz44` an engine (the real `gpg` or `age`) does the heavy work on the 10 GB where
   the file is. Encrypting needs only the recipient's public half, which it gets from
   the mesh by name. For the signature it hashes the file.
5. The engine reaches the one step that needs the private key and asks what it believes
   is its own key agent. That is the pqp node on `gz44`. The job presents the ticket.
6. The `gz44` node finds the key on `lz49` and sends the digest, the ticket, and the
   job's description of what is being signed.
7. The `lz49` node checks that `gz44` may ask, that the ticket is genuine and traces to
   an AI agent the owner's policy allows, and asks the owner, who is sitting there. The
   touch on the YubiKey is the approval. The YubiKey signs.
8. The signature returns to `gz44`; the engine finishes the artifact. `lz49` records who
   asked, through which job, and what was approved.

A ticket, a digest, and a signature cross the mesh. The 10 GB never leaves `gz44`.

### What the scenario suggests

- **Work goes to where an engine is; the key step goes to where the key is.** Moving the
  work is not pqp's job (Dagu did it). pqp moves only the step that needs the private
  key. This points tensions 1 and 2 toward: engines sit beside the data, pqp neither
  ships bulk data nor delivers engines.
- **Existing tools already cut at the right place.** `gpg` hands the private-key step to
  its agent, `age` to a plugin, OpenSSH's tools to `ssh-agent`. pqp sits at that cut, so
  it carries the step without understanding the format. This points tension 6 toward the
  tool's own cut rather than a neutral set of operations.
- **An engine beside the data holds no private keys.** Only the node with the hardware
  does. This eases tension 5.
- **Identity has to travel with the work** (new, tension 7).
- **A new algorithm is needed in two engines** (new, tension 8).

### What the scenario does not exercise

The one command that changes the fleet's algorithms, the anchor behind it, and `pqssh`.
Swapping the YubiKey for a newer one and running the same job unchanged would exercise
the first in miniature: the key's name stays, its version and algorithm change.

## Open tensions

These are the design space still to explore. None is decided.

1. **Relay the operation, or deliver the engine.** Relaying keeps machines thin, but
   then verifying a signature is a network call and the answer is believed on the engine
   node's word. Delivering an engine to a machine avoids that, but turns pqp into a
   software distributor. Both could exist, chosen by policy.
2. **Large inputs.** Relaying a whole command sends its input to the engine node. A
   commit is small; a large file is not. Splitting the work so only a digest travels
   needs pqp to understand the format, which is the cryptography it is not supposed to
   write.
3. **What `pqssh` relays.** SSH is a live connection whose encryption is done by the
   `ssh` and `sshd` on both ends, on every server. Three shapes: relay only the key
   operation (as `ssh-agent` does), which leaves the connection's algorithms in the
   installed OpenSSH; relay the connection through an engine node; or make `pqssh` remote
   access over the mesh itself.
4. **The anchor.** The command that changes algorithms must itself be believed. If what
   protects it is the algorithm that just fell, an attacker can issue it. Something small
   and fixed has to survive the break. First idea: require several unrelated algorithms
   to agree, one of them resting on hash functions alone.
5. **Engine nodes concentrate risk.** They hold keys and do all the work, so they are the
   target and the single point of failure. Several of them, and policy on which may serve
   what.
6. **How an engine is asked.** Relay the tool's own command line as it was typed (no
   translation, but tied to that tool), or a small neutral set of operations each engine
   translates (portable across engines, but someone writes the translation).
7. **Identity travelling with the work.** In the reference scenario the AI agent asks on
   one machine and the work runs on another, handed over by a scheduler pqp does not
   control. The job must prove whose work it is. A signed, short-lived, narrow ticket is
   the first idea; how narrow, how it is passed, and what stops a copied ticket being
   reused are open.
8. **Two engines per algorithm.** The engine beside the data builds the artifact and the
   engine beside the key signs. Both must know the algorithm, so a new one means
   replacing engines in both places, on every machine that does heavy work.
9. **What the owner approves.** The node with the key receives a digest and a
   description written by the job. It cannot check that the digest is of the thing
   described; it trusts the machine that did the hashing.
