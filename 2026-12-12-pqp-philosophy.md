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

("Key server" in the owner's words could mean a service that holds private keys and
signs on request, or a server that publishes public keys. Both fit as plugs; which was
meant is not settled.)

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
