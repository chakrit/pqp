# pqp: philosophy draft

Draft of 2026-12-12, for the owner to confirm or correct before any design is settled.
It replaces the "Principles" section of `2026-12-12-pqp-design.md` (same folder); the
rest of that design draft is on hold until this is settled, because most of it changes.

## What the owner said that changed the direction

chakrit, 2026-12-12, verbatim, replying to the first design draft:

- On which tool versions pqp must be compatible with: "match against the latest and
  greatest gpg and ssh, don't base off my machine's"
- On how approval prompts reach the owner: "this is just one operation in the mesh. it
  must be pluggable and switchable as much as make sense. think how cryptography work in
  this case as well."
- On which OpenPGP library to build on: "i wonder if we can build this in such a way that
  the pluggability is extreme and that we don't even need pgp implementation in here at
  all just work the mesh magic"
- On naming the daemon: "match gpg/ssh style should htat be `pqp agent` instead?"
- Earlier the same day: "the post-quantum part is kinda a nice-to-have the higher level
  philosophy is to bring new tooling into the new era first and divorce the key
  algorithms required from the operational software"

## Where the first draft went wrong

It made pqp a cryptography tool with a mesh attached: pqp replaced the `gpg` binary,
carried its own OpenPGP implementation and a table of algorithm modules, and treated
approval as a special subsystem with its own role. It was also shaped around the owner's
three machines. The owner's replies point the other way on each count.

## Thesis

**pqp is a mesh, not a cryptography tool.** GnuPG, OpenSSH, and age already separate the
program that handles formats from the program that uses the private key: `gpg` asks
`gpg-agent`, `ssh` asks `ssh-agent`, `age` asks a plugin. pqp implements none of their
formats and none of their algorithms. It plugs into those existing joins and adds what
they lack: finding the key wherever it is, knowing who is asking, policy, approval, and a
record.

## Tenets

1. **No formats, no algorithms.** pqp contains no OpenPGP, SSH, or age implementation,
   and no key algorithm for the keys it serves. The real tool at the point of use builds
   and reads the artifacts; the real custody software or hardware at the holder does the
   private-key work. pqp carries the request between them as bytes it does not interpret.
2. **Plug into joins that already exist.** Each binary in the crate fits one existing
   join of one existing tool (table below). `pqp` is the family that plugs into GnuPG;
   `pqssh` is the family that plugs into OpenSSH.
3. **Everything is an operation addressed to a key.** Signing, unwrapping, approving, and
   supplying a PIN are the same kind of thing: a request naming a key, routed to whichever
   node currently has something plugged in that can serve that key. Nothing is ever
   addressed to a machine.
4. **Every actor is a key, and every permission is a signature.** A node, the owner, and
   each AI agent is a key. A request is signed by whoever asks. An approval is the owner's
   key signing that request. "Approve once per session" is the owner's key signing a
   grant with an expiry, which any holder can check, including one that was offline when
   it was given. A holder believes signatures, not network position, and the record keeps
   them.
5. **Everything is a plug.** Three kinds, each replaceable without touching the others:
   an *adapter* faces a tool (gpg, ssh, age); a *provider* serves operations for a key (a
   real `gpg-agent`, a real `ssh-agent`, a hardware token, a terminal prompt, a phone);
   a *link* carries requests between nodes. A plug is a separate program that speaks the
   mesh protocol to the agent on its own machine, so a local plug and a remote node look
   the same to everything else.
6. **Approval is not special.** The owner is a key. A terminal prompt, a desktop
   notification, a phone, or a touch on a hardware token are providers for that key.
   Switching from one to another changes which provider is plugged in, and nothing in
   policy, holders, or tools. PIN entry is the same: a request served by a provider at
   the owner's side, with the PIN encrypted to the holder that asked.
7. **Algorithms are tags.** A new algorithm, post-quantum included, arrives when the tool
   at each end supports it. pqp does not change. pqp's own signatures and encryption go
   through the same tagged interface, so the mesh moves to a new algorithm the same way
   the keys do.
8. **The node that serves the key enforces.** Policy is checked where the provider is,
   deny by default. This and the request shape are fixed; they are what plugs are
   compatible with.
9. **Bulk data stays where the request starts.** Only key-sized values cross the mesh.
10. **Compatible with the latest upstream GnuPG and OpenSSH, proven against the real
    programs.** pqp is a general tool; the owner's machines are one deployment of it.

## The joins

| Existing join                        | pqp plugs in as                                   | Side      |
|--------------------------------------|---------------------------------------------------|-----------|
| `gpg` asks `gpg-agent`               | the agent that `gpg` talks to                     | consumer  |
| `gpg-agent` asks `pinentry`          | the pinentry, so a PIN prompt becomes a mesh request | holder |
| a real `gpg-agent` with its card     | a provider that hands it the operation            | holder    |
| `ssh` asks `ssh-agent`               | the agent that `ssh` talks to                     | consumer  |
| a real `ssh-agent` or token          | a provider that hands it the operation            | holder    |
| `age` asks a plugin                  | the plugin                                        | consumer  |

A commit signed on one machine with a hardware key on another: `git` runs the real `gpg`;
`gpg` asks what it believes is its agent, which is pqp; pqp routes the request to the
holder; the holder checks policy, obtains the owner's signature if policy asks for one,
and hands the operation to its real `gpg-agent`; that agent asks for the PIN through
pqp's pinentry, which reaches the owner wherever a provider for the owner's key is
plugged in; the signature travels back and the real `gpg` writes the OpenPGP packet.

## How each reply lands

| Reply                               | Consequence                                                   |
|-------------------------------------|---------------------------------------------------------------|
| Latest upstream gpg and ssh         | Tenet 10. Tests build and run the newest released GnuPG and OpenSSH, and follow new releases |
| Approval is one operation, pluggable | Tenets 3, 4, 6. No approver role; the owner is a key with providers |
| No PGP implementation               | Tenets 1, 2. The OpenPGP library question disappears          |
| `pqp agent`                         | The long-running program is an agent in the GnuPG and OpenSSH sense, not a "daemon". GnuPG and OpenSSH name theirs as separate programs (`gpg-agent`, `ssh-agent`), so the exact match is `pqp-agent`; `pqp agent` is the subcommand form. The word also means "AI agent" in this project, which needs care in the documents |
| Post-quantum is a nice-to-have      | Tenet 7. No milestone needs it                                |

## What this costs

- The real tool must be installed at the point of use, and until native providers exist,
  the real agent at the holder. pqp alone cannot sign a commit.
- The join between `gpg` and `gpg-agent` is GnuPG's own protocol, documented but not a
  standard. Following it across GnuPG releases is the compatibility work.
- Policy sees what the join exposes: the key, the kind of operation, the description
  text `gpg` sends, and for SSH the user and (when the client sends it) the server's host
  key. It does not see the commit being signed.
- pqp still needs cryptography for itself: signed requests and grants, encrypted links.
  It starts with one small suite behind the tagged interface.
- Making every actor a key does not separate AI agents that run as one Unix user: one
  can read another's key file. That question stays open as before.

## Where pluggability stops

Replaceable: adapters, providers (custody, approval surface, PIN entry), links, the
algorithm suite for pqp's own signatures, where the record is kept. Fixed: the shape of a
request, addressing by key, enforcement at the serving node, deny by default. If those
were replaceable there would be nothing left for a plug to be compatible with.

## Not yet verified

| Claim                                                                    | Standing     |
|--------------------------------------------------------------------------|--------------|
| `gpg` accepts whatever answers on its agent socket                       | the owner's current relay forwards that socket to a real `gpg-agent`; a program other than `gpg-agent` answering is untried |
| The requests `gpg` sends its agent can be carried without understanding the algorithm | from memory of the protocol; needs a trial |
| `gpg-agent` can be pointed at a different pinentry program               | from memory  |
| The ssh-agent protocol carries keys and signatures as opaque bytes       | from memory  |

One trial settles the first three: a pqp agent on one machine, a real `gpg-agent` on
another, and `git commit -S` through them.

## Questions that settle the philosophy

1. May pqp rely on the real `gpg` and `ssh` being installed where a request starts, and
   never stand in for them? (Tenets 1 and 2 rest on yes.)
2. Is "every actor is a key, every permission is a signature" what "think how
   cryptography work in this case" meant? (Tenets 4 and 6 rest on yes.)
3. Is a plug a separate program speaking the mesh protocol, rather than code compiled
   into pqp? (Tenet 5 rests on yes.)
