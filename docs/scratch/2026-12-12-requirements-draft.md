<!-- not spec because: written before the philosophy was locked; superseded by docs/spec/, kept as the source of its background and constraints -->

# pqp: initial requirements draft

Superseded by `../spec/`: the locked philosophy is `../spec/philosophy.md`. Kept for the
background, the constraints researched on 2026-12-12, and the questions it raised.

## Background

The owner works across several machines and keeps all AI agent work on one hub:

| Machine | Role                                                                       |
|---------|----------------------------------------------------------------------------|
| `ga42`  | Linux hub; AI agents run here unattended; never has a hardware key plugged in |
| `gz44`  | Home Mac; always on; sometimes reached only over SSH after a reboot        |
| `lz49`  | Laptop Mac carried to work                                                 |

Today, keys and the operations that need them are glued together per tool:

- gpg signs commits and unwraps git-crypt keys. ga42 holds no gpg secrets; a
  `gpg-agent-relay` systemd socket forwards each request over an SSH `RemoteForward` to
  whichever Mac answers first (`.docs/spec/gpg-agent-relay.md`).
- SSH authentication uses ssh-agent forwarding, a separate path with separate keys.
- Passphrases sit in the macOS login Keychain, which only works when gpg-agent was started
  from the GUI login session. An agent started from an SSH login breaks every later caller
  (`.docs/scratch/2026-12-12-gz44-gpg-keychain-prompts.md`).
- The relay picks a Mac by whether its agent answers, not by whether that Mac can actually
  perform the operation (for example, which one has the YubiKey plugged in).
- Any process on ga42 that reaches the forwarded socket can sign or decrypt; nothing tells
  one AI agent from another, or from the owner.

Each tool has its own agent, its own forwarding, and its own notion of where keys live.
Machine switching, hardware keys, and agents are bolted on.

## Goal

One Rust CLI and daemon that separates three things the current tools bind together:

1. **Custody**: where secret key material lives (a YubiKey, a Secure Enclave, a software
   key file, future post-quantum hardware).
2. **Operation**: what is done with a key (sign, decrypt or unwrap, SSH authenticate).
3. **Point of use**: where the request comes from (a shell or AI agent on ga42, git, ssh).

A request names a key and an operation. The mesh finds a node with custody of that key
and routes the operation there, wherever the owner currently is.

## Concepts

| Term          | Meaning                                                                          |
|---------------|----------------------------------------------------------------------------------|
| Key           | A logical identity (for example "personal signing"), independent of where it lives |
| Backend       | A custody mechanism: YubiKey OpenPGP/PIV, Secure Enclave, software file, ...     |
| Holder node   | A machine running the daemon with one or more backends attached right now        |
| Consumer node | A machine where requests originate; ga42 is the main one                         |
| Principal     | Who asks: the owner in a shell, or a named AI agent                              |
| Front-end     | A protocol the daemon speaks so existing tools work unchanged                    |
| Policy        | Rules on which principal may use which key for which operation, and when the owner must approve |

A machine can be both holder and consumer.

## Requirements

### R1. Routing by key, not by machine

- A consumer asks for a key by its logical name or fingerprint; it never names a machine.
- The mesh routes to a holder that can perform the operation now: the backend is present,
  unlocked or unlockable, and the node is reachable.
- When the owner moves the YubiKey from gz44 to lz49, requests follow without
  reconfiguration.
- When no holder can serve, the request fails fast with a clear reason (no holder online,
  key not present, approval denied), not a hang.

### R2. Agents as first-class principals

- Every request carries a principal. AI agents are principals with their own names, not
  anonymous processes behind a shared socket.
- Policy per principal: allowed keys, allowed operations, and whether the owner must
  approve each use, approve once per session, or never.
- Every operation is logged with principal, key, operation, holder, and outcome.
- Approval prompts reach the owner on the machine they are currently at.

### R3. Custody is pluggable and changeable

- Backends at minimum: YubiKey OpenPGP applet, YubiKey PIV, macOS Secure Enclave,
  software key file.
- A new hardware key (including future post-quantum hardware) is added as a backend
  without changing consumers.
- One logical key may have custody in several places only when the backend allows it
  (a software key can be copied; a key generated on a YubiKey cannot). The tool never
  exports hardware-generated keys.

### R4. Existing tools work unchanged

The daemon speaks the protocols these tools already use, so no tool needs patching:

| Tool or use               | Front-end                                                 |
|---------------------------|-----------------------------------------------------------|
| ssh, git over SSH         | ssh-agent protocol on `SSH_AUTH_SOCK`                     |
| git commit signing (OpenPGP) | gpg-agent Assuan protocol, or a `gpg.program` replacement |
| git-crypt                 | `gpg.program` replacement (git-crypt only needs list keys, encrypt, decrypt) |
| age, sops                 | an age plugin (`age-plugin-pqp`)                      |

### R5. Works headless

- After a holder reboots with only SSH logins, it can still serve once its backend is
  unlocked; nothing depends on a GUI login session or the macOS login Keychain.
- PIN or passphrase entry is routed to wherever the owner is, not to a pinentry tied to the
  session that happened to start the daemon.

### R6. Cryptographic agility

- Operations are described independently of algorithm, so RSA, ECC, and post-quantum
  (ML-KEM, ML-DSA, hybrid) keys share one interface.
- Post-quantum keys are usable in software now and on hardware when hardware supports
  them.
- Rotation is a supported operation: add a new key alongside an old one, re-wrap what
  needs re-wrapping, retire the old one.

### R7. Portability

- Single static Rust binary for macOS and Linux.
- No dependence on one vendor's application (no 1Password, GPGTools, or cloud service on
  the critical path).
- Configuration lives in plain files the owner can keep in dotfiles.

## Non-goals

- A password manager or general secret store.
- A new signature or encryption format; the tool produces standard OpenPGP, SSH, and age
  artifacts.
- A hosted service.

## Constraints known today

From research on 2026-12-12; secondary sources unless noted.

- The owner's YubiKey is a YubiKey 5 (OpenPGP applet 3.4): RSA and ECC only, firmware not
  updatable. Yubico's next-generation key with ML-DSA and ML-KEM entered beta on
  2026-11-03 for PIV and FIDO2; OpenPGP is not mentioned.
- Post-quantum OpenPGP is standardised as RFC 9980 (June 2026); GnuPG defaults to its own
  LibrePGP Kyber format and accepts RFC 9980 behind an opt-in flag.
- age has hybrid ML-KEM-768 + X25519 keys (v1.3+), in software only. The Rust age crate
  reportedly lacks a software post-quantum recipient.
- The macOS Secure Enclave supports P-256 only.
- GitHub shows OpenPGP and SSH commit signatures as verified; Sigstore `gitsign`
  signatures show as unverified.
- git-crypt calls whatever `gpg.program` names and uses `--list-secret-keys`,
  `--list-keys --fingerprint`, `-e -r <fpr> --trust-model always`, and `-d` (checked in
  the installed binary's strings).

## Open questions

1. **Transport.** Keep SSH `RemoteForward` sockets as the link between nodes, or run the
   daemon's own authenticated transport over the tailnet?
2. **Telling agents apart.** All AI agents on ga42 run as the same Unix user, so the
   daemon cannot tell them apart by process credentials alone. Options: per-agent tokens,
   per-agent Unix users, or per-agent sockets. Without one of these, R2 is advisory only.
3. **Approval UX.** How a prompt reaches the owner on whichever machine they are at (a
   desktop notification, a terminal pane, a phone).
4. **gpg front-end.** Speak the gpg-agent Assuan protocol behind the real gpg binary, or
   replace the gpg binary for the narrow set of calls git and git-crypt make.
5. **Holder selection.** When several holders can serve, which wins: the owner's current
   machine, a fixed order, or the fastest?
6. **Trust between nodes.** How holder and consumer nodes authenticate each other, and how
   a new node is enrolled.
7. **OpenPGP library.** Sequoia or rPGP for building OpenPGP signatures and certificates
   (both Rust; rPGP reportedly supports v6 keys and post-quantum).
