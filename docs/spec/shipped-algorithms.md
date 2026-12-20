# pqp: shipped algorithms

Status: draft. Read `architecture.md` first. This file owns the cryptography pqp itself
contains: which algorithms, their byte encodings, how a `pqp`-form signature is verified,
the node key, and how an answer is sealed to a node. The facts about the crates and about
the OpenSSL command line are in `../vendor/builtin-crypto.md`; this file cites it by
section and does not repeat its evidence.

## What pqp contains

Nothing else. Every other algorithm in a fleet belongs to an engine.

| Label               | pqp uses it to                           | Standard                        | Crate, version at design time |
|---------------------|------------------------------------------|---------------------------------|-------------------------------|
| `ed25519`           | Verify; sign with a node key             | RFC 8032, pure Ed25519          | `ed25519-dalek` 3.0.0         |
| `ml-dsa-65`         | Verify; sign with a node key             | FIPS 204, pure ML-DSA           | `ml-dsa` 0.1.3                |
| `slh-dsa-sha2-128s` | Verify; sign with a node key, when chosen | FIPS 205, pure SLH-DSA         | `slh-dsa` 0.2.0               |
| (none) X-Wing       | Seal answers; protect connections        | `draft-connolly-cfrg-xwing-kem`, used only through HPKE (RFC 9180) | `hpke` 0.15.2, which brings `x-wing` 0.1.1, `ml-kem` 0.3.7, `x25519-dalek` 3.0.0 |
| (none) SHA-256      | Digests, version identifiers, the connection transcript | FIPS 180-4       | `sha2` 0.11.3                 |

The three signature algorithms rest on unrelated problems: elliptic curves, lattices, and
hash functions alone. They are what the fleet key is made of (`fleet.md`).

X-Wing is one fixed hybrid of ML-KEM-768 and X25519. pqp never calls either half, a
combiner, a key schedule, or a cipher directly. It calls HPKE with one fixed suite:

| HPKE part | Choice                 | Identifier |
|-----------|------------------------|------------|
| KEM       | X-Wing (MLKEM768-X25519) | `0x647a` |
| KDF       | HKDF-SHA256            | `0x0001`   |
| AEAD      | ChaCha20-Poly1305      | `0x0003`   |
| Mode      | Base                   | `0x00`     |

The same suite seals answers ("Sealing", below) and protects connections (`link.md`,
"Handshake").

Supporting crates: `getrandom` for random bytes, `zeroize` for wiping secrets, `base64ct`
for base64 (standard alphabet, with padding). Each crate is taken at its then-latest
version in the build slice that first needs it, after the checks in
`../vendor/builtin-crypto.md` section 1 are repeated. Features: turn `zeroize` on in
every crate that offers it; leave `pkcs8` and `pem` off, since pqp reads and writes raw
keys only. `aws-lc-rs` and `aws-lc-sys` must not appear in `Cargo.lock`.

### Standing of the crates

Stated plainly, from `../vendor/builtin-crypto.md` section 1.4, as of 2026-12-12:

- `ml-dsa`, `slh-dsa`, `ml-kem`, and `x-wing` say of themselves that they have never been
  independently audited. All four are `0.x` lines. `slh-dsa` 0.2.0 was nine days old.
  `ml-dsa` had a verification bug and timing fixes during 2026.
- `hpke` has had no paid audit; one outside review of an old version.
- `ed25519-dalek` and `x25519-dalek` are stable `3.x` lines with an old partial audit.
- X-Wing is an Internet-Draft, not an RFC. `x-wing` says it matches revision 06; `hpke`
  says revision 10. The sizes and label agree with revision 11.

This is the best available without `aws-lc`, and it is why the fleet key needs three
algorithms and a node key normally has two: one faulty implementation forges nothing.

## Sizes and encodings

Bytes. Everything is the raw byte string the standard defines, with no wrapper.

| Algorithm           | Public key | Private key as stored | Signature | Encapsulated key |
|---------------------|------------|-----------------------|-----------|------------------|
| `ed25519`           | 32         | 32 (seed)             | 64        |                  |
| `ml-dsa-65`         | 1952       | 32 (seed)             | 3309      |                  |
| `slh-dsa-sha2-128s` | 32         | 64                    | 7856      |                  |
| X-Wing              | 1216       | 32 (seed)             |           | 1120             |

In a TOML or JSON document every one of these is base64 with padding, on one line. A
value whose decoded length is not exactly the number above is malformed.

A shipped key's handle is its raw public key, so its version identifier is the first 32
hex characters of the SHA-256 of the raw public key (`architecture.md`, "Fixed
conventions").

## A fleet key version's public key

The owner makes fleet key versions with a tool outside pqp. With the OpenSSL command
line (3.5 or later), the value for `public` in a `[[fleet-key]]` entry (`fleet.md`) is
the tool's public key file with its fixed header removed:

| Algorithm           | `-algorithm`        | Header bytes to drop |
|---------------------|---------------------|----------------------|
| `ed25519`           | `ED25519`           | 12                   |
| `ml-dsa-65`         | `ML-DSA-65`         | 22                   |
| `slh-dsa-sha2-128s` | `SLH-DSA-SHA2-128s` | 18                   |

```sh
openssl genpkey -algorithm ML-DSA-65 -out fleet-ml-dsa-65.pem
openssl pkey -in fleet-ml-dsa-65.pem -pubout -outform DER -out public.der
dd if=public.der bs=1 skip=22 | openssl base64 -A
```

The last command prints the value. This was run on OpenSSL 3.5.10 for `ml-dsa-65` and
gave 2604 characters, the base64 of 1952 bytes; the header lengths for the other two are
from `../vendor/builtin-crypto.md` section 2.3.

A signature file made by `openssl pkeyutl -sign -inkey KEY -rawin -in PAYLOAD -out SIG`
is already the raw signature. The payload must be a regular file. No `-pkeyopt` is
given: the defaults are the mode pqp verifies (`../vendor/builtin-crypto.md` sections
2.1, 2.5). `pqp-agent fleet attach` reads that file as it is (`fleet.md`, "Issuing a
statement").

pqp does not read OpenSSL's key files. It has no ASN.1 code.

## Verifying

One function verifies every `pqp`-form signature: on a fleet statement, a connection's
identity, an advertisement, an outcome, and a request a node asks as itself. It takes a
label, a public key, the signed bytes (`architecture.md`, "Signed bytes": the kind line,
a newline, the payload), and a signature. The message is the signed bytes as they are;
nothing is hashed first.

1. The label must be one of the three shipped signature labels. Otherwise: not verified.
2. The public key and the signature must have exactly the lengths in "Sizes and
   encodings". Otherwise: not verified.
3. Verify by label:
   - `ed25519`: strict verification (`verify_strict` in `ed25519-dalek`), which also
     refuses weak public keys and non-canonical signatures.
   - `ml-dsa-65`: pure ML-DSA with the empty context string (`Verifier::verify` in
     `ml-dsa`). Not the pre-hash variant, not external mu, not the internal function.
   - `slh-dsa-sha2-128s`: pure SLH-DSA with the empty context string (`Verifier::verify`
     in `slh-dsa`). Not the pre-hash variant.
4. The result is verified or not verified. There is no third outcome and no reason; a
   crate error of any kind is "not verified".

The function knows nothing of the fleet state. Whether the label is allowed, and whether
every allowed version of a name has signed, is the caller's question (`requests.md`,
"Checking a signature by a name"; `fleet.md`, "Who must sign").

## The node key

A node key is the only private key pqp ever holds. It has two parts.

| Part          | What                                             | Default                              |
|---------------|--------------------------------------------------|--------------------------------------|
| Sign versions | One key pair per chosen shipped signature label; at most one per label | `ed25519` and `ml-dsa-65` |
| Seal key      | One X-Wing key pair                              | always present                       |

The operator may choose other sign versions at `pqp-agent init` with `--sign`
(`agent.md`); at least one is required. Adding `slh-dsa-sha2-128s` costs about one and a
half seconds for every signature the node makes: each connection it takes part in, each
advertisement every 30 seconds, each outcome (`../vendor/builtin-crypto.md` section
2.6). Changing a node's key after enrollment means a new `node.key` and a fleet
statement that replaces the node's entry.

### Creating it

`pqp-agent init` draws every secret from the system's random source and writes the file
once. It never overwrites one.

| Part                | Secret                                    | Public key derived by               |
|---------------------|-------------------------------------------|-------------------------------------|
| `ed25519`           | 32 random bytes, the seed                 | RFC 8032 key generation             |
| `ml-dsa-65`         | 32 random bytes, the seed                 | FIPS 204 key generation from a seed |
| `slh-dsa-sha2-128s` | The 64-byte private key the crate generates | The crate, from the private key   |
| X-Wing              | The 32-byte private key HPKE's key generation gives | HPKE, from the private key |

### `node.key`

TOML, mode 0600, at the path `agent.md` gives. Only secrets are stored; public keys are
derived on load, so the file cannot disagree with itself.

```toml
format = 1

[[sign]]
algorithm = "ed25519"
secret = "<base64, 32 bytes>"

[[sign]]
algorithm = "ml-dsa-65"
secret = "<base64, 32 bytes>"

[seal]
algorithm = "x-wing"
secret = "<base64, 32 bytes>"
```

| Field              | Type    | Required | Meaning                                            |
|--------------------|---------|----------|----------------------------------------------------|
| `format`           | integer | yes      | `1`                                                |
| `sign[].algorithm` | label   | yes      | A shipped signature label; each at most once       |
| `sign[].secret`    | base64  | yes      | The secret, of the stored length for that label    |
| `seal.algorithm`   | string  | yes      | `x-wing`                                           |
| `seal.secret`      | base64  | yes      | 32 bytes                                           |

`pqp-agent` refuses to start when the file has any permission bit set for group or
others, an unknown field, no `[[sign]]`, a label twice, or a secret of the wrong length.
In memory the secrets live in a type that wipes itself when dropped and cannot be
printed (`crate.md`). Apply this to serialized and decoded secret buffers and test
material too. A diagnostic identifies a failing field without echoing any value
from the file, even a misplaced value in an algorithm field.

### Activating a node key

Target behavior for `run`. Separate structural loading from private operations.

1. Check file ownership, type and permissions on the opened file before reading.
   Parse the shape and validate the format, labels, uniqueness, encodings and
   lengths for every entry. Do no signing, including validation signatures.
2. Check the anchor and fleet history (`agent.md`, "Starting and stopping `run`").
   During initial catch-up, unresolved history or suspension, keep node signing
   and opening sealed answers disabled.
3. Identify the enrollment by matching the locally derived seal public key.
   Require a unique matching entry. No match leaves the node unenrolled.
   Multiple matches are an error. Use only the entry's currently allowed signing
   versions. Require at least one and match each by label and derived public key.
   A missing or inconsistent required key disables the identity. Never substitute
   another local version or continue with a subset.
4. Run any signing self-check only for a matched active version. A banned or
   unenrolled version stays inactive even for a self-check. An inactive version
   that passes the structural checks needs no private operation for startup.
5. On a fleet change suspend use of the old identity before activating the new
   one. Drop excluded key material and invalidate old signing permissions.
   Recheck eligibility immediately before signing or opening and before releasing
   a result. Keep the fleet log exchange available during recovery as in `link.md`.

For enrollment, `init` exports the raw public values without activating a mesh
identity. A sender imports the receiver's public seal key from the checked
enrollment alone. Test sealing without access to the recipient's private key.

### What `pqp-agent init` prints

The node's entry for a fleet statement, ready to paste (`fleet.md`, "`[[node]]`"), and
nothing secret:

```toml
[[node]]
name = "gz44"

[[node.sign]]
algorithm = "ed25519"
public = "<base64, 32 bytes>"

[[node.sign]]
algorithm = "ml-dsa-65"
public = "<base64, 1952 bytes>"

[[node.seal]]
algorithm = "x-wing"
public = "<base64, 1216 bytes>"
```

### Signing with it

A node signs with every sign version in `node.key` whose label its fleet state allows,
and produces one mesh signature object per version (`architecture.md`, "Mesh
signature"), `form` `pqp`, `value` the raw signature over the signed bytes. `ed25519`
signing is deterministic, as RFC 8032 defines it. `ml-dsa-65` and `slh-dsa-sha2-128s`
use hedged signing, with fresh random bytes for each signature. A verifier cannot tell
hedged from deterministic.

A node whose sign versions are all under labels that are not allowed cannot sign. It is
off the mesh until a statement replaces its entry (`fleet.md`, "Allowed").

## Sealing

Sealing makes bytes that only one node can read. It is single-shot HPKE in base mode
with the suite above, to the receiver node's seal key. The caller supplies three things;
`requests.md`, "The sealed answer", fixes their values for an answer:

| Input           | What                                                   |
|-----------------|--------------------------------------------------------|
| `info`          | A byte string that names the purpose                   |
| Associated data | A byte string that ties the result to its context      |
| Plain bytes     | What is sealed                                         |

To seal for node R:

1. Take R's seal public key from the fleet state. R is not enrolled: fail; the caller
   has the reason code (`requests.md`, check 10).
2. Run HPKE single-shot seal (RFC 9180 section 6.1, `SealBase`) with R's public key,
   `info`, the associated data, and the plain bytes. It draws its own randomness and
   returns an encapsulated key of 1120 bytes and a ciphertext 16 bytes longer than the
   plain bytes.
3. The sealed bytes are the encapsulated key followed by the ciphertext.

To open, as node R:

1. The sealed bytes must be at least 1136 bytes. Split them after byte 1120.
2. Run HPKE single-shot open (`OpenBase`) with the encapsulated key, R's seal private
   key, the same `info`, the same associated data, and the ciphertext. The associated
   data is computed by R from what R itself knows, never taken from the message that
   carried the sealed bytes.
3. Any failure is one failure, "does not open". The caller has the reason code.

Each sealing makes a fresh encapsulation, so no key or nonce is ever used twice, and pqp
holds no state for it.

## When a shipped label is banned

| Banned label                         | Fleet key                                   | Node sign versions                        | Seal key and connections          |
|--------------------------------------|---------------------------------------------|-------------------------------------------|-----------------------------------|
| `ed25519`, `ml-dsa-65`, or `slh-dsa-sha2-128s` | Its version stops being allowed and stops being a required signer (`fleet.md`, "Who must sign") | Every node's version under it is neither made nor required nor accepted. A node with another allowed version carries on unchanged. A node with none is off the mesh | Unchanged |
| `x25519` or `ml-kem-768`             | Unchanged                                   | Unchanged                                 | Unchanged on the wire. X-Wing stays safe on its other half. Reported as below |
| Both `x25519` and `ml-kem-768`       | Unchanged                                   | Unchanged                                 | See below                         |

`x25519` and `ml-kem-768` are the labels pqp recognises for X-Wing's two halves. A fleet
need not admit them; it would for tool keys under those algorithms. `x-wing` itself is a
fixed value in a node's entry, never a label, and cannot be banned.

No software changes at any of these bans. After one, the count of sound algorithms is
lower, and bringing it back is a pqp release that ships a replacement, installed without
hurry (`fleet.md`, "After a ban of a shipped signature algorithm").

**Both halves banned.** Nothing pqp contains protects a connection or a sealed answer any
longer. A node whose fleet state bans both still completes the handshake and the fleet
log exchange, which carry nothing secret, and then ends every connection before identity
(`link.md`, "Leaving"). It performs and asks nothing until a pqp release with another
key agreement is installed.

### What `pqp-agent status` reports

Under a heading for the shipped algorithms (`agent.md` owns the command; `fleet.md` owns
the fleet key count, the fork, and the held statement it also shows):

| Line                    | Shows                                                         | Warns when                           |
|-------------------------|---------------------------------------------------------------|--------------------------------------|
| Signature algorithms    | Each of the three labels: allowed, banned, or not admitted    | Any is banned or not admitted        |
| Fleet key               | How many of its versions are allowed                          | Fewer than three                     |
| This node's key         | Its sign versions, each allowed or not                        | Exactly one is allowed; none is allowed (an error) |
| Key agreement           | X-Wing's two halves, each "sound" or "banned"                 | One is banned: "connections and sealed answers now rest on the other alone; install a newer pqp". Both: an error, and the node says it has left the mesh |

## What the first build slice must prove

Nothing in `../vendor/builtin-crypto.md` was run in Rust. Slice 1 of `build-plan.md`
settles, with the real crates, before anything is built on them:

1. A signature made by the OpenSSL command line with default options verifies with the
   function in "Verifying", for each of the three algorithms, using the public key value
   produced as in "A fleet key version's public key"; and a signature over a different
   message does not.
2. A signature made by a node key with one crate is accepted by OpenSSL's
   `pkeyutl -verify` for the same raw public key wrapped back in its header. This is the
   reverse direction and guards against two implementations agreeing only with
   themselves.
3. The `hpke` crate at the chosen version offers X-Wing with HKDF-SHA256 and
   ChaCha20-Poly1305, single-shot seal and open with associated data, sender and
   receiver contexts with associated data per message (`link.md` needs them), and a
   32-byte private key that round-trips through bytes.
4. `Cargo.lock` holds no `aws-lc-rs` and no `aws-lc-sys`.

If any of these fails, stop and raise it with the owner; do not substitute an algorithm,
a crate, or a hand-written construction.

## Decisions derived here

1. Key agreement is used only through HPKE, for sealing and for connections alike, so
   pqp contains no combiner, key schedule, or nonce handling of its own.
2. Public keys in documents are the standards' raw bytes, not the files OpenSSL writes;
   the operator strips a fixed header with two shell commands. pqp has no ASN.1 parser.
3. `ed25519` signatures are checked with strict verification.
4. `node.key` stores secrets only; public keys are derived each time it is read.
5. `pqp-agent` refuses a `node.key` that group or others can access.
6. Node keys sign hedged for `ml-dsa-65` and `slh-dsa-sha2-128s`.
7. `x25519` and `ml-kem-768` are reserved labels that mean X-Wing's halves. A ban of one
   is reported and changes nothing; a ban of both takes the node off the mesh.
8. Base64 is `base64ct`, the stable constant-time crate, since it also encodes secrets.
9. The first slice proves interoperability in both directions, pqp verifying OpenSSL and
   OpenSSL verifying pqp.

## Not verified

- No Rust was built. That the named crates verify OpenSSL's signatures, and every crate
  call named in "Verifying", rest on documentation and source read for
  `../vendor/builtin-crypto.md` section 2.7. Slice 1 settles it.
- The `hpke` 0.15.2 interface was not read beyond its list of KEMs. That it has
  single-shot functions, per-message associated data on contexts, and a 32-byte X-Wing
  private key encoding is from RFC 9180's interface and memory of earlier versions.
  Sealing and `link.md`'s handshake depend on it. Slice 1 settles it.
- That `ml-dsa` builds a signing key from a 32-byte seed and offers hedged signing, and
  that `slh-dsa` loads a 64-byte private key, are from the vendor file's reading of
  source, not a run.
- The header lengths 12 and 18 for Ed25519 and SLH-DSA public key files come from the
  vendor file; only the ML-DSA-65 command was re-run for this file.
- Which revision of the X-Wing draft the crates implement, and whether revisions 06, 10,
  and 11 differ on the wire beyond what the vendor file compared. It matters only
  between two pqp versions built against different crate versions.
