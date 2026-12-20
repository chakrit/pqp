# pqp: the GnuPG adapter and `pqp`

Status: draft. Read `architecture.md`, `engines.md`, `requests.md`, `keys.md`, and
`agent.md` first. This file owns everything specific to GnuPG: the `[gpg]` table of
`agent.toml`, the two GnuPG homes, the handle and algorithm name of a GnuPG key, the
bytes of a `gpg-agent` step, the nine adapter duties of `engines.md`, the `openpgp` mesh
signature form, the `gpg` stream dialect, and the `pqp` program.

Every fact about GnuPG comes from `../vendor/gnupg.md` (gpg 2.5.24 on `ga42`) unless it
is marked "trial": checked for this file on the same machine and version, 2026-12-12.
Reason codes are those of `requests.md`, "Reason codes"; this file adds none.

## `[gpg]` in `agent.toml`

| Key         | Type | Required | Meaning                                                        |
|-------------|------|----------|----------------------------------------------------------------|
| `program`   | path | yes      | The `gpg` program. `gpgconf` and `gpgv` are taken from the same directory |
| `home`      | path | yes      | The asking home: a GnuPG home holding public keys only, whose `gpg-agent` socket `pqp-agent` serves |
| `keys-home` | path | no       | The keys home: the GnuPG home of the real `gpg-agent` that holds private keys |
| `stream-recipients` | list of strings | no | Approved full public fingerprints as uppercase hex from the profile's public key inventory. Omission disables serving. An empty list allows only streams without encryption |

| Configuration            | The node                                                         |
|--------------------------|------------------------------------------------------------------|
| No `[gpg]` table         | Has no GnuPG engine. `pqp` streams. The node cannot serve `gpg` streams, hold GnuPG keys, or make or check `openpgp` mesh signatures |
| `program` and `home`     | Has the data side: runs `gpg` for its fronts, can serve authorized streams, checks `openpgp` signatures |
| Also `keys-home`         | Has the key side too: can have custody of GnuPG keys             |

`run` stops at start when `home` and `keys-home` name the same directory, when `program`
cannot be run, or when a home does not exist.

## The two homes

GnuPG fixes the socket `gpg` connects to by its home; no option or variable chooses a
socket for one run. So the cut is made with two homes.

**The asking home** is what applications use. It holds the public keys `gpg` needs to
pick a key and no private keys. At start `pqp-agent` runs `gpgconf --homedir <home>
--create-socketdir`, reads the socket path from `gpgconf --homedir <home> --list-dirs
agent-socket`, and binds a Unix socket there itself (mode 0600). It is the asking-side
server below. If something already answers at that path, `run` stops and says to run
`gpgconf --homedir <home> --kill gpg-agent`.

**The keys home** holds the private keys, or the stubs of keys on a card, and belongs to
a real `gpg-agent`. Only `pqp-agent` and the `gpg` commands it runs talk to it.
`pqp-agent` reads two paths with `gpgconf --homedir <keys-home> --list-dirs`:
`agent-socket` (the main socket) and `agent-extra-socket` (the restricted socket). When
the main socket does not answer, it runs `gpgconf --homedir <keys-home> --launch
gpg-agent`, as `gpg` itself would.

What the operator sets up:

1. The asking home with the public keys applications will name. `pqp-agent key publish`
   gives a key's public part; `gpg --homedir <home> --import` puts it there.
2. `no-autostart` in `<home>/gpg.conf`. While `pqp-agent` runs, `gpg` finds its socket
   and starts nothing. While it is down, `gpg` without this line starts a real
   `gpg-agent` in the asking home; that one holds no keys, so every private-key step
   fails, and `run` refuses to start until it is killed. The line also stops `gpg`
   starting `keyboxd` and `dirmngr` in that home.
3. The keys home with the private keys, and a pinentry that can reach a person on that
   node, or keys without a passphrase. PINs and passphrases are asked there, by the real
   `gpg-agent`, and never cross the mesh.

## Keys: handle, algorithm name, public part

One pqp key version is one OpenPGP key or subkey. All three values below are read from
one place: the colon listing `gpg --batch --with-colons --with-keygrip --list-secret-keys`
(or `--list-keys`, `--show-keys`), in the `sec`, `ssb`, `pub`, or `sub` record of the
key and the `fpr` and `grp` records that follow it.

**Handle.** The key's keygrips, each decoded from 40 hex digits to 20 bytes, joined in
the order field 10 of the `grp` record lists them. Most keys have one keygrip (20
bytes). A composite post-quantum key has two (40 bytes): `gpg` lists them
comma-separated and sends the first with `SETKEY` and the second with `SETKEY
--another`. The handle depends only on the key, so every node derives the same bytes
and the same version identifier (`keys.md`).

On a command line (`pqp-agent key adopt --handle`), a GnuPG handle is written as field
10 of the `grp` record, verbatim: `ECE6203B886897B0D8EA484C06787F7331CA26DF`, or
`E866128166C3F1A03219A3A383E395DC1C42C658,9FD7D2361CFF1E0B774C2ED42D119DC17FDD7D28`.

**Algorithm name** (`tool-algorithm` in a custody claim; an entry of `engine.gpg.names`
in the fleet log). Field 17 of the key's record when it is not empty; otherwise field 4,
a slash, and field 3. Nothing is looked up or translated.

| Key                              | Record fields 3, 4, 17      | Algorithm name   |
|----------------------------------|-----------------------------|------------------|
| Ed25519 signing key              | `255`, `22`, `ed25519`      | `ed25519`        |
| cv25519 encryption subkey        | `255`, `18`, `cv25519`      | `cv25519`        |
| RSA 2048                         | `2048`, `1`, empty          | `1/2048`         |
| Kyber composite (LibrePGP)       | `768`, `8`, `ky768_cv25519` | `ky768_cv25519`  |
| RFC 9980 subkey (`--allow-9980`) | `0`, `39`, empty            | `39/0`           |

**Supported names** (the engine inventory of `engines.md` duty 6). From `gpg --batch
--with-colons --list-config`: every entry of the `cfg:curve` line and every entry of the
`cfg:pubkey` line, as written (`ed25519`, `nistp256`, `1`, `8`, `22`). An
`[[algorithm]]` entry therefore lists both kinds under `engine.gpg.names`: the names
keys report and the name the tool lists as supported, for example
`names = ["ky768_cv25519", "ky768_bp256", "8"]` or `names = ["1/3072", "1/4096", "1"]`.

**Public part** (`public` in a custody claim and in a management answer). The binary
output of

```
gpg --homedir <keys-home> --batch --yes --export-options export-minimal \
    --output <file> --export '<fingerprint>!'
```

with the key's own fingerprint and the `!`: the certificate's primary key, user ids, and
that one subkey (561 bytes for an Ed25519 subkey under an Ed25519 primary; trial).

**A pinned key version of form `openpgp`** (`fleet.md`, `[[key]]`) carries `public`: the
bytes above, base64; and `handle`: the handle bytes above, base64. The operator gets
both on the node that holds the key: from `pqp-agent keys`, which lists a key that is
not yet adopted with its handle and public part, or with `gpg` directly:

```
gpg --homedir <dir> --batch --export-options export-minimal --export '<fpr>!' | base64 -w0
gpg --homedir <dir> --batch --with-colons --with-keygrip --list-keys '<fpr>!'
```

taking the `grp` record that follows the key's own `fpr` record and converting its hex
digits to base64 (`xxd -r -p | base64`).

## The asking-side server (duties 1 and 2)

`pqp-agent` speaks the server side of Assuan on the asking home's socket. Lines end in
LF and are at most 1000 bytes with the terminator; a longer line closes the connection.
On accept it sends `OK Pleased to meet you`.

A connection asks as one of three:

| State      | Entered when                                                         |
|------------|----------------------------------------------------------------------|
| unbound    | From the start. No asker until a live token arrives                 |
| session    | `OPTION pinentry-user-data=pqp:<token>` arrives and the token is a live session's |
| rejected   | That line arrives with a token that is not live                      |

A value that does not start with `pqp:` changes nothing. Bind a connection once.
Reject an attempt to change sessions and close on session end. In the unbound
and rejected states key listings are empty and a completed step is refused with
`asker-signing-failed`. Rejection lasts until disconnect. A node asker also
requires a session opened with node authority (`agent.md`).

| Line from `gpg`                              | Answer                                                    |
|----------------------------------------------|-----------------------------------------------------------|
| `RESET`                                      | Drops the lines collected for a step. `OK`                |
| `OPTION pinentry-user-data=<value>`          | Sets the state above. `OK`, or `ERR 67109115 Forbidden <pqp-agent>` on entering rejected |
| `OPTION <anything else>`                     | `OK`; ignored. This includes `pinentry-mode=loopback`: a passphrase the caller supplies is never asked for and never used |
| `GETINFO version`                            | `D <version of [gpg] program>`, `OK`. Equal to the caller's own, so `gpg` prints no warning |
| `GETINFO restricted`                         | `OK`                                                      |
| `GETINFO <anything else>`                    | `ERR 67109115 Forbidden <pqp-agent>`                      |
| `NOP`                                        | `OK`                                                      |
| `BYE`                                        | `OK closing connection`, then close                       |
| `HAVEKEY --list` or `--list=<n>`             | One or more `D` lines holding the raw 20-byte keygrips of every listed key (below), then `OK`. More than `<n>` keygrips: the first `<n>`, then `ERR 67108938 Result truncated <pqp-agent>` |
| `HAVEKEY <keygrip> …`                        | `OK` when any of them is a listed keygrip; else `ERR 67108881 No secret key <pqp-agent>` |
| `KEYINFO <keygrip>`                          | `S KEYINFO <keygrip> D - - - C - - -`, `OK` when it is a listed keygrip; else `ERR 67108891 Not found <pqp-agent>` |
| `SCD <anything>`                             | `ERR 100696144 No such device <SCD>`                      |
| `SIGKEY [--another] <keygrip>`               | Collected. `OK`                                           |
| `SETKEY [--another] <keygrip>`               | Collected. `OK`                                           |
| `SETKEYDESC <text>`                          | `OK`; dropped (see "Decisions derived here")                           |
| `SETHASH <arguments>`                        | Collected. `OK`. When the first argument is `--inquire`: `S INQUIRE_MAXLEN 2048`, `INQUIRE TBSDATA`, collect the `D` lines and `END`, then `OK` |
| `PKSIGN [arguments]`                         | Collected. The step is complete: operation `sign`         |
| `PKDECRYPT [arguments]`                      | Collected. `S INQUIRE_MAXLEN 4096`, `INQUIRE CIPHERTEXT`, collect the `D` lines and `END`. The step is complete: operation `decrypt` |
| `CAN` during an inquiry                      | Drops the collected lines. `ERR 67109141 IPC call has been cancelled <pqp-agent>` |
| Any other line                               | `ERR 67109139 Unknown IPC command <pqp-agent>`            |

The last row covers `GENKEY`, `READKEY`, `IMPORT_KEY`, `EXPORT_KEY`, `DELETE_KEY`,
`PASSWD`, `KEYTOCARD`, and every other `gpg-agent` verb: keys are made and changed with
`pqp-agent key …`, never with `gpg` on the asking home.

**Listed keys.** The handles `keys.md`, "From a handle to a version", gives for dialect
`gpg-agent` and this connection's asker. Each handle contributes all its keygrips to
`HAVEKEY` and `KEYINFO`.

**`D` lines.** One space after `D`; the bytes `%`, CR, and LF are written `%25`, `%0D`,
`%0A`; data that does not fit a line continues on the next `D` line. The server applies
this when it writes keygrip lists. GnuPG sends NUL as a literal byte in binary
data (`../vendor/gnupg.md`, section 6). The server forwards each step's `D` lines
byte for byte, including any NUL in the payload.

**A completed step** is handed to the asking-node procedure of `requests.md` with:
dialect `gpg-agent`; the operation; the handle, which is the keygrips of the collected
`SIGKEY` or `SETKEY` lines decoded and joined in order; and the input bytes of the next
section. What comes back is given to `gpg` as follows.

| Result (`requests.md`)                         | Sent to `gpg`                                        |
|------------------------------------------------|------------------------------------------------------|
| `done`                                         | The output bytes as they are, then `OK`              |
| `engine-failed`                                | The answer bytes as they are: the real `gpg-agent`'s `ERR` line |
| `no-such-key`                                  | `ERR 67108881 No secret key <pqp-agent>`             |
| Any other refusal                              | `ERR 67109115 Forbidden <pqp-agent>`                 |
| Any mesh failure                               | `ERR 67108941 No agent running <pqp-agent>`          |

These are GnuPG's own errors for the three cases: `gpg` prints "No secret key",
"Forbidden", or "No agent running" and exits 2, as it does with its own `gpg-agent`. The
reason code and detail go to the front as a `notice` (`agent.md`). After the answer the
collected lines are dropped and the connection stays open for the next step.

## Step input and output

A step's input is the collected lines, in the order `gpg` sent them, each followed by
one LF, exactly as received (without any CR). `SETKEYDESC` is not among them.

| Operation | Input lines, in order                                                              |
|-----------|------------------------------------------------------------------------------------|
| `sign`    | One or more `SIGKEY` lines; one `SETHASH` line; when `SETHASH` inquired, its `D` lines and `END`; one `PKSIGN` line |
| `decrypt` | One or more `SETKEY` lines; one `PKDECRYPT` line; one or more `D` lines; `END`     |

A step's output is every `S` line and `D` line the real `gpg-agent` sent in answer to
the final verb, in order, each followed by one LF, exactly as received, leaving out `S
INQUIRE_MAXLEN` lines, `INQUIRE` lines, and the final `OK`. When the `gpg-agent` answers
`ERR`, the engine's error is that one line and its LF.

Sign with an Ed25519 key (transcript (a) of the vendor file); the input is 3 lines:

```
SIGKEY ECE6203B886897B0D8EA484C06787F7331CA26DF
SETHASH 10 B3DA13D621FA342C5A4B1D474E77A5F6B2B029506B578885C2A03A6599EE0CFAAFC4CA51F21FAAA6CF41771B8FD836757A251ECB7379D54DB14E60AAF66AA639
PKSIGN
```

and the output is 1 line:

```
D (7:sig-val(5:eddsa(1:r32:<32 bytes>)(1:s32:<32 bytes>)))
```

Decrypt with a cv25519 key (transcript (c)); input:

```
SETKEY CFF1707D49AD407EF08495F9DF9D8485F931AF17
PKDECRYPT --kem=PGP
D (7:enc-val(3:ecc(1:c1:7)(1:h1:8)(1:e33:<33 bytes>)(1:s49:<49 bytes>)(10:kdf-params56:<56 bytes>)))
END
```

output:

```
D (5:value40:<40 bytes>)
```

A Kyber key gives two `SETKEY` lines (the second with `--another`), `PKDECRYPT
--kem=PQC-PGP`, and two `D` lines; nothing in pqp differs for it.

## The performing side (duties 4 and 5)

### Checking a step

The input is refused with `step-invalid` unless all of these hold:

1. It is at most `INPUT_MAX` bytes, ends in LF, and splits into lines of at most 999
   bytes that contain no CR. NUL is allowed only in the payload following the
   `D ` prefix of a data line.
2. Its lines match the row for the request's operation in the table above, with these
   line shapes: a key line is the verb, optionally `--another`, and exactly 40 hex
   digits; `SETHASH`, `PKSIGN`, and `PKDECRYPT` are the verb alone or the verb, a space,
   and anything; a data line is `D`, a space, and anything; `END` is alone.
3. The first key line has no `--another` and every later one has it.
4. For `sign`, `D` lines and `END` follow `SETHASH` only when its first argument is
   `--inquire`, and then they must.
5. The keygrips of the key lines, decoded and joined in order, equal the handle of the
   key version the request names, as this node's custody log has it.

No argument of `SETHASH`, `PKSIGN`, or `PKDECRYPT` and no byte of a `D` line is read.

### Replaying a step

One new connection to the keys home's restricted socket per step. The restricted socket
accepts exactly the verbs a step uses, marks its pinentry prompts as coming from a
remote site, and keeps its own passphrase cache.

1. Read the greeting; it must begin `OK`.
2. Send each key line; each must be answered `OK`.
3. Send `SETKEYDESC` with pqp's own text: `pqp request <id>: <operation> with <key name>
   asked by <asker>.`, a line break, `Asker's claim (not checked): <description>`. Spaces
   are written `+`, and `%`, `+`, `"`, CR, and LF as `%25`, `%2B`, `%22`, `%0D`, `%0A`;
   the description is cut so the line fits. This is what the key holder's pinentry
   shows.
4. For `sign`: send the `SETHASH` line. With data lines in the input, the `gpg-agent`
   must send `INQUIRE TBSDATA`; answer with the input's `D` lines and `END`. Then `OK`
   must follow. Send the `PKSIGN` line.
5. For `decrypt`: send the `PKDECRYPT` line. The `gpg-agent` must send `INQUIRE
   CIPHERTEXT`; answer with the input's `D` lines and `END`.
6. Read lines until `OK` or `ERR`, keeping the `S` and `D` lines as the output.

An `ERR` at any point ends the replay: that line is the engine's error and the outcome
is `engine-failed`. An inquiry for anything the input does not hold (a passphrase, a new
passphrase) is answered with `CAN`, and the `ERR` that follows is the engine's error;
the key side's own pinentry is the only place a secret is typed. When the keys home's
`gpg-agent` cannot be reached even after launching it, the engine's error is the line
`ERR 67108941 No agent running <pqp-agent>`. After `STEP_LIMIT` the connection is closed,
which cancels the operation in the `gpg-agent`, and the outcome is `engine-timeout`.

## Inventory (duty 6)

Taken at the times `agent.md` and `keys.md` give.

| Item                    | From                                                                 |
|-------------------------|----------------------------------------------------------------------|
| Data side version       | `<program> --version`, first line, last word                         |
| Key side version        | `GETINFO version` on the keys home's main socket                     |
| Supported names         | `<program> --homedir <home> --batch --with-colons --list-config` (above) |
| Private keys            | `<program> --homedir <keys-home> --batch --with-colons --with-keygrip --list-secret-keys`: each `sec` or `ssb` record whose field 15 is neither empty nor `#` |
| A key's handle and name | The record and its `grp` record (above)                              |
| A key's public part     | The export above, by the fingerprint in the record's `fpr` record; made once per key and again when the key's listing lines change |
| Usable now              | `KEYINFO <first keygrip>` on the main socket. Type `D`: usable. Type `T` (a card): usable when `SCD KEYINFO <first keygrip>` on the same socket answers `OK`. Anything else: not usable |

Real listing lines for one certificate with three subkeys (trial):

```
sec:u:255:22:18E0E6C4EBD1110E:1797092344:::u:::cESC:::+::ed25519:::0:
grp:::::::::563A6D654474E70D06D0B345E9E2CDB071DA9ADC:
ssb:u:255:18:FAC5D70C85D2E354:1797092344::::::e:::+::cv25519::
grp:::::::::8141FB7FFDF3DD7B68893B4EB9019AB22906E5BA:
ssb:u:768:8:9D55E5C300D7E5E9:1797092344::::::e:::+::ky768_cv25519:8:
grp:::::::::9994DD1906D80A67C8BEE52A495162BD08545962,9A556A6D050665D462232530744FD1A95BA2DC36:
```

They give four keys with the names `ed25519`, `cv25519`, `ky768_cv25519` and handles of
20, 20, and 40 bytes.

## Management (duty 7)

Every command runs against the keys home, `generate` and `rotate` within `MANAGE_LIMIT`
and `publish` within `STEP_LIMIT` (`requests.md`), with this prefix:

```
<program> --homedir <keys-home> --batch --pinentry-mode loopback --passphrase '' \
    --status-fd 1
```

When a command exits other than 0, the outcome is `engine-failed` and the engine's error
is what `gpg` wrote to standard error, its last 4 KiB. The answers are the JSON of
`keys.md`, "Management verbs"; the adapter supplies `tool-algorithm`, `public`, and the
handle the version is computed from.

**`generate`.** `engine.gpg.generate` for the label is a GnuPG key parameter string, the
tool's own notation for a certificate's keys: `<primary>/<usage>` or
`<primary>/<usage>+<subkey>/<usage>`. It is handed over whole, as one argument:

```
<prefix> --yes --default-new-key-algo '<generate value>' \
    --quick-generate-key 'pqp:<key name>' default default never
```

Success is exit 0 and one status line `KEY_CREATED P <fingerprint>` or `KEY_CREATED B
<fingerprint>`. The new certificate is then listed by that fingerprint, and the version
is its last key: the subkey when the string named one, otherwise the primary. Examples
(trial): `ed25519/cert,sign` makes one key that signs; `ed25519/cert+cv25519/encr` and
`ed25519/cert+ky768_cv25519/encr` make a certifying primary and an encryption subkey,
and the version is the subkey. A primary that only certifies is a second private key in
the keys home; pqp gives it no name and it appears as `not adopted` (`keys.md`).

**`rotate`.** The same command. Every version made through pqp is its own certificate,
so nothing of the old version's algorithm remains in the new one. When the old version
is on a card (`KEYINFO` type `T`), no command is run: the outcome is `engine-failed`
with the engine's error `pqp-agent: the GnuPG adapter does not create keys on a card`.

**`retire`.** No command. Expiring or revoking the OpenPGP key is a statement to the
world outside the fleet and is the operator's.

**`publish`.** The export under "Public part". GnuPG has no place of its own that pqp
publishes to; sending the result to a key server is the operator's. `EXPORT_RES 0 0 0`
(no such key) is `engine-failed`. `pqp-agent key publish` writes the answer's `public`
bytes to standard output as they are, binary, which is what `gpg --import` reads; it
refuses to write them to a terminal and says to use a pipe or a file.

Keys made this way have no passphrase: nobody is at the keys home to choose one.
Protecting the keys home is the operator's.

### After a rotation

A new version is a new certificate with the same user id, `pqp:<key name>`. Applications
find keys through the asking home, and what is there is the operator's work, as the
philosophy says:

1. On each node whose applications use the key, put the new public part into the asking
   home: `pqp-agent key publish <name> | gpg --homedir <home> --import`.
2. An application that names its signing key by the user id (`-u 'pqp:<key name>'`, or
   `user.signingkey` in git set to it) runs unchanged once the old certificate is no
   longer usable for signing in that asking home: delete it there, or import it after
   the operator has expired it. While both certificates are present and valid, which
   one `gpg` picks is `gpg`'s choice, and a request for the old one is refused with
   `version-superseded` (`keys.md`).
3. An application that names its key by fingerprint must be given the new fingerprint.
4. Decryption needs nothing: `gpg` picks the key from the message, and the old version
   keeps decrypting until it is retired.

## Mesh signatures: the `openpgp` form (duty 9)

The `value` of an `openpgp` mesh signature is a binary detached OpenPGP signature over
the signed bytes of `architecture.md`. The signed bytes, the signature, and the pinned
public part are written to scratch files (`agent.md`); `gpg` and `gpgv` read regular
files.

**Signing.**

```
<program> --homedir <dir> --batch --status-fd 1 --yes --output <signature file> \
    --local-user '<fingerprint>!' --detach-sign <bytes file>
```

Signed when the exit status is 0 and a status line `SIG_CREATED D … <fingerprint>` names
that fingerprint. Anything else: the signer reports that it could not sign.

| Signer                               | `<dir>` and `<fingerprint>`                             |
|--------------------------------------|---------------------------------------------------------|
| A front, for a pinned asker          | From `PQP_ASKER_KEY`: for `openpgp` a reference is `<GnuPG home>/<fingerprint>`, the home's path, a slash, and the fingerprint of the signing key or subkey. That home has its own real `gpg-agent`; it is not the asking home |
| `pqp-agent`, for an approver it holds | The keys home, and the fingerprint the inventory gives for the version's handle. No loopback option: the keys home's pinentry or card asks for its PIN or touch, within `STEP_LIMIT` |

A front matches each reference to a version of the session by listing the reference's
key (`--with-colons --with-keygrip --list-keys '<fingerprint>!'` in that home), taking
its handle, and computing the version identifier.

**Verifying** a signature against a pinned version (`requests.md`, "Checking a signature
by a name", step 7):

1. In a new scratch directory used as the home, list the pinned public part: `<program>
   --homedir <scratch> --batch --with-colons --with-keygrip --show-keys <public file>`.
   Find the key whose `grp` record gives the pinned `handle`; take the fingerprint from
   its `fpr` record. No such key: not verified.
2. Run `gpgv --homedir <scratch> --status-fd 1 --keyring <public file> <signature file>
   <bytes file>`.
3. Verified only when all hold: exit status 0; exactly one `GOODSIG` line; no `BADSIG`,
   `ERRSIG`, `EXPKEYSIG`, or `REVKEYSIG` line; and a `VALIDSIG` line whose first field
   is the fingerprint from step 1. The exit status alone is not enough: `gpgv` exits 0
   for a key that is expired or revoked.

The result of step 1 may be kept for as long as the fleet state that pinned the version
is current.

## `pqp`

`pqp` takes the command line `gpg` takes and adds no option of its own. It reads four
environment variables: `PQP_ASKER`, `PQP_ASKER_KEY`, and `PQP_DESCRIPTION` (`agent.md`),
and `PQP_SHAPE`.

| `PQP_SHAPE`  | Shape                                                             |
|--------------|-------------------------------------------------------------------|
| unset        | The key-step shape when the node has a `[gpg]` table; otherwise the stream shape |
| `key-step`   | The key-step shape; fails when the node has no `[gpg]` table      |
| `stream`     | The stream shape                                                  |

`pqp` never runs `gpg` without `pqp-agent`. When the control socket does not answer it
fails.

### The key-step shape

1. Open a session on the control socket with the asker from `PQP_ASKER` and the
   description from `PQP_DESCRIPTION` (`agent.md`). Read `program` and `home` from the
   `[gpg]` table of `agent.toml`.
2. Start `program` with the caller's arguments unchanged and the caller's standard
   streams and environment, with two variables set: `GNUPGHOME` to `home`, and
   `PINENTRY_USER_DATA` to `pqp:<token>`. `gpg` forwards the second to what it takes for
   its `gpg-agent`, which ties the connection to the session.
3. While `gpg` runs, answer each `sign` message of the session with the asker's mesh
   signatures, and print each `notice` on standard error as `pqp: <code>: <detail>`.
4. When `gpg` exits, close the session and exit with `gpg`'s status.

A caller that passes its own `--homedir` reaches that home's own key holder, not
`pqp-agent`; `pqp` does not interfere.

### The stream shape

1. Read the command line with the option list below. An argument off the list: fail
   with `command-not-allowed`, naming the argument.
2. Replace each input-file argument, and replace the value of `--output` with `-`
   (below). Open the output file if one was named: it must not exist unless `--yes` is
   among the arguments.
3. Open a `stream` conversation on the control socket (`agent.md`) with dialect `gpg`
   and the resulting arguments.
4. Once the stream is accepted, send each input file on its channel, then copy standard
   input to channel 0 (`link.md` fixes this order). Write channel 1 to standard output
   or the output file and channel 2 to standard error as they arrive. Answer `sign`
   messages and print notices as above.
5. Exit as the table says.

### Exit status and messages

| Situation                                                         | Exit            | Standard error                         |
|-------------------------------------------------------------------|-----------------|----------------------------------------|
| `gpg` ran, here or on the serving node, and exited                | `gpg`'s own     | `gpg`'s own, plus any notices          |
| `gpg` was killed by signal N                                      | 128 + N         | The same                               |
| A refusal reached `gpg` in the key-step shape                     | `gpg`'s own (2) | `gpg`'s "Forbidden" or "No secret key" message, and `pqp: <code>: <detail>` |
| A mesh failure reached `gpg` in the key-step shape                | `gpg`'s own (2) | `gpg`'s "No agent running" message, and `pqp: <code>: <detail>` |
| The session or the stream was refused                             | 77              | `pqp: <code>: <detail>`                |
| The stream failed in the mesh (`no-performer`, `unreachable`, `cut-off`, `timed-out`, `answer-invalid`) | 75 | `pqp: <code>: <detail>` |
| The control socket does not answer                                | 75              | `pqp: pqp-agent does not answer at <path>` |
| `PQP_SHAPE` has another value, or is `key-step` with no `[gpg]`   | 64              | `pqp: ` and the reason                 |

`gpg` exits with 0, 1, or 2, so 64, 75, and 77 always mean pqp itself failed before a
verdict from `gpg`. A stream that is cut off exits 75 whatever output had already
arrived.

## The `gpg` stream dialect (duty 8)

A stream request's `input` is the UTF-8 JSON `{"argv": [<arguments>]}`: the caller's
arguments after step 2 above. An argument that is not valid UTF-8 cannot be streamed.

### The option list

Both ends read a command line with this one list. Long options are accepted by their
full name only, with the value as the next argument or after `=`. Short options may be
clustered (`-bsau <name>`); an option that takes a value takes the rest of its cluster,
or the next argument when nothing is left. `--` ends the options.

| Option                                   | Value                      | Kind                         |
|------------------------------------------|----------------------------|------------------------------|
| `-s`, `--sign`                           | none                       | command, signing class       |
| `-b`, `--detach-sign`                    | none                       | command, signing class       |
| `--clear-sign`, `--clearsign`            | none                       | command, signing class       |
| `-e`, `--encrypt`                        | none                       | command, signing class       |
| `-d`, `--decrypt`                        | none                       | command, decrypting class    |
| `--verify`                               | none                       | command, verifying class     |
| `-k`, `--list-keys`                      | none                       | command, listing class       |
| `-K`, `--list-secret-keys`               | none                       | command, listing class       |
| `--fingerprint`                          | none                       | command, listing class       |
| `-a`, `--armor`                          | none                       | modifier                     |
| `--batch`, `--no-tty`, `--yes`           | none                       | modifier                     |
| `-q`, `--quiet`, `-v`, `--verbose`       | none                       | modifier                     |
| `--with-colons`, `--fixed-list-mode`, `--with-fingerprint`, `--with-keygrip` | none | modifier           |
| `-u`, `--local-user`                     | a key name                 | modifier                     |
| `-r`, `--recipient`                      | a key name                 | modifier                     |
| `--status-fd`                            | `1` or `2`                 | modifier                     |
| `--keyid-format`                         | `none`, `short`, `0xshort`, `long`, `0xlong` | modifier   |
| `-o`, `--output`                         | an output file             | on the caller's command line, any file; in a stream's `argv`, only `-` |

A key name is any string of at most 256 bytes. A command line needs at least one
command. Commands of the signing class may be combined with each other; no other
combination is accepted. What the remaining arguments are depends on the class:

| Class        | Remaining arguments                                                         |
|--------------|-----------------------------------------------------------------------------|
| signing      | At most one input file. A named input file requires `--output` on the caller's command line, because `gpg` would otherwise write a file named after its input |
| decrypting   | At most one input file                                                      |
| verifying    | One or two input files: the signature, then the signed data                 |
| listing      | Any number of key names; no files                                           |

### Files and channels

`link.md`, "`stream`", owns a stream's channels and the order things are sent in. This
dialect uses channels 0, 1, and 2 for the tool's standard streams and one input-file
channel per named input file, numbered from 3 upward in the order the files appear on
the command line. It has no output-file channels.

- An input file written `-`, or absent where `gpg` would read standard input, is
  channel 0 and passes straight through.
- A named input file is replaced in `argv` by `pqp-channel:<n>`, and `pqp` sends the
  file's bytes on channel n. The serving node stores it for the life of the stream
  (`link.md`); a caller who wants nothing stored there gives the data on standard input.
- `--output <file>` is sent as `--output -`. The tool then writes to its standard
  output, and `pqp` writes channel 1 to the file. No output file exists on the serving
  node.

### Serving

`link.md` gives the serving node's steps. The adapter's part in them:

1. The command-line check (`requests.md`, check 14). Read `argv` with the option list.
   An argument off the list, a value outside its column, a file position holding
   anything but `-` or `pqp-channel:<n>` with n counting up from 3 in order, an
   `--output` whose value is not `-`, or a signing command with a named input file and
   no `--output`: refused, `command-not-allowed`. The check also yields the file
   channels the stream has.
2. Once the input files are stored in the stream's directory, put each one's path in
   the place of its `pqp-channel:<n>`.
3. Open a session on this node for the stream's asker, whose signatures come down the
   stream (`link.md`, "`stream`"). Run `<program> --batch --no-tty <argv>` in the
   stream's directory, with an environment of exactly
   `GNUPGHOME=<home>` and `PINENTRY_USER_DATA=pqp:<token>` and the stream's three
   standard channels on its standard streams.
4. When `gpg` exits, close the session and report its exit status.

Use the isolated profile in `engines.md`. Its asking home has only the workload's
approved public keys and trust settings. Give each stream a private writable copy
and expose the asking socket at the path for that home inside the isolated view.
Disable network access. Refuse trust overrides. For encryption require at least
one explicit recipient and match each recipient against an approved full
fingerprint in `stream-recipients`, comparing hex without regard to case and
accepting the optional `0x` prefix. Refuse unknown
recipients and profiles with implicit additional recipients. A nested step needs
local authorization at the asking end (`link.md`).

## Command lines for `testing.md` layer 5

Run in the key-step shape and again in the stream shape. The first seven are what git
2.56.1 and git-crypt 0.7.0 run (`../vendor/gnupg.md`, section 11).

| Application                 | Command line                                                      |
|-----------------------------|-------------------------------------------------------------------|
| `git commit -S`, `git tag -s` | `--status-fd=2 -bsau <fingerprint>`, data on standard input     |
| `git verify-commit`, `git verify-tag`, `git log --show-signature` | `--keyid-format=long --status-fd=1 --verify <file> -` |
| `git-crypt add-gpg-user`    | `--batch --with-colons --fingerprint --list-keys <fingerprint>`   |
| `git-crypt add-gpg-user`    | `--batch -o <file> -r 0x<fingerprint> -e`, data on standard input |
| `git-crypt add-gpg-user`    | `--batch --with-colons --fixed-list-mode --list-keys 0x<fingerprint>` |
| `git-crypt unlock`          | `--batch --with-colons --list-secret-keys --fingerprint`          |
| `git-crypt unlock`          | `-q -d <file>`                                                    |
| by hand                     | `--batch --yes -o <file> -u <fingerprint> --detach-sign <file>`   |
| by hand                     | `--batch -u <fingerprint> --clear-sign`, standard input to output |
| by hand                     | `--batch --yes -o <file> -u <fingerprint> -s <file>`              |
| by hand                     | `--batch --yes -a -o <file> -r <fingerprint> -e <file>`           |
| by hand                     | `--batch --yes -o <file> -d <file>`                               |
| by hand                     | `--batch --status-fd 1 --verify <signature file> <data file>`     |

## Decisions derived here

1. `pqp-agent` binds the asking home's socket path itself; it writes no redirect file.
2. Steps are replayed on the real `gpg-agent`'s restricted socket; inventory uses its
   main socket.
3. `SETKEYDESC` from the caller is dropped and replaced on the performing side with
   pqp's own text, so the key holder's prompt shows who asked and marks the description
   as a claim. The caller's text would otherwise appear, unmarked, in a passphrase
   prompt on another machine.
4. `OPTION pinentry-mode=loopback` is accepted and has no effect; a caller's
   `--passphrase` is never used.
5. `GETINFO version` is answered with the version of the node's own `gpg`.
6. Verbs outside signing, decrypting, and listing are answered "Unknown IPC command",
   the real `gpg-agent`'s answer for a verb it does not have.
7. A key's algorithm name is field 17 of its listing record, or fields 4 and 3 joined by
   a slash when field 17 is empty; supported names are the `cfg:curve` and `cfg:pubkey`
   entries. An `[[algorithm]]` entry lists both kinds.
8. `engine.gpg.generate` is a GnuPG key parameter string, passed whole through
   `--default-new-key-algo`. The version is the new certificate's last key.
9. `rotate` makes a new certificate; it does not add a subkey to the old one.
10. Keys made through pqp have no passphrase and the user id `pqp:<key name>`.
11. `retire` and `publish` run nothing that reaches outside the node.
12. A key on a card is never generated or rotated by the adapter.
13. An `openpgp` signature counts only on `GOODSIG` with the pinned key's own
    fingerprint; an expired or revoked certificate does not count.
14. For `openpgp`, a `PQP_ASKER_KEY` reference is `<GnuPG home>/<fingerprint>`, because
    an asker's key cannot live in the asking home.
15. `pqp`'s own failures exit 64, 75, and 77, which `gpg` never uses.
16. In a stream, `--output` is handled by `pqp`: the tool writes to standard output and
    `pqp` writes the file. The `gpg` dialect has no output-file channels.
17. A stream runs `gpg` with `--batch --no-tty` added and an environment of two
    variables.
18. Abbreviated long options are not accepted for streams.

## Not verified

- **A card.** No card was attached. That `KEYINFO` shows type `T` for a key on a card
  is from `gpg-agent`'s help text; that `SCD KEYINFO <keygrip>` answers `OK` exactly
  when the card is present is from memory. "Usable now" for card keys and the refusal
  to rotate them depend on it. The hardware checklist of `testing.md` settles it.
- **The keygrip depends only on the public key**, so one key has one handle on every
  node, and the two keygrips of a composite key are always listed in the same order:
  from memory of how libgcrypt computes it. `keys.md` relies on it.
- **`SETHASH --inquire`.** The real `gpg-agent` answers it with `S INQUIRE_MAXLEN 2048`
  and `INQUIRE TBSDATA` (trial); no `gpg` command that sends it was captured, so the
  full exchange is untested.
- **`ERR 67108941`** as "No agent running" from the `gpg-agent` error source is computed
  from the codes in the vendor file (source 4, code 77), not seen on the wire. `gpg`'s
  message for it when it arrives on an open connection is untested.
- **Status lines other than those captured** (`S` lines after `PKSIGN` or `PKDECRYPT`)
  are passed through by rule; none was seen in the transcripts.
- **GnuPG 2.5.25**, the latest release, was not run; all trials are 2.5.24.
- **`--output -`** making `gpg` write to standard output, and which of two valid
  certificates with one user id `gpg` picks for `-u`, are from memory. The stream
  shape's handling of output files and "After a rotation" depend on them.
- **`--list-config`** omits the algorithm ids `--allow-9980` can make (27, 35 to 40), so
  the supported-names report is incomplete for those.
- **macOS.** The socket path of a home on a machine without `/run/user` is from source
  only; `pqp-agent` takes whatever `gpgconf` prints.
