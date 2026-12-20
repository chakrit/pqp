<!-- derived from: openssh.com release notes; RFC 9987; openssh-portable PROTOCOL.agent, PROTOCOL.sshsig, man pages and source (tags V_10_6_P2 and master); trials on ga42 with OpenSSH_10.0p2 Debian-7+deb13u4; crates.io @ 2026-12-12 -->

# OpenSSH: the cut between its programs and `ssh-agent`

Facts for placing `pqp-agent` between OpenSSH's programs and a real `ssh-agent`.

Standing of each fact:

- `checked: ga42` means a command run on ga42 with `OpenSSH_10.0p2 Debian-7+deb13u4,
  OpenSSL 3.5.10`; the command and output are shown.
- `checked: <document>` means the upstream document was downloaded on 2026-12-12 and the
  quoted text was found in it with `grep` or by reading it. Documents and their URLs are
  listed under Sources.
- `checked via reader` means an upstream page was read through a web-fetch tool that
  relays text through a small model; wording is near-verbatim, not byte-exact.
- `memory` means not verified.

ga42 runs 10.0p2; the latest release is 10.6p2. Facts taken from 10.6p2 or master
documents may not hold on ga42; each such difference found is stated.

## Sources

| Short name          | URL                                                                                   |
| ------------------- | ------------------------------------------------------------------------------------- |
| release notes       | https://www.openssh.com/releasenotes.html (one page; per release `txt/release-<ver>`) |
| RFC 9987            | https://www.rfc-editor.org/rfc/rfc9987.txt                                            |
| `PROTOCOL.agent`    | https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.agent      |
| `PROTOCOL.sshsig`   | https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.sshsig     |
| `authfd.h`          | https://raw.githubusercontent.com/openssh/openssh-portable/master/authfd.h            |
| 10.6p2 tagged files | https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P2/<file>           |
| master files        | https://raw.githubusercontent.com/openssh/openssh-portable/master/<file>              |
| man pages (current) | https://man.openbsd.org/<page> (tracks OpenBSD-current, ahead of 10.6p2)              |
| post-quantum page   | https://www.openssh.com/pq.html                                                       |

## 1. Releases and post-quantum status

| Release             | Date       | Standing               |
| ------------------- | ---------- | ---------------------- |
| OpenSSH 10.6p2      | 2026-11-05 | checked: release notes |
| OpenSSH 10.6/10.6p1 | 2026-10-06 | checked: release notes |
| OpenSSH 10.5/10.5p1 | 2026-08-11 | checked: release notes |
| OpenSSH 10.4/10.4p1 | 2026-07-06 | checked: release notes |
| OpenSSH 10.3/10.3p1 | 2026-04-02 | checked: release notes |
| OpenSSH 10.2/10.2p1 | 2025-10-10 | checked: release notes |
| OpenSSH 10.1/10.1p1 | 2025-10-06 | checked: release notes |
| OpenSSH 10.0/10.0p2 | 2025-04-09 | checked: release notes |

Latest release: **10.6p2, 2026-11-05** (portable-only update of 10.6). `version.h` on
master still reads `OpenSSH_10.6` / `p2` (checked: master `version.h`).

### Key exchange

| Fact                                                                                 | Standing                                  |
| ------------------------------------------------------------------------------------ | ----------------------------------------- |
| 9.0: `sntrup761x25519-sha512@openssh.com` used by default                            | checked via reader: `txt/release-9.0`     |
| 9.9: `mlkem768x25519-sha256` added, "available by default"                           | checked: release notes                    |
| 10.0: "mlkem768x25519-sha256 is now used by default for key agreement"               | checked: release notes                    |
| 10.1: `ssh` warns on a non-post-quantum key agreement; `WarnWeakCrypto`, default on  | checked: release notes                    |
| 10.6: `sshd` gets `WarnWeakCrypto` too, default on, logs non-post-quantum clients    | checked: release notes                    |
| 10.6p2 server order: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`,              | checked via reader: 10.6p2 `myproposal.h` |
| `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, ..., `ecdh-sha2-nistp*`   |                                           |

### Signature key types

The secondary claim is **confirmed**: 10.6 enables the hybrid `ssh-mldsa44-ed25519`.

| Fact                                                                                   | Standing                                   |
| -------------------------------------------------------------------------------------- | ------------------------------------------ |
| 10.4: "add experimental support for a composite post-quantum signature scheme that     | checked: release notes                     |
| combines ML-DSA 44 and Ed25519 as specified in                                         |                                            |
| draft-miller-sshm-mldsa44-ed25519-composite-sigs"; "not enabled by default"            |                                            |
| 10.6: "All: enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm. Note   | checked: release notes                     |
| that this no longer uses the "@openssh.com" vendor extension suffix that the previous  |                                            |
| experimental implementation used. Keys generated with the previous experimental        |                                            |
| support must be regenerated and/or removed."                                           |                                            |
| 10.6p2: "enable the post-quantum hybrid signature scheme ssh-mldsa44-ed25519 as an     | checked: release notes                     |
| allowed CA signature algorithm"                                                        |                                            |
| Key type names: `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert`; both in the default | checked: 10.6p2 `myproposal.h`             |
| `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` list (`KEX_DEFAULT_PK_ALG`)             |                                            |
| Creation: `ssh-keygen -t mldsa44-ed25519`; default file `~/.ssh/id_mldsa44_ed25519`    | checked: 10.6p2 `ssh-keygen.1`             |
| `ssh-keygen` with no `-t` still makes Ed25519 in 10.6p2                                | checked via reader: 10.6p2 `ssh-keygen.1`  |
| Master only, in no release: `ssh-mldsa87-p384` (`-t mldsa87-p384`), ML-DSA 87 with     | checked: master `ssh-keygen.1`; release    |
| ECDSA P-384                                                                            | notes have no "mldsa87"                    |
| The `PROTOCOL` file has no ML-DSA text; the wire format is in the IETF draft only      | checked: master `PROTOCOL` (grep "mldsa")  |
| No other post-quantum signature key type in 10.6p2 (`-t` offers `ecdsa`, `ecdsa-sk`,   | checked: 10.6p2 `ssh-keygen.1`,            |
| `ed25519`, `ed25519-sk`, `mldsa44-ed25519`, `rsa`)                                     | `myproposal.h`                             |
| 10.1: experimental XMSS keys removed                                                   | checked: release notes                     |
| 10.0: DSA (`ssh-dss`) removed                                                          | checked via reader: `txt/release-10.0`     |

### Public key type names

10.6p2 default list (`KEX_DEFAULT_PK_ALG`; checked: 10.6p2 `myproposal.h`), in order:

```
ssh-ed25519-cert-v01@openssh.com
ecdsa-sha2-nistp256-cert-v01@openssh.com
ecdsa-sha2-nistp384-cert-v01@openssh.com
ecdsa-sha2-nistp521-cert-v01@openssh.com
sk-ssh-ed25519-cert-v01@openssh.com
sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
rsa-sha2-512-cert-v01@openssh.com
rsa-sha2-256-cert-v01@openssh.com
ssh-mldsa44-ed25519-cert
ssh-ed25519
ecdsa-sha2-nistp256
ecdsa-sha2-nistp384
ecdsa-sha2-nistp521
sk-ssh-ed25519@openssh.com
sk-ecdsa-sha2-nistp256@openssh.com
webauthn-sk-ecdsa-sha2-nistp256@openssh.com
rsa-sha2-512
rsa-sha2-256
ssh-mldsa44-ed25519
```

This is the default algorithm list, not `ssh -Q key` output: it holds signature algorithm
names (`rsa-sha2-512`) where `ssh -Q key` prints key type names (`ssh-rsa`). The exact
`ssh -Q key` output of 10.6p2 was not obtained.

`ssh -Q key` on ga42 (checked: ga42):

```
$ ssh -V
OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026
$ ssh -Q key
ssh-ed25519
ssh-ed25519-cert-v01@openssh.com
sk-ssh-ed25519@openssh.com
sk-ssh-ed25519-cert-v01@openssh.com
ecdsa-sha2-nistp256
ecdsa-sha2-nistp256-cert-v01@openssh.com
ecdsa-sha2-nistp384
ecdsa-sha2-nistp384-cert-v01@openssh.com
ecdsa-sha2-nistp521
ecdsa-sha2-nistp521-cert-v01@openssh.com
sk-ecdsa-sha2-nistp256@openssh.com
sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
ssh-rsa
ssh-rsa-cert-v01@openssh.com
```

ga42 has no ML-DSA key type. `ssh -Q sig` on ga42 adds the signature-only names
`webauthn-sk-ecdsa-sha2-nistp256@openssh.com`, `rsa-sha2-256`, `rsa-sha2-512`.
`ssh -Q kex` on ga42 includes `mlkem768x25519-sha256`, `sntrup761x25519-sha512` and
`sntrup761x25519-sha512@openssh.com` (checked: ga42).

## 2. The ssh-agent protocol

The IETF draft is no longer a draft: `draft-ietf-sshm-ssh-agent` (last revision -16,
2026-02-19; checked via reader: datatracker history) was published as **RFC 9987**,
"Secure Shell (SSH) Agent Protocol", D. Miller, Standards Track, May 2026 (checked: RFC
9987 header). `PROTOCOL.agent` now opens with "The SSH agent protocol is described in
https://datatracker.ietf.org/doc/html/rfc9987" and documents only OpenSSH's extensions
(checked: `PROTOCOL.agent`).

### Framing

```
uint32            length
byte              type
byte[length - 1]  contents
```

| Fact                                                                              | Standing                                |
| --------------------------------------------------------------------------------- | --------------------------------------- |
| Layout above; `length` counts the type byte and the contents, not itself          | checked: RFC 9987 section 5; ga42 trial |
| `uint32` is big-endian; `string` is `uint32` length then bytes (RFC 4251 sect. 5) | checked: ga42 trial bytes               |
| Client drives; "Replies are sent in order." Agent never sends unasked             | checked: RFC 9987 section 3             |
| RFC 9987 states no maximum message size                                           | checked via reader: RFC 9987            |
| `ssh-agent` accepts at most `AGENT_MAX_LEN (256*1024)` = 262144 bytes of `length` | checked: 10.6p2 `ssh-agent.c`; ga42     |
| Clients accept at most `MAX_AGENT_REPLY_LEN (256 * 1024)` in a reply              | checked: 10.6p2 `authfd.c`              |
| Clients accept at most `MAX_AGENT_IDENTITIES 2048` keys in an identities answer   | checked: 10.6p2 `authfd.c`              |
| `length` 262145: `ssh-agent` logs "message too long 262145 > 262144", sends no    | checked: ga42 (probe below)             |
| reply                                                                             |                                         |
| `length` 0: no reply                                                              | checked: ga42 (probe below)             |
| A request may arrive split across writes (length prefix first, then the rest)     | checked: ga42 (RSA sign capture)        |
| Two requests in one write get two replies, in order, on the same connection       | checked: ga42 (probe below)             |
| One connection carries several requests (`ssh-keygen -Y sign`: list, then sign)   | checked: ga42                           |

### Message numbers

Checked: master `authfd.h` (which names 11 to 19 and 25 with an `SSH2_` prefix) and RFC
9987 section 8.1 (via reader).

| No. | Name                                     | Direction |
| --- | ---------------------------------------- | --------- |
| 5   | SSH_AGENT_FAILURE                        | reply     |
| 6   | SSH_AGENT_SUCCESS                        | reply     |
| 11  | SSH_AGENTC_REQUEST_IDENTITIES            | request   |
| 12  | SSH_AGENT_IDENTITIES_ANSWER              | reply     |
| 13  | SSH_AGENTC_SIGN_REQUEST                  | request   |
| 14  | SSH_AGENT_SIGN_RESPONSE                  | reply     |
| 17  | SSH_AGENTC_ADD_IDENTITY                  | request   |
| 18  | SSH_AGENTC_REMOVE_IDENTITY               | request   |
| 19  | SSH_AGENTC_REMOVE_ALL_IDENTITIES         | request   |
| 20  | SSH_AGENTC_ADD_SMARTCARD_KEY             | request   |
| 21  | SSH_AGENTC_REMOVE_SMARTCARD_KEY          | request   |
| 22  | SSH_AGENTC_LOCK                          | request   |
| 23  | SSH_AGENTC_UNLOCK                        | request   |
| 25  | SSH_AGENTC_ADD_ID_CONSTRAINED            | request   |
| 26  | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED | request   |
| 27  | SSH_AGENTC_EXTENSION                     | request   |
| 28  | SSH_AGENT_EXTENSION_FAILURE              | reply     |
| 29  | SSH_AGENT_EXTENSION_RESPONSE             | reply     |

- 1 to 4, 7 to 10, 15, 16, 24 are reserved for the legacy SSH protocol 1; 0 must not be
  used; 240 to 255 are for private use (checked via reader: RFC 9987 section 8.1).
- `ssh-add -D` on ga42 sends 19 and then the legacy 9
  (`SSH_AGENTC_REMOVE_ALL_RSA_IDENTITIES`) on the same connection (checked: ga42
  `ssh-agent` log).
- OpenSSH clients also treat reply numbers 30 (`SSH2_AGENT_FAILURE`) and 102
  (`SSH_COM_AGENT2_FAILURE`) as failure (checked: `authfd.h` defines; the macro via
  reader).

### Layouts

The `length` prefix is left out, as in the RFC. Layouts are from RFC 9987 sections 5.1,
5.5, 5.6, 5.8 (checked via reader). Messages 11, 12, 13, 14, 5, 6 and the extension
request were confirmed byte for byte on ga42 (section 3); replies 28 and 29 were not seen.

```
byte             SSH_AGENTC_REQUEST_IDENTITIES   (11)

byte             SSH_AGENT_IDENTITIES_ANSWER     (12)
uint32           nkeys
  string         key blob        } repeated nkeys times
  string         comment         }

byte             SSH_AGENTC_SIGN_REQUEST         (13)
string           key blob
string           data
uint32           flags

byte             SSH_AGENT_SIGN_RESPONSE         (14)
string           signature

byte             SSH_AGENT_FAILURE               (5)
byte             SSH_AGENT_SUCCESS               (6)

byte             SSH_AGENTC_EXTENSION            (27)
string           extension type
byte[]           extension request-specific contents

byte             SSH_AGENT_EXTENSION_RESPONSE    (29)
string           extension type
byte[]           extension response-specific contents

byte             SSH_AGENT_EXTENSION_FAILURE     (28)
```

| Fact                                                                                 | Standing                                |
| ------------------------------------------------------------------------------------ | --------------------------------------- |
| Sign flags: `SSH_AGENT_RSA_SHA2_256` = 0x02, `SSH_AGENT_RSA_SHA2_512` = 0x04         | checked: RFC 9987 section 8.3           |
| "The flag value 1 is reserved for historical implementations." (OpenSSH:             | checked: RFC 9987; `authfd.h`           |
| `SSH_AGENT_OLD_SIGNATURE 0x01`)                                                      |                                         |
| The two RSA flags are valid only for `ssh-rsa` keys and select `rsa-sha2-256` or     | checked via reader: RFC 9987 sect 5.6.1 |
| `rsa-sha2-512`                                                                       |                                         |
| `signature` holds `string algorithm-name` then `string signature-bytes`              | checked: ga42 capture                   |
| Sign refused, key absent, or flags unsupported: reply `SSH_AGENT_FAILURE`            | checked via reader: RFC 9987 sect 5.6   |
| "SSH_AGENT_FAILURE messages MUST also be sent in reply to requests with unknown or   | checked: RFC 9987 section 5.1; ga42     |
| unsupported types."                                                                  |                                         |
| Unsupported extension: "MUST reply with an empty SSH_AGENT_FAILURE message"          | checked: RFC 9987 section 5.8; ga42     |
| A supported extension that fails should answer `SSH_AGENT_EXTENSION_FAILURE` (28),   | checked via reader: RFC 9987 sect 5.8   |
| not 5, so the two cases can be told apart                                            |                                         |
| `query` extension: request `string "query"`; reply 29, `string "query"`, `string[]   | checked: RFC 9987 section 5.8.1         |
| supported extension types`                                                           |                                         |
| `ssh-agent` 10.0p2 on ga42 does not support `query` (replies 5); master does and     | checked: ga42; master via reader        |
| lists only `session-bind@openssh.com`                                                |                                         |

### `session-bind@openssh.com`

Checked: master `PROTOCOL.agent` (v 1.26), section 1.

```
byte		SSH_AGENTC_EXTENSION (0x1b)
string		session-bind@openssh.com
string		hostkey
string		session identifier
string		signature
bool		is_forwarding
```

- `hostkey`: the encoded server host public key. `session identifier`: the exchange hash
  of the initial key exchange. `signature`: the server's signature over the session
  identifier, as sent in the final key exchange reply. `is_forwarding`: whether the
  connection is bound for user authentication or for forwarding.
- "When an agent received this message, it will verify the signature and check the
  consistency of its contents, including refusing to accept a duplicate session
  identifier, or any attempt to bind a connection previously bound for authentication. It
  will then record the binding for the life of the connection for use later in testing
  per-key destination constraints."
- The binding belongs to one agent connection. A relay that opens a fresh connection to
  the real `ssh-agent` per request loses it (inference from the quoted text).
- Reply: 6 on success, 28 on failure; at most 16 session identifiers per connection, each
  at most 128 bytes (`AGENT_MAX_SESSION_IDS`, `AGENT_MAX_SID_LEN`) (checked via reader:
  master `ssh-agent.c`).
- `PROTOCOL.agent` also defines two key constraints, used only when adding keys:
  `restrict-destination-v00@openssh.com` (per-key destination limits, tested against the
  session bindings) and `associated-certs-v00@openssh.com` (certificates for PKCS#11
  keys).

## 3. Capture on ga42

All checked: ga42, `OpenSSH_10.0p2`, `socat` from Debian 13. Working directory
`tmp/openssh/` in the repository. `ssh-agent -d` logs at `debug3`.

```
ssh-keygen -t ed25519 -f ./id_ed25519 -N '' -C test-ed25519
ssh-keygen -t rsa -b 3072 -f ./id_rsa -N '' -C test-rsa
ssh-agent -d -a "$PWD/agent.sock" > agent.stdout 2>> agent.log &
export SSH_AUTH_SOCK="$PWD/agent.sock"
ssh-add id_ed25519
ssh-add id_rsa
```

`ssh-agent -d` prints this on standard output:

```
SSH_AUTH_SOCK=/home/chakrit/work/chakrit/pqp/tmp/openssh/agent.sock; export SSH_AUTH_SOCK;
echo Agent pid 716437;
```

### What `ssh-agent` logs

`ssh-add id_ed25519` (message 17):

```
debug1: new_socket: type = CONNECTION
debug2: fd 4 setting O_NONBLOCK
debug1: process_message: socket 1 (fd=4) type 17
debug2: process_add_identity: entering
debug1: process_add_identity: add ssh-ed25519 SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU "test-ed25519" (life: 0) (confirm: 0) (provider: none) (destination constraints: 0)
```

`ssh-add -l` and `ssh-add -L` log the same thing (one message 11 each):

```
debug1: new_socket: type = CONNECTION
debug2: fd 4 setting O_NONBLOCK
debug1: process_message: socket 1 (fd=4) type 11
debug2: process_request_identities: entering
debug1: process_request_identities: key 0 / 2: ssh-ed25519 SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
debug3: identity_permitted: entering: key ED25519 comment "test-ed25519", 0 socket bindings, 0 constraints
debug1: process_request_identities: key 1 / 2: ssh-rsa SHA256:daVg7pYZq8JUD8MM3GWndGkv2A5js1ZAxTrnOc4qCD0
debug3: identity_permitted: entering: key RSA comment "test-rsa", 0 socket bindings, 0 constraints
debug2: process_request_identities: replying with 2 allowed of 2 available keys
```

`ssh-keygen -Y sign -f id_ed25519.pub -n file msg.txt`: one connection, message 11 then
message 13:

```
debug1: new_socket: type = CONNECTION
debug2: fd 4 setting O_NONBLOCK
debug1: process_message: socket 1 (fd=4) type 11
debug2: process_request_identities: entering
debug1: process_request_identities: key 0 / 2: ssh-ed25519 SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
debug3: identity_permitted: entering: key ED25519 comment "test-ed25519", 0 socket bindings, 0 constraints
debug1: process_request_identities: key 1 / 2: ssh-rsa SHA256:daVg7pYZq8JUD8MM3GWndGkv2A5js1ZAxTrnOc4qCD0
debug3: identity_permitted: entering: key RSA comment "test-rsa", 0 socket bindings, 0 constraints
debug2: process_request_identities: replying with 2 allowed of 2 available keys
debug1: process_message: socket 1 (fd=4) type 13
debug1: process_sign_request2: entering
debug1: process_sign_request2: good signature
```

The log names the key by fingerprint for a listing, and names neither the key nor the
data for a signing request. Other lines seen:

| Event                                     | Log line                                                         |
| ----------------------------------------- | ---------------------------------------------------------------- |
| sign request for a key not held           | `process_sign_request2: RSA key not found`                       |
| unknown message type 200                  | `Unknown message 200`                                            |
| unsupported extension                     | `debug1: process_extension: unsupported extension "query"`       |
| `length` over the limit                   | `process_message: ... message too long 262145 > 262144`          |
| `ssh-add -d` of a key not held            | `debug1: process_remove_identity: key not found`                 |

### Raw bytes through `socat`

```
socat -x -v UNIX-LISTEN:"$PWD/relay.sock",fork UNIX-CONNECT:"$PWD/agent.sock" 2> socat-sign-ed.log &
SSH_AUTH_SOCK="$PWD/relay.sock" ssh-keygen -Y sign -f id_ed25519.pub -n file msg.txt
```

`msg.txt` is the 10 bytes `hello pqp\n`. `>` is client to `ssh-agent`, `<` is the reply.
`socat -v` breaks a hex row after every `0a` byte, so rows in the raw log are uneven; the
dumps below are regrouped by field, bytes unchanged.

Identities request, 5 bytes:

```
> length=5
00 00 00 01                length = 1
0b                         type 11 SSH_AGENTC_REQUEST_IDENTITIES
```

Identities answer, 503 bytes:

```
< length=503
00 00 01 f3                length = 499
0c                         type 12 SSH_AGENT_IDENTITIES_ANSWER
00 00 00 02                nkeys = 2
00 00 00 33                key blob, 51 bytes
   00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39      string "ssh-ed25519"
   00 00 00 20 05 94 b8 c7 8b 07 1a 8d 5b 36 b3 a4   string, 32-byte public key
               1e 7e 02 be 42 65 70 e7 8a 2e 21 f8
               53 50 6a 7e 0c ca 6e 7a
00 00 00 0c 74 65 73 74 2d 65 64 32 35 35 31 39      comment "test-ed25519"
00 00 01 97                key blob, 407 bytes
   00 00 00 07 73 73 68 2d 72 73 61                  string "ssh-rsa"
   00 00 00 03 01 00 01                              mpint e = 65537
   00 00 01 81 00 dc 2e 47 14 6f ... 36 f0 eb        mpint n, 385 bytes
00 00 00 08 74 65 73 74 2d 72 73 61                  comment "test-rsa"
```

Sign request for the Ed25519 key, 164 bytes:

```
> length=164
00 00 00 a0                length = 160
0d                         type 13 SSH_AGENTC_SIGN_REQUEST
00 00 00 33                key blob, 51 bytes (same bytes as in the answer above)
   00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39
   00 00 00 20 05 94 b8 c7 ... 0c ca 6e 7a
00 00 00 60                data, 96 bytes (the sshsig "signed data", section 5)
   53 53 48 53 49 47                                 "SSHSIG"
   00 00 00 04 66 69 6c 65                           namespace "file"
   00 00 00 00                                       reserved, empty
   00 00 00 06 73 68 61 35 31 32                     hash_algorithm "sha512"
   00 00 00 40 73 ea 10 c9 9f e5 5b 5d 89 a8 1a 78   H(message), 64 bytes
               b1 dd 8f 14 c5 21 b3 09 b7 66 9f 9c   = sha512sum msg.txt
               7c 56 00 78 4e f1 97 c0 b1 96 25 20
               fc 25 c5 54 f6 78 9b 1b 4f 95 29 23
               e5 8f 83 3b b2 8e 22 bb 6a cc 53 0e
               f2 c1 4c df
00 00 00 00                flags = 0
```

Sign response, 92 bytes:

```
< length=92
00 00 00 58                length = 88
0e                         type 14 SSH_AGENT_SIGN_RESPONSE
00 00 00 53                signature, 83 bytes
   00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39      string "ssh-ed25519"
   00 00 00 40 aa b7 7b 62 16 fb 18 27 eb 46 1b 88   string, 64-byte signature
               d9 30 8d 7c 2b f7 25 27 6f e3 39 c0
               16 3d ab 2a 30 ab 49 7e ee fc 4d 78
               a2 da 69 51 f1 fa c2 a8 e1 85 f6 fd
               46 af 72 21 7c 7f 4f 2e 83 ed bd 49
               38 4c 2a 01
```

Sign request for the RSA key: the client wrote the 4-byte length alone, then 516 bytes.

```
> length=4
00 00 02 04                length = 516
> length=516
0d                         type 13
00 00 01 97 ...            key blob, 407 bytes, starts 00 00 00 07 "ssh-rsa"
00 00 00 60 53 53 48 53 49 47 ...   data, 96 bytes, same as above
00 00 00 04                flags = 4 = SSH_AGENT_RSA_SHA2_512
< length=413
00 00 01 99                length = 409
0e                         type 14
00 00 01 94                signature, 404 bytes
   00 00 00 0c 72 73 61 2d 73 68 61 32 2d 35 31 32   string "rsa-sha2-512"
   00 00 01 80 65 c2 c6 50 ...                       string, 384-byte signature
```

### Hand-made requests

Standard input must stay open until the reply arrives: with `printf ... | socat` no reply
came back, although `ssh-agent` logged the request (observed; cause not examined).

```
$ (printf '\000\000\000\001\013'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z   # empty ssh-agent
0000000 00 00 00 05 0c 00 00 00 00                       >.........<
$ (printf '\000\000\000\001\310'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z   # unknown type 200
0000000 00 00 00 01 05                                   >.....<
$ (printf '\000\000\000\012\033\000\000\000\005query'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z
0000000 00 00 00 01 05                                   >.....<
$ (printf '\000\000\000\015\033\000\000\000\010nosuch@x'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z
0000000 00 00 00 01 05                                   >.....<
$ (printf '\000\004\000\001\013'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z   # length 262145
0000000
$ (printf '\000\000\000\000'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z       # length 0
0000000
$ (printf '\000\000\000\001\023'; sleep 1) | socat - UNIX-CONNECT:agent.sock | od -A d -t x1z   # remove all
0000000 00 00 00 01 06                                   >.....<
```

Two identities requests in one write (one key loaded) returned two complete 80-byte
answers back to back, each starting `00 00 00 4c 0c 00 00 00 01`.

## 4. The key's algorithm name

The key blob (in the identities answer, in the sign request, and base64-encoded as the
second field of a `.pub` file) starts with a `string` naming the key type: `uint32`
length, then the name. Read it without knowing the key type (checked: ga42).

```
$ cut -d' ' -f2 id_ed25519.pub | base64 -d | od -A d -t x1z
0000000 00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39 00  >....ssh-ed25519.<
0000016 00 00 20 05 94 b8 c7 8b 07 1a 8d 5b 36 b3 a4 1e  >.. ........[6...<
0000032 7e 02 be 42 65 70 e7 8a 2e 21 f8 53 50 6a 7e 0c  >~..Bep...!.SPj~.<
0000048 ca 6e 7a                                         >.nz<
$ cut -d' ' -f2 id_rsa.pub | base64 -d | od -A d -t x1z -N 32
0000000 00 00 00 07 73 73 68 2d 72 73 61 00 00 00 03 01  >....ssh-rsa.....<
0000016 00 01 00 00 01 81 00 dc 2e 47 14 6f a8 d2 2f 17  >.........G.o../.<
```

| Key     | Name in key blob | Name in the signature for this trial | Standing      |
| ------- | ---------------- | ------------------------------------ | ------------- |
| Ed25519 | `ssh-ed25519`    | `ssh-ed25519`                        | checked: ga42 |
| RSA     | `ssh-rsa`        | `rsa-sha2-512` (flags = 4)           | checked: ga42 |

For RSA the key type name and the signature algorithm name differ; the signature
algorithm is chosen by the sign request's flags and named inside the signature.

## 5. `ssh-keygen -Y sign` and `-Y verify`

### Commands

| Purpose                         | Command                                                                           |
| ------------------------------- | --------------------------------------------------------------------------------- |
| sign a file                     | `ssh-keygen -Y sign -f <key> -n <namespace> <file>` writes `<file>.sig`           |
| sign standard input             | `ssh-keygen -Y sign -f <key> -n <namespace> < data > sig` (signature on stdout)   |
| sign, `ssh-agent` only          | `ssh-keygen -Y sign -U -f <key.pub> -n <namespace> <file>`                        |
| verify                          | `ssh-keygen -Y verify -f <signers> -I <identity> -n <namespace> -s <sig> < data`  |
| verify the signature only       | `ssh-keygen -Y check-novalidate -n <namespace> -s <sig> < data`                   |
| who signed                      | `ssh-keygen -Y find-principals -f <allowed_signers> -s <sig>`                     |
| choose the message hash         | add `-O hashalg=sha256` (default `sha512`) to sign                                |
| print the signing key on verify | add `-O print-pubkey` to verify or check-novalidate                               |

- `<key>` for signing "may refer to either a private key, or a public key with the
  private half available via ssh-agent" (checked: 10.6p2 `ssh-keygen.1`).
- The namespace is required for signing and must not be empty; `file` and `email` are
  conventional, and "NAMESPACE@YOUR.DOMAIN" is recommended for custom uses (checked:
  10.6p2 `ssh-keygen.1`, `PROTOCOL.sshsig`).
- `-Y verify` takes the signed data on standard input only, and the signature from the
  file named by `-s` (checked: 10.6p2 `ssh-keygen.1`; ga42).
- `-s` and `-f` are opened as ordinary paths, so `/dev/fd/N` works for either: the
  signature or the allowed signers list can come from an inherited descriptor (a pipe)
  with no named file (checked: ga42, below).
- `-Y check-novalidate -O print-pubkey` needs no allowed signers list at all: it checks
  the signature and prints the signing public key, which the caller can compare itself
  (checked: ga42).
- With a public key file whose key is not in `ssh-agent`, `ssh-keygen -Y sign` falls back
  to a private key file of the same name without `.pub`. `-U` stops the fallback (checked:
  ga42; the man page words `-U` as "a CA key resides in" `ssh-agent`).
- `ssh-keygen -Y sign` asks `ssh-agent` for the identities first, then sends the sign
  request on the same connection (checked: ga42).

### `allowed_signers` format

Checked: 10.6p2 `ssh-keygen.1`, section ALLOWED SIGNERS.

```
principals [options] keytype base64-key
```

- Space-separated fields; empty lines and lines starting with `#` are ignored.
- `principals`: comma-separated pattern-list of `USER@DOMAIN` identities; `-I` must match.
- `options`, comma-separated, case-insensitive keywords: `cert-authority`,
  `namespaces="namespace-list"`, `valid-after="timestamp"`, `valid-before="timestamp"`
  (`YYYYMMDD[Z]` or `YYYYMMDDHHMM[SS][Z]`).

```
# Comments allowed at start of line
user1@example.com,user2@example.com ssh-rsa AAAAX1...
# A certificate authority, trusted for all principals in a domain.
*@example.com cert-authority ssh-ed25519 AAAB4...
# A key that is accepted only for file signing.
user2@example.com namespaces="file" ssh-ed25519 AAA41...
```

### Signature format

Checked: master `PROTOCOL.sshsig` (v 1.5); the blob fields match the ga42 capture.

Armored file: `-----BEGIN SSH SIGNATURE-----`, base64 broken every 76 characters (70 in
the ga42 output), `-----END SSH SIGNATURE-----`. The base64 decodes to:

```
byte[6]   MAGIC_PREAMBLE   "SSHSIG"
uint32    SIG_VERSION      0x01
string    publickey
string    namespace
string    reserved
string    hash_algorithm   "sha256" or "sha512"
string    signature
```

The data passed to the signing function, and so to `ssh-agent` as the `data` of the sign
request:

```
byte[6]   MAGIC_PREAMBLE   "SSHSIG"
string    namespace
string    reserved
string    hash_algorithm
string    H(message)
```

- Only the hash of the message reaches `ssh-agent`, never the message.
- "For RSA signatures, the signature algorithm must be "rsa-sha2-512" or "rsa-sha2-256"".
- A sign request whose data starts with `SSHSIG` is an sshsig signature; the preamble
  exists so that such a signature "can never be confused with any message signed during
  SSH user or host authentication".

### Trial

Checked: ga42. `only/` holds copies of the two `.pub` files with no private key beside
them; both keys are loaded in `ssh-agent` and `SSH_AUTH_SOCK` points at it.

```
$ ssh-keygen -Y sign -f id_ed25519 -n file msg.txt
Signing file msg.txt
Write signature to msg.txt.sig
[exit 0]
$ ssh-keygen -Y sign -f only/ed.pub -n file msg.txt
Signing file msg.txt
Write signature to msg.txt.sig
[exit 0]
$ ssh-keygen -Y sign -f only/ed.pub -n file < msg.txt > sig.ed-stdin
Signing data on standard input
[exit 0]
$ cat sig.ed-agent
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgBZS4x4sHGo1bNrOkHn4CvkJlcO
eKLiH4U1BqfgzKbnoAAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx
OQAAAECqt3tiFvsYJ+tGG4jZMI18K/clJ2/jOcAWPasqMKtJfu78TXii2mlR8frCqOGF9v
1Gr3IhfH9PLoPtvUk4TCoB
-----END SSH SIGNATURE-----
$ cat allowed_signers
alice@example.com namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAWUuMeLBxqNWzazpB5+Ar5CZXDnii4h+FNQan4Mym56
bob@example.com ssh-rsa AAAAB3NzaC1yc2E...28Os=
```

The messages "Signing file" and "Write signature to" go to standard error.

Verify (signature made with the private key file, then the one made through `ssh-agent`,
then an RSA one made through `ssh-agent`):

```
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n file -s sig.ed-file < msg.txt
Good "file" signature for alice@example.com with ED25519 key SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
[exit 0]
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n file -s sig.ed-agent < msg.txt
Good "file" signature for alice@example.com with ED25519 key SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
[exit 0]
$ ssh-keygen -Y verify -f allowed_signers -I bob@example.com -n file -s sig.rsa-agent < msg.txt
Good "file" signature for bob@example.com with RSA key SHA256:daVg7pYZq8JUD8MM3GWndGkv2A5js1ZAxTrnOc4qCD0
[exit 0]
```

Failures (`tampered.txt` is `hello pqq\n`):

```
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n file -s sig.ed-file < tampered.txt
Signature verification failed: incorrect signature
Could not verify signature.
[exit 255]
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n other -s sig.ed-file < msg.txt
Couldn't verify signature: namespace does not match
Could not verify signature.
[exit 255]
$ ssh-keygen -Y verify -f allowed_signers -I bob@example.com -n file -s sig.ed-file < msg.txt
Could not verify signature.
[exit 255]
$ ssh-keygen -Y verify -f allowed_signers -I carol@example.com -n file -s sig.ed-file < msg.txt
Could not verify signature.
[exit 255]
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n file -s nosuch.sig < msg.txt
Couldn't read signature file: No such file or directory
Could not verify signature.
[exit 255]
$ ssh-keygen -Y verify -f nosuch_signers -I alice@example.com -n file -s sig.ed-file < msg.txt
Unable to open allowed keys file "nosuch_signers": No such file or directory
Could not verify signature.
[exit 255]
```

Without named files, and without an allowed signers list:

```
$ ssh-keygen -Y verify -f /dev/fd/3 -I alice@example.com -n file -s sig.ed-file < msg.txt 3<<EOF
alice@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAWUuMeLBxqNWzazpB5+Ar5CZXDnii4h+FNQan4Mym56
EOF
Good "file" signature for alice@example.com with ED25519 key SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
[exit 0]
$ ssh-keygen -Y verify -f allowed_signers -I alice@example.com -n file -s /dev/fd/3 < msg.txt 3< sig.ed-file
Good "file" signature for alice@example.com with ED25519 key SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
[exit 0]
$ ssh-keygen -Y check-novalidate -n file -s sig.ed-file -O print-pubkey < msg.txt
Good "file" signature with ED25519 key SHA256:7ofDtJmkIKQHv1K4Q6K8K2f3g6c5SU07cPBC5QZrFmU
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAWUuMeLBxqNWzazpB5+Ar5CZXDnii4h+FNQan4Mym56
[exit 0]
$ ssh-keygen -Y check-novalidate -n file -s sig.ed-file < tampered.txt
Signature verification failed: incorrect signature
Could not verify signature.
[exit 255]
$ ssh-keygen -Y find-principals -f allowed_signers -s sig.ed-file
alice@example.com
[exit 0]
```

The here-document was run from `sh` (dash), which feeds it through a pipe.

Signing failures:

```
$ ssh-add -d id_rsa.pub
Identity removed: id_rsa.pub RSA (test-rsa)
[exit 0]
$ ssh-keygen -Y sign -f only/rsa.pub -n file msg.txt        # not in ssh-agent, no private key file
No private key found for public key "only/rsa.pub"
[exit 255]
$ ssh-keygen -Y sign -f id_rsa.pub -n file msg.txt          # not in ssh-agent, id_rsa beside it
Signing file msg.txt
Write signature to msg.txt.sig
[exit 0]
$ ssh-keygen -Y sign -U -f id_rsa.pub -n file msg.txt
Couldn't find key in agent
[exit 255]
$ SSH_AUTH_SOCK= ssh-keygen -Y sign -f only/ed.pub -n file msg.txt
No private key found for public key "only/ed.pub"
[exit 255]
$ ssh-keygen -Y sign -f id_ed25519 msg.txt
Too few arguments for sign: missing namespace
[exit 1]
```

### Exit codes

| Command                                          | Result                              | Exit | Standing      |
| ------------------------------------------------ | ----------------------------------- | ---- | ------------- |
| `-Y sign`                                        | signed                              | 0    | checked: ga42 |
| `-Y sign`                                        | key unavailable                     | 255  | checked: ga42 |
| `-Y sign`                                        | usage error (no namespace)          | 1    | checked: ga42 |
| `-Y verify`, `-Y check-novalidate`               | good signature                      | 0    | checked: ga42 |
| `-Y verify`, `-Y check-novalidate`               | bad signature, wrong namespace,     | 255  | checked: ga42 |
|                                                  | signer not allowed, unreadable file |      |               |
| `-Y verify -q`                                   | good signature, prints nothing      | 0    | checked: ga42 |

`-Y verify` gives the same exit code for every failure; only the first message line tells
a wrong signature from a signer that is not allowed, and a signer that is not allowed
prints no first line at all.

## 6. `sshd` and `HostKeyAgent`

Upstream documents only; `sshd` was not run. "checked: 10.6p2 `<file>`" rows were read in
the tagged source.

`sshd_config.5` (checked: 10.6p2 `sshd_config.5`):

- `HostKey`: "Specifies a file containing a private host key used by SSH." ... "It is
  possible to have multiple host key files. It is also possible to specify public host
  key files instead. In this case operations on the private key will be delegated to an
  ssh-agent(1)."
- `HostKeyAgent`: "Identifies the UNIX-domain socket used to communicate with an agent
  that has access to the private host keys. If the string "SSH_AUTH_SOCK" is specified,
  the location of the socket will be read from the SSH_AUTH_SOCK environment variable."
- Default `HostKey` files in 10.6p2: `/etc/ssh/ssh_host_ecdsa_key`,
  `/etc/ssh/ssh_host_ed25519_key`, `/etc/ssh/ssh_host_mldsa44_ed25519_key`,
  `/etc/ssh/ssh_host_rsa_key`.

So the configuration is:

```
HostKey /path/to/ssh_host_ed25519_key.pub
HostKeyAgent /path/to/agent.sock
```

| Fact                                                                                   | Standing                              |
| -------------------------------------------------------------------------------------- | ------------------------------------- |
| `sshd` puts the `HostKeyAgent` value into its own `SSH_AUTH_SOCK` environment          | checked: 10.6p2 `sshd.c` lines        |
| variable (unless the value is the literal `SSH_AUTH_SOCK`), then uses the normal       | 1609-1617                             |
| client code to reach the socket                                                        |                                       |
| At startup `sshd` only connects to the socket (`ssh_get_authentication_socket(NULL)`); | checked: 10.6p2 `sshd.c`              |
| it sends no message. Failure logs `Could not connect to agent "<path>"`                |                                       |
| A `HostKey` that loads only as a public key is kept only if that connect worked        | checked: 10.6p2 `sshd.c` (messages    |
| (`will rely on agent for hostkey`); otherwise `Unable to load host key`; with no key   | found by grep; logic via reader)      |
| left: `sshd: no hostkeys available -- exiting.`                                        |                                       |
| `sshd` never asks which keys the `ssh-agent` holds: no `ssh_fetch_identitylist` or     | checked: 10.6p2 `sshd.c`,             |
| `ssh_agent_has_key` call. A missing key is found only when a client connects           | `sshd-session.c`, `monitor.c` (grep)  |
| The only message sent is `SSH_AGENTC_SIGN_REQUEST` (13), through `ssh_agent_sign`      | checked: 10.6p2 `monitor.c`,          |
|                                                                                        | `authfd.c`                            |
| Flags: `rsa-sha2-256` (or its certificate name) gives 2, `rsa-sha2-512` gives 4, and   | checked: 10.6p2 `authfd.c`            |
| every other key type gives 0                                                           | `agent_encode_alg`                    |
| The privileged monitor of each `sshd-session` process signs (`mm_answer_sign`)         | checked: 10.6p2 `monitor.c`           |
| 10.6p2: each `sshd-session` opens one connection to the socket when it starts its      | checked: 10.6p2 `sshd-session.c`      |
| network child and reuses it; on failure it logs `Could not get agent socket`           | lines 319-323                         |
| Master: the monitor opens a new connection for each signature and closes it            | checked: master `monitor.c`           |
| If the `ssh-agent` refuses or lacks the key, that client connection dies during key    | checked: 10.6p2 `monitor.c`           |
| exchange: `fatal_fr(r, "agent sign")`                                                  |                                       |
| The data signed is the key exchange hash or a host key proof; `sshd` sends no          | inference from `monitor.c`; no        |
| `session-bind@openssh.com` and nothing naming the client                               | session-bind call was searched for    |
| Host certificates are matched to the public host keys, so a certificate can pair with  | checked via reader: master `sshd.c`   |
| a key held in `ssh-agent`                                                              |                                       |

Limitations that follow: one socket for all host keys; no startup proof that the keys are
there; the `ssh-agent` on the socket must answer during every connection's key exchange,
and again for every rekey (rekey: memory).

## 7. How `ssh` chooses the `ssh-agent` and the keys

No connection was made in this study, so these come from documents, plus `ssh -G` on ga42
where shown. Quotes are from 10.6p2 `ssh_config.5` unless marked.

| Fact                                                                                    | Standing                               |
| --------------------------------------------------------------------------------------- | -------------------------------------- |
| `SSH_AUTH_SOCK` in the environment names the socket by default                          | checked via reader: `ssh.1`            |
| `IdentityAgent`: "This option overrides the SSH_AUTH_SOCK environment variable and can  | checked: 10.6p2 `ssh_config.5`         |
| be used to select a specific agent."                                                    |                                        |
| `IdentityAgent none` "disables the use of an authentication agent"; `SSH_AUTH_SOCK`     | checked: 10.6p2 `ssh_config.5`         |
| means read the variable; a value starting with `$` names another variable; `~`, tokens  |                                        |
| and `${VAR}` are expanded                                                               |                                        |
| Sources in order: command-line options, `~/.ssh/config`, `/etc/ssh/ssh_config`; "the    | checked: 10.6p2 `ssh_config.5`         |
| first obtained value for each directive is used"                                        |                                        |
| So the precedence is: `-o IdentityAgent=` on the command line, then `IdentityAgent` in  | inference from the two rows above      |
| a configuration file, then the `SSH_AUTH_SOCK` environment variable                     |                                        |
| `ssh -F none -G -o IdentityAgent=/x/y.sock examplehost` prints `identityagent           | checked: ga42                          |
| /x/y.sock`                                                                              |                                        |
| `ssh` applies `IdentityAgent` by rewriting its own `SSH_AUTH_SOCK` after any            | checked via reader: master `ssh.c`     |
| `ProxyCommand`/`ProxyJump` has started, so the proxy does not inherit it                |                                        |
| `IdentitiesOnly yes`: "should only use the configured authentication identity and       | checked via reader: `ssh_config.5`     |
| certificate files ... even if ssh-agent(1) or a PKCS11Provider or SecurityKeyProvider   |                                        |
| offers more identities"; default `no`                                                   |                                        |
| `IdentityFile` or `-i` given a public key file: "You can also specify a public key file | checked: 10.6p2 `ssh_config.5`         |
| to use the corresponding private key that is loaded in ssh-agent(1) when the private    |                                        |
| key file is not present locally."                                                       |                                        |
| `IdentityFile <key.pub>` with `IdentitiesOnly yes` offers only that key from the        | checked via reader: `ssh_config.5`     |
| `ssh-agent` ("to select which identities in an agent are offered")                      |                                        |
| Multiple `IdentityFile` lines accumulate; `IdentityFile none` loads no files            | checked via reader: `ssh_config.5`     |
| Order tried: "1. certificates listed in the config file 2. agent keys that are found in | checked: 10.6p2 `sshconnect2.c`,       |
| the config file 3. other agent keys 4. PKCS#11 keys that are found in the config file   | comment above `pubkey_prepare`         |
| 5. keys that are only listed in the config file"                                        |                                        |
| Keys from the `ssh-agent` with no matching `IdentityFile` are tried in the order of the | memory                                 |
| identities answer                                                                       |                                        |
| `AddKeysToAgent`: `no` (default), `yes`, `ask`, `confirm`, or a lifetime; with `yes` a  | checked via reader: `ssh_config.5`;    |
| key loaded from a file is added "as if by ssh-add(1)"; keys already held are never      | default checked: ga42 (`ssh -G` prints |
| replaced                                                                                | `addkeystoagent false`)                |
| `PubkeyAuthentication`: `yes`, `no`, `unbound`, `host-bound`; the last two disable or   | checked via reader: `ssh_config.5`     |
| enable the host-bound extension that restricted `ssh-agent` forwarding needs            |                                        |
| `ssh -Z <destination>` lists "the public keys that would be attempted for               | checked: 10.6p2 `ssh.1`; ga42          |
| authentication ... in preferred order" and exits; present in 10.6p2, absent on ga42     |                                        |
| (`unknown option -- Z`)                                                                 |                                        |
| During user authentication `ssh` sends `session-bind@openssh.com` to the `ssh-agent`    | memory                                 |
| before the sign request                                                                 |                                        |

## 8. `ssh` options that act on the local machine

Source: `ssh.1` and `ssh_config.5` on man.openbsd.org (OpenBSD-current, 6 December 2026),
every flag and keyword walked (checked via reader; spot checks against 10.6p2 named in the
rows). The "Accept" column is this document's classification, an inference, made for a
caller on another machine whose words reach a local `ssh`: "no" means the option runs a
local program, reads or writes a path the caller names, listens locally, or changes which
credentials or host-trust data are used.

### Facts that shape any allowlist

| Fact                                                                                   | Standing                           |
| -------------------------------------------------------------------------------------- | ---------------------------------- |
| `-o <keyword>=<value>` reaches every keyword, so `-o` is as dangerous as its keyword   | checked via reader: `ssh.1`        |
| Options after the destination are still parsed: `ssh -F none -G examplehost            | checked: ga42                      |
| -oProxyCommand=foo` prints `proxycommand foo`                                          |                                    |
| `--` ends option parsing: `ssh -F none -G -- examplehost -oProxyCommand=foo` prints no | checked: ga42                      |
| `proxycommand`; the man page does not mention `--`                                     |                                    |
| A destination starting with `-` is refused: `ssh -F none -G -- '-oProxyCommand=foo'`   | checked: ga42                      |
| gives `hostname contains invalid characters`, exit 255                                 |                                    |
| The destination may be `[user@]hostname` or `ssh://[user@]hostname[:port]`, so it can  | checked: ga42 (`ssh -G             |
| also set the user and the port                                                         | ssh://u@examplehost:2222`)         |
| Host and user names from the command line are checked for shell metacharacters, but    | checked via reader: master `ssh.c`,|
| "Tokens are expanded without quoting or escaping of shell characters"                  | `ssh_config.5` TOKENS              |
| Without `-F`, `~/.ssh/config` and `/etc/ssh/ssh_config` of the local user apply, and   | checked via reader: `ssh.1`        |
| their `Host`/`Match` blocks are selected by caller-chosen host, user and `-P` tag;     |                                    |
| `-F none` reads no configuration file                                                  |                                    |
| Arguments after the destination are joined with spaces and sent to the server as the   | checked via reader: `ssh.1`        |
| command                                                                                |                                    |
| With a terminal, escape sequences (`~C` and others) are live unless the escape         | checked via reader: `ssh.1`        |
| character is `none`; `~C` needs `EnableEscapeCommandline`                              |                                    |
| Commands run through `$SHELL` of the local user                                        | checked via reader: `ssh_config.5` |

### Options that act locally: do not accept

| Flag or keyword                                 | What it does on the local machine                         | Accept |
| ----------------------------------------------- | --------------------------------------------------------- | ------ |
| `-o`                                            | sets any keyword below                                    | partly |
| `-F configfile`                                 | reads that file as the configuration                      | no     |
| `Include`                                       | reads further configuration files (globs, tokens)         | no     |
| `Match exec`                                    | "executes the specified command under the user's shell"   | no     |
| `ProxyCommand`                                  | runs a local command as the transport                     | no     |
| `-J`, `ProxyJump`                               | runs a second local `ssh` to the jump host                | no     |
| `ProxyUseFdpass`                                | changes how `ProxyCommand` hands over the connection      | no     |
| `LocalCommand`, `PermitLocalCommand`            | runs a local command after connecting; the gate for it    | no     |
| `KnownHostsCommand`                             | runs a local command to get host keys                     | no     |
| `XAuthLocation`                                 | path of the `xauth` program to run                        | no     |
| `-X`, `-Y`, `ForwardX11`, `ForwardX11Trusted`   | forwards the local X11 display to the remote              | no     |
| `-I`, `PKCS11Provider`                          | loads a local shared library                              | no     |
| `SecurityKeyProvider`                           | loads a local shared library                              | no     |
| `EnableSSHKeysign`, `HostbasedAuthentication`   | runs `ssh-keysign`, uses local host keys                  | no     |
| `-i`, `IdentityFile`                            | reads a local key file and `<file>-cert.pub`              | no     |
| `CertificateFile`                               | reads a local certificate file                            | no     |
| `IdentityAgent`                                 | chooses the `ssh-agent` socket                            | no     |
| `IdentitiesOnly`                                | changes which keys are offered                            | no     |
| `AddKeysToAgent`                                | adds keys to the `ssh-agent`; `ask` runs `SSH_ASKPASS`    | no     |
| `-A`, `ForwardAgent`                            | gives the remote use of the local `ssh-agent`; the value  | no     |
|                                                 | may be a socket path or `$VAR`                            |        |
| `-K`, `GSSAPIDelegateCredentials`               | forwards local GSSAPI credentials                         | no     |
| `GSSAPIAuthentication`, `PubkeyAuthentication`, | change which credentials and methods are tried            | no     |
| `PasswordAuthentication`,                       |                                                           |        |
| `KbdInteractiveAuthentication`,                 |                                                           |        |
| `PreferredAuthentications`                      |                                                           |        |
| `-M`, `ControlMaster`                           | listens on a control socket; creates it                   | no     |
| `-S`, `ControlPath`                             | creates or uses a control socket at that path; as a       | no     |
|                                                 | client, reuses another process's authenticated connection |        |
| `ControlPersist`                                | leaves a background master process                        | no     |
| `-O ctl_cmd`                                    | drives an existing master (`forward`, `exit`, `stop` ...) | no     |
| `-L`, `LocalForward`                            | listens on a local TCP port or Unix socket                | no     |
| `-D`, `DynamicForward`                          | listens on a local TCP port as a SOCKS server             | no     |
| `-R`, `RemoteForward`                           | local `ssh` connects out to a host, port or local socket  | no     |
|                                                 | on the remote's request, or acts as a SOCKS proxy         |        |
| `-g`, `GatewayPorts`                            | binds local forwards to the wildcard address              | no     |
| `PermitRemoteOpen`                              | limits `RemoteForward` SOCKS destinations                 | no     |
| `StreamLocalBindMask`, `StreamLocalBindUnlink`  | umask for, and removal of, Unix socket files              | no     |
| `-w`, `Tunnel`, `TunnelDevice`                  | opens a local `tun` device                                | no     |
| `-W host:port`                                  | forwards standard input and output to another host        | no     |
| `-E log_file`                                   | appends debug logs to that file                           | no     |
| `-y`                                            | logs to syslog                                            | no     |
| `UserKnownHostsFile`                            | reads and writes that host key file                       | no     |
| `GlobalKnownHostsFile`, `RevokedHostKeys`       | reads those files                                         | no     |
| `StrictHostKeyChecking`, `UpdateHostKeys`,      | decide whether host keys are checked and whether they are | no     |
| `CheckHostIP`, `HashKnownHosts`,                | written to the known hosts file                           |        |
| `HostKeyAlias`, `VerifyHostKeyDNS`,             |                                                           |        |
| `NoHostAuthenticationForLocalhost`              |                                                           |        |
| `Hostname`                                      | replaces the real host name (and feeds `%h`)              | no     |
| `CanonicalizeHostname` and the other            | rewrites the host name through DNS, re-parses the         | no     |
| `Canonical*` keywords                           | configuration                                             |        |
| `-P tag`, `Tag`                                 | selects `Match tagged` blocks in configuration files      | no     |
| `SendEnv`                                       | sends chosen local environment variables to the server    | no     |
| `-e`, `EscapeChar`, `EnableEscapeCommandline`   | the escape menu; `~C` adds forwards and `!command`        | no     |
| `-f`, `ForkAfterAuthentication`                 | puts `ssh` in the background                              | no     |
| `-b`, `-B`, `BindAddress`, `BindInterface`      | choose the local source address or interface              | no     |
| `-G`                                            | prints the configuration and exits (still evaluates       | no     |
|                                                 | `Match`: inference)                                       |        |
| `-Z`                                            | lists the keys that would be tried, from files and the    | no     |
|                                                 | `ssh-agent`                                               |        |
| `IgnoreUnknown`                                 | hides unknown keywords                                    | no     |

### Options with no local effect of those kinds

| Flag or keyword                                             | What it does                                | Accept                  |
| ----------------------------------------------------------- | ------------------------------------------- | ----------------------- |
| `-p`, `Port`                                                | remote port                                 | yes, numeric            |
| `-l`, `User`, `user@` in the destination                    | remote user (feeds `%r`)                    | yes, value-checked      |
| `-4`, `-6`, `AddressFamily`                                 | address family                              | yes                     |
| `-C`, `Compression`                                         | compression                                 | yes                     |
| `-t`, `-T`, `RequestTTY`                                    | remote terminal request                     | yes; a terminal enables |
|                                                             |                                             | escapes                 |
| `-N`, `-s`, `SessionType`                                   | what is requested on the remote             | yes                     |
| `-n`, `StdinNull`                                           | standard input from `/dev/null`             | yes                     |
| `-q`, `-v`, `LogLevel`                                      | verbosity on standard error                 | yes                     |
| `ConnectTimeout`, `ConnectionAttempts`,                     | timing and keepalive                        | yes                     |
| `ServerAliveInterval`, `ServerAliveCountMax`,               |                                             |                         |
| `TCPKeepAlive`, `ChannelTimeout`, `RekeyLimit`, `IPQoS`     |                                             |                         |
| `SetEnv`, `RemoteCommand`                                   | sent to the server, but the value expands   | no                      |
|                                                             | `%` tokens (and `${VAR}` for `SetEnv`) from |                         |
|                                                             | the local machine                           |                         |
| `BatchMode`, `NumberOfPasswordPrompts`                      | prompting                                   | yes                     |
| `-c`, `-m`, `Ciphers`, `MACs`, `KexAlgorithms`,             | algorithm choice; can weaken the connection | no, unless needed       |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,            | or the host check                           |                         |
| `CASignatureAlgorithms`, `RequiredRSASize`,                 |                                             |                         |
| `WarnWeakCrypto`                                            |                                             |                         |
| `-Q`, `-V`                                                  | print and exit                              | yes                     |
| `RefuseConnection`, `VersionAddendum`, `VisualHostKey`,     | refuse, banner text, display                | no need                 |
| `FingerprintHash`, `ObscureKeystrokeTiming`                 |                                             |                         |

Keywords taking `%` tokens (checked via reader: `ssh_config.5` TOKENS): `CertificateFile`,
`ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `KnownHostsCommand`,
`LocalForward`, `Match exec`, `RemoteCommand`, `RemoteForward`, `RevokedHostKeys`,
`UserKnownHostsFile`, `VersionAddendum`, `Hostname`, `LocalCommand`, `ProxyCommand`,
`ProxyJump`. Keywords taking `${VAR}`: `CertificateFile`, `ControlPath`, `IdentityAgent`,
`IdentityFile`, `Include`, `KnownHostsCommand`, `UserKnownHostsFile`, and the Unix socket
paths of `LocalForward` and `RemoteForward`.

The local environment also steers `ssh`: `SSH_AUTH_SOCK`, `SSH_ASKPASS`,
`SSH_ASKPASS_REQUIRE`, `DISPLAY`, `SHELL` (checked via reader: `ssh.1`).

## 9. Creating and loading keys

| Command                                                     | Effect                                         | Standing                       |
| ----------------------------------------------------------- | ---------------------------------------------- | ------------------------------ |
| `ssh-keygen -t <type> -f <path> -N '' [-C <comment>]`       | writes `<path>`, `<path>.pub`; no passphrase   | checked: ga42                  |
| `<type>` in 10.6p2: `ecdsa`, `ecdsa-sk`, `ed25519`          | `ed25519` is the default                       | checked via reader: 10.6p2     |
| (default), `ed25519-sk`, `mldsa44-ed25519`, `rsa`           |                                                | `ssh-keygen.1`                 |
| `<type>` on master adds `ecdsa384-sk`, `mldsa87-p384`       | not in a release                               | checked: master `ssh-keygen.1` |
| `ssh-keygen -t rsa -b 3072 ...`, `-t ecdsa -b 256/384/521`  | key size                                       | checked: ga42 (rsa); memory    |
|                                                             |                                                | (ecdsa sizes)                  |
| `ssh-add <file>`                                            | loads a private key file into `ssh-agent`      | checked: ga42                  |
| `ssh-add -d <file or file.pub>`                             | removes that key; accepts the public key file  | checked: ga42                  |
| `ssh-add -D`                                                | removes all keys                               | checked: ga42                  |
| `ssh-add -l`, `ssh-add -L`                                  | lists fingerprints, lists public keys          | checked: ga42                  |
| `ssh-add -T <pubkey> ...`                                   | "performing sign and verify operations on      | checked: ga42; 10.6p2          |
|                                                             | each"; tests that `ssh-agent` can use the key  | `ssh-add.1`                    |
| FIDO: `ssh-keygen -t ed25519-sk -f <path>` (or `ecdsa-sk`), | private file holds only a key handle; the      | checked: 10.6p2 man pages; not |
| then `ssh-add <path>`; `ssh-add -K` loads resident keys     | authenticator must be attached to sign         | run                            |
| PKCS#11: `ssh-add -s <pkcs11.so>` adds the token's keys,    | `ssh-keygen -D <pkcs11.so>` prints the token's | checked: 10.6p2 man pages; not |
| `ssh-add -e <pkcs11.so>` removes them                       | public keys                                    | run                            |

Exit codes:

| Command                                        | Exit | Message                                                           | Standing      |
| ---------------------------------------------- | ---- | ----------------------------------------------------------------- | ------------- |
| `ssh-keygen -t ed25519 -f ... -N ''`           | 0    | `Your identification has been saved in ./id_ed25519` ...          | checked: ga42 |
| `ssh-keygen -t nosuchtype ...`                 | 255  | `unknown key type nosuchtype`                                     | checked: ga42 |
| `ssh-add <file>`                               | 0    | `Identity added: id_ed25519 (test-ed25519)`                       | checked: ga42 |
| `ssh-add nosuchfile`                           | 1    | `nosuchfile: No such file or directory`                           | checked: ga42 |
| `ssh-add -l`, keys present                     | 0    | one line per key                                                  | checked: ga42 |
| `ssh-add -l`, no keys                          | 1    | `The agent has no identities.`                                    | checked: ga42 |
| any `ssh-add`, socket unreachable              | 2    | `Error connecting to agent: No such file or directory`            | checked: ga42 |
| `ssh-add -d <file.pub>`, key present           | 0    | `Identity removed: id_rsa.pub RSA (test-rsa)`                     | checked: ga42 |
| `ssh-add -d <file.pub>`, key absent            | 1    | `Could not remove identity "id_rsa.pub": agent refused operation` | checked: ga42 |
| `ssh-add -D`                                   | 0    | `All identities removed.`                                         | checked: ga42 |
| `ssh-add -T <file.pub>`, key present           | 0    | none                                                              | checked: ga42 |
| `ssh-add -T <file.pub>`, key absent            | 1    | `Agent signature failed for id_rsa.pub: agent refused operation`  | checked: ga42 |

`ssh-add.1`: "Exit status is 0 on success, 1 if the specified command fails, and 2 if
ssh-add is unable to contact the authentication agent." (checked: 10.6p2 `ssh-add.1`).

`ssh-add -l` exits 1 for an empty `ssh-agent`, the same code as a failed command; the
message is the only difference.

## 10. Rust crates

Checked: `cargo info <crate>` on ga42 and `https://crates.io/api/v1/crates/<crate>` on
2026-12-12, unless a row says otherwise. Nothing was built.

| Crate           | Latest | Released   | Licence           | MSRV | Repository                                |
| --------------- | ------ | ---------- | ----------------- | ---- | ----------------------------------------- |
| `ssh-agent-lib` | 0.6.0  | 2026-05-21 | MIT OR Apache-2.0 | 1.75 | https://github.com/wiktor-k/ssh-agent-lib |
| `ssh-key`       | 0.7.0  | 2026-12-05 | Apache-2.0 OR MIT | 1.87 | https://github.com/RustCrypto/SSH         |
| `ssh-encoding`  | 0.4.1  | 2026-12-06 | Apache-2.0 OR MIT | 1.87 | https://github.com/RustCrypto/SSH         |

| Fact                                                                                   | Standing                              |
| -------------------------------------------------------------------------------------- | ------------------------------------- |
| `ssh-agent-lib` 0.6.0 depends on `ssh-key ^0.6` (features `crypto`, `alloc`) and       | checked: crates.io dependencies API;  |
| `ssh-encoding ^0.2`, not the latest 0.7 / 0.4, and re-exports both in its public API   | `src/lib.rs` at tag v0.6.0            |
| `ssh-agent-lib` default feature `agent` = `futures, log, tokio, async-trait, codec,    | checked: `cargo info`                 |
| service-binding`                                                                       |                                       |
| With `agent`: the `Session` and `ListeningSocket` traits carry `#[async_trait]` (a     | checked: `src/agent.rs`, `src/lib.rs` |
| procedural macro, re-exported as `ssh_agent_lib::async_trait`) and the listeners are   | at tag v0.6.0                         |
| `tokio::net` types: both a procedural macro and the tokio runtime are in the public    |                                       |
| API                                                                                    |                                       |
| Without default features: modules `proto` (message types and their encoding),          | checked: `src/lib.rs` at tag v0.6.0   |
| `blocking` and `error` remain; `agent`, `client` need `agent`; `codec` needs `codec`   | (cfg attributes); behaviour not built |
| Non-optional dependencies of `ssh-agent-lib`: `byteorder`, `secrecy`, `signature ^2`,  | checked: crates.io dependencies API   |
| `ssh-encoding`, `ssh-key`, `subtle`, `thiserror ^2`                                    |                                       |
| `ssh-key` 0.7.0: no async runtime dependency; default features `ecdsa, rand_core,      | checked: `cargo info`; dependencies   |
| sha2, std`                                                                             | API                                   |
| `ssh-key` 0.7.0 has features `mldsa`, `mldsa44-ed25519`, `mldsa87-p384` (dependency    | checked: `cargo info`                 |
| `ml-dsa ^0.1`)                                                                         |                                       |
| `ssh-key` 0.7.0 enables `ssh-encoding`'s `derive` feature (procedural macro crate      | checked: dependencies API             |
| `ssh-derive`) for its own use                                                          |                                       |
| `ssh-encoding` 0.4.1: every dependency optional, no default features, no async         | checked: `cargo info`; dependencies   |
| runtime; derive macros only behind the optional `derive` feature                       | API                                   |
| Whether using `ssh-key` 0.7.0's public API requires the caller to use a procedural     | memory: not required                  |
| macro                                                                                  |                                       |

## Debian 13 contract checks

The container in `tests/images/openssl-3.5` ran the Debian OpenSSH client and
server packages `1:10.0p1-7+deb13u4` on 2026-12-20. Dagu run
`pqp-1220-1a-s8contract3` exercised these cases.

- With `ssh-add -H destinations -h root@local login`, the client authenticated
  both directly and after the adapter replayed the binding on a new connection.
  The server presented the host key in the destinations file.
- A working `-o IdentityAgent` took precedence over a nonexistent socket in the
  environment. Both clients returned 23 for `exit 23`.
- A public `HostKey` worked with `HostKeyAgent`. The server and socket owner ran
  under the same UID. The test did not force a rekey.
- `ssh-keygen -Y sign -U` read standard input and produced a signature accepted
  by `ssh-keygen -Y verify`. The adapter test exercised `ssh-add -T` with the
  generated Ed25519, three ECDSA and RSA keys.

## Not verified

- Item 1: the exact `ssh -Q key` output of 10.6p2 (only the default algorithm list was
  read; that `ssh-rsa` and `ssh-rsa-cert-v01@openssh.com` are still printed is memory).
  The key and signature wire format of `ssh-mldsa44-ed25519` was not read (it is in
  `draft-miller-sshm-mldsa44-ed25519-composite-sigs`, not in `PROTOCOL`). The name the
  experimental 10.4 key type carried was not found.
- Item 2: RFC 9987 text marked "via reader" was not compared byte for byte; the rows
  marked "checked: RFC 9987" were found by `grep` in the downloaded text. That the RFC
  states no maximum message size rests on the reader only. Behaviour of `ssh-agent` 10.6p2
  itself (as opposed to 10.0p2 on ga42) was not run.
- Item 3: no `session-bind@openssh.com` or `SSH_AGENT_EXTENSION_RESPONSE` bytes were
  captured, because no `ssh` connection was allowed. For `length` 0 and `length` over the
  limit, "no reply" was observed, but whether `ssh-agent` closed the connection first was
  not separated from `socat` timing out.
- Item 6: nothing was run. The "via reader" and "inference" rows; whether `sshd` signs
  again through the `ssh-agent` on rekey is memory.
- Item 7: which socket `ssh` really uses when `IdentityAgent` and `SSH_AUTH_SOCK` differ,
  `IdentitiesOnly`, a public key file as `IdentityFile`, and `AddKeysToAgent` were not
  exercised: they need a connection to an `sshd`. The order of `ssh-agent` keys without a
  matching `IdentityFile`, and `ssh` sending `session-bind@openssh.com`, are memory.
- Item 8: the tables come from man.openbsd.org (OpenBSD-current), read through a reader;
  they were not diffed against 10.6p2 or 10.0p2, so a keyword may be newer than ga42's
  `ssh`. Only the `--`, destination and `-o` parsing rows were run. That `-X` runs `xauth`
  is memory. The "Accept" column is a classification, not an upstream statement.
- Item 9: FIDO and PKCS#11 commands were read, not run (no token on ga42). ECDSA `-b`
  sizes are memory.
- Item 10: no crate was built, so "what remains without default features" is read from
  `cfg` attributes only; whether `ssh-key` 0.7.0's API can be used without any procedural
  macro on the caller's side is memory.
