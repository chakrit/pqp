<!-- derived from: trials on ga42 with gpg (GnuPG) 2.5.24 / libgcrypt 1.12.5, git 2.56.1, git-crypt 0.7.0; gnupg.org, lists.gnupg.org, rfc-editor.org; github.com/gpg/gnupg master @ 2026-12-12 -->

# GnuPG: the cut between `gpg` and `gpg-agent`

Facts pqp reuses to sit between `gpg` and `gpg-agent`: a `pqp-agent` serves the socket
`gpg` connects to, and another `pqp-agent` replays the private-key step to a real
`gpg-agent`.

## Standing of each fact

| Label               | Meaning                                                                    |
| ------------------- | -------------------------------------------------------------------------- |
| `checked (ga42)`    | a command run on ga42 on 2026-12-12 with gpg 2.5.24, shown in the section  |
| `checked (upstream)`| read on gnupg.org, lists.gnupg.org or rfc-editor.org, URL given            |
| `secondary`         | read on the GitHub mirror `gpg/gnupg` or `gpg/libassuan`, branch master    |
| `memory`            | not verified                                                               |

The upstream and mirror pages were read by a web research helper through a summarising
fetch; their quotes are as that fetch returned them. git.gnupg.org answered HTTP 429 and
dev.gnupg.org timed out, so no source file was read on an upstream host. The mirror's
master is later than the 2.5.25 tag and later than the 2.5.24 installed on ga42.

Test homedirs: `K` holds the secret keys and runs a real `gpg-agent`; `A` holds only
public keys. Both were temporary and are deleted. `$T` stands for the scratch folder.

Test keys (all without passphrase unless said):

| Name    | Primary fingerprint                        | Keys                                      |
| ------- | ------------------------------------------ | ----------------------------------------- |
| ED      | `393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293` | ed25519 [SC], cv25519 [E]                 |
| RSA     | `A1B307A542C9285E7FA832379D8B72A5DAF39BA1` | rsa2048 [SC], rsa2048 [E]                 |
| PQ      | `5173A368C9AC4799503F358357354D7E07552A67` | ed25519 [SC], three Kyber [E] subkeys     |
| PQ 9980 | `7FCD215F…E36BE304` (v6, 64 hex digits)    | algo 27 [SC], mlk768_bp384 algo 39 [E]    |

## 1. Release and post-quantum status

- Latest release: GnuPG 2.5.25, released 2026-12-09. `checked (upstream)`: announcement
  and ftp listing, below.
- ga42 has 2.5.24, one release behind. `checked (ga42)`: `gpg --version`. 2.5.24 was
  released 2026-09-23 (`checked (upstream)`, download page).
- The 2.5 series is the stable series; 2.4 reached end of life on 2026-06-30.
  `checked (upstream)`: gnupg.org index and download pages.
- https://gnupg.org/download/ still shows 2.5.24 as the stable version (stale page).
  `checked (upstream)`.

Sources: https://lists.gnupg.org/pipermail/gnupg-announce/2026q4/000518.html ("We are
pleased to announce the availability of a new GnuPG release: Version 2.5.25."),
https://gnupg.org/ftp/gcrypt/gnupg/ (`gnupg-2.5.25.tar.bz2`, 2026-12-09),
https://gnupg.org/index.html ("the 2.5 series is now declared the stable version").

Post-quantum encryption:

- The default form is LibrePGP Kyber: public-key algorithm id 8 in a version 5 subkey
  packet. `checked (ga42)`: `--list-packets` shows `version 5, algo 8`.
- The names `ky768_cv25519`, `kyber768` (gives `ky768_bp256`) and `pqc` (gives
  `ky768_bp256`) work with `--quick-add-key <fpr> <name> encr`. `checked (ga42)`.
- The RFC 9980 form is selected by the option `--allow-9980`. Without it `mlk768` fails
  with "Key generation failed: Unknown elliptic curve", exit 2. `checked (ga42)`.
- With `--allow-9980`, `mlk768` makes an algo 35 subkey, and `pqc9980` makes a v6 key
  with primary algo 27 and subkey `mlk768_bp384`, algo 39. `checked (ga42)`.
- A `pqc9980` key lists with validity `i` and no usage when `--allow-9980` is not given.
  Encrypting to it prints "key … is not suitable for encryption in --compliance=gnupg
  mode" and still exits 0. `checked (ga42)`.
- `--allow-9980` is implied by the compliance modes `de-vs` and `fips`; the man page
  adds "the use of this option is not suggested". `checked (ga42)`: gpg(1) of 2.5.24.
- `--require-pqc-encryption` and `--disable-pqc-encryption` exist. `checked (ga42)`:
  gpg(1).
- RFC 9980 is "Post-Quantum Cryptography in OpenPGP", June 2026, extending RFC 9580.
  `checked (upstream)`: https://www.rfc-editor.org/info/rfc9980
- 2.5.25 changes `pqc` from `kyber768_bp256` to `kyber768_bp384`. `secondary`: NEWS on
  the mirror.
- Other names: `kyber1024`, `ky1024_<curve>`, `mlk1024`, `mlk768_np384`,
  `mlk1024_bp512`. `secondary`: `g10/keygen.c`.
- Algorithm ids: Kyber 8, ML-KEM 35 to 40, ML-DSA 30 and 31, Dilithium 9. `secondary`:
  `common/openpgpdefs.h`; 8, 35 and 39 are also `checked (ga42)`.

Post-quantum signatures: none usable in `gpg` 2.5.24. `checked (ga42)`:

```
$ gpg --allow-9980 --quick-add-key 5173…2A67 mld65 sign never
gpg: Key generation failed: Wrong key usage                       [exit 2]
$ gpg --allow-9980 --quick-generate-key 'MLD <mld@pqp.test>' mld65 sign never
gpg: Key generation failed: Wrong key usage                       [exit 2]
$ gpg --quick-add-key 5173…2A67 dilithium3 sign never
gpg: Key generation failed: Unknown elliptic curve                [exit 2]
```

`gpg --version` lists `Pubkey: RSA, Kyber, ELG, DSA, ECDH, ECDSA, EDDSA`. libgcrypt 1.12.5
itself reports `pubkeys:dsa:elgamal:rsa:ecc:kyber:dilithium:` (`gpgconf --show-versions`).
NEWS mentions ML-DSA only for `gpgsm` in 2.5.25 (`secondary`). SLH-DSA: not found.

## 2. How `gpg` finds its `gpg-agent` socket

- `gpgconf --homedir <dir> --list-dirs agent-socket` prints the one path `gpg` connects
  to. `checked (ga42)`.
- Non-default homedir: `/run/user/<uid>/gnupg/d.<24 characters>/S.gpg-agent`.
  `checked (ga42)`.
- The 24 characters are the zbase32 form of the first 15 bytes of the SHA-1 of the
  homedir path string. `secondary`: `common/homedir.c`.
- Default homedir: `/run/user/<uid>/gnupg/S.gpg-agent`. The socket falls back into the
  homedir when neither `/run/user/<uid>` nor `/var/run/user/<uid>` exists.
  `XDG_RUNTIME_DIR` is not consulted. `secondary`: `common/homedir.c`; not run, because
  `~/.gnupg` was off limits.
- `gpgconf --homedir <dir> --create-socketdir` and `--remove-socketdir` make and remove
  the directory. `checked (ga42)`.
- With GnuPG 2.4.7 in the Debian contract image without a user runtime directory,
  `--create-socketdir` fails but `--list-dirs agent-socket` selects the existing
  non-default home. Git 2.47.3 signed and verified commits and tags, and git-crypt
  0.7.0 unlocked a repository through that socket. Checked on 2026-12-20 with
  `tests/end_to_end.rs`, Dagu run `pqp-1220-1a-s6contract3`.
- A regular file at the socket path holding `%Assuan%\nsocket=<path>\n` redirects `gpg`
  to `<path>`. `checked (ga42)`, section 5.
- Redirect file rules: no white space, both lines end in a single LF, no extra lines,
  `${VAR}` is expanded in the name, at most 511 bytes. `checked (upstream)`:
  https://www.gnupg.org/documentation/manuals/assuan/Socket-wrappers.html
- `--no-autostart`: `gpg` never starts a `gpg-agent`. With nothing at the socket path it
  fails with "no gpg-agent running in this session", exit 2. `checked (ga42)`.
- `GPG_AGENT_INFO` is ignored. `checked (ga42)`, below.
- No option or environment variable selects the socket for one invocation. Only the
  homedir (`--homedir`, `GNUPGHOME`), a `socketdir` entry in `gpgconf.ctl`, or a
  redirect file changes it. `--agent-program` picks the binary, not the socket.
  `secondary`: source and `doc/gpg.texi`, plus the `GPG_AGENT_INFO` trial.
- The same directory holds `S.gpg-agent.extra`, `S.gpg-agent.browser`,
  `S.gpg-agent.ssh`, `S.keyboxd` and `S.dirmngr`. `checked (ga42)`.

```
$ gpgconf --homedir $T/K --list-dirs agent-socket
/run/user/1000/gnupg/d.pwkgxedsr967tyjd69y7a91c/S.gpg-agent
$ gpgconf --homedir $T/A --list-dirs agent-socket
/run/user/1000/gnupg/d.7r5kn6wka7aacymhk6sc6bqq/S.gpg-agent
$ GPG_AGENT_INFO=<K socket>:0:1 gpg --homedir $T/A --batch --no-autostart … --detach-sign msg.txt
gpg: no gpg-agent running in this session
gpg: signing failed: No agent running                             [exit 2]
```

Version check. `gpg` sends `GETINFO version` on every connection and compares the `D`
answer with its own version. `checked (ga42)`, with a `socat` relay that rewrote the
answer:

| Answer to `GETINFO version` | What `gpg` 2.5.24 did                                              |
| --------------------------- | ------------------------------------------------------------------ |
| `2.5.24`                    | nothing                                                            |
| `2.6.99`, `9.9.9`           | nothing; signature made, exit 0                                    |
| `2.4.0`, `notaversion`      | warning below on stderr and status; signature still made, exit 0   |

```
gpg: WARNING: server 'gpg-agent' is older than us (2.4.0 < 2.5.24)
gpg: Note: Outdated servers may lack important security fixes.
gpg: Note: Use the command "gpgconf --kill all" to restart them.
[GNUPG:] WARNING server_version_mismatch 0 server 'gpg-agent' is older than us (2.4.0 < 2.5.24)
```

An error answer to `GETINFO version` is returned to the caller as a failure (`secondary`,
`common/asshelp.c`; not tried).

## 3. The Assuan conversation, captured

Method that worked: `gpg-agent.conf` in K with `verbose`, `debug ipc`,
`log-file <path>`. `debug-level guru` was not needed. The log truncates binary `D` lines
(`[ 44 20 28 … (88 byte(s) skipped) ]`) and hides passphrase inquiries
(`[[Confidential data not shown]]`), so the same operations were also captured in full
with `socat -v` between A's socket path and K's socket (section 5). Below, `<-` is `gpg`
to `gpg-agent`, `->` is the reply; the log prefix
`2026-12-12 22:57:33 gpg-agent[713873] DBG: chan_12` is removed and nothing else. Binary
bytes are shown as `socat -v` prints them (`.` for a non-printable byte). All
`checked (ga42)`.

gpg options used: `--batch --pinentry-mode loopback --passphrase '' --status-fd 1`.

### Opening of every connection

The greeting is sent by `gpg-agent` first. Every operation below starts with this block.

```
-> OK Pleased to meet you, process 713873
<- RESET
-> OK
<- OPTION ttytype=tmux-256color
-> OK
<- OPTION putenv=XDG_SESSION_TYPE=tty
-> OK
<- OPTION putenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
-> OK
<- OPTION pinentry-user-data=pqp-marker-123
-> OK
<- GETINFO version
-> D 2.5.24
-> OK
<- OPTION allow-pinentry-notify
-> OK
<- OPTION agent-awareness=2.1.0
-> OK
<- OPTION pinentry-mode=loopback
-> OK
```

The `OPTION` lines depend on the caller's environment. With `GPG_TTY`, `DISPLAY`,
`XAUTHORITY`, `WAYLAND_DISPLAY`, `LC_ALL` and `PINENTRY_USER_DATA` set, the full set
seen, in order:

```
<- OPTION ttyname=/dev/pts/99
<- OPTION ttytype=tmux-256color
<- OPTION display=:9
<- OPTION xauthority=/nonexistent/xa
<- OPTION putenv=WAYLAND_DISPLAY=wl-9
<- OPTION putenv=XDG_SESSION_TYPE=tty
<- OPTION putenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
<- OPTION pinentry-user-data=two words %25 x
<- OPTION lc-ctype=C.UTF-8
<- OPTION lc-messages=C.UTF-8
<- GETINFO version
<- OPTION allow-pinentry-notify
<- OPTION agent-awareness=2.1.0
<- OPTION pinentry-mode=loopback
```

`OPTION pinentry-mode=…` is sent only when `--pinentry-mode` is given. Other names sent
as `putenv=` when set: `XMODIFIERS`, `QT_QPA_PLATFORM`, `GTK_IM_MODULE`, `QT_IM_MODULE`,
`INSIDE_EMACS`, `PINENTRY_GEOM_HINT` (`secondary`, `common/session-env.c`).

### (a) Detached signature, Ed25519

`gpg … --local-user 393A…F293 --detach-sign msg.txt`

```
<- HAVEKEY --list=1000
-> D <binary: every keygrip the gpg-agent holds, 20 raw bytes each, concatenated>
-> OK
<- RESET
-> OK
<- SIGKEY ECE6203B886897B0D8EA484C06787F7331CA26DF
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+Ed+<ed@pqp.test>%22%0A255-bit+EDDSA+key,+ID+586D1DF8C9FFF293,%0Acreated+2026-12-12.%0A
-> OK
<- SETHASH 10 B3DA13D621FA342C5A4B1D474E77A5F6B2B029506B578885C2A03A6599EE0CFAAFC4CA51F21FAAA6CF41771B8FD836757A251ECB7379D54DB14E60AAF66AA639
-> OK
<- PKSIGN
-> D (7:sig-val(5:eddsa(1:r32:<32 bytes>)(1:s32:<32 bytes>)))
-> OK
<- [eof]
```

The `HAVEKEY --list=1000` answer was 223 bytes with 11 keygrips in the store
(2 + 11 x 20 + LF).

### (b) Detached signature, RSA 2048

Same opening and `HAVEKEY --list=1000`, then:

```
<- KEYINFO 3883DF9A7C8B6668A12079F4BE35E6184331FC52
-> S KEYINFO 3883DF9A7C8B6668A12079F4BE35E6184331FC52 D - - - C - - -
-> OK
<- RESET
-> OK
<- SIGKEY 3883DF9A7C8B6668A12079F4BE35E6184331FC52
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+RSA+<rsa@pqp.test>%22%0A2048-bit+RSA+key,+ID+9D8B72A5DAF39BA1,%0Acreated+2026-12-12.%0A
-> OK
<- SETHASH 8 D7D738819EE903E7C6623164EEA35200ED33F0DCC063C9BBA8353E3E999E9387
-> OK
<- PKSIGN
-> D (7:sig-val(3:rsa(1:s256:<256 bytes, %25 %0A %0D escaped>)))
-> OK
```

### (c) Decryption, cv25519 (ECDH)

`gpg … --decrypt msg.cv.gpg`

```
<- SCD SERIALNO
-> ERR 100696144 No such device <SCD>
<- HAVEKEY --list=1000
-> D <binary keygrip list>
-> OK
<- RESET
-> OK
<- SETKEY CFF1707D49AD407EF08495F9DF9D8485F931AF17
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+Ed+<ed@pqp.test>%22%0A255-bit+ECDH+key,+ID+FFAF0C96CD46DFB8,%0Acreated+2026-12-12+(main+key+ID+586D1DF8C9FFF293).%0A
-> OK
<- PKDECRYPT --kem=PGP
-> S INQUIRE_MAXLEN 4096
-> INQUIRE CIPHERTEXT
<- D (7:enc-val(3:ecc(1:c1:7)(1:h1:8)(1:e33:<33 bytes>)(1:s49:<49 bytes>)(10:kdf-params56:<56 bytes>)))
<- END
-> D (5:value40:<40 bytes>)
-> OK
```

### (d) Decryption, RSA 2048

Same up to `SETKEY`, then:

```
<- SETKEY 840FE0B0559E58B755030193C27EB721FD8555EC
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+RSA+<rsa@pqp.test>%22%0A2048-bit+RSA+key,+ID+36F36C1C2DA66268,%0Acreated+2026-12-12+(main+key+ID+9D8B72A5DAF39BA1).%0A
-> OK
<- PKDECRYPT
-> S INQUIRE_MAXLEN 4096
-> INQUIRE CIPHERTEXT
<- D (7:enc-val(3:rsa(1:a257:<257 bytes>)))
<- END
-> D (5:value255:<255 bytes>)
-> OK
```

### (e) Decryption, Kyber composite (`ky768_cv25519`, LibrePGP, algo 8)

Two keygrips, one per part of the composite key; the ciphertext spans two `D` lines.

```
<- SETKEY E866128166C3F1A03219A3A383E395DC1C42C658
-> OK
<- SETKEY --another 9FD7D2361CFF1E0B774C2ED42D119DC17FDD7D28
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+PQ+<pq@pqp.test>%22%0A768-bit+Kyber+key,+ID+2F92B2D7A1398B25,%0Acreated+2026-12-12+(main+key+ID+57354D7E07552A67).%0A
-> OK
<- PKDECRYPT --kem=PQC-PGP
-> S INQUIRE_MAXLEN 4096
-> INQUIRE CIPHERTEXT
<- D (7:enc-val(3:pqc(1:e32:<32 bytes>)(1:k1088:<first part of 1088 bytes>      [998 bytes + LF]
<- D <rest of k>)(1:s40:<40 bytes>)(1:c1:9)(10:fixed-info33:<33 bytes>)))         [285 bytes + LF]
<- END
-> D (5:value32:<32 bytes>)
-> OK
```

The RFC 9980 key (`mlk768_bp384`, algo 39, with `--allow-9980`) used the same commands:
`SETKEY`, `SETKEY --another`, `PKDECRYPT --kem=PQC-PGP`, two `D` lines (999 and 373
bytes), answer `(5:value32:…)`.

### (f) `--list-secret-keys`

```
<- HAVEKEY --list=1000
-> D <binary keygrip list>
-> OK
<- KEYINFO ECE6203B886897B0D8EA484C06787F7331CA26DF
-> S KEYINFO ECE6203B886897B0D8EA484C06787F7331CA26DF D - - - C - - -
-> OK
<- KEYINFO CFF1707D49AD407EF08495F9DF9D8485F931AF17
-> S KEYINFO CFF1707D49AD407EF08495F9DF9D8485F931AF17 D - - - C - - -
-> OK
… one KEYINFO per key and subkey; for a Kyber subkey only the first keygrip is asked …
<- [eof]
```

A passphrase-protected key answers `S KEYINFO <grip> D - - - P - - -`. `--list-keys`
(public) opens no connection to `gpg-agent`; neither does `--encrypt`.

### (g) `--quick-generate-key 'Test Ed <ed@pqp.test>' ed25519 sign never`

```
<- RESET
-> OK
<- GENKEY --timestamp=20261212T155655
-> S INQUIRE_MAXLEN 1024
-> INQUIRE KEYPARAM
<- D (genkey(ecc(curve 7:Ed25519)(flags eddsa comp)))
<- END
-> S INQUIRE_MAXLEN 255
-> INQUIRE NEW_PASSPHRASE
<- END                                  (empty passphrase; with --passphrase pw: "D pw" then END)
-> S KEYGRIP ECE6203B886897B0D8EA484C06787F7331CA26DF
-> S CACHE_NONCE AD0FB2A5775F7A70337B1064
-> D (10:public-key(3:ecc(5:curve7:Ed25519)(5:flags5:eddsa)(1:q33:<33 bytes>)))
-> OK
<- RESET
-> OK
<- SIGKEY ECE6203B886897B0D8EA484C06787F7331CA26DF
-> OK
<- SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22[User+ID+not+found]%22%0A255-bit+EDDSA+key,+ID+586D1DF8C9FFF293,%0Acreated+2026-12-12.%0A
-> OK
<- SETHASH 10 92C93F12…C8681A65
-> OK
<- PKSIGN -- AD0FB2A5775F7A70337B1064
-> D (7:sig-val(5:eddsa(1:r32:…)(1:s32:…)))
-> OK
… RESET, SIGKEY, SETKEYDESC (now with the user id), SETHASH 10 …, PKSIGN -- <nonce> once more …
```

`KEYPARAM` values seen for other algorithms:

| Key                | `D` line answering `INQUIRE KEYPARAM`                              |
| ------------------ | ------------------------------------------------------------------ |
| rsa2048            | `(genkey(rsa(nbits 4:2048)))`                                      |
| cv25519            | `(genkey(ecc(curve 10:Curve25519)(flags djb-tweak comp)))`         |
| `ky768_cv25519`    | the cv25519 line, then a second `GENKEY` with `--no-protection`    |
|                    | answered with `(genkey(kyber768))`                                 |
| `ky768_bp256`      | `(genkey(ecc(curve 15:brainpoolP256r1)(flags nocomp)))`, then      |
|                    | `(genkey(kyber768))` as above                                      |

`--quick-add-key` first sends `KEYINFO <primary keygrip>`, then the same `GENKEY`
exchange, then one `SIGKEY`/`SETHASH`/`PKSIGN -- <nonce>` for the binding signature.

### Passphrase inquiry (loopback pinentry), key protected with `pw`

```
<- PKSIGN
-> S INQUIRE_MAXLEN 255
-> INQUIRE PASSPHRASE
<- D pw
<- END
-> D (7:sig-val(5:eddsa(…)))
-> OK
```

With the wrong (empty) passphrase: `<- END` then
`-> ERR 67109041 No passphrase given <GPG Agent>`; `gpg` prints
`gpg: signing failed: No passphrase given`, status `FAILURE sign 67109041`, exit 2.
Without loopback mode the `gpg-agent` runs its own pinentry and may send
`INQUIRE PINENTRY_LAUNCHED <pid> …` because of `OPTION allow-pinentry-notify`
(`memory`; not captured, no pinentry was run).

## 4. `PINENTRY_USER_DATA`

`checked (ga42)`: `gpg` forwards it on every connection, in the opening block, as one
line:

```
OPTION pinentry-user-data=<value>
```

- Position: after the `putenv=` lines, before `OPTION lc-ctype` and `GETINFO version`.
- The value is sent as it is, with no escaping: the environment value `two words %25 x`
  arrived as `OPTION pinentry-user-data=two words %25 x`.
- When the variable is unset the line is absent (0 occurrences in a log made without it).
- On the extra socket `gpg-agent` refuses this line: `ERR 67109115 Forbidden` (section 7).
  `gpg` does not stop on that refusal.

## 5. `gpg` served by a `gpg-agent` that is not its homedir's

`checked (ga42)`. A had only the public keys (`gpg --homedir $T/K --export` imported into
A). Every A command carried `--batch --no-autostart --pinentry-mode loopback
--passphrase '' --status-fd 1`.

| Step                                                         | Result                                               |
| ------------------------------------------------------------ | ---------------------------------------------------- |
| Nothing at A's socket path                                   | `gpg: signing failed: No agent running`, exit 2      |
| Redirect file at A's socket path pointing at K's socket      | `--detach-sign` exit 0, no warning; `gpgv` good      |
| `socat` relay listening at A's socket path, to K's socket    | `--detach-sign` exit 0, no warning; `gpgv` good      |
| Same relay: `--decrypt` (cv25519, RSA, Kyber)                | exit 0, `DECRYPTION_OKAY`                            |
| Same relay: `--quick-generate-key` from A                    | exit 0; secret key stored by K's `gpg-agent`, public |
|                                                              | key and revocation certificate in A                  |
| Relay to K's extra socket                                    | works without loopback mode; see section 7           |

```
AS=$(gpgconf --homedir $T/A --list-dirs agent-socket)
KS=$(gpgconf --homedir $T/K --list-dirs agent-socket)
gpgconf --homedir $T/A --create-socketdir

# 1. redirect file (mode 0664 was accepted)
printf '%%Assuan%%\nsocket=%s\n' "$KS" > $AS
gpg --homedir $T/A --batch --no-autostart --pinentry-mode loopback --passphrase '' \
    --status-fd 1 --yes --output msg.A1.sig --local-user 393A…F293 --detach-sign msg.txt
[GNUPG:] KEY_CONSIDERED 393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293 2
[GNUPG:] BEGIN_SIGNING H10
[GNUPG:] SIG_CREATED D 22 10 00 1797091084 393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293
rm $AS

# 2. socat relay (-v copies the bytes to stderr)
socat -v UNIX-LISTEN:$AS,fork,mode=600 UNIX-CONNECT:$KS 2> wire.txt &
gpg --homedir $T/A … --detach-sign msg.txt          # same status lines, exit 0
gpgv --homedir $T/A --keyring pub.gpg msg.A2.sig msg.txt
gpgv: Good signature from "Test Ed <ed@pqp.test>"   # exit 0
```

`gpg-connect-agent --homedir $T/A --no-autostart 'GETINFO socket_name' /bye` through the
redirect file answered K's socket path, so the redirect is followed by libassuan clients
in general.

Differences seen in A's output: `DECRYPTION_KEY … -` (ownertrust `-` instead of `u`),
because A's trust database does not mark the keys as its own. Nothing else.

## 6. Assuan commands per operation

All from the transcripts above (`checked (ga42)`). "Alg" marks a field that names or
depends on the key algorithm.

| Operation | Line (sender)                           | Carries                                              | Alg |
| --------- | --------------------------------------- | ---------------------------------------------------- | --- |
| all       | `RESET`, `OPTION …`, `GETINFO version`  | session environment, version probe                   | no  |
| all       | `HAVEKEY --list=1000` (gpg)             | nothing; answer `D` = raw 20-byte keygrips           | no  |
| sign      | `KEYINFO <grip>` (gpg, RSA case only)   | keygrip; answer `S KEYINFO …`                        | no  |
| sign      | `SIGKEY <grip>` (gpg)                   | keygrip, 40 hex                                      | no  |
| sign      | `SETKEYDESC <text>` (gpg)               | prompt text: user id, "255-bit EDDSA key", key id,   | yes |
|           |                                         | creation date                                        |     |
| sign      | `SETHASH <id> <hex>` (gpg)              | OpenPGP hash id (8 SHA256, 10 SHA512) and the digest | yes |
| sign      | `PKSIGN [-- <cache nonce>]` (gpg)       | nothing; nonce only right after `GENKEY`             | no  |
| sign      | `D (7:sig-val(…))` (gpg-agent)          | `eddsa` with `r`, `s`; `rsa` with `s`                | yes |
| decrypt   | `SCD SERIALNO` (gpg)                    | card probe; `ERR … No such device <SCD>` without card| no  |
| decrypt   | `SETKEY <grip>` (gpg)                   | keygrip; Kyber adds `SETKEY --another <grip2>`       | yes |
| decrypt   | `SETKEYDESC <text>` (gpg)               | as for sign, plus "(main key ID …)"                  | yes |
| decrypt   | `PKDECRYPT [--kem=<id>]` (gpg)          | none for RSA, `--kem=PGP` for ECDH, `--kem=PQC-PGP`  | yes |
|           |                                         | for Kyber and ML-KEM                                 |     |
| decrypt   | `S INQUIRE_MAXLEN 4096`, `INQUIRE CIPHERTEXT` (gpg-agent) | asks for the ciphertext            | no  |
| decrypt   | `D (7:enc-val(…))`, `END` (gpg)         | `rsa(a)`; `ecc(c)(h)(e)(s)(kdf-params)`;             | yes |
|           |                                         | `pqc(e)(k)(s)(c)(fixed-info)`                        |     |
| decrypt   | `D (5:value<n>:…)` (gpg-agent)          | n = 255 RSA 2048, 40 ECDH, 32 Kyber                  | yes |
| list keys | `KEYINFO <grip>` per key (gpg)          | answer `S KEYINFO <grip> D - - - C|P - - -`          | no  |
| generate  | `GENKEY --timestamp=<iso>` (gpg)        | creation time; `--no-protection` for the Kyber part  | no  |
| generate  | `INQUIRE KEYPARAM` (gpg-agent)          | after `S INQUIRE_MAXLEN 1024`; asks for parameters   | no  |
| generate  | `D (genkey(...))`, `END` (gpg)          | libgcrypt key parameters (curve, flags, nbits)       | yes |
| generate  | `INQUIRE NEW_PASSPHRASE` (gpg-agent)    | after `S INQUIRE_MAXLEN 255`; loopback mode only     | no  |
| generate  | `S KEYGRIP <grip>` (gpg-agent)          | keygrip of the new key                               | no  |
| generate  | `S CACHE_NONCE <hex>` (gpg-agent)       | nonce for the `PKSIGN` lines that follow             | no  |
| generate  | `D (10:public-key(...))` (gpg-agent)    | the new public key as an S-expression                | yes |
| generate  | then the sign rows, twice               | self-signatures                                      |     |
| any       | `INQUIRE PASSPHRASE` (gpg-agent)        | after `S INQUIRE_MAXLEN 255`; key has a passphrase   | no  |

Response line kinds seen: `OK [text]`, `ERR <code> <text> <source>`, `S <keyword> <args>`,
`D <data>`, `INQUIRE <keyword>`; the client ends an inquiry answer with `END`.

`S KEYINFO` fields: `<keygrip> <type> <serialno> <idstr> <cached> <protection> <fpr>
<ttl> <flags>`; type `D` disk, `T` smartcard, `X` unknown, `-` missing; protection `P`
passphrase, `C` none (`checked (ga42)`, `HELP KEYINFO` of gpg-agent 2.5.24).

Error codes seen: `67109115` Forbidden, `67109041` No passphrase given, `67108881` No
secret key, `100696144` No such device (source SCD).

Line format:

- A line is at most 1000 bytes including the command and CR, LF. `checked (upstream)`:
  https://www.gnupg.org/documentation/manuals/assuan/Client-requests.html
- Longer lines "should be treated as a communication error". `checked (upstream)`:
  https://www.gnupg.org/documentation/manuals/assuan/Server-responses.html
- `ASSUAN_LINELENGTH` is 1002 (1000 + [CR,]LF). `secondary`: `gpg/libassuan`,
  `src/assuan.h.in`.
- Longest `D` lines seen: 998 and 999 bytes plus LF. Larger data continues on the next
  `D` line; the receiver concatenates them. `checked (ga42)`.
- `D` data: exactly one space after `D`; the bytes `%`, CR and LF are sent as `%25`,
  `%0D` and `%0A` (upper-case hex); every other byte is sent raw. `checked (upstream)`:
  the two pages above; all three escapes were seen on ga42.
  GnuPG 2.4.7 sent a literal NUL in a ciphertext data line during
  `every_generated_key_step_round_trips` in Dagu run `pqp-1220-1a-s6contract4`
  on 2026-12-20.
- `SETKEYDESC` text: space as `+`, LF as `%0A`, `"` as `%22`. `checked (ga42)`.

## 7. `extra-socket` (restricted mode)

The extra socket exists by default at `S.gpg-agent.extra`
(`gpgconf --list-dirs agent-extra-socket`). Upstream describes it for forwarding from a
remote machine: "A gpg running on the remote machine may then connect to the local
gpg-agent and use its private keys." (`checked (upstream)`,
https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html).

Probed on ga42 with
`gpg-connect-agent --homedir $T/K --no-autostart -S <extra socket> '<command>' /bye`
(`checked (ga42)`):

| Allowed                                                         | Refused with `ERR 67109115 Forbidden <GPG Agent>`              |
| --------------------------------------------------------------- | -------------------------------------------------------------- |
| `GETINFO version`, `GETINFO restricted` (answers `OK`),         | `GETINFO pid`, `socket_name`, `ssh_socket_name`, `scd_running`,|
| `GETINFO s2k_count`                                             | `std_env_names`, `std_session_env`                             |
| `OPTION agent-awareness=2.1.0`                                  | `OPTION ttytype`, `putenv`, `pinentry-user-data`,              |
|                                                                 | `allow-pinentry-notify`, `pinentry-mode`, `lc-ctype`, `display`|
| `HAVEKEY <grips>`                                               | `HAVEKEY --list=1000`                                          |
| `KEYINFO <grip>`, `KEYINFO --list`, `KEYINFO --ssh-list`        | `READKEY`, `GENKEY`, `KEYATTR`                                 |
| `SIGKEY`, `SETKEY`, `SETKEYDESC`, `SETHASH`, `PKSIGN`,          | `IMPORT_KEY`, `EXPORT_KEY`, `DELETE_KEY`, `KEYWRAP_KEY`,       |
| `PKDECRYPT`                                                     | `KEYTOCARD`, `KEYTOTPM`                                        |
| `ISTRUSTED`, `GET_PASSPHRASE`, `SCD SERIALNO`, `HELP`           | `PASSWD`, `PRESET_PASSPHRASE`, `CLEAR_PASSPHRASE`,             |
|                                                                 | `GET_CONFIRMATION`, `LEARN`, `LISTTRUSTED`, `MARKTRUSTED`      |
|                                                                 | `GETVAL`, `PUTVAL`, `GETEVENTCOUNTER`, `UPDATESTARTUPTTY`,     |
|                                                                 | `RELOADAGENT`, `KILLAGENT`                                     |

On the main socket `GETINFO restricted` answers `ERR 67109120 False`. On the extra socket
`KEYINFO --list` and `KEYINFO --ssh-list` answered `OK` with no `S KEYINFO` line, and
`PKSIGN` without a prior valid `SIGKEY` in the same connection answered
`ERR 67108881 No secret key`.

`gpg` through a `socat` relay to the extra socket (`checked (ga42)`):

| `gpg` command                                  | Result                                                          |
| ---------------------------------------------- | --------------------------------------------------------------- |
| `--detach-sign --pinentry-mode loopback`       | exit 2: `setting pinentry mode 'loopback' failed: Forbidden`    |
| `--detach-sign` without loopback mode          | exit 0, signature made                                          |
| `--decrypt` without loopback mode              | exit 0                                                          |
| `--list-secret-keys`                           | exit 0                                                          |
| `--quick-generate-key`                         | exit 2: `agent_genkey failed: Forbidden`                        |

On a restricted connection `gpg` sends `GETINFO restricted` right after the first refused
`OPTION` and carries on after each refusal. When `HAVEKEY --list=1000` is refused it
prints `gpg: problem with fast path key listing: Forbidden - ignored` and falls back to
one `HAVEKEY <grip> <grip>` line per key.

From the source (`secondary`, `agent/command.c` and siblings on the mirror): the extra
socket sets `ctrl->restricted = 1` (browser socket 2); also refused are `GET_SECRET`,
`PUT_SECRET`; `SCD` passes only `SERIALNO`, `GETINFO version`, `GETATTR KEY-FPR`,
`KEYINFO --list=encr`; the pinentry prompt is prefixed "Note: Request from a remote
site."; a confirmation dialog appears only for a key whose key file has
`Confirm: restricted` or `yes`; the passphrase cache is kept separate from the main
socket's.

## 8. Machine-readable algorithm identifiers

`gpg --homedir <dir> --batch --with-colons --with-keygrip --list-keys` (or
`--list-secret-keys`). Field numbers are counted from the output below
(`checked (ga42)`). The meaning of field 15 is from `doc/DETAILS` on the mirror
(`secondary`); the name "compliance flags" for field 18 is from `memory`.

| Record        | Field | Content                                                              |
| ------------- | ----- | -------------------------------------------------------------------- |
| `pub` `sub` `sec` `ssb` | 2  | validity (`u`, `e` expired, `r` revoked, `i` invalid, `-`)    |
|               | 3     | key length in bits (255, 2048, 768 for Kyber, 0 for RFC 9980 keys)   |
|               | 4     | OpenPGP public-key algorithm id                                      |
|               | 5     | key id (last 16 hex digits of the fingerprint; first 16 for v5/v6)   |
|               | 6, 7  | creation and expiry time, seconds since 1970                         |
|               | 12    | capabilities (`e`, `s`, `c`; upper case on the primary = whole key)  |
|               | 15    | `sec`/`ssb` only: `+` secret key present, card serial number, or `#` |
|               | 17    | curve name (`ed25519`, `cv25519`, `ky768_cv25519`; empty for RSA)    |
|               | 18    | compliance flags (`23` on RSA, `8` on Kyber and ML-KEM)              |
| `fpr`         | 10    | fingerprint: 40 hex (v4) or 64 hex (v5 Kyber subkey, v6)             |
| `grp`         | 10    | keygrip, 40 hex; composite keys give two, comma-separated            |

Output of `--list-secret-keys` in K (public listing differs only in `pub`/`sub` and an
empty field 15):

```
sec:u:255:22:586D1DF8C9FFF293:1797091015:::u:::scESC:::+::ed25519:::0:
fpr:::::::::393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293:
grp:::::::::ECE6203B886897B0D8EA484C06787F7331CA26DF:
uid:u::::1797091015::75F519DE7577C5D78F2ACDD3613A4FE9E54B8456::Test Ed <ed@pqp.test>::::::::::0:
ssb:u:255:18:FFAF0C96CD46DFB8:1797091041::::::e:::+::cv25519::
fpr:::::::::26725D0F2E49E859850FF53AFFAF0C96CD46DFB8:
grp:::::::::CFF1707D49AD407EF08495F9DF9D8485F931AF17:
sec:u:2048:1:9D8B72A5DAF39BA1:1797091041:::u:::scESC:::+:::23::0:
fpr:::::::::A1B307A542C9285E7FA832379D8B72A5DAF39BA1:
grp:::::::::3883DF9A7C8B6668A12079F4BE35E6184331FC52:
uid:u::::1797091041::772099DAB22FAD90A6DFD31200D2EFB5C461D393::Test RSA <rsa@pqp.test>::::::::::0:
ssb:u:2048:1:36F36C1C2DA66268:1797091041::::::e:::+:::23:
fpr:::::::::60DA8A3C2C160F27BA07BD7936F36C1C2DA66268:
grp:::::::::840FE0B0559E58B755030193C27EB721FD8555EC:
sec:u:255:22:57354D7E07552A67:1797091041:::u:::scESC:::+::ed25519:::0:
fpr:::::::::5173A368C9AC4799503F358357354D7E07552A67:
grp:::::::::BE53AD54BE56CCB3B9BF2D7BDF0771C1B9CBD716:
uid:u::::1797091041::9A40539A2EDBB7B9A10F66D087C048CE67137233::Test PQ <pq@pqp.test>::::::::::0:
ssb:u:768:8:2F92B2D7A1398B25:1797091041::::::e:::+::ky768_cv25519:8:
fpr:::::::::2F92B2D7A1398B25EEA6711749B44CEC9CED3460CFD42F7F4EAAA3C6C3D208AA:
grp:::::::::E866128166C3F1A03219A3A383E395DC1C42C658,9FD7D2361CFF1E0B774C2ED42D119DC17FDD7D28:
ssb:u:768:8:5F92F2C26FB89221:1797091041::::::e:::+::ky768_bp256:8:
fpr:::::::::5F92F2C26FB892212C8B55B969006E8D731D9E95780B743D1F6E7E6B862A8AE9:
grp:::::::::97A207DC7E8F68346F04CA598764B2898C868CCA,9788622981792FFEDFDCF342AC4AEF80B2447DF4:
```

RFC 9980 keys, listed with `--allow-9980` (no curve name in field 17, length 0):

```
pub:u:0:27:7FCD215FF7688DAE:1797091306:::u:::scESC::::::::0:
fpr:::::::::7FCD215FF7688DAE5C725D7C15235A38EB21D1B944A9293D077A36CCE36BE304:
grp:::::::::1A8C6989695F469EFF47E39AFB455AC63BD4641C:
sub:u:0:39:812E6618B313FD7C:1797091306::::::e::::::8:
fpr:::::::::812E6618B313FD7C21EFAC98A22A7916EB87FA5209F7054E3A55AAF062D02E24:
grp:::::::::D4FED1631D63CA317A765CB2D7925325B7D76CFB,F87902472D688B35269B0A2A1DF40FED5DE4EFE0:
sub:u:0:35:D9F30BECA9D10807:1797091306::::::e::::::8:        (mlk768 added to the PQ key)
```

The human listing names them `ed25519`, `cv25519`, `rsa2048`, `ky768_cv25519`,
`ky768_bp256`; `gpg` messages name the 9980 subkey `mlk768_bp384`.

What the tools report about supported algorithms (`checked (ga42)`):

```
$ gpg --homedir $T/K --with-colons --list-config
cfg:version:2.5.24
cfg:pubkey:1;8;16;17;18;19;22
cfg:pubkeyname:RSA;Kyber;ELG;DSA;ECDH;ECDSA;EDDSA
cfg:digest:2;3;8;9;10;11
cfg:digestname:SHA1;RIPEMD160;SHA256;SHA384;SHA512;SHA224
cfg:curve:cv25519;ed25519;cv25519;ietf25;ed25519;cv448;ed448;nistp256;nistp384;nistp521;brainpoolP256r1;brainpoolP384r1;brainpoolP512r1;secp256k1
$ gpg --homedir $T/K --version
Pubkey: RSA, Kyber, ELG, DSA, ECDH, ECDSA, EDDSA
$ gpgconf --homedir $T/K --show-versions        (libgcrypt section)
version:1.12.5:10c05:1.62:13e00:
pubkeys:dsa:elgamal:rsa:ecc:kyber:dilithium:
```

`--list-config` does not list ids 27, 35 to 40 although `--allow-9980` can make them.
`gpgconf --list-components` lists programs only, no algorithms.

## 9. Batch key management

Common options: `--homedir <dir> --batch --pinentry-mode loopback --passphrase ''
--status-fd 1`. All `checked (ga42)`. `gpg` exit codes seen: 0 success, 2 failure.

| Task                 | Command                                                   | Exit | Status lines                                   |
| -------------------- | --------------------------------------------------------- | ---- | ---------------------------------------------- |
| Create key           | `--quick-generate-key '<uid>' ed25519 sign 1y`            | 0    | `KEY_CREATED P <fpr>`                          |
| Create, uid exists   | same again                                                | 2    | `ERROR genkey 33554736`, `FAILURE gpg-exit`    |
| Add subkey           | `--quick-add-key <fpr> cv25519 encr 1y`                   | 0    | `KEY_CREATED S <subkey fpr>`                   |
| Add, unknown key     | `--quick-add-key 0000…0000 cv25519 encr 1y`               | 2    | `ERROR keyedit.addkey 9`                       |
| Export binary        | `--yes --output f.gpg --export <fpr>`                     | 0    | `EXPORTED <fpr>`, `EXPORT_RES 1 0 1`           |
| Export armored       | `--yes --armor --output f.asc --export <fpr>`             | 0    | same                                           |
| Export, no match     | `--yes --output f.gpg --export nobody@…`                  | 0    | `EXPORT_RES 0 0 0`; no file written            |
| Expire primary       | `--quick-set-expire <fpr> seconds=1`                      | 0    | `KEY_CONSIDERED`; listing shows `pub:e:` after |
| Set expiry, subkeys  | `--quick-set-expire <fpr> 1y '*'`                         | 0    |                                                |
| Revoke whole key     | `--import <revocation certificate>`                       | 0    | `IMPORT_RES`, 9th number 1; listing `pub:r:`   |
| Revoke missing uid   | `--quick-revoke-uid <fpr> '<uid>'`                        | 2    | `ERROR keyedit.revoke.uid 33554448`            |
| Sign, expired/revoked| `--detach-sign` with that key                             | 2    | `INV_SGNR 9 <fpr>`, `FAILURE sign 54`          |

- The revocation certificate is written at key creation to
  `<homedir>/openpgp-revocs.d/<fpr>.rev`. Its armor line starts with a guard colon
  (`:-----BEGIN PGP PUBLIC KEY BLOCK-----`); remove the colon before `--import`.
- When a key has a signing subkey, `--local-user <primary fpr>` signs with the subkey;
  `SIG_CREATED` and `VALIDSIG` name the subkey fingerprint first.
- gpg 2.5.24 has no `--quick-revoke-key`; options present: `--quick-revoke-uid`,
  `--quick-revoke-sig`, `--gen-revoke`, `--desig-revoke` (`gpg --dump-options`).

Smartcard differences (`secondary`, `doc/gpg.texi` and `doc/DETAILS` on the mirror; no
card attached, nothing tried):

| Task            | Difference for a key on a card                                                    |
| --------------- | --------------------------------------------------------------------------------- |
| Create          | `--quick-generate-key '<uid>' card` makes an OpenPGP key from keys already on the |
|                 | inserted card; generating on the card is `--card-edit` `generate`, `gpg-card`     |
|                 | `GENERATE`, or `--edit-key` `addcardkey`. No batch recipe found.                  |
| Add subkey      | `--edit-key` `addcardkey` (generate on card) or `keytocard` (move, one way).      |
| Export public   | No card-specific text found; `--export` reads the public keyring as usual.        |
| Expire, revoke  | No card-specific text found; the signature is made by the card key.               |
| Listing         | `sec>` / `ssb>` in the human listing; colon field 15 holds the card serial number.|

## 10. Detached signature: make and verify

`checked (ga42)`.

```
gpg --homedir <dir> --batch --pinentry-mode loopback --passphrase '' --status-fd 1 \
    --yes --output msg.sig --local-user <fpr> --detach-sign msg.txt
gpgv --homedir <dir> --status-fd 1 --keyring <binary keyring file> msg.sig msg.txt
```

`--keyring` takes the binary output of `gpg --export`. An armored file fails with
`invalid packet (ctb=2d)` and `NO_PUBKEY`, exit 2. `--homedir` is given so that `gpgv`
looks nowhere else.

| Case                                | Exit | Deciding status lines                                               |
| ----------------------------------- | ---- | ------------------------------------------------------------------- |
| `gpg --detach-sign` success         | 0    | `BEGIN_SIGNING H10`, `SIG_CREATED D 22 10 00 <time> <fpr>`          |
| sign, no secret key / unknown user  | 2    | `INV_SGNR 9 <name>`, `FAILURE sign 17`                              |
| sign, no `gpg-agent` reachable      | 2    | `INV_SGNR 0 <name>`, `FAILURE sign 33554509`                        |
| sign, key expired or revoked        | 2    | `KEYEXPIRED <time>`, `INV_SGNR 9 <fpr>`, `FAILURE sign 54`          |
| `gpgv` good signature               | 0    | `GOODSIG <keyid> <uid>`, `VALIDSIG <fpr> ... <primary fpr>`         |
| `gpgv` file changed                 | 1    | `BADSIG <keyid> <uid>`                                              |
| `gpgv` key not in the keyring       | 2    | `ERRSIG <keyid> 22 10 00 <time> 9 <fpr>`, `NO_PUBKEY <keyid>`       |
| `gpgv` key expired in the keyring   | 0    | `KEYEXPIRED <time>`, `EXPKEYSIG <keyid> <uid>`, `VALIDSIG …`        |
| `gpgv` key revoked in the keyring   | 0    | `REVKEYSIG <keyid> <uid>`, `VALIDSIG …`                             |

Full line of the good case (field names from `doc/DETAILS`, `memory`: signing key
fingerprint, date, time, expiry, signature version, reserved, public-key algo, hash algo,
class, primary key fingerprint):

```
[GNUPG:] VALIDSIG A5B11EA5E358E4D598EE31754F6F45F2E2B60FFB 2026-12-12 1797091235 0 4 0 22 10 00 407F5811D2D6163D86BCA56A67CD995C76C464E1
```

`gpgv` exits 0 for a signature by an expired or revoked key; only `EXPKEYSIG` or
`REVKEYSIG` in place of `GOODSIG` tells them apart. `SIG_CREATED` fields: type `D`
(detached), public-key algo, hash algo, class, time, fingerprint. `gpg --verify msg.sig
msg.txt` gives the same lines plus `TRUST_ULTIMATE 0 pgp`.

## 11. Command lines run by git and git-crypt

`checked (ga42)`: git 2.56.1, git-crypt 0.7.0, with `GIT_CONFIG_GLOBAL=/dev/null` and
`GIT_CONFIG_SYSTEM=/dev/null`, `user.signingkey` = the ED fingerprint, `gpg.program` = a
shell wrapper that logged each argument and ran `/usr/bin/gpg --homedir $T/K "$@"`.

| Command                      | Arguments passed to `gpg.program`                                    |
| ---------------------------- | -------------------------------------------------------------------- |
| `git commit -S`              | `--status-fd=2 -bsau 393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293`       |
| `git tag -s v1 -m …`         | `--status-fd=2 -bsau 393ADA72D97AEA1B7BD1E830586D1DF8C9FFF293`       |
| `git verify-commit HEAD`     | `--keyid-format=long --status-fd=1 --verify <tmpfile> -`             |
| `git verify-tag v1`          | `--keyid-format=long --status-fd=1 --verify <tmpfile> -`             |
| `git log --show-signature`   | `--keyid-format=long --status-fd=1 --verify <tmpfile> -`             |

- Signing: the payload arrives on stdin, the armored signature leaves on stdout, status
  on fd 2. Verifying: the signature is in `<tmpfile>` (`$TMPDIR/.git_vtag_tmpXXXXXX`,
  `/tmp` when `TMPDIR` is unset), the payload on stdin, status on fd 1.
- All four git commands exited 0; `git log --format=%G?` gave `G`.

git-crypt 0.7.0 runs the program named by git's `gpg.program` when it is set, otherwise
`gpg` from `PATH` (both tried):

| Command                          | `gpg` calls, in order                                            |
| -------------------------------- | ---------------------------------------------------------------- |
| `git-crypt init`                 | none                                                             |
| `git-crypt add-gpg-user <fpr>`   | `--batch --with-colons --fingerprint --list-keys <fpr>`          |
|                                  | `--batch -o <keyfile> -r 0x<fpr> -e`                             |
|                                  | `--batch --with-colons --fixed-list-mode --list-keys 0x<fpr>`    |
| `git-crypt lock`                 | none                                                             |
| `git-crypt unlock`               | `--batch --with-colons --list-secret-keys --fingerprint`         |
|                                  | `-q -d <repo>/.git-crypt/keys/default/0/<fpr>.gpg`               |

- `<keyfile>` is `<repo>/.git-crypt/keys/default/0/<fpr>.gpg`. The encrypt call takes
  the key file content on stdin; the decrypt call returns it on stdout and is run
  without `--batch`.
- `unlock` decrypted the file named after a fingerprint from the secret-key listing
  (here the ED key, the first one listed).
- `add-gpg-user` exited 0 here because K's own keys have ultimate trust; a key that is
  not trusted needs `git-crypt add-gpg-user --trusted` (`memory`).

## Not verified

- Socket path for the default homedir and the fallback when `/run/user/<uid>` is missing:
  from the mirror's source only; not run, because `~/.gnupg` was off limits.
- The zbase32/SHA-1 rule for the `d.<…>` directory name: source only, not recomputed.
- Behaviour when `GETINFO version` is answered with `ERR`: source only.
- `INQUIRE PINENTRY_LAUNCHED` and every exchange with a real pinentry: `memory`.
- Restricted-mode source details (pinentry prompt prefix, `Confirm:` key attribute,
  separate cache, `SCD` subset): mirror source only; the allowed/refused table was run.
- Post-quantum signatures in 2.5.25 (ga42 has 2.5.24): NEWS lists ML-DSA for `gpgsm`
  only; `gpg` 2.5.25 was not run. SLH-DSA: nothing found.
- Smartcard rows: documentation on the mirror only; batch generation on a card, export,
  expiry and revocation of a card key have no upstream text found.
- All source and NEWS facts come from the GitHub mirror's master, not from the 2.5.24 or
  2.5.25 tag and not from an upstream host.
- Compliance flag meanings in colon field 18 (`8`, `23`): `memory`.
- `git-crypt add-gpg-user --trusted` for untrusted keys: `memory`.
- `VALIDSIG` field names (section 10): `memory`.
