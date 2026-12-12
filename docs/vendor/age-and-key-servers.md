<!-- derived from: c2sp.org/age-plugin, c2sp.org/age, FiloSottile/age release notes, getsops docs + keyservice.proto, Vault transit API docs, OASIS PKCS #11 v3.2, Yubico PIV APDU docs; trials with age 1.2.1 and sops 3.13.3 on ga42 @ 2026-12-12 -->

# age, sops key service, key servers, PKCS#11 and PIV

Where each tool separates its bulk work from its private-key step, and which bytes cross
there. Markers: `[T]` trial on ga42 (command shown or named); `[Sn]` read in upstream
source n on 2026-12-12; `[M]` memory, not verified.

| Id  | Source                                                                                         |
| --- | ---------------------------------------------------------------------------------------------- |
| S1  | https://c2sp.org/age-plugin (raw `age-plugin.md`, C2SP/C2SP `main`)                            |
| S2  | https://c2sp.org/age (raw `age.md`, C2SP/C2SP `main`); state of C2SP pull request 402          |
| S3  | https://github.com/FiloSottile/age/releases (notes of v1.3.0 and v1.4.0)                       |
| S4  | https://age-encryption.org/pq-warning                                                          |
| S5  | https://github.com/str4d/age-plugin-yubikey (README on `main`, notes of v0.6.0)                |
| S6  | READMEs of https://github.com/remko/age-plugin-se and https://github.com/Foxboron/age-plugin-tpm |
| S7  | https://getsops.io/docs/usage/advanced/ ("Using SOPS' Key Service"; source in `getsops/docs`)  |
| S8  | https://github.com/getsops/sops: `keyservice/keyservice.proto` on `main`; releases list        |
| S9  | https://developer.hashicorp.com/vault/api-docs/secret/transit (docs tree `v1.21.x`)            |
| S10 | https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html                      |
| S11 | https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/ (`auth-sign`, `auth-decrypt`, `auth-key-agree`); read through a summarising fetch, not raw |
| S12 | GnuPG manual 2.5.23, https://www.gnupg.org/documentation/manuals/gnupg/Scdaemon-Protocol.html  |
| S13 | OpenSSH 10.0p2 man pages on ga42 (`ssh-add.1`, `ssh-agent.1`)                                  |

## 1. age: releases and post-quantum status

| Fact                 | Value                                                                              | Standing     |
| -------------------- | ---------------------------------------------------------------------------------- | ------------ |
| Latest release       | v1.4.0, 2026-12-01                                                                 | [S3]         |
| Installed on ga42    | 1.2.1 (2024-12-18); predates post-quantum support                                  | [T] [S3]     |
| Post-quantum since   | v1.3.0, 2025-12-27                                                                 | [S3]         |
| Native recipient     | `age1pq1...`: hybrid ML-KEM-768 + X25519 (X-Wing) over HPKE                        | [S2]         |
| Native identity      | `AGE-SECRET-KEY-PQ-1...`: a 32-byte seed, kept in a file                           | [S2]         |
| Native stanza        | `-> mlkem768x25519 <base64 of 1120-byte enc>` plus body                            | [S2]         |
| Hardware recipients  | `age1tag1...` (P-256, not post-quantum); `age1tagpq1...` (ML-KEM-768 + P-256)      | [S2] [S3]    |
| Hardware stanzas     | `p256tag`, `mlkem768p256tag`; v1.4.0 writes `p256tagv2`, `mlkem768p256tagv2`       | [S2] [S3]    |
| `tagv2` spec         | C2SP pull request 402, still open; `age.md` on `main` has only the first versions  | [S2] [S3]    |
| v1.4.0 defaults      | `age-keygen` makes post-quantum keys (v1.3.0 needed `-pq`); `age` warns otherwise  | [S3] [S4]    |

Can a hardware or plugin identity hold a post-quantum key:

- The specification defines only the `age1tagpq1` recipient; the identity stays a
  plugin-specific `AGE-PLUGIN-<NAME>-1...` string. [S2]
- `age-plugin-yubikey` 0.6.0 (2026-12-03) generates `age1tagpq1` by default. The P-256
  key stays on the YubiKey; the ML-KEM seed sits in a PIV data object sealed by a
  PIN-protected key and can be extracted. No YubiKey firmware does ML-KEM yet. [S5]
- `age-plugin-se` has `keygen --pq`, always with the `tag` recipient type;
  `age-plugin-tpm`'s README shows only `age1tag1`. [S6]
- A plugin under its own name MAY unwrap the native `x25519` and `mlkem768x25519`
  stanzas, so a plugin can stand in for a native post-quantum identity. [S1]
- Go API since v1.3.0: `ExtractHeader`, `DecryptHeader`, `NewInjectedFileKeyIdentity`
  unwrap the file key separately from decrypting the file. [S3]

## 2. age plugin protocol (C2SP `age-plugin`)

Finding the binary [S1], confirmed for identities by the trial in section 3 [T]:

| User gives | Encoding                                         | `age` runs                |
| ---------- | ------------------------------------------------ | ------------------------- |
| recipient  | Bech32, HRP `age1<name>` (lowercase)             | `age-plugin-<name>`       |
| identity   | Bech32, HRP `AGE-PLUGIN-<NAME>-` (uppercase)     | `age-plugin-<name>`       |

- `NAME = 1*(ALPHA / DIGIT / "-" / "_" / "." / "+")`, case-insensitive. Searched on
  `PATH` only, never relative to the working directory. [S1]
- Started as `age-plugin-<name> --age-plugin=recipient-v1` or `--age-plugin=identity-v1`;
  the conversation runs on the plugin's standard input and output. [S1] [T]
- An identity string need not hold key material, only enough to locate the key. [S1]
- Stanza types are not tied to plugin names: on decryption every stanza of the header
  goes to every plugin, and a plugin ignores those it does not know. [S1] [T]

Framing [S1] [S2]: each message is an age stanza: `-> <command> <args...>`, LF, then the
body in unpadded canonical base64 wrapped at 64 columns and ending with a line shorter
than 64 (possibly empty). A message with no body is `-> done` LF LF. `done` ends a phase.
Unknown commands are ignored in a one-way phase and answered `unsupported` in a two-way
phase. The side controlling a phase may add "grease" stanzas with random command names.

| Command (args; body)                                    | Machine   | Phase, sender | Reply                     |
| ------------------------------------------------------- | --------- | ------------- | ------------------------- |
| `add-recipient <RECIPIENT>`                             | recipient | 1, `age`      | none                      |
| `add-identity <IDENTITY>`                               | both      | 1, `age`      | none                      |
| `wrap-file-key`; file key                               | recipient | 1, `age`      | none                      |
| `extension-labels`                                      | recipient | 1, `age`      | none                      |
| `recipient-stanza <FILE_INDEX> <stanza line>`; body     | identity  | 1, `age`      | none                      |
| `msg`; text                                             | both      | 2, plugin     | `ok` or `fail`            |
| `confirm <b64 yes> [<b64 no>]`; text                    | both      | 2, plugin     | `ok yes`, `ok no`, `fail` |
| `request-public`; text                                  | both      | 2, plugin     | `ok`; value, or `fail`    |
| `request-secret`; text                                  | both      | 2, plugin     | `ok`; secret, or `fail`   |
| `recipient-stanza <FILE_INDEX> <stanza line>`; body     | recipient | 2, plugin     | `ok`                      |
| `labels [<LABEL>...]` (for example `postquantum`)       | recipient | 2, plugin     | `ok`                      |
| `file-key <FILE_INDEX>`; file key                       | identity  | 2, plugin     | `ok`                      |
| `error recipient <i>` or `error identity <i>`; text     | recipient | 2, plugin     | `ok`                      |
| `error identity <i>` or `error stanza <file> <n>`; text | identity  | 2, plugin     | `ok`                      |
| `error internal`; text                                  | both      | 2, plugin     | `ok`                      |
| `done`                                                  | both      | ends 1 and 2  | none                      |

- Indices count from 0 in the order received. One run can carry several files. [S1]
- `identity-v1`: at most one `file-key` per file index; sending none means "cannot
  unwrap". After an error in `recipient-v1` the plugin sends no stanzas. [S1]

Who sees what [S1] [S2]:

| Item                              | `age` (asking side)               | Plugin (key side)                          |
| --------------------------------- | --------------------------------- | ------------------------------------------ |
| File key (16 bytes from a CSPRNG) | makes it; gets it back on decrypt | gets it on encrypt; returns it on decrypt  |
| Recipient stanzas                 | whole header                      | on decrypt, every stanza of every file     |
| Identity and recipient strings    | yes                               | yes                                        |
| Header MAC, nonce, payload        | yes                               | never sent                                 |
| PIN or passphrase                 | typed here, sent in the `ok` body | receives it                                |

What crosses the cut on decryption: out go the identity strings and all recipient stanzas
(first line prefixed with `recipient-stanza <FILE_INDEX>`, body unchanged); back comes
`file-key <FILE_INDEX>` with the base64 of the file key as body. The 16-byte size comes
from the age format [S2]; the plugin specification says only `FILE_KEY` [S1]. In between,
the plugin may ask the asking side to show text, confirm, or supply a string or PIN.

## 3. Capture: what age 1.2.1 sends to an identity plugin

`age-plugin-trace` is a shell script that writes its arguments to `trace.argv`, copies
standard input to `trace.stdin` up to the `done` stanza, and exits 1 without answering.
`trace.identity` holds the one line `AGE-PLUGIN-TRACE-1QYPQXPQ9436EGH`: Bech32 of bytes
`01 02 03 04 05` under HRP `age-plugin-trace-`, uppercased. `age` exited with 1. [T]

```
$ age-keygen -o native.key
$ echo hello-pqp | age -r age1sf5lktgk6g6z5yjuxvajz80ze7chu7h9znvcfk22c6rx9rgen5fshpt8zs -o hello.age
$ AGE_PLUGIN_TRACE_LOG=$PWD/trace PATH=$PWD:$PATH age -d -i trace.identity hello.age
age: error: trace plugin: failed to read line: EOF
age: report unexpected or unhelpful errors at https://filippo.io/age/report
$ cat trace.argv
argv: [--age-plugin=identity-v1]
$ cat trace.stdin
-> add-identity AGE-PLUGIN-TRACE-1QYPQXPQ9436EGH

-> grease-b2ee37327bcf927

-> recipient-stanza 0 X25519 BEHH2j7/gPAkns6YVy3oryVi3cHNAJf1D+8hO+9dG3I
7a9ykSQj6rRlMSlY2tiqAXYnr12FZTAOWMQCAVmJVb8
-> done

```

`od -c trace.stdin`: 203 bytes, LF line ends, each body-less stanza followed by LF LF.
The header of `hello.age` held `-> X25519 BEHH2j7/...9dG3I` with the same body line. So
age 1.2.1 passed the native X25519 stanza to the plugin and added one grease stanza. [T]

## 4. sops key service

| Fact              | Value                                                                             | Standing     |
| ----------------- | --------------------------------------------------------------------------------- | ------------ |
| Latest release    | v3.13.3, 2026-07-23; same version on ga42                                         | [S8] [T]     |
| Server            | `sops keyservice --network <tcp or unix> --address <addr> [--prompt] [--verbose]` | [T] `--help` |
| Server defaults   | `tcp`, `127.0.0.1:5000`; `--prompt` asks the user to confirm every request        | [T] `--help` |
| Client            | `--keyservice <protocol>://<address>`, repeatable; or `SOPS_KEYSERVICE` for one   | [T] [S7]     |
| Client examples   | `tcp://myserver.com:5000`, `unix:///tmp/sops.sock`                                | [T] [S7]     |
| Local service off | `--enable-local-keyservice=false` or `SOPS_ENABLE_LOCAL_KEYSERVICE=false`         | [S7]         |
| Order             | in-process local service first, then each remote until one succeeds               | [S7]         |
| Transport         | gRPC with no authentication and no encryption; upstream says to tunnel it         | [S7]         |
| `KeyService` RPC  | `Encrypt({Key key; bytes plaintext})` returns `{bytes ciphertext}`                | [S8]         |
| `KeyService` RPC  | `Decrypt({Key key; bytes ciphertext})` returns `{bytes plaintext}`                | [S8]         |

`Key` is a oneof [S8]: `kms_key` (arn, role, context, aws_profile), `pgp_key`
(fingerprint), `gcp_kms_key` (resource_id), `azure_keyvault_key` (vault_url, name,
version), `vault_key` (vault_address, engine_path, key_name), `age_key` (recipient),
`hckms_key` (key_id). What crosses: a key identifier and the file's data key, wrapped
going out and in plaintext coming back; no private or public key material. [S7] [S8]

## 5. A key server: Vault transit engine

Paths are under `/v1/`, with the token in header `X-Vault-Token`. [S9]

| Call            | Request                                      | Carries                           | Returns                                |
| --------------- | -------------------------------------------- | --------------------------------- | -------------------------------------- |
| Read public key | `GET /transit/keys/:name`                    | key name                          | `keys` by version; asymmetric: public key |
| Sign            | `POST /transit/sign/:name(/:hash_algorithm)` | `input` (base64), `key_version`   | `signature`: `vault:v1:<base64>`       |
| Decrypt         | `POST /transit/decrypt/:name`                | `ciphertext`: `vault:v1:<base64>` | `plaintext` (base64)                   |
| Rotate          | `POST /transit/keys/:name/rotate`            | key name                          | a new highest version                  |

- A key has a name and versions numbered from 1; the `vault:vN:` prefix names the version
  that produced a ciphertext or signature; an unset `key_version` means latest;
  `min_decryption_version` refuses older versions. [S9]
- Post-quantum key types are signature-only (`ml-dsa`, `slh-dsa`, `hybrid`; Enterprise,
  experimental); there is no ML-KEM type. [S9]

## 6. PKCS#11 and PIV

PKCS#11 is a C API of a shared library loaded by the caller [S10]; PIV is a smart-card
application driven by APDUs, shown here as YubiKey documents it [S11].

| Interface    | Operation   | Call at the cut                                                                    |
| ------------ | ----------- | ---------------------------------------------------------------------------------- |
| PKCS#11 v3.2 | sign        | `C_SignInit(hSession, pMechanism, hKey)`, then `C_Sign(hSession, pData, ulDataLen, pSignature, pulSignatureLen)` |
| PKCS#11 v3.2 | decrypt     | `C_DecryptInit(hSession, pMechanism, hKey)`, then `C_Decrypt(hSession, pEncryptedData, ulEncryptedDataLen, pData, pulDataLen)` |
| PKCS#11 v3.2 | KEM         | `C_EncapsulateKey`, `C_DecapsulateKey`; mechanisms include `CKM_ML_KEM`, `CKM_ML_DSA` |
| PIV          | sign        | APDU `00 87 <alg> <slot>` (`11` is P-256), data `7C len 82 00 81 len <digest>`     |
| PIV          | RSA decrypt | same APDU with the ciphertext in tag `81`                                          |
| PIV          | ECDH        | same APDU, data `7C len 82 00 85 len <04 X Y>`; returns the raw shared secret      |
| PIV          | reply       | `7C len 82 len <result>` and `90 00`; `69 82` when PIN or touch is not satisfied   |

| Tool                 | Speaks                                                                                  | Standing  |
| -------------------- | --------------------------------------------------------------------------------------- | --------- |
| `ssh-agent`          | PKCS#11: `ssh-add -s <library>` adds, `-e <library>` removes; `ssh-agent -P <patterns>` | [S13]     |
| `gpg-agent`          | `scdaemon` over Assuan: `SETDATA <hex>`, then `PKSIGN [--hash=<algo>] <keyid>` or `PKDECRYPT <keyid>`; `READKEY` | [S12] |
| `scdaemon`           | cards directly; `grep -a app-piv.c /usr/lib/gnupg/scdaemon` matches on ga42 (2.5.24)    | [S12] [T] |
| `age-plugin-yubikey` | PIV: P-256 key in one of the 20 "retired" slots; age plugin protocol towards `age`      | [S5]      |

## Not verified

- OpenBao transit: its documentation page could not be read; section 5 is Vault only.
- Whether Vault docs tree `v1.21.x` is the newest Vault release.
- PIV: read from Yubico's pages through a summarising fetch; NIST SP 800-73 not read.
- [M] `age-plugin-yubikey` uses the PIV ECDH form; `gpg-agent` reaches PKCS#11 tokens
  only through a third-party daemon; the sops data key is 32 bytes and the key service
  picks its own age identity for `age_key`.
- The `ssh-agent` protocol message behind `ssh-add -s`.
- `recipient-v1` was not captured, and no plugin reply was tried: `wrap-file-key`,
  `extension-labels` and `file-key` handling by age 1.2.1 rest on the specification.
- Whether `age-plugin-se --pq` keeps the ML-KEM key in the Secure Enclave.
