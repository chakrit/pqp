# pqp: keys, versions, and custody

Status: draft. Read `architecture.md` and `engines.md` first. This file owns key names,
versions, handles, custody claims, the custody log, the four management verbs, the
migrate procedure, and the key report. Requests, reason codes, and the record are in
`requests.md`; policy is in `policy.md`; advertisements and routing are in `link.md`.

## Names, versions, handles

- A **key name** is what applications and people use. It matches the pattern in
  `architecture.md`, "Fixed conventions". Names under `node/` are node keys; they are
  defined by enrollment (`fleet.md`) and never appear in custody.
- A **version** is one key under one algorithm, belonging to one name.
- A **handle** is the adapter's canonical bytes for one key: what the tool uses to
  identify that key at its cut, in one fixed layout. Where a tool identifies one key by
  more than one identifier, the handle is all of them in the layout the adapter file
  fixes. The adapter file defines it per dialect: `gpg.md` for `gpg-agent`, `openssh.md`
  for `ssh-agent`. The same key yields the same handle on every node. A shipped key's
  handle is its raw public key (`shipped-algorithms.md`).
- The **version identifier** is computed, never assigned:

  ```
  version = lowercase_hex(SHA-256(handle bytes))[0..32]
  ```

  It is always written in full (32 characters) in documents, requests, and logs. Reports
  for people may print the first 8 characters where that is unique in the report.
- A pinned key's versions are listed in the fleet log, each with its `handle` written
  out beside its `public` (`fleet.md`, "`[[key]]`"). The operator copies the handle from
  the tool; nothing derives it from the public part. The identifier is computed from
  that handle like any other, so a custody claim for a pinned name matches a pinned
  version by identifier.
- A pinned name has at most one version under any one algorithm (`fleet.md`, "Rules
  that hold for every name"). A name that is not pinned may have several: rotating to a
  new key under the same algorithm is ordinary.
- **One handle, one name.** A handle belongs to at most one key name in the fleet. A key
  used for two purposes has one name and two policy rules.

## Custody claim

A node claims each version in its custody in its advertisement (`link.md` owns the
advertisement and how it is signed). A claim is one JSON object:

| Field            | Type   | Required | Meaning and limits                                    |
|------------------|--------|----------|-------------------------------------------------------|
| `key`            | string | yes      | Key name; never under `node/`                         |
| `version`        | string | yes      | Version identifier; must equal the digest of `handle` |
| `dialect`        | enum   | yes      | `gpg-agent` or `ssh-agent`: the key-step dialect      |
| `handle`         | base64 | yes      | The handle; at most 16 KiB decoded                    |
| `public`         | base64 | yes      | The public part in the tool's form; at most 64 KiB decoded |
| `tool-algorithm` | string | yes      | The tool's own name for the algorithm (`engines.md`, "Algorithm names"); at most 64 bytes |
| `state`          | enum   | yes      | `ready`: the engine can use the key now. `absent`: the node has the name on its custody log but the engine does not have the key now |
| `created`        | time   | yes      | When this node first had the version (see "Custody log") |
| `retired`        | time   | no       | Present when this node has retired the version        |

A claim does not carry an algorithm label. Every node derives the label itself from its
own fleet state: for a pinned name, the label the fleet log gives that version; for any
other name, the label that the fleet state maps `tool-algorithm` to for the engine kind
of `dialect` (`fleet.md`), or none.

```json
{
  "key": "personal-signing",
  "version": "3f9a2c41d07be6a85c1e9d2f44b0a7c3",
  "dialect": "gpg-agent",
  "handle": "kq3Jx0mV7s1cU2b8Zr4tT9yQpLw=",
  "public": "mDMEZ1rJ2BYJKwYBBAHaRw8BAQdA…",
  "tool-algorithm": "ed25519",
  "state": "ready",
  "created": "2026-12-12T15:04:05Z"
}
```

### Accepting a claim

Each node keeps a custody table built from every advertisement it currently holds,
including its own. For a claim from node N, in this order:

1. **Well formed.** Every field present and within its limits, no unknown field, `key`
   matches the name pattern and is not under `node/`, and `version` equals the digest of
   the decoded `handle`. Otherwise the claim is ignored as `malformed`.
2. **Permitted holder.** A `[[policy.custody]]` entry for `key` lists N (`policy.md`).
   Otherwise the claim is ignored as `holder-not-permitted`.
3. **Pinned name.** When the fleet log pins `key`: `version` is one of the pinned
   versions, and `dialect` is the key-step dialect of the engine kind of that version's
   form (`ssh-agent` for `sshsig`, `gpg-agent` for `openpgp`). Otherwise the claim is
   ignored as `not-pinned`.
4. **One name per handle.** No other accepted claim has the same `version` under a
   different `key`. When one does, every claim of that version is ignored as
   `name-conflict` until only one name claims it.

An ignored claim is never used for routing or lookup. The four words above are report
words, not reason codes (`requests.md` owns those). The claim stays visible in the key
report with its reason, so the operator can see what a node announced.

An accepted claim then has a standing, derived on every read and never stored:

| Standing       | Condition                                                                |
|----------------|--------------------------------------------------------------------------|
| `not-admitted` | The derived label is none                                                |
| `banned`       | The derived label is banned                                              |
| `retired`      | The claim has `retired`                                                  |
| `absent`       | `state` is `absent`                                                      |
| `usable`       | None of the above                                                        |

A version is **live** when at least one accepted claim of it is not retired and its
label is admitted and not banned. A version's creation time is the earliest `created`
among its accepted claims.

### Current version

The **current version** of a name is the live version with the latest creation time;
when two are equal, the one whose identifier sorts first. A name with no live version
has no current version.

What each operation needs from the custody table:

| Operation            | The named version must be                                        |
|----------------------|------------------------------------------------------------------|
| `sign`               | The name's current version; `usable` at the performer            |
| `decrypt`, `publish` | Live; `usable` at the performer                                  |
| `approve`            | A pinned version whose label is allowed; `usable` at the performer |
| `rotate`             | The name's newest unretired version by creation time, whatever its label; on the performer's custody log, not retired |
| `retire`             | On the performer's custody log, not retired, whatever its label  |

So a rotated key stops signing as soon as the holder of the old version learns of the
new one, and keeps decrypting until it is retired. `rotate` and `retire` are the two
operations a version under a banned algorithm still accepts; they are how a fleet leaves
that algorithm.

### From a handle to a version

A private-key step names a handle, not a key name. The asking node computes the version
identifier from the handle and looks it up among accepted claims of the step's dialect.
The claim gives the key name; the request is built for that name and that version. No
accepted claim: the step fails with `no-such-key` (`requests.md`). The tool chose the
handle; pqp never substitutes another version for it.

When a tool asks which keys exist (`engines.md`, duty 2), the answer is the handles of
accepted, live claims of that dialect that the asker could use, as `policy.md`, "What
the asking node uses policy for", item 4, defines it.

## Custody log

Each node keeps its own name-to-handle mapping in one append-only file, the custody log
(`agent.md` gives its location). One JSON object per line, never rewritten. One unit of
work owns every append; it takes a lock on the file, checks the invariants below against
the log as it stands, appends one line, and syncs the file before returning.

| Event       | Written when                              | Fields besides `event`, `at`, `key`, `version` |
|-------------|-------------------------------------------|-------------------------------------------------|
| `adopted`   | `pqp-agent key adopt` succeeds            | `dialect`, `handle`, `public`, `tool-algorithm` |
| `generated` | A `generate` request created the key      | `dialect`, `handle`, `public`, `tool-algorithm`, `request` |
| `rotated`   | A `rotate` request created the key        | `dialect`, `handle`, `public`, `tool-algorithm`, `request`, `previous` |
| `retired`   | A `retire` request was performed          | `request`                                       |

`at` is the time of the append. `request` is the request's `id`. `previous` is the
version that was rotated from. Field types and limits are those of the custody claim.

```json
{"event":"adopted","at":"2026-12-12T15:04:05Z","key":"personal-signing","version":"3f9a2c41d07be6a85c1e9d2f44b0a7c3","dialect":"gpg-agent","handle":"kq3Jx0mV7s1cU2b8Zr4tT9yQpLw=","public":"mDMEZ1rJ…","tool-algorithm":"ed25519"}
{"event":"rotated","at":"2027-03-01T09:00:00Z","key":"personal-signing","version":"b81d5e0c9a3f47d2e6c0a1f5937d2e44","dialect":"gpg-agent","handle":"Xw0…","public":"mQ…","tool-algorithm":"ky768_cv25519","request":"5d1c0e7a9b3f4c2d8e6a1b0f7c9d3e21","previous":"3f9a2c41d07be6a85c1e9d2f44b0a7c3"}
{"event":"retired","at":"2027-04-01T09:00:00Z","key":"personal-signing","version":"3f9a2c41d07be6a85c1e9d2f44b0a7c3","request":"0a4e…"}
```

Invariants, checked before every append; a violating append is refused:

- A version is added (`adopted`, `generated`, `rotated`) at most once.
- A version is added under one name only: no earlier line gives the same `version` to
  another `key`.
- `retired` names a version this log added and has not yet retired.
- Nothing un-retires a version.

### Deriving the node's own claims

At start, after every append, and whenever an adapter's inventory changes (`engines.md`,
duty 6; `agent.md` says how often inventory is taken), the node derives its claims and
re-issues its advertisement:

1. Read the log in order. Each added version becomes an entry with `created` equal to
   the adding line's `at`; a `retired` line sets the entry's `retired` to its `at`.
2. Take inventory from each adapter that has a key side. Match inventory keys to
   entries by `dialect` and `handle`.
3. An entry with a matching inventory key that the adapter reports usable is `ready`,
   and its `public` and `tool-algorithm` are taken from the inventory. Every other entry
   is `absent`, and keeps the `public` and `tool-algorithm` of its log line. A card that
   is pulled out makes its entries `absent`; nothing is written to the log and nothing
   is removed.
4. An inventory key that matches no entry is not claimed and no request on it is
   accepted. It is listed for the operator by `pqp-agent keys` on that node as
   `not adopted`, with its handle, its public part, and the tool's name for its
   algorithm.

## `pqp-agent key adopt`

Brings a key that already exists in a local engine under a name. It is a local command
of the node's operator, not a request, and is not written to the record. Its arguments
are the key name, the engine kind, and the handle (`agent.md` owns the command and its
control message; the adapter file says how a handle is written on a command line). The
running `pqp-agent` does the work:

1. Take inventory from that engine kind's adapter and find the key with that handle.
   Not found: fail.
2. Compute the version. Check that the fleet state's custody permissions let this node
   hold the name, and, for a pinned name, that the version is pinned. Either failing:
   fail, naming the fleet statement that would be needed. Adopting is refused instead
   of producing a claim every other node would ignore.
3. Append `adopted` to the custody log (the invariants refuse a handle that is already
   under another name, and a second adoption).
4. Re-derive claims and re-issue the advertisement.

## Management verbs

Each verb is an operation in a request (`requests.md`). The request's `dialect` is the
management dialect of the engine kind that holds or will hold the key: `gpg` or
`ssh-keygen`. Its `input` is the UTF-8 JSON below. The answer is UTF-8 JSON, sealed like
every answer. The adapter file gives the tool commands for each verb. The performer runs
the checks in `requests.md` first; the "refused when" lines below are those checks'
verb-specific cases, with their reason codes.

No verb moves a private key between nodes. pqp never reads, exports, or copies private
key material.

### `generate`

Creates the first version of a name.

- **Request.** `key.name` is the new name; `key.version` is absent. Input:
  `{"algorithm": "<label>"}`.
- **Routing.** A node that policy lets hold the name, that has a key side of the
  dialect's engine kind, and whose engine inventory lists a tool name the fleet state
  maps to the label (`link.md`, "Routing").
- **Refused when.** The name is pinned (`key-pinned`). Any accepted claim of the name
  exists, retired or not (`name-exists`). This node may not hold the name
  (`holder-not-permitted`). The label is not admitted, or the fleet state gives no
  generate value for it for this engine kind (`algorithm-not-admitted`), or it is banned
  (`algorithm-banned`). The node has no key side of that kind (`no-engine`).
- **Performing.** The adapter creates a key with the generate value the fleet state
  gives for the label and reports its handle, public part, and tool algorithm name. The
  node appends `generated` to the custody log, re-derives its claims, and re-issues its
  advertisement before it answers.
- **Answer.** `{"key", "version", "tool-algorithm", "public", "created"}`.
- **Failure.** The tool cannot create the key: `engine-failed`, with the tool's error.
  The tool creates a key whose algorithm name the fleet state does not map to the
  requested label (the statement's `generate` value and `names` disagree): nothing is
  appended, the outcome is `engine-failed` with a detail naming the tool's name and the
  label, and the key stays in the engine as `not adopted`. If the node stops between
  the tool creating the key and the log append, the key exists in the engine and is
  `not adopted`; the operator adopts it or removes it.

### `rotate`

Creates a new version under an existing name.

- **Request.** `key.name` and `key.version`, the version being rotated from. Input:
  `{"algorithm": "<label>"}`; the label may be the old version's own.
- **Routing.** A node whose accepted claim holds that version, not retired.
- **Refused when.** The name is pinned (`key-pinned`). This node's custody log does not
  have the version (`no-custody`) or has retired it (`key-retired`). The version is not
  the name's newest unretired version (`version-superseded`). The target label fails as
  in `generate`. The old version's own label is not checked.
- **Performing.** As `generate`, in the engine that holds the old version, appending
  `rotated` with `previous`. The old version is left as it is: it stops being current
  when the new one is announced, and still decrypts.
- **Answer.** As `generate`.
- **Failure.** As `generate`. A key that cannot be created where the old one lives (a
  card that cannot generate under the target algorithm, a tool that lacks it) fails
  with `engine-failed`; the name stays as it was.

When several nodes hold the old version, one of them is asked and only it has the new
version afterwards. Copying the new key to the others is the operator's work.

### `retire`

Stops a node serving a version.

- **Request.** `key.name` and `key.version`. Input: `{}`.
- **Routing.** A node whose accepted claim holds that version, not retired. To retire a
  version everywhere, the command sends one request to each such node.
- **Refused when.** The node's custody log does not have the version (`no-custody`) or
  has already retired it (`key-retired`). The version's label is not checked.
- **Performing.** The node appends `retired`, re-derives its claims, and re-issues its
  advertisement, then lets the adapter do what the tool has for retirement, if anything
  (the adapter file says). The key material is left to the operator.
- **Answer.** `{"key", "version", "retired"}`.

### `publish`

Returns the public part of a version, and lets the tool publish it its own way.

- **Request.** `key.name` and `key.version`. Input: `{}`.
- **Routing.** A node with a `usable` claim of that version.
- **Refused when.** As for `decrypt` (`requests.md`).
- **Performing.** The adapter exports the public part in the tool's form and, where the
  tool has its own place to publish to, publishes there (the adapter file says). Nothing
  is written to the custody log.
- **Answer.** `{"key", "version", "tool-algorithm", "public"}`.

Telling applications about a new public key is the operator's work; `publish` is how
the operator gets it.

## Migrating

`pqp-agent migrate` moves the fleet's keys off every banned algorithm. Its argument is
the target label (`agent.md` owns the syntax). It asks as `PQP_ASKER` or as the node,
like any front, so policy and approval apply to every `rotate` it sends.

1. Refuse to start unless the target label is admitted and not banned.
2. From the custody table, list every name that is not pinned and whose newest
   unretired version, by creation time, derives a banned label. These are the names to
   rotate.
3. For each name, in name order, one at a time: route a `rotate` request with
   `{"algorithm": "<target>"}` to a holder of that version, wait for the outcome, and
   print one line: the name, the old version and label, and either the new version or
   the reason code with the performer's detail. A failed name does not stop the run.
4. Wait for the advertisements that carry the new versions (one advertisement interval,
   `link.md`), then re-read the custody table.
5. Print what remains, in three lists, each line with the name, its versions, their
   labels, and their holders:
   - **Not moved.** Names from step 2 that still have no live version under an allowed
     label, with the reason from step 3. The usual reasons: the holder was not reachable
     or the key was `absent` (`unreachable`, `no-performer`); the tool where the key
     lives cannot make a key under the target (`engine-failed`), which is where the
     operator must plug or replace hardware; policy or the owner refused
     (`policy-denied`, `approval-denied`).
   - **Held elsewhere too.** Names that were rotated while another node also holds the
     old version; that node has no copy of the new one.
   - **Not rotated by migrate.** Pinned keys, node keys, and fleet key versions that
     have a version under a banned label, each marked with whether another allowed
     version of the same name remains. Their versions change only by fleet
     statement (`fleet.md`).
6. Exit with success only when the first list is empty.

Migrate never retires anything. Old versions keep decrypting until the operator retires
them, or until their label is banned.

## The key report

`pqp-agent keys` prints the custody table. One row per claim, grouped by name, then by
creation time, newest first:

| Column    | Content                                                                   |
|-----------|---------------------------------------------------------------------------|
| NAME      | Key name; `(pinned)` after it when the fleet log pins it                  |
| VERSION   | Version identifier, shortened as above; `*` marks the current version     |
| ALGORITHM | The derived label; when none, the tool's name in parentheses              |
| DIALECT   | The claim's dialect                                                       |
| HOLDER    | The claiming node                                                         |
| STATE     | `ready` or `absent`                                                       |
| CREATED   | The claim's `created`                                                     |
| STANDING  | `usable`, `absent`, `retired`, `banned`, `not-admitted`, or `ignored:` with the reason from "Accepting a claim" |

After the table it prints pinned versions that no node claims, and, for the local node,
the engine keys that are `not adopted`. `pqp-agent keys <name>` prints one name with
full identifiers and the public part of each version.

## Decisions derived here

1. A custody claim carries the tool's algorithm name and no label. Each node derives the
   label from its own fleet state, so a label has one home and a ban takes effect on
   every table at once.
2. A handle belongs to one key name. A version claimed under two names is ignored under
   both until one remains.
3. Only the current version of a name signs. A rotated version keeps decrypting until it
   is retired.
4. `rotate` and `retire` are accepted on a version whose algorithm is banned or not
   admitted; every other operation on it is refused.
5. `generate` and `rotate` are refused on pinned names, because a pinned name's versions
   come only from the fleet log. A new approver or asker key is made with the tool,
   adopted, and pinned by statement.
6. `generate` is refused when the name has any claim, so a name is created once and
   afterwards only rotated.
7. A node's `created` for a version is when its custody log first had it; a version's
   creation time fleet-wide is the earliest of these.
8. Retirement is per node. A version is gone from the fleet when every holder has
   retired it.
9. `adopt` refuses a key the fleet would ignore, instead of logging a claim that cannot
   count.
10. Migrate rotates one name at a time and never retires.
11. Engine keys that are not adopted are listed only on their own node and are not in
    the advertisement.

## Not verified

- That each adapter's handle is the same on every node for the same key, so that a key
  copied to two nodes yields one version identifier. It holds for an SSH public key blob
  by construction. For GnuPG the handle is built from keygrips, in the order `gpg` lists
  them (`gpg.md`, "Keys"); that a keygrip and that order depend only on the key is in
  `gpg.md`, "Not verified".
