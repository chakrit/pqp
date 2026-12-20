# pqp: requests, approval, answers, and the record

Status: draft. Read `architecture.md`, `engines.md`, and `keys.md` first. This file owns
the request, the envelope, how a mesh signature is checked, the performer's checks, the
reason codes, the approval flow, the outcome, the sealed answer, delivery, the record,
and the limits on time and size. Frames and conversations are in `link.md`; policy is in
`policy.md`; step layouts and tool commands are in `gpg.md` and `openssh.md`.

## Constants

| Name              | Value     | Basis                                                        |
|-------------------|-----------|--------------------------------------------------------------|
| `MAX_LIFETIME`    | 600 s     | Longest a request may stay acceptable; bounds the single-use index |
| `CLOCK_SKEW`      | 30 s      | Clock difference tolerated between two nodes that keep time by NTP |
| `EXPIRY_PLAIN`    | 10 s      | Connect, handshake, checks, and send, with no person involved |
| `EXPIRY_APPROVAL` | 120 s     | One person noticing a prompt and answering it                |
| `STEP_LIMIT`      | 30 s      | One PIN entry and one touch by a person present at the key   |
| `MANAGE_LIMIT`    | 300 s     | Key generation on a card (see "Not verified")                |
| `INPUT_MAX`       | 256 KiB   | The largest message `ssh-agent` accepts (`../vendor/openssh.md`, `AGENT_MAX_LEN`) |
| `REQUEST_MAX`     | 400 KiB   | `INPUT_MAX` in base64 plus the other fields                  |
| `ENVELOPE_MAX`    | 2 MiB     | The largest request plus its signatures and approvals        |
| `APPROVE_MAX`     | 3 MiB     | An `approve` request, whose input is a whole envelope of up to `ENVELOPE_MAX`, in base64 |
| `APPROVE_ENVELOPE_MAX` | 5 MiB | The envelope of an `approve` request: `APPROVE_MAX` in base64 plus signatures; below `link.md`'s `JSON_FRAME_MAX` |
| `SIGNATURES_MAX`  | 16        | Signature objects in one list; a name has few versions       |
| `SIGNATURE_VALUE_MAX` | 24 KiB | Above the largest shipped signature and any tool's           |
| `DESCRIPTION_MAX` | 256 bytes | One line a person reads on an approval surface               |

## The request

A request is one JSON object, UTF-8, at most `REQUEST_MAX` bytes (`APPROVE_MAX` for
`approve`). Its bytes are produced once by the asking node and never re-encoded. An
unknown field makes it malformed.

| Field         | Type   | Meaning and limits                                               |
|---------------|--------|------------------------------------------------------------------|
| `id`          | string | 32 lowercase hex characters from the system's random source      |
| `asker`       | string | Key name: a pinned key, or `node/<name>`                         |
| `key`         | object | `name` (key name) and `version` (version identifier)             |
| `operation`   | enum   | `sign`, `decrypt`, `stream`, `approve`, `generate`, `rotate`, `retire`, `publish` |
| `dialect`     | enum   | A dialect label (`architecture.md`), restricted per operation below |
| `input`       | base64 | The operation's input bytes; at most `INPUT_MAX` decoded; for `approve`, at most `ENVELOPE_MAX` decoded |
| `performer`   | string | Node name                                                        |
| `receiver`    | string | Node name                                                        |
| `expires`     | time   | Last moment the request is acceptable                            |
| `fleet`       | object | `serial` (integer) and `digest`: the asking node's position in the fleet log (`fleet.md`, "Position and being behind") |
| `description` | string | The asker's claim about the purpose; at most `DESCRIPTION_MAX`, no control characters; may be empty |

All fields are required, except as this table says:

| Operation  | `key`                       | `dialect`                | `input` holds                              |
|------------|-----------------------------|--------------------------|--------------------------------------------|
| `sign`     | name and version            | `gpg-agent`, `ssh-agent` | One private-key step (`gpg.md`, `openssh.md`) |
| `decrypt`  | name and version            | `gpg-agent`              | One private-key step (`gpg.md`)            |
| `stream`   | absent                      | `gpg`, `ssh`             | The command line, and for `ssh` whether it has a terminal (`gpg.md`, `openssh.md`) |
| `approve`  | name and version (approver) | `openpgp`, `sshsig`      | The envelope to approve, as received       |
| `generate` | name only; no `version`     | `gpg`, `ssh-keygen`      | JSON parameters (`keys.md`)                |
| `rotate`   | name and version            | `gpg`, `ssh-keygen`      | JSON parameters (`keys.md`)                |
| `retire`   | name and version            | `gpg`, `ssh-keygen`      | `{}`                                       |
| `publish`  | name and version            | `gpg`, `ssh-keygen`      | `{}`                                       |

For a stream, `receiver` is the asking node. For an approval it is the performer
seeking consent. Only a nested sign or decrypt request adds the required `parent`
field, the digest of the exact signed stream request bytes (without the envelope).
The asker checks the live parent and authorizes the exact step before signing
(`link.md`). The key performer checks that signature and its own receiver policy.
A parent digest never confers permission. Record and display it with the step.

### Examples

`sign`: a job on `gz44` signs with the owner's card on `lz49`.

```json
{
  "id": "7b1e4c0a9d3f52e86a1c0b7f4d9e2a35",
  "asker": "job-image-signing",
  "key": {"name": "personal-signing", "version": "3f9a2c41d07be6a85c1e9d2f44b0a7c3"},
  "operation": "sign",
  "dialect": "gpg-agent",
  "input": "U0lHS0VZIDkyQURDOUM3NDk5NUVFQ0Q1QzUzNj…",
  "performer": "lz49",
  "receiver": "gz44",
  "expires": "2026-12-12T15:06:05Z",
  "fleet": {"serial": 12, "digest": "sha256:0c5e…9a41"},
  "description": "sign release image 2026-12-12"
}
```

The other operations differ in these fields only:

```json
{"operation": "decrypt", "dialect": "gpg-agent",
 "key": {"name": "backup-decrypt", "version": "b81d5e0c9a3f47d2e6c0a1f5937d2e44"},
 "input": "U0VUS0VZIDFBMkIz…"}

{"operation": "stream", "dialect": "gpg",
 "input": "eyJhcmd2IjpbIi0tZGV0YWNoLXNpZ24iLCItbyIs…",
 "performer": "gz44", "receiver": "ga42"}

{"operation": "approve", "dialect": "sshsig", "asker": "node/lz49",
 "key": {"name": "owner", "version": "d2c7a90e41b35f68a0c9e7d1b4f2a683"},
 "input": "eyJyZXF1ZXN0IjoiZXlKcFpDSTZJ…",
 "performer": "lz49", "receiver": "lz49", "description": ""}

{"operation": "generate", "dialect": "ssh-keygen",
 "key": {"name": "deploy-auth"},
 "input": "eyJhbGdvcml0aG0iOiJlZDI1NTE5In0="}

{"operation": "rotate", "dialect": "gpg",
 "key": {"name": "personal-signing", "version": "3f9a2c41d07be6a85c1e9d2f44b0a7c3"},
 "input": "eyJhbGdvcml0aG0iOiJtbC1kc2EtNjUifQ=="}

{"operation": "retire", "dialect": "gpg",
 "key": {"name": "personal-signing", "version": "3f9a2c41d07be6a85c1e9d2f44b0a7c3"},
 "input": "e30="}

{"operation": "publish", "dialect": "ssh-keygen",
 "key": {"name": "deploy-auth", "version": "5a0e9c2b7d41f3866e0b1c9a7f3d2e58"},
 "input": "e30="}
```

## The envelope

What travels and what is recorded is the envelope: one JSON object, at most
`ENVELOPE_MAX` bytes (`APPROVE_ENVELOPE_MAX` when its request is an `approve`), no
unknown field.

| Field        | Type   | Meaning                                                           |
|--------------|--------|-------------------------------------------------------------------|
| `request`    | base64 | The request's exact bytes                                         |
| `signatures` | array  | Mesh signatures by the asker over those bytes, kind `request`     |
| `approvals`  | array  | Mesh signatures by approvers over those bytes, kind `approval`; may be empty |

A mesh signature is the object defined in `architecture.md`, "Fixed conventions":
`key`, `version`, `form`, `value` (base64, at most `SIGNATURE_VALUE_MAX` decoded). Each
array holds at most `SIGNATURES_MAX` objects.

```json
{
  "request": "eyJpZCI6IjdiMWU0YzBhOWQzZjUyZTg2YTFjMGI3ZjRkOWUyYTM1Iiwi…",
  "signatures": [
    {"key": "job-image-signing", "version": "9e41c7b05a2d3f68c1a0e9b7d4f2c563",
     "form": "sshsig", "value": "LS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS0K…"}
  ],
  "approvals": []
}
```

## Checking a signature by a name

One procedure checks every mesh signature: an asker's, an approver's, a performer's on
an outcome, a node's on an advertisement. Inputs: the name, the kind, the payload bytes,
and a list of mesh signature objects.

1. Find the name's versions in the fleet state: for `node/<name>`, the node's sign
   versions; otherwise the pinned key's versions. A name that is neither is refused
   (`asker-unknown`; a name that is not pinned never signs mesh messages). Such a name
   has at most one version under any one algorithm (`fleet.md`, "Rules that hold for
   every name").
2. Keep the allowed versions: those whose algorithm label is admitted and not banned.
   None left: refused (`no-allowed-version`).
3. Every object in the list must have `key` equal to the name and a `version` the fleet
   state lists for it, allowed or not, and no version may appear twice. Otherwise
   refused (`signature-unexpected`).
4. Every allowed version must have an object. One missing: refused
   (`signature-missing`). Objects for versions that are listed but not allowed are not
   checked and do not count.
5. Each object's `form` must be the form the fleet state gives its version (`pqp` for a
   node's sign version). Otherwise refused (`signature-invalid`).
6. Build the signed bytes: the line `pqp-v1 <kind>`, a newline, then the payload bytes.
7. Verify each allowed version's object against the version's `public` from the fleet
   state:
   - `pqp`: `shipped-algorithms.md`, "Verifying".
   - `sshsig`: `openssh.md`, "Mesh signatures: the `sshsig` form (duty 9)". A node with
     no OpenSSH data side refuses with `no-engine-for-form`.
   - `openpgp`: `gpg.md`, "Mesh signatures: the `openpgp` form (duty 9)". A node with no
     GnuPG data side refuses with `no-engine-for-form`.
   Any that does not verify: refused (`signature-invalid`).

The signature counts when step 7 passes for every allowed version.

## The asking node

For a step, a stream, or a management command from a front's session (`agent.md`):

1. Find the key name and version (`keys.md`, "From a handle to a version"); a management
   command names them itself. Unknown handle: `no-such-key`.
2. Pick the performer (`link.md`, "Routing"). Routing leaves out every node for which
   policy, run here as a prediction, says Refused (`policy.md`, "What the asking node
   uses policy for"). No node qualifies: `no-performer`; when policy removed the last
   candidates, the code of the condition policy gave, from the table under check 15.
3. Note the prediction for the chosen performer: Allowed, or Approval needed.
4. Build the request: a fresh `id`; `receiver` is this node; `expires` is now plus
   `EXPIRY_APPROVAL` when the prediction is Approval needed, else now plus
   `EXPIRY_PLAIN`; `fleet` is the local position.
5. Get the asker's signatures over the request bytes: from the front for a pinned asker,
   from the node key when the session named no asker (`agent.md`, "The control socket",
   `session`). The front answers that it cannot sign, or does not answer in the time
   `agent.md` gives: `asker-signing-failed`.
6. Send the envelope to the performer in a `request` or `stream` conversation, or hand
   it to the local performing code when the performer is this node.
7. Wait for the reply until `expires`, plus `STEP_LIMIT` when approval was predicted,
   plus `STEP_LIMIT` (`MANAGE_LIMIT` for `generate` and `rotate`), plus 5 seconds. A
   stream has no such wait (`link.md`).

Only if no envelope bytes were sent may the asking node return to step 2 and
exclude that node. From the first attempted transmission with uncertain delivery,
report a lost reply as completion unknown. Never retry automatically.

## The performer's checks

The performer runs these in order and stops at the first failure. Each failure is the
reason code of the outcome. "This node" is the performer.

Before the request is taken up (a failure here is written to the record as `rejected`
and does not use up the `id`):

| #  | Check                                                                            | Reason code        |
|----|----------------------------------------------------------------------------------|--------------------|
| 1  | The envelope and the request are well formed: sizes, fields, names, the per-operation table above | `malformed` |
| 2  | `performer` is this node                                                         | `wrong-performer`  |
| 3  | This node holds no fleet statement it cannot read                                | `needs-upgrade`    |
| 4  | This node is not behind the request: its serial is not below `fleet.serial` (`fleet.md`, "Position and being behind") | `fleet-behind` |
| 5  | The positions have not diverged: at `fleet.serial`, this node's statement has the digest `fleet.digest` | `fleet-fork` |
| 6  | `expires` is not earlier than now minus `CLOCK_SKEW`                             | `expired`          |
| 7  | `expires` is not later than now plus `MAX_LIFETIME` plus `CLOCK_SKEW`            | `expires-too-far`  |
| 8  | `id` is not in the single-use index                                              | `replayed`         |
| 9  | The asker's signature counts ("Checking a signature by a name")                  | that procedure's   |

At check 5, refuse a matching but older position as `state-changed`. Apply the
same position check to the inner request before approval. Check 8 is an early lookup.
After check 9 the record writer atomically reserves the ID if still absent, otherwise
rejects as `replayed`. It appends and syncs `accepted` before any effect. A failed
write or sync stops dispatch until recovery. An invalid signature never reserves an ID.

After the request is taken up (every result from here on is written as its `outcome`):

| #  | Check                                                                            | Reason code        |
|----|----------------------------------------------------------------------------------|--------------------|
| 10 | `receiver` is an enrolled node; for a stream, it is the node on this connection | `receiver-unknown` |
| 11 | This node has the engine side the operation needs: a key side of the dialect's engine kind, or a data side for a stream | `no-engine` |
| 12 | The key and this node's custody meet the operation's row in `keys.md`, "Current version", and the verb's own conditions in `keys.md`, "Management verbs" | `no-custody`, `key-absent`, `key-retired`, `version-superseded`, `name-exists`, `key-pinned` |
| 13 | The version's label, and a management verb's target label, are admitted and not banned (not checked for the old version of `rotate` and `retire`) | `algorithm-not-admitted`, `algorithm-banned` |
| 14 | The input is valid for the operation: the adapter's step check (`engines.md`, duty 4), the adapter's command-line check for a stream (duty 8), the parameters of a management verb, the approve checks below | `step-invalid`, `command-not-allowed`, `approve-invalid`, `approve-not-required` |
| 15 | Every approval attached to the envelope counts ("Approval", step 1); then policy judges the request with those approvers (`policy.md`, "Judging a key operation" or "Judging a stream") and does not say Refused | `approval-invalid`; then the code of policy's condition, below |
| 16 | When policy says Approval needed: the approval is obtained ("Approval") and policy, judging again, says Allowed | `no-approver`, `approval-denied`, `approval-timeout` |
| 17 | The engine performs it within `STEP_LIMIT` (`MANAGE_LIMIT` for `generate` and `rotate`; no limit for a stream) | `engine-failed`, `engine-timeout`, `no-surface` |

Check 12 distinguishes: the custody log does not have the version (`no-custody`); it
has it and the engine does not right now (`key-absent`); it is retired here
(`key-retired`).

Check 15 is where policy is consulted, and policy's own first step is this node's
custody permission for the key name. The conditions `policy.md` and `fleet.md` name map
to reason codes as follows:

| Condition, in the words of the file that owns it          | Reason code            |
|-----------------------------------------------------------|------------------------|
| "this node may not hold this key" (`policy.md`)           | `holder-not-permitted` |
| "no rule allows this" (`policy.md`)                       | `policy-denied`        |
| "no stream entry allows this" (`policy.md`)               | `stream-denied`        |
| "this node needs a newer pqp" (`fleet.md`)                | `needs-upgrade`        |
| The performer's serial is below the request's (`fleet.md`) | `fleet-behind`        |

### Dispatch and release

After any wait, check the current state before dispatch. Recheck enrollment and
identity continuity, the original signature set, admission, custody, current
version, receiver, approvals and policy. Recheck expiry before starting the
operation. Keep the reservation. Refuse if the fleet position changed since
acceptance (`state-changed`), a verified fork is unresolved (`fleet-fork`), or an
unreadable statement is held (`needs-upgrade`). Never reuse consent for a new request.

Before releasing an answer, enforce the same fleet and receiver checks, including
the originally authorized receiver key. For key steps recheck custody and standing.
For management use the authorized transition and its resulting state. Suppress
release on change. Record whether execution started and whether its effect is
known. Do not undo a committed effect or report that it never ran. If the node
can no longer sign, record interruption locally and close without a reply.

Stop active streams on fleet change, a verified fork or a held update. The same
applies to outstanding local signing prompts. Discard pending output on cancellation.
Already delivered bytes cannot be recalled. Never hold a lock while waiting for
a person or an engine (`crate.md`).

## Reason codes

Every refusal and failure anywhere in pqp carries one of these codes and a `detail`
string for people. No other file adds a code; the words `keys.md` gives for an ignored
custody claim are report words, not reason codes. Kind is the failure kind of
`engines.md`, "Failure", which fixes what the tool is told; the code and detail go to
the front's standard error (`agent.md`).

| Code                    | Raised by      | Kind    | Meaning                                              |
|-------------------------|----------------|---------|------------------------------------------------------|
| `malformed`             | performer      | refusal | Envelope or request breaks the schema or a size limit |
| `wrong-performer`       | performer      | refusal | The request names another node                       |
| `needs-upgrade`         | performer      | refusal | The node holds a fleet statement it cannot read (`fleet.md`) |
| `fleet-behind`          | performer      | refusal | The performer's fleet log serial is below the request's |
| `fleet-fork`            | performer      | refusal | The two nodes hold different statements at one serial |
| `state-changed`         | performer      | refusal | Authorization changed before dispatch or release       |
| `expired`               | performer      | refusal | Past `expires`                                       |
| `expires-too-far`       | performer      | refusal | `expires` is further ahead than `MAX_LIFETIME`       |
| `replayed`              | performer      | refusal | The `id` was taken up before                         |
| `asker-unknown`         | performer      | refusal | The signing name is neither a node nor a pinned key  |
| `no-allowed-version`    | performer      | refusal | Every version of the signing name is banned or not admitted |
| `signature-missing`     | performer      | refusal | An allowed version of the signing name did not sign  |
| `signature-unexpected`  | performer      | refusal | A signature names a version the fleet does not list  |
| `signature-invalid`     | performer      | refusal | A signature has the wrong form or does not verify    |
| `no-engine-for-form`    | performer      | refusal | The node lacks the tool that checks this signature form |
| `asker-signing-failed`  | asking node    | refusal | The front could not sign as the asker                |
| `no-such-key`           | asking node    | refusal | No accepted claim has the handle the tool asked for  |
| `receiver-unknown`      | performer      | refusal | The receiver is not a node answers can be sealed to  |
| `no-engine`             | performer      | refusal | The node lacks the engine side the operation needs   |
| `no-custody`            | performer      | refusal | The node's custody log does not have the version     |
| `key-absent`            | performer      | refusal | The node has the version but its engine does not now |
| `key-retired`           | performer      | refusal | The node retired the version                         |
| `version-superseded`    | performer      | refusal | A newer version of the name exists                   |
| `name-exists`           | performer      | refusal | `generate` for a name that already has a version     |
| `key-pinned`            | performer      | refusal | `generate` or `rotate` on a pinned name              |
| `holder-not-permitted`  | either         | refusal | Policy does not let the performer hold the key name  |
| `algorithm-not-admitted`| performer      | refusal | An algorithm involved has no admitted label          |
| `algorithm-banned`      | performer      | refusal | An algorithm involved is banned                      |
| `step-invalid`          | either         | refusal | The input is not a valid step or parameter set for the request's key and operation |
| `command-not-allowed`   | performer      | refusal | A stream's command line has an argument off the adapter's list |
| `policy-denied`         | either         | refusal | No policy rule allows it                             |
| `stream-denied`         | either         | refusal | Policy, isolation or capacity disallows the stream     |
| `approval-invalid`      | performer      | refusal | An attached approval does not count                  |
| `no-approver`           | performer      | refusal | No node can give the approval policy asks for        |
| `approval-denied`       | performer, approver | refusal | The owner said no                               |
| `approval-timeout`      | performer, approver | refusal | The owner did not answer before `expires`       |
| `approve-invalid`       | approver       | refusal | The envelope to approve is not one this node can vouch for |
| `approve-not-required`  | approver       | refusal | Policy does not ask this approver for that request   |
| `no-surface`            | approver       | refusal | No approval surface is attached                      |
| `engine-failed`         | performer      | engine's verdict | The tool ran and reported failure; its own error is the answer |
| `engine-timeout`        | performer      | mesh failure | The engine did not answer within its limit      |
| `no-performer`          | asking node    | mesh failure | No node qualifies; the detail says which condition failed |
| `unreachable`           | asking node    | mesh failure | No qualifying node could be connected to        |
| `cut-off`               | either         | mesh failure | The connection ended before the outcome, or before a stream's engine exited |
| `timed-out`             | asking node    | mesh failure | No outcome arrived within the wait              |
| `answer-invalid`        | asking node    | mesh failure | The reply's signature, digests, or seal did not check |

What the caller sees, by kind: for a refusal, the tool's own "key holder refused" error;
for a mesh failure, the tool's "key holder unavailable" error; for the engine's verdict,
the engine's own error or exit status unchanged. `no-such-key` is given to the tool as
its own "no such private key" error where the tool has one. The adapter files give the
exact tool errors.

## Approval

At the performer P, for a request R:

1. (Check 15.) For each name that has objects in R's `approvals`, run "Checking a
   signature by a name" with kind `approval` over R's request bytes. One that does not
   count: refuse with `approval-invalid`. The names that count are the set of approvers
   policy is given.
2. (Check 16, when policy's verdict is Approval needed.) Take the names the verdict
   carries, in its order. A name qualifies when, for every allowed version of it, some
   node has a `usable` accepted claim of that version and advertises an attached
   approval surface (`link.md`). No name qualifies: `no-approver`.
3. For the first qualifying name, and for each of its allowed versions, build an
   `approve` request: `asker` is `node/P`; `key` is the approver name and that version;
   `dialect` is the version's form; `input` is R's envelope exactly as P received it;
   `performer` is the chosen node A; `receiver` is P; `expires` is R's `expires`;
   `description` is empty. P signs it with its node key and sends it like any asking
   node. If A cannot be connected to, P tries the next node for that version, then the
   next qualifying name; when none is left: `no-approver`.
4. A runs the performer's checks on the `approve` request. Policy must let `node/P`
   ask `approve` on that key and let A hold it (`policy.md`, "Approval"). At check 14,
   before the owner is asked anything, A confirms:
   - the input is a well-formed envelope within the limits, and its request is well
     formed;
   - the inner request's `performer` is P, the node that asks;
   - the inner request has the current fleet position and has not expired;
   - the inner asker's signature counts, checked by A itself;
   - A's own judging of the inner request (`policy.md`, with P as the performing node
     and the inner envelope's counting approvers) gives Approval needed, carrying this
     key name.
   The last failing: `approve-not-required`. Any other failing: `approve-invalid`.
5. A performs: with no approval surface attached, `no-surface`. Otherwise it puts the
   inner request before the authorized owner surface (`agent.md`, "Approval", owns the
   messages). A surface must show the owner, from the inner request:
   - the asker's name, operation, parent if present, key and version when present, label,
     performer and the receiver; the expiry;
   - `description`, labelled as the asker's own claim, not checked by pqp;
   - for a key step, the SHA-256 of the input, since the step's bytes mean nothing to a
     person; for a stream, the dialect, the full command line, and whether it asks for
     a terminal; for a management verb, its parameters.
6. The owner consents: A's adapter signs the bytes `pqp-v1 approval`, newline, the inner
   request bytes, with that version (`engines.md`, duty 9); the tool may ask for its own
   PIN or touch, within `STEP_LIMIT`. The answer is `{"approvals": [<mesh signature>]}`.
   The owner refuses: `approval-denied`. No decision by the `approve` request's
   `expires`: `approval-timeout`. The tool fails to sign: `engine-failed`.
7. P collects the answers for every allowed version, adds them to its copy of the
   envelope's `approvals`, runs step 1 on them, and has policy judge R again with the
   new set of approvers. Allowed: on to check 17. Anything else: `approval-invalid`. If
   A's outcome was `approval-denied` or `approval-timeout`, P's outcome for R has the
   same code and no other node is tried. Any other failure from A: `no-approver`, with
   A's code in the detail.

An approval is a signature over R's bytes, so it serves R only. A does not check R's
key, custody, or step: those are P's to enforce. A node records the `approve` requests
it performs like any others.

## The outcome

The performer states the result of every request in an outcome: one JSON object, signed
with the performer's node key, kind `outcome`.

| Field       | Type   | Required    | Meaning                                                   |
|-------------|--------|-------------|-----------------------------------------------------------|
| `request`   | digest | yes         | SHA-256 of the request bytes; of the whole envelope when the request could not be decoded |
| `id`        | string | yes         | The request's `id`; empty when it could not be read       |
| `performer` | string | yes         | This node's name                                          |
| `at`        | time   | yes         | When the outcome was decided                              |
| `status`    | enum   | yes         | `done`, `refused`, `failed`                               |
| `reason`    | enum   | yes         | Empty for `done`; otherwise a reason code                 |
| `detail`    | string | yes         | For people: which check, which rule, which node; at most 512 bytes; never secret material; may be empty |
| `answer`    | digest | when sealed | SHA-256 of the sealed answer bytes                        |
| `exit`      | object | stream done | The engine's own exit: `{"code": <integer>}` or `{"signal": <integer>}` |

Require `exit` only for a completed stream with observed process exit. Omit it on
refusal, failed start or cutoff. A failed start is `engine-failed`. If release is
withheld after dispatch, use `failed` with `state-changed` and no answer, overriding
the usual refusal classification. The caller treats the effect as uncertain.

`status` follows the reason's kind: a refusal is `refused`; `engine-failed`,
`engine-timeout`, and `cut-off` are `failed`. For a stream, `done` means the engine ran
to its own exit, whatever its status; `exit` carries that status unchanged and the
application reads it there.

The reply to the asking node is:

| Field        | Type   | Meaning                                                           |
|--------------|--------|-------------------------------------------------------------------|
| `outcome`    | base64 | The outcome's exact bytes                                         |
| `signatures` | array  | The performer's mesh signatures over them, kind `outcome`         |
| `answer`     | base64 | The sealed answer; absent when there is none or when it goes to another receiver |

```json
{
  "outcome": "eyJyZXF1ZXN0Ijoic2hhMjU2OjRhN2Yu…",
  "signatures": [
    {"key": "node/lz49", "version": "1c9e…", "form": "pqp", "value": "pX3f…"},
    {"key": "node/lz49", "version": "8a02…", "form": "pqp", "value": "Qm9v…"}
  ],
  "answer": "AQB3…"
}
```

### The sealed answer

An outcome has an answer in these cases; the answer's plain bytes are:

| Case                                   | Plain bytes                                      |
|----------------------------------------|--------------------------------------------------|
| `sign`, `decrypt`, `done`              | The adapter's output bytes (`engines.md`, duty 5) |
| `sign`, `decrypt`, `engine-failed`     | The tool's own error, as the adapter returned it |
| `generate`, `rotate`, `retire`, `publish`, `done` | The verb's answer JSON (`keys.md`)    |
| `approve`, `done`                      | `{"approvals": [...]}`                           |
| A stream, or any other outcome         | No answer                                        |

The plain bytes are sealed to the receiver node's seal key, in one shot, with the
construction `shipped-algorithms.md` owns. This file fixes its two inputs:

| Input           | Value                                                                  |
|-----------------|------------------------------------------------------------------------|
| `info`          | The ASCII bytes `pqp-v1 answer`                                        |
| Associated data | The outcome's `request` digest as written: `sha256:` and 64 hex characters, ASCII |

The sealed answer is the bytes that construction outputs (its encapsulated key and
ciphertext, laid out as `shipped-algorithms.md` says), base64 in the reply. Every answer
is sealed, secret or not, so there is one path.

### Delivery

- The receiver is the node on the connection: the reply carries the sealed answer.
- The receiver is another node: the reply carries the outcome and signatures only. The
  performer opens a `deliver` conversation to the receiver (`link.md`) and sends the
  envelope, the outcome, its signatures, and the sealed answer. The receiver verifies
  them as an asking node would, confirms the request names it as `receiver`, and keeps
  the opened answer in memory until the request's `expires` plus `CLOCK_SKEW`, then
  discards it. A delivery that fails is not retried; the performer says so in its
  diagnostics. Fronts and commands always name their own node as receiver, so nothing
  collects a delivered answer yet; the local message for collecting one by `id` is not
  designed.

### What the asking node does with a reply

1. Check the reply: the outcome's signature counts as `node/<performer>`; `request`
   equals the digest of the bytes it sent; `performer` equals the request's; when
   `answer` is present, its SHA-256 equals the outcome's `answer` and the seal opens.
   Require the outcome ID to match. Require exactly the answer fields for the case
   above and delivery path. Check current performer and receiver enrollment and
   policy before opening. Give the result only to the initiating session and its
   waiting tool. Discard it when that session ends. Any failure: `answer-invalid`.
2. Then, by outcome:

| Outcome                         | The asking node                                              |
|---------------------------------|--------------------------------------------------------------|
| `done`                          | Hands the opened answer to the adapter, which gives it to the tool |
| `failed`, `engine-failed`       | Hands the opened answer to the adapter as the engine's own error |
| `refused`, any code             | Has the adapter give the tool its "refused" error; writes code and detail to the front |
| `failed`, `engine-timeout`, `state-changed` or `cut-off` | Report unavailable and uncertain completion to the front |
| No reply: `cut-off`, `timed-out`, `answer-invalid` | The same as the row above                 |

## The record

Each node keeps a record directory (`agent.md` gives its location) with one file per UTC
day, `YYYY-MM-DD.jsonl`, named for the day of each line's `at`. Lines are JSON objects,
appended and never rewritten. One unit of work owns every append; it syncs the file
before it returns.

| Entry      | Written                                    | Fields besides `entry` and `at`                   |
|------------|--------------------------------------------|---------------------------------------------------|
| `rejected` | A check from 1 to 9 failed                 | `from`, `request` (base64 request bytes, when they decoded and are within `REQUEST_MAX`), `outcome`, `signatures` |
| `accepted` | Check 9 passed, before anything else       | `from`, `boot`, `envelope` (the envelope object as received) |
| `outcome`  | The request reached its outcome, before the reply is sent | `id`, `approvals` (those the performer obtained), `outcome`, `signatures` |

`from` is the node that sent the envelope, as proved on the connection; this node's own
name for a request it performed for itself. `boot` is 16 hex characters chosen at random
each time `pqp-agent` starts. `outcome` and `signatures` are the reply's fields.

Order of effects for a request that is taken up: `accepted` is on disk; the checks from
10 on run; the engine performs; `outcome` is on disk; the reply is sent. A node that
stops in between leaves an `accepted` entry with no `outcome`. Nothing closes it later;
it reads as interrupted, and the operation may or may not have reached the engine.

A stream records acceptance at the same point as any request. Record a refusal
before admission, failed start, observed exit or cutoff separately. On loss of
transport or forced closure, stop the engine and record `failed` with `cut-off`.

Restrict record reads to administration. Keep envelopes out of diagnostics. Include
the deciding fleet position and dispatch status in each outcome record. A partial
tail, missing durable acceptance or uncertain sync blocks service pending recovery.
Never skip damaged entries or silently reset replay state.

**Single use.** The index is the set of `id`s of `accepted` entries whose request is
not yet past `expires` plus `CLOCK_SKEW`. At start `pqp-agent` reads the record files of
the current and the previous UTC day, takes every `accepted` entry, and keeps those not
past that time. While running it adds each `id` at check 9 and drops it when that time
passes. An `id` older than that needs no entry: check 6 refuses its request.

**The report.** `pqp-agent record` reads the local record and prints one row per request:

| Column    | Content                                                                  |
|-----------|--------------------------------------------------------------------------|
| TIME      | The `accepted` or `rejected` entry's `at`                                |
| ID        | First 8 characters of the `id`                                           |
| FROM      | `from`                                                                   |
| ASKER     | The request's `asker`                                                    |
| OPERATION | The operation; for a stream, with its dialect                            |
| KEY       | Key name and shortened version; empty for a stream                       |
| STATUS    | `done`, `refused`, `failed`; `in progress` for an `accepted` entry with no `outcome` whose `boot` is the running agent's; `interrupted` for one from an earlier start |
| REASON    | The reason code                                                          |
| APPROVED  | Names whose approval counted                                             |

`agent.md` owns the command's options. The record is plain files owned by the
node's user; it is evidence of what the node did, not proof against that user.

## Decisions derived here

1. A request names the fleet log position as a serial and the digest at that serial, so
   a fork between two nodes is detected at the first request.
2. Check expiry at acceptance and before dispatch, using the same skew allowance.
   Once started, the engine has its own limits.
3. An `id` is used up when the asker's signature has counted, not before, so a node that
   sends a bad copy cannot spend someone else's `id`.
4. Failures before that point are recorded as `rejected`, apart from the entries that
   make the single-use index.
5. A signature list must not contain a version the fleet does not list for the name.
   Signatures by listed but banned versions are ignored.
6. The asking node tries another performer only when the envelope was never sent.
7. The performer, not the asking node, obtains approval. The approving node re-checks
   the asker's signature and policy itself before the owner is asked anything.
8. A denial or silence from the owner ends the request; no other approver is tried.
9. Every answer is sealed, including signatures and public keys, and bound to its
   request by digest.
10. The engine's own error on a key step travels as the sealed answer, so the tool
    receives it unchanged.
11. Record files are per UTC day, so starting reads at most two files.
12. An interrupted request is not closed by a later entry; the report derives
    `interrupted` from the `boot` value.
13. A receiver that is not the asking node verifies the delivery and holds the answer in
    memory until the request expires. How a local program collects it is not designed,
    because no front names another node as receiver.
14. The owner is shown the command line of a stream and the parameters of a management
    verb in full, and only a digest of a key step.

## Not verified

- `STEP_LIMIT` and `MANAGE_LIMIT` are not measured. The first rests on a card's touch
  wait being about 15 seconds, the second on on-card RSA generation taking minutes; both
  are from memory. Measure against a real card in the first slice that uses one and
  tighten them.
- `EXPIRY_PLAIN` is not measured. Measure connect, handshake, and checks between two
  nodes and set it to the slowest successful run plus a small margin.
- The tool errors for "no such key", "refused", and "unavailable": `gpg.md` names three
  GnuPG errors (one of them computed, not seen; its "Not verified"); the ssh-agent
  protocol has one failure reply for all three (`openssh.md`, "Making a step").
