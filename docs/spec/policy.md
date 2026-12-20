# pqp: policy

Status: draft. Read `architecture.md` first, then `fleet.md` for how policy reaches a
node. This file owns the `[policy]` table and how a request is judged against it.
Requests, their other checks, the reason codes, and how approval is asked for belong to
`requests.md`; custody claims belong to `keys.md`.

## What policy is

Policy is the `[policy]` table of the fleet state. It arrives in a fleet statement and
replaces the whole earlier policy (`fleet.md`), so every node at the same fleet log
position has the same policy. Before any statement carries one, the policy is empty.

Policy answers three questions and nothing else:

| Question                                          | List                 |
|---------------------------------------------------|----------------------|
| Which nodes may hold a key name?                  | `[[policy.custody]]` |
| Who may ask for which operation on which key, at which node, with whose approval? | `[[policy.rule]]` |
| Who may stream which tool's command line to which node, with whose approval? | `[[policy.stream]]` |

Nothing is allowed unless a list entry allows it. An empty policy refuses everything.

Policy matches the signed asker, key, operation or stream dialect, performer,
receiver and approvals. It does not infer authority from input or description.

## Schema

### `[[policy.custody]]`

| Field   | Type             | Required | Meaning                                              |
|---------|------------------|----------|------------------------------------------------------|
| `key`   | key pattern      | yes      | The key names this entry covers                      |
| `nodes` | list of node patterns | yes; at least one | The nodes that may hold those names         |

For an unpinned name require one exact key entry with distinct exact enrolled nodes.
The first node is the writer (`keys.md`). Only it can generate, rotate or sign.
Replicas may decrypt, publish or retire their local copy when a rule permits it.
Patterns apply only to pinned custody. Reject overlapping custody entries for an
unpinned name and validate the resulting state on every fleet change.

### `[[policy.rule]]`

| Field        | Type                  | Required          | Meaning                                    |
|--------------|-----------------------|-------------------|--------------------------------------------|
| `askers`     | list of key patterns  | yes; at least one | Who may ask: pinned key names, and `node/<name>` for a node asking as itself |
| `keys`       | list of key patterns  | yes; at least one | The key names the rule covers              |
| `operations` | list of operations    | yes; at least one | `sign`, `decrypt`, `approve`, `generate`, `rotate`, `retire`, `publish` |
| `nodes`      | list of node patterns | no                | The nodes that may perform under this rule. Absent or empty: every node |
| `approval`   | list of key names     | no                | Pinned keys, any one of which must have approved the request. Absent or empty: no approval |

### `[[policy.stream]]`

| Field      | Type                  | Required          | Meaning                                      |
|------------|-----------------------|-------------------|----------------------------------------------|
| `askers`   | list of key patterns  | yes; at least one | Who may ask                                  |
| `dialects` | list of dialects      | yes; at least one | The stream dialects covered: `gpg`, `ssh`    |
| `nodes`    | list of exact names   | yes; at least one | Serving nodes trusted with this stream's plaintext |
| `approval` | list of key names     | no                | As in `[[policy.rule]]`                      |

### Receiver restrictions on both kinds of rule

Both tables accept `receivers`, a nonempty list of distinct exact node names.
The signed receiver must appear in that rule's list. Omission permits only a node
asking as itself with its own name as receiver. A pinned asker therefore needs an
explicit destination. For `approve`, also require the receiver to be the node asking
for approval. For streams require the receiver to be the authenticated asking node.
Nested steps name the stream server as receiver and need a key rule covering that
destination. No entry can supply a missing condition for another.

### Patterns

A pattern is a name, or the start of a name followed by one `*` as its last character.

| Pattern      | Matches                                                        |
|--------------|----------------------------------------------------------------|
| `agent-pqp`  | The name `agent-pqp` and no other                              |
| `agent-*`    | Every name that begins with `agent-`, including `agent-` itself |
| `node/*`     | Every node asking as itself                                    |
| `*`          | Every name                                                     |

Matching is a comparison of bytes: an exact pattern matches a name equal to it; a
pattern ending in `*` matches a name that starts with the pattern's text before the `*`.
There is no other wildcard, no escaping, and no negation. In `askers`, `*` and any
prefix of `node/` also match nodes asking as themselves.

A key pattern is 1 to 64 characters from `[a-z0-9._/-]`, with the optional final `*`.
A node pattern is 1 to 32 characters from `[a-z0-9-]`, with the optional final `*`.
`approval` holds names, not patterns: each is a key name with no `*` and not under
`node/`.

### Validity

A statement's `[policy]` table is checked when the statement is (`fleet.md`, "Checking a
statement").

A field this version does not know, anywhere under `[policy]`, or a value of
`operations` or `dialects` outside the sets above, makes the statement unreadable
(`fleet.md`, check 6): it was written for a newer pqp.

The statement is refused (`fleet.md`, check 8) when:

1. a required field is absent or a required list is empty;
2. a pattern or an `approval` name breaks the rules under "Patterns";
3. a `[[policy.rule]]` lists `approve` among its `operations` and has a non-empty
   `approval`;
4. a receiver list breaks the receiver restrictions, a stream node is a pattern
   containing a wildcard, or custody violates the writer rule.

Apart from writer and replica validation, references can be dormant. A rule that names
a node that is not enrolled, or a key that does not exist, matches nothing. An
`approval` that names a key that is not pinned can never be satisfied, so its rule
allows nothing.

## Judging a key operation

The performer runs this for every request whose operation is not `stream`, after the
checks that come before policy in `requests.md` (the request is for this node, fresh,
unseen, its asker's signature counts, and its step matches its fields). The inputs are
the asker, key, operation, performer, receiver and the set of
approvers: the names whose approval of this request counts (see "Approval").

The result is one of three:

| Verdict           | Carries                    | The performer then                             |
|-------------------|----------------------------|------------------------------------------------|
| Allowed           | nothing                    | Goes on with the request                       |
| Approval needed   | The names that would do    | Asks for approval (`requests.md`), then judges again with the new approvers |
| Refused           | The condition              | Refuses with that condition's reason code (`requests.md`) |

Procedure:

1. **Custody permission.** Find a `[[policy.custody]]` entry whose `key` matches the key
   name and one of whose `nodes` matches this node. None: Refused, condition "this node
   may not hold this key".
2. **Matching rules.** Keep only rules permitting this receiver. Of these collect
   every `[[policy.rule]]` for which all four hold: one of
   `askers` matches the asker; one of `keys` matches the key name; `operations` contains
   the operation; `nodes` is absent or empty, or one of `nodes` matches this node. None:
   Refused, condition "no rule allows this".
3. **No approval asked.** If any matching rule has an absent or empty `approval`:
   Allowed.
4. **Approval given.** If any matching rule has a name in `approval` that is in the set
   of approvers: Allowed.
5. **Approval needed.** Otherwise: Approval needed, carrying the `approval` names of the
   matching rules, in the order the rules appear in the policy, without repeats.

Several rules may match one request. The request needs to satisfy one of them; rules
never combine and no rule takes anything away.

Step 1 applies to every operation, `generate` included: a node creates a key only under
a name it may hold, and `approve` is performed only by a node that may hold the
approver's key.

## Judging a stream

The serving node runs this for a request whose operation is `stream`. The inputs are the
asker, dialect, performer, receiver and set of approvers.

1. **Matching entries.** Keep only entries permitting this receiver. Of these collect
   every `[[policy.stream]]` for which all three hold: one
   of `askers` matches the asker; `dialects` contains the dialect; one of `nodes`
   matches this node. None: Refused, condition "no stream entry allows this".
2. Steps 3 to 5 of "Judging a key operation", over the matching entries.

A private-key step that the tool makes while the stream runs is a request of its own
(`link.md`). It is judged as a key operation at its own performer, with the stream's
asker as its asker. Being allowed to stream gives no right to any key.

## Approval

An approver's approval of a request counts when the request's envelope carries mesh
signatures of kind `approval` over the request's bytes by every allowed version of that
approver's pinned key (`architecture.md`, "One rule for all signing names";
`requests.md` verifies them). The set of approvers is the names for which this holds.

An approval covers exactly one request: it is a signature over that request's bytes,
which include its `id`. There is no approval of a kind of request, of an asker, or of a
period of time.

When the verdict is Approval needed, the performer asks for an approval by sending an
`approve` request (`requests.md`). That request is judged by this same procedure at the
node that holds the approver's key: its asker is `node/<the performer's name>`, its key
is the approver's key, its operation is `approve`. So a policy that asks for approval
anywhere must also contain a rule that lets performing nodes ask for it, and a custody
entry for the approver's key. A rule for `approve` cannot itself ask for approval
("Validity").

## What the asking node uses policy for

The asking node holds the same policy and runs the same two procedures with a candidate
performer, the actual intended receiver and an empty set of approvers. For listings
use the session's receiver, including the serving node for nested work. The result is a
prediction. It is used for four things and decides nothing:

1. **Picking a performer.** A node whose prediction is Refused is not a candidate
   (`link.md`, routing).
2. **Failing early.** When no candidate remains, the front fails at once with the
   condition, without connecting to anyone.
3. **Setting the expiry.** Approval needed predicts a wait for a person; `requests.md`
   gives the two expiry values.
4. **Answering key listings.** A key is one "the asker could use" (`engines.md`, duty 2;
   `keys.md`) when the prediction for `sign` or for `decrypt` is not Refused for at
   least one node that claims the key.

The performer judges again whatever the asking node predicted, and its verdict is the
only one that counts.

## Custody permission and claims

A node's claim to hold a key version (`keys.md`, "Custody claim") is accepted by other
nodes only when a `[[policy.custody]]` entry's `key` matches the claimed key name and
one of its `nodes` matches the claiming node. `keys.md`, "Accepting a claim", owns the
other conditions and what happens to a claim that fails.

The same permission is step 1 of "Judging a key operation", so it binds twice: other
nodes do not route to a node that may not hold a name, and that node does not perform
on the name even when asked directly.

When a new policy takes effect, every claim is judged again under it (`keys.md`), and a
pending work follows the dispatch and release checks in `requests.md`.

## Worked policy: the reference scenario

The fleet of the philosophy's reference scenario: the owner at `lz49` with a hardware
key, AI agents on `ga42`, a job on `gz44`.

| Name              | Kind         | Held or used by                                            |
|-------------------|--------------|------------------------------------------------------------|
| `owner`           | pinned key   | The owner's hardware key, plugged into `lz49`; gives approvals |
| `agent-pqp`       | pinned key   | An AI agent on `ga42`; signs its own requests              |
| `agent-dotfiles`  | pinned key   | Another AI agent on `ga42`                                 |
| `job-images`      | pinned key   | The scheduled job on `gz44`, its own asker                 |
| `release-signing` | key          | On the hardware key, through `lz49`'s `gpg-agent`          |
| `image-archive`   | key          | A decryption key on the hardware key, through `lz49`'s `gpg-agent` |
| `commit-signing`  | key          | A software key in `gz44`'s `gpg-agent`                     |

```toml
[policy]

# Where each key may live.

[[policy.custody]]
key = "owner"
nodes = ["lz49"]

[[policy.custody]]
key = "release-signing"
nodes = ["lz49"]

[[policy.custody]]
key = "image-archive"
nodes = ["lz49"]

[[policy.custody]]
key = "commit-signing"
nodes = ["gz44"]

# Any node that performs a request may ask the owner to approve it.

[[policy.rule]]
askers = ["node/*"]
keys = ["owner"]
operations = ["approve"]

# The job signs releases and opens the image archive; the owner approves each one.

[[policy.rule]]
askers = ["job-images"]
receivers = ["gz44"]
keys = ["release-signing"]
operations = ["sign"]
approval = ["owner"]

[[policy.rule]]
askers = ["job-images"]
receivers = ["gz44"]
keys = ["image-archive"]
operations = ["decrypt"]
approval = ["owner"]

# AI agents sign commits without approval.

[[policy.rule]]
askers = ["agent-*"]
receivers = ["ga42", "gz44"]
keys = ["commit-signing"]
operations = ["sign"]

# The owner manages the working keys.

[[policy.rule]]
askers = ["owner"]
receivers = ["lz49"]
keys = ["release-signing", "image-archive", "commit-signing"]
operations = ["generate", "rotate", "retire", "publish"]

# AI agents and the job may run gpg on gz44 when their own machine has none.

[[policy.stream]]
askers = ["agent-*", "job-images"]
receivers = ["ga42", "gz44"]
dialects = ["gpg"]
nodes = ["gz44"]
```

The examples return results to the node hosting each asker. Assume local grants
and the isolated stream profile are configured. Only explicitly authorized clients
may use the node identity. Nested signing also requires separate local consent.

How requests are judged under it:

| Asker          | Operation     | Key               | Performer | Verdict                                         |
|----------------|---------------|-------------------|-----------|-------------------------------------------------|
| `job-images`   | `sign`        | `release-signing` | `lz49`    | Approval needed: `owner`. Allowed once the owner's approval is in the envelope |
| `node/lz49`    | `approve`     | `owner`           | `lz49`    | Allowed. This is the request `lz49` sends itself for the row above |
| `job-images`   | `decrypt`     | `image-archive`   | `lz49`    | Approval needed: `owner`                        |
| `agent-pqp`    | `sign`        | `commit-signing`  | `gz44`    | Allowed                                         |
| `agent-pqp`    | `sign`        | `release-signing` | `lz49`    | Refused: no rule allows this                    |
| `agent-pqp`    | `approve`     | `owner`           | `lz49`    | Refused: no rule allows this                    |
| `job-images`   | `sign`        | `release-signing` | `gz44`    | Refused: this node may not hold this key        |
| `node/ga42`    | `sign`        | `commit-signing`  | `gz44`    | Refused: no rule allows this. A process on `ga42` that names no asker asks as the node, and no rule covers `node/ga42` |
| `owner`        | `rotate`      | `commit-signing`  | `gz44`    | Allowed                                         |
| `owner`        | `rotate`      | `owner`           | `lz49`    | Refused: no rule allows this                    |
| `agent-pqp`    | `stream` `gpg` | none             | `gz44`    | Allowed                                         |
| `agent-pqp`    | `stream` `ssh` | none             | `gz44`    | Refused: no stream entry allows this            |
| `agent-pqp`    | `stream` `gpg` | none             | `lz49`    | Refused: no stream entry allows this            |

In the scenario's signing run: the job on `gz44` runs `pqp`, the local `gpg` hashes the
file, and `gz44`'s `pqp-agent` predicts Approval needed for `lz49`, the only node that
claims `release-signing`. `lz49` judges the request (first row), sends itself an
`approve` request (second row), the owner consents on `lz49`'s approval surface, and
`lz49` judges the first request again, now Allowed.

## Decisions derived here

1. A pattern is an exact name or a prefix with one final `*`. Nothing more expressive
   is offered.
2. A rule with no `nodes` covers every node; the custody permission already limits where
   a key operation can happen. A stream entry must name its nodes.
3. `approval` holds exact names, never patterns, and never a node's key.
4. Rules only allow. A request is allowed when one matching rule is satisfied; when
   approval is needed, the approvers of any matching rule will do.
5. The performer checks its own custody permission before its rules, for every
   operation.
6. Each grant covers the receiver as well as the operation. A carrier has no
   automatic right to an answer.
7. Unpinned custody requires enrolled nodes. Other dormant references grant nothing
   until matched.
8. An operation or dialect value this version does not know makes the statement
   unreadable, like an unknown field; other faults in a policy make it refused.
9. The asking node's evaluation is the same procedure with no approvers, used as a
   prediction only.
10. A policy that asks for approval must itself contain the rule that lets performing
    nodes ask for it; pqp adds no implicit rule.
