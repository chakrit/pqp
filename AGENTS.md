# pqp

pqp (pronounced "pork-pie", short for post-quantum privacy) is a Rust multi-binary crate
(`pqp`, `pqssh`, `pqp-agent`): a mesh that connects whoever needs a cryptographic
operation to whatever can perform it, across many machines. Existing implementations
(gpg, OpenSSH's tools, age, key servers, hardware keys) do the cryptography; pqp knows
who asked, whether they may, and what happened.

Read these, in this order, before any design or code:

| File                           | Standing                                                  |
| ------------------------------ | --------------------------------------------------------- |
| `docs/spec/philosophy.md`      | locked by the owner; governs everything else              |
| `docs/spec/architecture.md`    | the design derived from the philosophy; start here        |
| `docs/spec/README.md`          | index of every spec file, with each file's status         |
| `docs/spec/build-plan.md`      | the order to build in, one slice at a time                |

`docs/scratch/` holds the two drafts written before the philosophy (requirements and
first design). They are superseded; do not design or build from them.

This project's AI coding environment is managed by
[ACE](https://github.com/ace-rs/ace). Skills come from the PRODIGY9 Coding School
(`prod9/school`) and are symlinked into `.claude/skills/`; ACE manages them.

## Durable artifacts

`docs/` holds this project's durable record.

**`docs/spec/` is authoritative — read the relevant spec before working, and comply.**
It owes no justification: a rule that departs from mainstream practice, from what you
would have picked, or from what you expected is not grounds to escalate, annotate, or
re-open it. If a spec is wrong, raise it with the user and amend the spec.

**Everything settled is a `docs/spec/` amendment**, written as the user gave it — an
instruction you were given, an approach that was agreed, a library that was picked, a
convention or preference that was fixed. Record it with the steps in
`docs/spec/README.md`, "Recording a settled rule".

File new material by the gate, first match wins: third-party lookup → `vendor/`; our own
design or surface → `spec/`; unsettled exploration → `scratch/` (last resort, opened
with a "not spec because ___" line). Nothing defaults to `scratch/`.

**Before writing under `docs/`, read `docs/README.md`, then the destination folder's
`README.md`.** The root file defines the routing gate. The folder file defines its
filing test, filename format, and lifecycle rules. Both are binding.

**`docs/spec/README.md` indexes every spec file — keep it current.** Read the index
before adding a spec file, so you amend the existing doc on a subject instead of
writing a second one. Adding, renaming, or retiring a file updates its row in the same
change.

## Control

Applies only inside a control setup: this folder is `~/work/chakrit/pqp` and the
org control's folder `~/work/chakrit/control` exists on this machine. If either is not
true, ignore this section; it belongs to another person's agent setup.

Inside the setup, you are `ga42:chakrit:pqp`, a project control under
`ga42:chakrit:control`. Your standing grant (this `## Control` section in full: session
start, rule entries, rulings, ports, processes) lives in engram project
`ga42-chakrit-pqp`, topic key `control/grant`. At session start and after a clear
or compaction, load it in full (`mem_search` the key, then `mem_get_observation` by ID)
and follow it before anything else.

## Repos

| Folder | What it is                                                   | Commands |
| ------ | ------------------------------------------------------------ | -------- |
| `.`    | the pqp repo, github.com/chakrit/pqp (public), remote `gh`   | none yet |

## Practices

- The project name is pqp. Do not invent other names for the tool.
- In this project's documents and code, "agent" alone means the `pqp-agent` program. An
  AI is always called an "AI agent".
- Change the philosophy file only on the owner's word. Where a design choice is not
  stated there, derive it from the philosophy, record it as a decision the owner can
  strike, and carry on; do not hand it back as an open question.
- Trunk-based on `main`; a push deploys nothing.
- Rust builds do not run on ga42; see the standing grant's "Heavy jobs and browsers".
