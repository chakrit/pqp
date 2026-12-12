# pqp

pqp (pronounced "pork-pie", short for post-quantum privacy) is a Rust multi-binary crate
(`pqp`, `pqssh`, `pqp-agent`): a mesh that connects whoever needs a cryptographic
operation to whatever can perform it, across many machines. Existing implementations
(gpg, OpenSSH's tools, age, key servers, hardware keys) do the cryptography; pqp knows
who asked, whether they may, and what happened.

Read these, in this order, before any design or code:

| File                              | Standing                                              |
| --------------------------------- | ----------------------------------------------------- |
| `2026-12-12-pqp-philosophy.md`    | locked by the owner; governs everything else          |
| `2026-12-12-pqp-requirements.md`  | initial requirements draft; predates the philosophy   |
| `2026-12-12-pqp-design.md`        | on hold; predates the philosophy; to be rewritten     |

This project's AI coding environment is managed by
[ACE](https://github.com/ace-rs/ace). Skills come from the PRODIGY9 Coding School
(`prod9/school`) and are symlinked into `.claude/skills/`; ACE manages them.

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
