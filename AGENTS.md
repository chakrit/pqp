# pqp

pqp (pronounced "pork-pie", short for post-quantum privacy) is a Rust CLI and daemon
that routes key operations (sign, decrypt or unwrap, SSH authenticate) to whichever
machine currently has custody of the key, with AI agents as named principals under
policy. The initial requirements draft is `2026-12-12-pqp-requirements.md`.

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
- Trunk-based on `main`; a push deploys nothing.
- Rust builds do not run on ga42; see the standing grant's "Heavy jobs and browsers".
