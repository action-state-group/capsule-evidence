# Skill spec format v0

A skill spec is data, not prose: a small YAML document validated against
[`schemas/skill-spec-v0.json`](../schemas/skill-spec-v0.json) that a generator
renders into whichever shape a given host agent reads (a Claude Code
`SKILL.md`, a Codex `AGENTS.md`, ...). The spec is the single source of truth;
the rendered files are build output, never edited by hand.

This exists because skill vocabulary — what a skill may do, must never do,
where it must stop for a human, and which commands it is allowed to call —
previously lived only as prose inside one skill file. Prose drifts from the
tool it describes and cannot be validated. A schema-checked spec can be.

## Why a schema, and not a schema-plus-free-text-body

A generated skill file may (and usually does) carry the standard prose a
Claude Code `SKILL.md` or Codex `AGENTS.md` needs — a title, a reference link,
worked examples. What this schema owns is narrower and load-bearing: the
closed verb surface, the three guardrail lists, and the evidence policy that
scopes capsule emission. If those fields are right, a skill cannot reason its
way past its own boundary, call a command that does not exist, or manufacture
a capsule for something that was never consequential; everything else is
presentation.

## The boundary this format exists to enforce

A **thin, tool-calling skill** — the shape this format is for — may call
verbs, request evidence, verify a bundle, or inspect a
result. It never reasons about business meaning, invents a workflow beyond
that verb list, or authors its own guardrail wording. Contrast a
**reasoning-heavy** skill (a compiler that decomposes a value proposition
into axes and writes new instructions) — that shape does not fit this
schema and should not be forced into it. See `evaluation-compiler`'s
`SKILL.md` for what the opposite end of that spectrum looks like; it is
correct for what it does, and wrong for a thin skill to imitate.

## Fields

`spec_version` — always the literal string `skill-spec/v0`.

`skill.name` / `skill.description` — become the rendered `SKILL.md`
frontmatter. `name` is lowercase-hyphenated; `description` is one line.

`skill.plugin` — optional, `capsulectl-<name>`: set on the skill of a plugin
that ships verbs the base skill does not teach. The renderer then emits the
plugin shape (the install line, the guardrails, the verb table, the emission
mechanism) and none of the base skill's four-verb teaching, demo or
references. `skills/capsulectl-discover` is the example.

`may[]`, `must_never[]`, `approval_points[]`, `evidence_policy` — the
guardrail block, in the skill's own words. **Human-authored, not
generator-authored.** A skill whose gate says guardrails are
`HUMANS-WRITE-FIRST` ships these fields holding the literal placeholder
string `"TBD-HUMAN"` until a person writes the real wording; the
generator renders that placeholder verbatim rather than inventing text to
fill the gap. `approval_points` may be an empty array (a skill can
legitimately have none) but the key itself is always present.
`evidence_policy` is prose, not a list: it states when a capsule must exist
(scoped to **consequential actions** — a durable effect, never a read, a
check, a validation, or an "open") and what to do when producing one fails
(report the failure, stop, and never infer that the underlying action did
not happen because its evidence record could not be made).

`verbs[]` — the verbs the skill teaches, one entry per command the
underlying tool actually implements **today**, in the order the rendered
verb table lists them. A skill teaches the verbs below and nothing else.
The base skill teaches four, record, ask, verify and show (capsule-cli#720);
check is an extension a plugin's own skill teaches. Each entry:

- `five_verb` — which verb the command carries out: `check`,
  `record`, `ask`, `verify` or `show`.
- `name` — the command as typed, e.g. `cll list`.
- `args[]` — one string per accepted invocation shape, in the tool's own flag
  syntax.
- `when` — the single condition under which the skill calls it. A directive
  ("confirm X before treating it as authentic"), not a rationale for why X
  matters.
- `emits` — which capsule kind (or kinds) the invocation results in, or a
  plain note that it produces none.
- `emission_mode` — one of four values, because `evidence_policy`'s
  consequential-actions-only rule is satisfied differently depending on what
  the verb already does:
  - `self-sealing` — the verb has its own `--seal-output` flag; nothing more
    is needed.
  - `primary-action` — the verb's entire job already is creating or
    persisting a capsule (`publish`, `cll append`); running it satisfies the
    invariant by itself.
  - `record-action` — the verb has a durable effect outside the machine and
    seals nothing (`mailbox ask`), so the skill runs it behind
    `record action`, which records it.
  - `not-consequential` — the verb only reads, checks, validates or opens
    something. Per `evidence_policy` this produces **no capsule at all** —
    not even a wrapper. An earlier draft of this format had a mode
    (`skill-wraps`) that sealed a wrapper capsule around every read-only
    verb's result; the 2026-09-22 ruling on the first real instance of
    this format (`skills/capsulectl/`) corrected that — capsule emission is
    for consequential actions only, and a thin skill must not manufacture
    evidence for a local check just because it *can*.

`expert_verbs[]` — optional: the setup and operator commands the skill may
call but does not teach. Same fields as a `verbs[]` entry except
`five_verb`, which the schema refuses here. The generator renders them, with
their instructions, into the skill's `references/expert.md`, and names them,
without instructions, in the skill file, so a guardrail such as "call only
the verbs listed in this file" still covers them.

`five_verbs_elsewhere` — optional prose rendered under the verb table: how to
use the verbs together, and where plugins teach the rest.

## The regeneration contract

Given one spec, the generator (`cmd/skillgen`) must produce byte-identical
output on every run: same spec in, same `SKILL.md` and `AGENTS.md` (and,
when the spec has `expert_verbs`, `references/expert.md`) out, no
timestamps or nondeterministic ordering baked into the rendered files. This
is what lets CI enforce the only two moves that are ever legitimate on a
generated skill:

1. **Edit the spec, regenerate.** The rendered files change together,
   because they come from the same data.
2. **Edit a rendered file by hand.** `cmd/skillgen --check` fails, because
   the checked-in file no longer matches what the spec renders. Fix the spec
   instead, or the generator's template if the shape itself is wrong.

There is no third move. A rendered `SKILL.md`, `AGENTS.md` or
`references/expert.md` is build output;
treat a hand-edit to one exactly like a hand-edit to a compiled binary.

## A minimal instance

```yaml
spec_version: skill-spec/v0
skill:
  name: example
  description: One line describing what this skill does and when to use it.
may: ["TBD-HUMAN"]
must_never: ["TBD-HUMAN"]
approval_points: []
evidence_policy: "TBD-HUMAN"
verbs:
  - name: verify
    five_verb: verify
    args: ["--profile NAME", "--capsule FILE"]
    when: Confirm a Capsule's identity, signature and bindings before trusting it.
    emits: (no capsule — checking a bundle is local validation)
    emission_mode: not-consequential
  - name: publish
    five_verb: record
    args: ["--profile NAME --request FILE"]
    when: Seal, persist and append a Capsule in one durable step.
    emits: (publish's own result IS the capsule; no wrapper)
    emission_mode: primary-action
```
