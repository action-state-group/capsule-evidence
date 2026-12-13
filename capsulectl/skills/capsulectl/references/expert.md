# Expert verbs

The capsulectl skill ([SKILL.md](../SKILL.md); [AGENTS.md](../AGENTS.md) for
Codex) teaches four verbs: record, ask, verify and show. The verbs here
sit outside the four; their instructions are kept as they were taught before.
The skill's guardrails bind them, and its approval points still stop you
before the actions they name. This file is generated from `spec.yaml`
(`expert_verbs`); never edit it by hand.

| Command | Args | When | Emits | How |
|---|---|---|---|---|
| `plugin ls` | _(none)_ | List trusted, handshake-valid capsulectl-* plugins discovered on the trusted plugin roots before invoking one by name. When a command says a plugin is not installed, stop and show the user the exact command it prints (such as `capsulectl plugin install ./<plugin file>`); never run `plugin install` or `plugin remove` yourself. | (no capsule — listing what is discovered is local inspection, not a consequential action) | not consequential — no capsule |

## Capsule emission

The skill's evidence policy applies here as it does to the four verbs:

- **not consequential** — `plugin ls`: each runs, and that is the end of it —
  **no wrapper seal, no synthetic evidence record.**

[capsule-cli.md](capsule-cli.md) gives the full contract of the commands it
documents, with their output and exit codes; `capsulectl <command> --help`
gives every flag of each.
