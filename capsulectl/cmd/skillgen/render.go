// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
)

// boundaryPreamble is fixed template prose, not spec data: every skill this
// generator renders is the thin, tool-calling shape (see skills/SKILL-SPEC.md),
// so the boundary statement is identical for all of them and does not belong
// in the per-skill spec.
const boundaryPreamble = "This skill may call verbs, request evidence, verify a bundle, or open a result — nothing else. It never reasons about business meaning, and never invents a workflow beyond the verb surface below."

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func guardrailList(label string, items []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s:**\n\n", label)
	if len(items) == 0 {
		b.WriteString("_(none declared)_\n")
		return b.String()
	}
	for _, item := range items {
		fmt.Fprintf(&b, "- %s\n", item)
	}
	return b.String()
}

func guardrailsSection(spec Spec) string {
	var b strings.Builder
	b.WriteString(guardrailList("May", spec.May))
	b.WriteString("\n")
	b.WriteString(guardrailList("Must never", spec.MustNever))
	b.WriteString("\n")
	b.WriteString(guardrailList("Approval points", spec.ApprovalPoints))
	b.WriteString("\n")
	fmt.Fprintf(&b, "**Evidence policy:**\n\n%s\n", spec.EvidencePolicy)
	return b.String()
}

func emissionModeLabel(mode string) string {
	switch mode {
	case "self-sealing":
		return "self-sealing (`--seal-output`)"
	case "primary-action":
		return "primary action (running it *is* the record)"
	case "record-action":
		return "run it behind `record action`"
	case "not-consequential":
		return "not consequential — no capsule"
	default:
		return mode
	}
}

// verbNames renders names as a comma-separated list of code spans, in spec
// order; the prose below computes its lists from the spec with it, so a verb
// moved between lists or modes never leaves a stale name behind.
func verbNames(verbs []Verb) string {
	names := make([]string, len(verbs))
	for i, v := range verbs {
		names[i] = "`" + v.Name + "`"
	}
	return strings.Join(names, ", ")
}

func verbsWithMode(verbs []Verb, modes ...string) []Verb {
	var out []Verb
	for _, v := range verbs {
		for _, m := range modes {
			if v.EmissionMode == m {
				out = append(out, v)
			}
		}
	}
	return out
}

func verbRow(b *strings.Builder, lead string, v Verb) {
	args := "_(none)_"
	if len(v.Args) > 0 {
		escaped := make([]string, len(v.Args))
		for i, a := range v.Args {
			escaped[i] = "`" + escapeCell(a) + "`"
		}
		args = strings.Join(escaped, "<br>")
	}
	fmt.Fprintf(b, "| %s`%s` | %s | %s | %s | %s |\n",
		lead, escapeCell(v.Name), args, escapeCell(v.When), escapeCell(v.Emits), emissionModeLabel(v.EmissionMode))
}

// fiveVerbTable lists the taught verbs, each under the one of the five verbs
// it carries out, in spec order.
func fiveVerbTable(verbs []Verb) string {
	var b strings.Builder
	b.WriteString("| Verb | Command | Args | When | Emits | How |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, v := range verbs {
		verbRow(&b, v.FiveVerb+" | ", v)
	}
	return b.String()
}

func expertTable(verbs []Verb) string {
	var b strings.Builder
	b.WriteString("| Command | Args | When | Emits | How |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, v := range verbs {
		verbRow(&b, "", v)
	}
	return b.String()
}

// taughtFiveVerbs names, in the ruling's order, each of the five verbs that
// at least one taught command carries out: "record, verify and show".
func taughtFiveVerbs(verbs []Verb) string {
	var names []string
	for _, five := range []string{"check", "record", "ask", "verify", "show"} {
		for _, v := range verbs {
			if v.FiveVerb == five {
				names = append(names, five)
				break
			}
		}
	}
	if len(names) <= 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func fiveVerbsSection(spec Spec) string {
	var b strings.Builder
	b.WriteString("Agent work uses four verbs: **record** what was done, **ask** for evidence or\n" +
		"answer a request, **verify** what you get, and **show** a record.\n")
	fmt.Fprintf(&b, "This skill has commands for %s; the rows below map\neach to its command.\n\n", taughtFiveVerbs(spec.Verbs))
	b.WriteString(fiveVerbTable(spec.Verbs))
	if spec.FiveVerbsElsewhere != "" {
		b.WriteString("\n" + spec.FiveVerbsElsewhere + "\n")
	}
	if len(spec.ExpertVerbs) > 0 {
		is, be, them := "are verbs", "are", "them as they bind the four"
		its, one := "each one's instructions", "one"
		if len(spec.ExpertVerbs) == 1 {
			is, be, them = "is a verb", "is", "it as they bind the four"
			its, one = "its instructions", "it"
		}
		fmt.Fprintf(&b, "\n**Expert verbs.** %s %s of this file too, but %s not taught here: read\n"+
			"[references/expert.md](references/expert.md), which keeps %s, before you call %s.\n"+
			"The guardrails above bind %s.\n", verbNames(spec.ExpertVerbs), is, be, its, one, them)
	}
	return b.String()
}

// modeBullets explains each emission mechanism that at least one of verbs
// uses, naming those verbs; a mechanism none of them uses is not described.
func modeBullets(verbs []Verb) string {
	var b strings.Builder
	if v := verbsWithMode(verbs, "self-sealing"); len(v) > 0 {
		fmt.Fprintf(&b, "- **self-sealing** — the verb has its own `--seal-output` flag (%s,\n  mandated by the binary itself). Nothing further is needed.\n", verbNames(v))
	}
	if v := verbsWithMode(verbs, "primary-action"); len(v) > 0 {
		fmt.Fprintf(&b, "- **primary action** — the verb's entire job already is creating or persisting\n  its own record: a capsule, or for `cll checkpoint create` the checkpoint (%s).\n  Running it satisfies the invariant by itself; nothing wraps it.\n", verbNames(v))
	}
	if v := verbsWithMode(verbs, "record-action"); len(v) > 0 {
		fmt.Fprintf(&b, "- **behind `record action`** — %s: each sends something off the machine and\n  seals nothing itself, so run it as `capsulectl record action --profile NAME\n  --name ACTION --payload FILE -- capsulectl <command> ...`, after\n  \"Before you send\" in [references/capsule-cli.md](references/capsule-cli.md#before-you-send).\n", verbNames(v))
	}
	if v := verbsWithMode(verbs, "not-consequential"); len(v) > 0 {
		fmt.Fprintf(&b, "- **not consequential** — %s: each runs, and that is the end of it —\n  **no wrapper seal, no synthetic evidence record.**\n", verbNames(v))
	}
	return b.String()
}

// emissionSection covers the taught verbs only; the expert verbs' mechanisms
// are in references/expert.md, so the skill file teaches none of their flags.
func emissionSection(spec Spec) string {
	var b strings.Builder
	b.WriteString(`**Capsules are for consequential actions only** (see Evidence policy
under Guardrails, above). A capsule is never manufactured for ` + "`verify`" + `
or any other local validation — reading, checking, validating or opening
something is not a consequential action, and this skill produces no capsule
for it. The How column above says which mechanism applies to each verb:

`)
	b.WriteString(modeBullets(spec.Verbs))
	if len(spec.ExpertVerbs) > 0 {
		b.WriteString("\nThe expert verbs follow the same policy; [references/expert.md](references/expert.md)\nsays how each one does.\n")
	}
	b.WriteString(`
See [references/capsule-cli.md](references/capsule-cli.md) for the ` + "`publish`" + `/
` + "`cll append`" + ` request shape and the Chain/Relation fields, and for the bare
` + "`capsulectl seal`" + ` command this skill does not use (it exists for a skill
whose verb surface actually needs it — this one does not).`)
	return b.String()
}

func exerciseSection() string {
	return `[scripts/run-scripted-demo.sh](scripts/run-scripted-demo.sh) runs the record,
verify and show commands and the expert verbs against a throwaway sqlite
profile in a temp directory, checking that each consequential action leaves a
capsule that verifies and that a read leaves none. It runs no ask command,
` + "`countersign verify`" + ` or ` + "`record answer`" + `: those need another party, a relay,
a service or a person. It never touches a real profile or a real CLL. It is a
contributor check, run after any change to the verb surface or the emission
mechanism: it builds ` + "`capsulectl`" + ` from a source checkout, so it needs Go
and this repository, and it builds the two plugins it runs from a checkout of
the capsule-cli repository whose path is in ` + "`CAPSULE_CLI_DIR`" + `. Using the skill needs neither: install a release binary
and this skill from the same tag (the repository README, "Agent skill").`
}

func referenceSection(spec Spec) string {
	expert := ""
	if len(spec.ExpertVerbs) > 0 {
		expert = `- [Expert verbs](references/expert.md) — the verbs this skill may call
  but does not teach, each with its instructions.
`
	}
	return expert + `- [Capsule CLI contract](references/capsule-cli.md) — the full command
  reference this skill is built against.
- [skills/SKILL-SPEC.md](https://github.com/action-state-group/capsule-evidence/blob/main/capsulectl/skills/SKILL-SPEC.md) — the spec format this skill's
  ` + "`spec.yaml`" + ` is written against, and the regeneration contract that
  keeps this file and ` + "`AGENTS.md`" + ` byte-identical to what it renders.`
}

// body is the part SKILL.md and AGENTS.md share after their wrappers.
func body(spec Spec) string {
	if spec.Skill.Plugin != "" {
		return pluginBody(spec)
	}
	var b strings.Builder
	b.WriteString(boundaryPreamble)
	b.WriteString("\n\n## Guardrails\n\n")
	b.WriteString(guardrailsSection(spec))
	b.WriteString("\n## The four verbs\n\n")
	b.WriteString(fiveVerbsSection(spec))
	b.WriteString("\n## Capsule emission\n\n")
	b.WriteString(emissionSection(spec))
	b.WriteString("\n\n## Exercise this skill\n\n")
	b.WriteString(exerciseSection())
	b.WriteString("\n\n## Reference\n\n")
	b.WriteString(referenceSection(spec))
	b.WriteString("\n")
	return b.String()
}

// renderExpertMD is the generated references/expert.md: the expert verbs with
// their instructions, the same columns as the five-verb table minus the verb.
// It returns "" when the spec has no expert verbs, and run then writes no file.
func renderExpertMD(spec Spec) string {
	if len(spec.ExpertVerbs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Expert verbs\n\n")
	fmt.Fprintf(&b, `The %s skill ([SKILL.md](../SKILL.md); [AGENTS.md](../AGENTS.md) for
Codex) teaches four verbs: record, ask, verify and show. The verbs here
sit outside the four; their instructions are kept as they were taught before.
The skill's guardrails bind them, and its approval points still stop you
before the actions they name. This file is generated from `+"`spec.yaml`"+`
(`+"`expert_verbs`"+`); never edit it by hand.

`, spec.Skill.Name)
	b.WriteString(expertTable(spec.ExpertVerbs))
	b.WriteString("\n## Capsule emission\n\nThe skill's evidence policy applies here as it does to the four verbs:\n\n")
	b.WriteString(modeBullets(spec.ExpertVerbs))
	b.WriteString(`
[capsule-cli.md](capsule-cli.md) gives the full contract of the commands it
documents, with their output and exit codes; ` + "`capsulectl <command> --help`" + `
gives every flag of each.
`)
	return b.String()
}

// renderSkillMD is the Claude Code shape: YAML frontmatter (name,
// description only, matching this workspace's other installed skills), then
// the shared body sections.
func renderSkillMD(spec Spec) string {
	return fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\n# %s\n\n", spec.Skill.Name, spec.Skill.Description, spec.Skill.Name) + body(spec)
}

// renderAgentsMD is the Codex shape: no YAML frontmatter, a plain heading
// carrying the same name/description, then the identical shared body
// sections renderSkillMD uses — the two differ only in the wrapper, so a
// spec edit changes both files together.
func renderAgentsMD(spec Spec) string {
	return fmt.Sprintf("# %s agent skill\n\n%s\n\n", spec.Skill.Name, spec.Skill.Description) + body(spec)
}

// pluginBody is the shape of a plugin's skill: it names the plugin that ships
// its verbs, carries its guardrails, tables its verbs and points at the base
// skill for everything else. It teaches none of the base skill's four verbs.
func pluginBody(spec Spec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "This skill covers the commands of the `%s` plugin, not of the base `capsulectl`. The plugin is installed by the operator, never by you: when `capsulectl plugin ls` does not list it, or a command here is unknown, stop and show the user the command to run (`capsulectl plugin install ./%s`). The base skill, [capsulectl](../capsulectl/SKILL.md), says how to record, ask, verify and show; its guardrails bind this skill too, except that its list of the verbs it may call does not cover this skill's: the commands in the table below, and the may line, are this skill's own.", spec.Skill.Plugin, spec.Skill.Plugin)
	b.WriteString("\n\n## Guardrails\n\n")
	b.WriteString(guardrailsSection(spec))
	b.WriteString("\n## Commands\n\n")
	b.WriteString(fiveVerbTable(spec.Verbs))
	b.WriteString("\n## Capsule emission\n\n")
	b.WriteString(modeBullets(spec.Verbs))
	b.WriteString("\n## Reference\n\n")
	b.WriteString("- [skills/SKILL-SPEC.md](https://github.com/action-state-group/capsule-evidence/blob/main/capsulectl/skills/SKILL-SPEC.md) — the spec format this skill's `spec.yaml` is written against, and the regeneration contract that keeps this file and `AGENTS.md` byte-identical to what it renders.\n")
	return b.String()
}
