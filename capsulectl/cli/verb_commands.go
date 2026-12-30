// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// verbsMember is verbs as the handshake writes them: absent when none.
func verbsMember(verbs []string) json.RawMessage {
	if len(verbs) == 0 {
		return nil
	}
	raw, _ := json.Marshal(verbs)
	return raw
}

// checkVerb marks the root's `check`, naming the plugin that answers it.
const checkVerb = "capsulectl-check-verb"

// addCheckVerb adds `check` when a discovered plugin declares it. It runs that
// plugin's `check`; when two declare it, it refuses and names both. A launcher
// named capsulectl-check keeps the word.
func addCheckVerb(root *cobra.Command, plugins []pluginInfo) {
	for _, c := range root.Commands() {
		if c.Name() == groupCheck {
			return
		}
	}
	var declaring []pluginInfo
	for _, p := range plugins {
		var verbs []string
		if json.Unmarshal(p.Verbs, &verbs) == nil && slices.Contains(verbs, groupCheck) {
			declaring = append(declaring, p)
		}
	}
	if len(declaring) == 0 {
		return
	}
	var cmd *cobra.Command
	if len(declaring) > 1 {
		var names, direct []string
		for _, p := range declaring {
			names = append(names, p.Name)
			direct = append(direct, "`capsulectl "+p.Name+" check`")
		}
		// Not a plugin's command: neither plugin's declarations apply to it.
		cmd = &cobra.Command{Use: groupCheck, Short: "Check before you act", DisableFlagParsing: true, RunE: func(*cobra.Command, []string) error {
			return InputError("more than one plugin declares check: " + strings.Join(names, ", ") + "; run one directly, " + strings.Join(direct, " or ") + ", or remove all but one with `capsulectl plugin remove NAME`")
		}}
	} else {
		info := declaring[0]
		cmd = pluginCommand(info, pluginExecOps{})
		cmd.Use, cmd.Short = groupCheck, "Check before you act (the "+info.Name+" plugin answers)"
		cmd.RunE = func(c *cobra.Command, args []string) error {
			return execPlugin(c, info, append([]string{groupCheck}, args...))
		}
		cmd.Annotations[checkVerb] = info.Name
	}
	cmd.GroupID = groupCheck
	root.AddCommand(cmd)
}

// verbOnly marks a command that only names its verb.
const verbOnly = "capsulectl-verb"

// helpAll is the `help` argument that lists every command.
const helpAll = "all"

// verbs is the first screen: each verb, what it is for, and the command a
// newcomer runs first. `check` is not here: it is a plugin's verb.
var verbs = []struct{ id, line, say, first string }{
	{groupRecord, "Record what was done", "what was done", "publish"},
	{groupAsk, "Ask for evidence, or answer a request", "for evidence, or answer a request", "request"},
	{groupVerify, "Verify what you get", "what you get", "verify"},
	{groupShow, "Show a record", "a record", "bundle"},
}

func askCommand() *cobra.Command {
	return verbCommand(groupAsk, "Ask for evidence, or answer a request")
}

func showCommand() *cobra.Command {
	return verbCommand(groupShow, "Show a record")
}

// verbCommand names a verb that has no command of its own. It takes no
// argument, changes nothing and prints its help, which lists the verb's
// commands.
func verbCommand(verb, short string) *cobra.Command {
	return &cobra.Command{Use: verb, Short: short, Annotations: map[string]string{verbOnly: "true"}, Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		return c.Help()
	}}
}

// verbPaths lists the commands that carry out verb, read from the commands
// this binary has. A command takes the verb of its nearest entry in
// coreHelpGroup; one that only groups subcommands is listed by them.
func verbPaths(root *cobra.Command, verb string) []*cobra.Command {
	var found []*cobra.Command
	var walk func(*cobra.Command, string, string)
	walk = func(parent *cobra.Command, path, inherited string) {
		for _, child := range parent.Commands() {
			if !child.IsAvailableCommand() || child.Annotations[pluginAnnotation] != "" {
				continue
			}
			at := strings.TrimSpace(path + " " + child.Name())
			// GroupID carries coreHelpGroup, or what a caller set instead.
			of := cmp.Or(child.GroupID, inherited)
			// A verb's own name is not one of its commands.
			if of == verb && at != "ask" && at != "show" && (child.Runnable() || !child.HasAvailableSubCommands()) {
				found = append(found, child)
			}
			walk(child, at, of)
		}
	}
	walk(root, "", "")
	return found
}

// verbList is line, the verb's own, then one line for each of its commands.
func verbList(root *cobra.Command, verb, line string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s. These commands do that:\n", line)
	for _, c := range verbPaths(root, verb) {
		fmt.Fprintf(&b, "\n  %-22s %s", strings.TrimPrefix(c.CommandPath(), root.Name()+" "), c.Short)
	}
	return b.String()
}

// firstScreen is what `capsulectl --help` prints: the verbs, the set-up
// commands, and where the rest is listed.
func firstScreen(root *cobra.Command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nUsage:\n  %s [command]\n\nVerbs:", root.Short, root.DisplayName())
	line := func(id, say, first string) {
		fmt.Fprintf(&b, "\n  %-7s %-34s first: %s %s", id, say, root.DisplayName(), first)
	}
	for _, c := range root.Commands() {
		if plugin := c.Annotations[checkVerb]; plugin != "" {
			line(groupCheck, "before you act ("+plugin+" plugin)", groupCheck)
		}
	}
	for _, v := range verbs {
		first := v.first
		if v.id == groupVerify {
			first += " --bundle FILE" // the form that needs no set-up
		}
		line(v.id, v.say, first)
	}
	fmt.Fprintf(&b, `

Before you record, ask or show (a profile names your keys and your log);
verifying a bundle needs none:
  key generate, profile create, store init
  also: plugin install, doctor. A first record: %[1]s profile create --help

Every command of a verb:       %[1]s <verb> --help
Everything else, plugins too:  %[1]s help all

Flags:
%[2]s
`, root.DisplayName(), strings.TrimRight(root.LocalFlags().FlagUsages(), "\n"))
	return b.String()
}

// showVerbsFirst makes the root's help the first screen, and gives each
// verb's command the list of the verb's commands. Every other command keeps
// cobra's help.
func showVerbsFirst(root *cobra.Command) {
	for _, v := range verbs {
		if c, _, err := root.Find([]string{v.id}); err == nil && c != root {
			// `ask` and `show` have nothing of their own to add after the list.
			own := c.Long
			if c.Annotations[verbOnly] == "" {
				own = cmp.Or(own, c.Short)
			}
			c.Long = strings.TrimSpace(verbList(root, v.id, v.line) + "\n\n" + own)
		}
	}
	full := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) {
		if c != root || c.Annotations[helpAll] != "" {
			full(c, args)
			return
		}
		fmt.Fprint(c.OutOrStdout(), firstScreen(root))
	})
}

// allCommandsHelp is `help all`: the root's help with every command listed
// under its group.
func allCommandsHelp(root *cobra.Command) error {
	if root.Annotations == nil {
		root.Annotations = map[string]string{}
	}
	root.Annotations[helpAll] = "true"
	defer delete(root.Annotations, helpAll)
	return root.Help()
}
