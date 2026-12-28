// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// helpAll is the `help` argument that lists every command.
const helpAll = "all"

// verbs is the first screen: each verb, what it is for, and the command a
// newcomer runs first. `check` is not here: it is a plugin's verb.
var verbs = []struct{ id, say, first string }{
	{groupRecord, "what was done", "publish"},
	{groupAsk, "for evidence, or answer a request", "request"},
	{groupVerify, "what you get", "verify"},
	{groupShow, "a record", "bundle"},
}

func askCommand() *cobra.Command {
	return verbCommand(groupAsk, "Ask for evidence or answer a request: list the commands that do")
}

func showCommand() *cobra.Command {
	return verbCommand(groupShow, "Show a record: list the commands that do")
}

// verbCommand names a verb that has no command of its own. It takes no
// argument, changes nothing and prints its help, which lists the verb's
// commands.
func verbCommand(verb, short string) *cobra.Command {
	return &cobra.Command{Use: verb, Short: short, Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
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

// verbList is one line for each command of verb.
func verbList(root *cobra.Command, verb string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Commands to %s:\n", verb)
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
	for _, v := range verbs {
		fmt.Fprintf(&b, "\n  %-7s %-34s first: %s %s", v.id, v.say, root.DisplayName(), v.first)
	}
	fmt.Fprintf(&b, `

Set up:
  key generate, profile create, store init, plugin install, doctor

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
			c.Long = strings.TrimSpace(cmp.Or(c.Long, c.Short)) + "\n\n" + verbList(root, v.id)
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
