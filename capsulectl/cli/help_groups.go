// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"strings"

	"github.com/spf13/cobra"
)

// The help groups follow the four verbs the core skill teaches (record what
// was done, ask for evidence, verify what you get, show a record), with every
// other command under Expert. A plugin may put a subcommand under `check`,
// before the others. Grouping only orders
// `--help`; it hides nothing (capsule-cli#712).
const (
	groupCheck  = "check"
	groupRecord = "record"
	groupAsk    = "ask"
	groupVerify = "verify"
	groupShow   = "show"
	groupSetUp  = "setup"
	groupExpert = "expert"
)

// helpGroups is the heading order. A heading is added to a parent only when
// one of its visible children is in it.
var helpGroups = []cobra.Group{
	{ID: groupCheck, Title: "Check:"},
	{ID: groupRecord, Title: "Record:"},
	{ID: groupAsk, Title: "Ask:"},
	{ID: groupVerify, Title: "Verify:"},
	{ID: groupShow, Title: "Show:"},
	{ID: groupSetUp, Title: "Set up:"},
	{ID: groupExpert, Title: "Expert:"},
}

// coreHelpGroup is the one place a core command's group is set, keyed by its
// path under the root. The verbs follow the skill's verb table
// (skills/capsulectl/SKILL.md, "The four verbs") and the per-command table
// of capsule-cli#713. A parent whose subcommands serve one verb takes that
// verb; a parent whose subcommands serve several is Expert at the root, and
// its own help is grouped by the rows under it. A parent not listed here
// keeps one plain list. Any child left out of a grouped parent, a discovered
// plugin included, is put under Expert.
var coreHelpGroup = map[string]string{
	"publish":   groupRecord,
	"record":    groupRecord,
	"hook":      groupRecord,
	"emit":      groupRecord,
	"import":    groupRecord,
	"seal":      groupRecord,
	"request":   groupAsk,
	"respond":   groupAsk,
	"verify":    groupVerify,
	"get":       groupShow,
	"disclose":  groupShow,
	"permalink": groupShow,

	"bundle":      groupShow,
	"ask":         groupAsk,
	"show":        groupShow,
	"doctor":      groupSetUp,
	"key":         groupSetUp,
	"plugin":      groupSetUp,
	"profile":     groupSetUp,
	"store":       groupSetUp,
	"cll":         groupExpert,
	"commitment":  groupAsk,
	"countersign": groupExpert,
	"mailbox":     groupAsk,
	"http":        groupExpert,

	"cll append":             groupRecord,
	"cll verify":             groupVerify,
	"cll list":               groupShow,
	"cll checkpoint":         groupRecord,
	"cll checkpoint cadence": groupExpert,
	"cll checkpoint publish": groupExpert,
	"cll checkpoint status":  groupExpert,
	"cll checkpoint create":  groupRecord,

	"commitment find":    groupAsk,
	"commitment publish": groupExpert,

	"countersign request": groupAsk,
	"countersign verify":  groupVerify,

	"mailbox ask":   groupAsk,
	"mailbox inbox": groupAsk,
	"mailbox poll":  groupAsk,
	"mailbox reply": groupAsk,
	"mailbox key":   groupExpert,

	"http ask":  groupAsk,
	"http poll": groupAsk,
}

// applyHelpGroups groups the help of root and of every parent below it. A
// child's own GroupID wins over coreHelpGroup, and a parent whose groups the
// caller registered with AddGroup is left as the caller set it. `help` and
// `completion`, which cobra adds to the root when it executes, go under
// Expert.
func applyHelpGroups(root *cobra.Command) {
	root.SetHelpCommandGroupID(groupExpert)
	root.SetCompletionCommandGroupID(groupExpert)
	groupChildren(root, "", true)
}

func groupChildren(parent *cobra.Command, path string, isRoot bool) {
	for _, child := range parent.Commands() {
		groupChildren(child, strings.TrimSpace(path+" "+child.Name()), false)
	}
	if len(parent.Groups()) > 0 {
		return
	}
	children := parent.Commands()
	grouped := isRoot
	for _, child := range children {
		child.GroupID = cmp.Or(child.GroupID, coreHelpGroup[strings.TrimSpace(path+" "+child.Name())])
		if child.GroupID != "" {
			grouped = true
		}
	}
	if !grouped {
		return
	}
	visible := map[string]bool{}
	if isRoot {
		visible[groupExpert] = true // help and completion
	}
	for _, child := range children {
		child.GroupID = cmp.Or(child.GroupID, groupExpert)
		// cobra's help template lists `help` though IsAvailableCommand
		// leaves it out.
		if child.IsAvailableCommand() || child.Name() == "help" {
			visible[child.GroupID] = true
		}
	}
	known := map[string]bool{}
	for _, g := range helpGroups {
		known[g.ID] = true
		if visible[g.ID] {
			group := g
			parent.AddGroup(&group)
		}
	}
	// A hidden child is never listed, so its group is cleared when no
	// visible sibling shares it; cobra refuses a GroupID its parent lacks.
	// An unknown ID is left for cobra to refuse.
	for _, child := range children {
		if known[child.GroupID] && !visible[child.GroupID] {
			child.GroupID = ""
		}
	}
}
