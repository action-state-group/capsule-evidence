package cli

import (
	"strings"

	"github.com/spf13/cobra"
)

// The help groups follow the five verbs the skills teach (check before you
// act, record what was done, ask for evidence, verify what you get, show a
// record), with every other command under Expert. Grouping only orders
// `--help`; it hides nothing (capsule-cli#712).
const (
	groupCheck  = "check"
	groupRecord = "record"
	groupAsk    = "ask"
	groupVerify = "verify"
	groupShow   = "show"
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
	{ID: groupExpert, Title: "Expert:"},
}

// coreHelpGroup is the one place a core command's group is set, keyed by its
// path under the root. The verbs follow the skill's verb table
// (skills/capsulectl/SKILL.md, "The five verbs") and the per-command table
// of capsule-cli#713. A parent whose subcommands serve one verb takes that
// verb; a parent whose subcommands serve several is Expert at the root, and
// its own help is grouped by the rows under it. A parent not listed here
// keeps one plain list. Any child left out of a grouped parent, a discovered
// plugin included, is put under Expert.
var coreHelpGroup = map[string]string{
	"publish":    groupRecord,
	"record":     groupRecord,
	"emit":       groupRecord,
	"seal":       groupRecord,
	"result":     groupRecord, // result build
	"verify":     groupVerify,
	"settlement": groupVerify, // settlement status
	"get":        groupShow,
	"disclose":   groupShow,
	"permalink":  groupShow,

	"bundle":      groupExpert,
	"discover":    groupExpert,
	"doctor":      groupExpert,
	"map":         groupExpert,
	"calibration": groupExpert,
	"contract":    groupExpert,
	"judge":       groupExpert,
	"key":         groupExpert,
	"plugin":      groupExpert,
	"profile":     groupExpert,
	"store":       groupExpert,
	"cll":         groupExpert,
	"commitment":  groupExpert,
	"countersign": groupExpert,
	"mailbox":     groupExpert,

	"cll append":     groupRecord,
	"cll verify":     groupVerify,
	"cll list":       groupShow,
	"cll checkpoint": groupExpert,

	"commitment find":    groupAsk,
	"commitment publish": groupExpert,

	"countersign request": groupAsk,
	"countersign verify":  groupVerify,

	"mailbox ask":   groupAsk,
	"mailbox inbox": groupAsk,
	"mailbox poll":  groupAsk,
	"mailbox reply": groupAsk,
	"mailbox key":   groupExpert,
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
		if child.GroupID == "" {
			child.GroupID = coreHelpGroup[strings.TrimSpace(path+" "+child.Name())]
		}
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
		if child.GroupID == "" {
			child.GroupID = groupExpert
		}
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
