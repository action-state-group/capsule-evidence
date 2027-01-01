// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

// coreForms are the plain forms of the core's commands, by command path. A
// form answers "" for a result it does not know, which then gets the generic
// form. A next step is named only where it follows from the command itself.
var coreForms = map[string]func(*cobra.Command, []byte) string{
	"key generate": func(_ *cobra.Command, result []byte) string {
		var r struct {
			Path   string `json:"signing_key_file"`
			Public string `json:"public_key"`
		}
		if json.Unmarshal(result, &r) != nil || r.Path == "" || r.Public == "" {
			return ""
		}
		return "Wrote a new key to " + r.Path + " (keep it private).\nPublic key: " + r.Public
	},
	"key show-public": func(_ *cobra.Command, result []byte) string {
		var r struct {
			Public string `json:"public_key"`
		}
		if json.Unmarshal(result, &r) != nil || r.Public == "" {
			return ""
		}
		return "Public key: " + r.Public
	},
	"profile create": savedProfile,
	"profile update": updatedProfile,
	"profile list": func(c *cobra.Command, result []byte) string {
		var r struct {
			Profiles *[]string `json:"profiles"`
		}
		if !readOnly(result, &r) || r.Profiles == nil {
			return ""
		}
		if len(*r.Profiles) == 0 {
			return "No profiles yet.\nNext: " + programName(c) + " profile create --help"
		}
		return strings.Join(*r.Profiles, "\n")
	},
	// An empty list is said, not left out.
	"plugin ls": func(_ *cobra.Command, result []byte) string {
		var r struct {
			Plugins *[]json.RawMessage `json:"plugins"`
			Refused []json.RawMessage  `json:"refused"`
		}
		if json.Unmarshal(result, &r) != nil || r.Plugins == nil || len(*r.Plugins) != 0 || len(r.Refused) != 0 {
			return ""
		}
		return "No plugins installed.\n" + genericForm(result)
	},
	"store init": func(_ *cobra.Command, result []byte) string {
		var r struct {
			Status string `json:"status"`
			LogID  string `json:"log_id"`
		}
		if !readOnly(result, &r) || r.Status != "initialized" || r.LogID == "" {
			return ""
		}
		return "The store is ready (log " + r.LogID + ")."
	},
	"publish": func(c *cobra.Command, result []byte) string {
		var r struct {
			ID       string          `json:"capsule_id"`
			State    string          `json:"state"`
			LogID    string          `json:"log_id"`
			Sequence json.Number     `json:"sequence"`
			Warning  json.RawMessage `json:"warning"`
		}
		// A warning leaves the entry's place in doubt: every field then.
		if json.Unmarshal(result, &r) != nil || r.ID == "" || r.State != "appended" || !empty(r.Warning) {
			return ""
		}
		return fmt.Sprintf("Recorded %s\nEntry %s of log %s.\nNext: %s cll checkpoint create %s", r.ID, r.Sequence, r.LogID, programName(c), profileArg(c))
	},
	"cll checkpoint create": func(c *cobra.Command, result []byte) string {
		var r struct {
			Checkpoint json.Number `json:"checkpoint"`
			Statement  string      `json:"statement"`
			LogID      string      `json:"log_id"`
		}
		if json.Unmarshal(result, &r) != nil || r.Checkpoint == "" || r.Statement == "" {
			return ""
		}
		return fmt.Sprintf("Checkpoint %s of log %s is signed.\nNext: %s bundle %s --root CAPSULE_ID --out FILE", r.Checkpoint, r.LogID, programName(c), profileArg(c))
	},
	"bundle":   wroteBundle,
	"disclose": wroteBundle,
}

// readOnly reads result into v, and is false when result has a field v lacks:
// a form for fewer fields would leave that one unsaid.
func readOnly[T any](result []byte, v *T) bool {
	decoder := json.NewDecoder(bytes.NewReader(result))
	decoder.DisallowUnknownFields()
	return decoder.Decode(v) == nil
}

// wroteBundle names the next step for a bundle written to --out. The result
// carries at most the records also opened, which stderr already says, as it
// names the file (sayWrote).
func wroteBundle(c *cobra.Command, result []byte) string {
	var r struct {
		AlsoOpened json.RawMessage `json:"also_opened"`
	}
	out, _ := c.Flags().GetString("out")
	// No command can name an unsafe path.
	if out == "" || out != terminalSafe(out) || !readOnly(result, &r) {
		return ""
	}
	return "Next: " + programName(c) + " verify --bundle " + shellWord(out)
}

// shellWord is s as one word of a printed command line.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9_./-]*$`)

// stepsPrinted marks a command that already printed the next lines to paste.
const stepsPrinted = "capsulectl/next-steps-printed"

func savedProfile(c *cobra.Command, result []byte) string {
	said, name := savedName(result)
	if said == "" || c.Annotations[stepsPrinted] != "" {
		return said
	}
	return said + "\nNext: " + programName(c) + " store init --profile " + name
}

// updatedProfile names no next step: the profile's store may be made already.
func updatedProfile(_ *cobra.Command, result []byte) string {
	said, _ := savedName(result)
	return said
}

// savedName says that a profile was saved, and its name.
func savedName(result []byte) (said, name string) {
	var r struct {
		Name   string `json:"profile"`
		Status string `json:"status"`
	}
	if !readOnly(result, &r) || r.Name == "" || r.Status != "saved" {
		return "", ""
	}
	return "Saved profile " + r.Name + ".", r.Name
}

// runAs is the root's annotation for the program as it was run.
const runAs = "capsulectl/run-as"

// noteRunAs keeps arg0, the path or name capsulectl was started by. Only
// capsulectl's own: a plugin that runs these commands was started by
// capsulectl, not by the person.
func noteRunAs(root *cobra.Command, name, arg0 string) {
	if name != "capsulectl" || arg0 == "" || arg0 != terminalSafe(arg0) {
		return
	}
	if root.Annotations == nil {
		root.Annotations = map[string]string{}
	}
	root.Annotations[runAs] = arg0
}

// programName is capsulectl as the person runs it, as one shell word.
func programName(c *cobra.Command) string {
	if arg0 := c.Root().Annotations[runAs]; arg0 != "" {
		return shellWord(arg0)
	}
	return "capsulectl"
}

// profileArg names the profile the command ran with, as typed.
func profileArg(c *cobra.Command) string {
	if name, _ := c.Flags().GetString("profile"); name != "" {
		return "--profile " + terminalSafe(name)
	}
	return "--profile NAME"
}
