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
	"profile update": savedProfile,
	"profile list": func(_ *cobra.Command, result []byte) string {
		var r struct {
			Profiles *[]string `json:"profiles"`
		}
		if !readOnly(result, &r) || r.Profiles == nil {
			return ""
		}
		if len(*r.Profiles) == 0 {
			return "No profiles yet.\nNext: capsulectl profile create --help"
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
	"store init": func(c *cobra.Command, result []byte) string {
		var r struct {
			Status string `json:"status"`
			LogID  string `json:"log_id"`
		}
		if !readOnly(result, &r) || r.Status != "initialized" || r.LogID == "" {
			return ""
		}
		return "The store is ready (log " + r.LogID + ").\nNext: capsulectl publish " + profileArg(c) + " --request FILE"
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
		return fmt.Sprintf("Recorded %s\nEntry %s of log %s.\nNext: capsulectl cll checkpoint create %s", r.ID, r.Sequence, r.LogID, profileArg(c))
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
		return fmt.Sprintf("Checkpoint %s of log %s is signed.\nNext: capsulectl bundle %s --root CAPSULE_ID --out FILE", r.Checkpoint, r.LogID, profileArg(c))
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
// carries at most the notice about older readers and the records also opened,
// which stderr already says, as it names the file (sayWrote).
func wroteBundle(c *cobra.Command, result []byte) string {
	var r struct {
		ReaderNotice json.RawMessage `json:"reader_notice"`
		AlsoOpened   json.RawMessage `json:"also_opened"`
	}
	out, _ := c.Flags().GetString("out")
	// No command can name an unsafe path.
	if out == "" || out != terminalSafe(out) || !readOnly(result, &r) {
		return ""
	}
	return "Next: capsulectl verify --bundle " + shellWord(out)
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
	var r struct {
		Name   string `json:"profile"`
		Status string `json:"status"`
	}
	if !readOnly(result, &r) || r.Name == "" || r.Status != "saved" {
		return ""
	}
	if c.Annotations[stepsPrinted] != "" {
		return "Saved profile " + r.Name + "."
	}
	return "Saved profile " + r.Name + ".\nNext: capsulectl store init --profile " + r.Name
}

// profileArg names the profile the command ran with, as typed.
func profileArg(c *cobra.Command) string {
	if name, _ := c.Flags().GetString("profile"); name != "" {
		return "--profile " + terminalSafe(name)
	}
	return "--profile NAME"
}
