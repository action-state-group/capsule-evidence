package cli

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

// coreForms are the plain forms of the core's commands, by command path. A
// form answers "" for a result it does not know, which then gets the generic
// form. A next step is named only where it follows from the command itself.
var coreForms = map[string]func(*cobra.Command, map[string]any) string{
	"key generate": func(_ *cobra.Command, r map[string]any) string {
		path, public := text(r, "signing_key_file"), text(r, "public_key")
		if path == "" || public == "" {
			return ""
		}
		return "Wrote a new key to " + path + " (keep it private).\nPublic key: " + public
	},
	"key show-public": func(_ *cobra.Command, r map[string]any) string {
		if public := text(r, "public_key"); public != "" {
			return "Public key: " + public
		}
		return ""
	},
	"profile create": savedProfile,
	"profile update": savedProfile,
	"profile list": func(_ *cobra.Command, r map[string]any) string {
		names, ok := r["profiles"].([]any)
		if !ok || len(r) != 1 {
			return ""
		}
		if len(names) == 0 {
			return "No profiles yet.\nNext: capsulectl profile create --help"
		}
		lines := make([]string, len(names))
		for i, name := range names {
			lines[i] = fmt.Sprint(name)
		}
		return strings.Join(lines, "\n")
	},
	// An empty list is said, not left out.
	"plugin ls": func(_ *cobra.Command, r map[string]any) string {
		plugins, ok := r["plugins"].([]any)
		refused, _ := r["refused"].([]any)
		if !ok || len(plugins) != 0 || len(refused) != 0 {
			return ""
		}
		return "No plugins installed.\n" + genericForm(r)
	},
	"store init": func(c *cobra.Command, r map[string]any) string {
		if text(r, "status") != "initialized" || len(r) != 2 {
			return ""
		}
		return "The store is ready (log " + text(r, "log_id") + ").\nNext: capsulectl publish " + profileArg(c) + " --request FILE"
	},
	"publish": func(c *cobra.Command, r map[string]any) string {
		id, state := text(r, "capsule_id"), text(r, "state")
		// A warning leaves the entry's place in doubt: every field then.
		if id == "" || state != "appended" || !empty(r["warning"]) {
			return ""
		}
		return fmt.Sprintf("Recorded %s\nEntry %v of log %s.\nNext: capsulectl cll checkpoint create %s", id, r["sequence"], text(r, "log_id"), profileArg(c))
	},
	"cll checkpoint create": func(c *cobra.Command, r map[string]any) string {
		if r["checkpoint"] == nil || text(r, "statement") == "" {
			return ""
		}
		return fmt.Sprintf("Checkpoint %v of log %s is signed.\nNext: capsulectl bundle %s --root CAPSULE_ID --out FILE", r["checkpoint"], text(r, "log_id"), profileArg(c))
	},
	"bundle":   wroteBundle,
	"disclose": wroteBundle,
}

// wroteBundle names the next step for a bundle written to --out. The result
// carries at most the notice about older readers, which stderr already says.
func wroteBundle(c *cobra.Command, r map[string]any) string {
	out, _ := c.Flags().GetString("out")
	if _, noticed := r["reader_notice"]; out == "" || len(r) > 1 || len(r) == 1 && !noticed {
		return ""
	}
	if out != terminalSafe(out) {
		// No command can name it safely.
		return "Wrote " + terminalSafe(out) + "."
	}
	return "Wrote " + out + ".\nNext: capsulectl verify --bundle " + shellWord(out)
}

// shellWord is s as one word of a printed command line.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./][A-Za-z0-9_./-]*$`)

func savedProfile(_ *cobra.Command, r map[string]any) string {
	name := text(r, "profile")
	if name == "" || text(r, "status") != "saved" || len(r) != 2 {
		return ""
	}
	return "Saved profile " + name + ".\nNext: capsulectl store init --profile " + name
}

func text(r map[string]any, key string) string {
	s, _ := r[key].(string)
	return s
}

// profileArg names the profile the command ran with, as typed.
func profileArg(c *cobra.Command) string {
	if name, _ := c.Flags().GetString("profile"); name != "" {
		return "--profile " + terminalSafe(name)
	}
	return "--profile NAME"
}
