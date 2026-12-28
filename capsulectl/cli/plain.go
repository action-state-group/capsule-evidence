package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// A person at a terminal reads a result as a few plain lines; a program gets
// the JSON object (capsule-evidence#1503). Captured output is JSON as it was,
// byte for byte. A program that runs commands inside a terminal asks for the
// JSON with --result-json or CAPSULECTL_JSON=1.
const (
	resultJSONFlag = "result-json"
	resultJSONEnv  = "CAPSULECTL_JSON"
)

// resultCommand is the command whose result is being held.
var resultCommand atomic.Pointer[cobra.Command]

// plainForms holds the forms plugins and others register (PlainForm).
var plainForms sync.Map // *cobra.Command -> func(map[string]any) string

// PlainForm registers what a person at a terminal reads for cmd's result, in
// place of the JSON. form gets the result's own fields, numbers as
// json.Number, and every text in them already safe to print. It says nothing
// the fields do not. An empty answer means the generic form.
func PlainForm(cmd *cobra.Command, form func(result map[string]any) string) {
	plainForms.Store(cmd, form)
}

func wantsJSON(cmd *cobra.Command) bool {
	if os.Getenv(resultJSONEnv) == "1" {
		return true
	}
	// The command's own reading of its flags decides: there "--result-json"
	// may be the value of another flag. A command line that failed before the
	// flags were read is read here with the command's flags (one routed by the
	// profile's owner has flag parsing off until then). A plugin's flags are
	// not known here.
	if cmd != nil && cmd.Annotations[pluginAnnotation] == "" {
		if !cmd.Flags().Parsed() && len(os.Args) > 0 {
			flags := pflag.NewFlagSet(cmd.Name(), pflag.ContinueOnError)
			flags.SetOutput(io.Discard)
			flags.ParseErrorsAllowlist.UnknownFlags = true
			flags.AddFlagSet(cmd.Flags())
			flags.AddFlagSet(cmd.InheritedFlags())
			_ = flags.Parse(os.Args[1:])
		}
		flag := cmd.Flag(resultJSONFlag)
		return flag != nil && flag.Value.String() == "true"
	}
	if len(os.Args) == 0 {
		return false
	}
	_, on := takeResultJSON(os.Args[1:])
	return on
}

// plainResult is the plain lines for text, one result object. It is false when
// text is anything else, which is then written as it is.
func plainResult(cmd *cobra.Command, text []byte) (string, bool) {
	trimmed := bytes.TrimRight(text, "\n")
	if bytes.ContainsRune(trimmed, '\n') {
		return "", false
	}
	var result map[string]any
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	if decoder.Decode(&result) != nil || result["spec_version"] != "capsule-cli-result/v1" {
		return "", false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", false
	}
	delete(result, "spec_version")
	delete(result, "voice")
	result = safeValue(result).(map[string]any)

	var out string
	if form, ok := plainForms.Load(cmd); ok {
		out = form.(func(map[string]any) string)(result)
	} else if form := coreForms[strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")]; form != nil {
		out = form(cmd, result)
	}
	if out == "" {
		out = genericForm(result)
	} else if failed := failureLines(result); failed != "" {
		// A form for a success never drops a reason the result also carries.
		out += "\n" + failed
	}
	return strings.TrimRight(out, "\n") + "\n", true
}

// safeValue escapes what a terminal would act on in every text of v, keys
// included. A new line inside a text is kept as an indented continuation, so
// it cannot pass for a line of its own.
func safeValue(v any) any {
	switch v := v.(type) {
	case string:
		lines := strings.Split(v, "\n")
		for i := range lines {
			lines[i] = terminalSafe(lines[i])
		}
		return strings.Join(lines, "\n    ")
	case []any:
		for i := range v {
			v[i] = safeValue(v[i])
		}
		return v
	case map[string]any:
		safe := make(map[string]any, len(v))
		for k, item := range v {
			safe[terminalSafe(k)] = safeValue(item)
		}
		return safe
	default:
		return v
	}
}

func label(key string) string { return strings.ReplaceAll(key, "_", " ") }

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		for _, item := range v {
			if !empty(item) {
				return false
			}
		}
		return true
	}
	return false
}

// writeValue writes one field as indented "name: value" lines, all of it.
func writeValue(b *strings.Builder, indent, name string, v any) {
	if empty(v) {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		fmt.Fprintf(b, "%s%s:\n", indent, name)
		for _, k := range sortedKeys(v) {
			writeValue(b, indent+"  ", label(k), v[k])
		}
	case []any:
		if !slices.ContainsFunc(v, func(item any) bool { _, ok := item.(map[string]any); return ok }) {
			texts := make([]string, len(v))
			for i, item := range v {
				texts[i] = fmt.Sprint(item)
			}
			fmt.Fprintf(b, "%s%s: %s\n", indent, name, strings.Join(texts, ", "))
			return
		}
		fmt.Fprintf(b, "%s%s:\n", indent, name)
		for i, item := range v {
			writeValue(b, indent+"  ", fmt.Sprint(i+1), item)
		}
	default:
		fmt.Fprintf(b, "%s%s: %v\n", indent, name, v)
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// reasonKeys are the fields that say why something was refused, not checked or
// in doubt.
var reasonKeys = []string{"error", "errors", "failed", "findings", "issue", "issues", "not_checked", "problems", "reason", "refused", "warning", "warnings"}

// failureLines is every reason the result carries, at any depth.
func failureLines(result map[string]any) string {
	var b strings.Builder
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(v) {
				name := strings.TrimSpace(path + " " + label(k))
				if slices.Contains(reasonKeys, k) {
					writeValue(&b, "", name, v[k])
					continue
				}
				walk(name, v[k])
			}
		case []any:
			for _, item := range v {
				walk(path, item)
			}
		}
	}
	walk("", result)
	return strings.TrimRight(b.String(), "\n")
}

// genericForm is the form of a result with none of its own: what it says, with
// every reason, or else every field.
func genericForm(result map[string]any) string {
	if say, _ := result["say"].(string); say != "" {
		if failed := failureLines(result); failed != "" {
			return say + "\n" + failed
		}
		return say
	}
	var b strings.Builder
	for _, k := range sortedKeys(result) {
		writeValue(&b, "", label(k), result[k])
	}
	if b.Len() == 0 {
		return "Done."
	}
	return b.String()
}
