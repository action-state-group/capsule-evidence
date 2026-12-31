// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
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

// plainFormFlag is the hidden flag that carries a command's registered form
// (PlainForm). The command itself holds the form, so both are collected
// together even when the form refers to the command; a map keyed by command
// would keep every command tree ever built. No command line can name a flag
// that starts with "=".
const plainFormFlag = "=plain-form"

// plainFormValue is that flag's value: the form and the failure fields it
// covers, never set or printed.
type plainFormValue struct {
	form   func(result []byte) string
	covers []string
}

func (plainFormValue) Set(string) error { return nil }
func (plainFormValue) String() string   { return "" }
func (plainFormValue) Type() string     { return "plain-form" }

// plainFormsMu guards registering and reading forms.
var plainFormsMu sync.Mutex

// PlainForm registers what a person at a terminal reads for cmd's result, in
// place of the JSON. form gets the result's own fields as one JSON object,
// every text in it already safe to print. It says nothing the fields do not.
// An empty answer means the generic form.
func PlainForm(cmd *cobra.Command, form func(result []byte) string) {
	PlainFormCovering(cmd, form)
}

// PlainFormCovering is PlainForm for a form that already says some of the
// result's failure fields in words: each of covers is such a field's JSON
// path, arrays not counted ("rules.findings"), and it is not printed again
// after the form's lines. Every other one still is. It panics on a path that
// is not a failure field of its own: one that ends in another name, or lies
// inside a failure field.
func PlainFormCovering(cmd *cobra.Command, form func(result []byte) string, covers ...string) {
	for _, path := range covers {
		// A field inside another failure field is printed with that one whole.
		names := strings.Split(path, ".")
		isReason := func(name string) bool { return slices.Contains(reasonKeys, name) }
		if !isReason(names[len(names)-1]) || slices.ContainsFunc(names[:len(names)-1], isReason) {
			panic("capsulectl: PlainFormCovering: " + path + " is no failure field")
		}
	}
	value := plainFormValue{form, covers}
	plainFormsMu.Lock()
	defer plainFormsMu.Unlock()
	if flag := cmd.Flags().Lookup(plainFormFlag); flag != nil {
		flag.Value = value
		return
	}
	cmd.Flags().AddFlag(&pflag.Flag{Name: plainFormFlag, Hidden: true, Value: value})
}

func registeredForm(cmd *cobra.Command) func(result []byte) string {
	return registeredValue(cmd).form
}

func registeredValue(cmd *cobra.Command) plainFormValue {
	plainFormsMu.Lock()
	defer plainFormsMu.Unlock()
	if flag := cmd.Flags().Lookup(plainFormFlag); flag != nil {
		if value, ok := flag.Value.(plainFormValue); ok {
			return value
		}
	}
	return plainFormValue{}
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
	trimmed := bytes.TrimSpace(text)
	if bytes.ContainsRune(trimmed, '\n') || !json.Valid(trimmed) {
		return "", false
	}
	fields := objectOf(trimmed)
	if textOf(fields["spec_version"]) != "capsule-cli-result/v1" {
		return "", false
	}
	delete(fields, "spec_version")
	delete(fields, "voice")
	result := safeObject(fields)

	var out string
	var covers []string
	if own := registeredValue(cmd); own.form != nil {
		out, covers = own.form(result), own.covers
	} else if form := coreForms[strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")]; form != nil {
		out = form(cmd, result)
	}
	if out == "" {
		out = genericForm(result)
	} else if failed := failureLines(result, covers...); failed != "" {
		// A form for a success never drops a reason the result also carries.
		out += "\n" + failed
	}
	return strings.TrimRight(out, "\n") + "\n", true
}

// The result is walked as the JSON it is: a value's first byte says what it
// is, and a number is printed with the digits it was written with.
func isObject(v json.RawMessage) bool { return len(v) > 0 && v[0] == '{' }
func isArray(v json.RawMessage) bool  { return len(v) > 0 && v[0] == '[' }

// objectOf is v's fields, or none when v is not an object.
func objectOf(v []byte) map[string]json.RawMessage {
	var fields map[string]json.RawMessage
	if !isObject(v) || json.Unmarshal(v, &fields) != nil {
		return nil
	}
	return fields
}

func itemsOf(v json.RawMessage) []json.RawMessage {
	var items []json.RawMessage
	if !isArray(v) || json.Unmarshal(v, &items) != nil {
		return nil
	}
	return items
}

// textOf is v's text, or "" when v is not a string.
func textOf(v json.RawMessage) string {
	var text string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &text) != nil {
		return ""
	}
	return text
}

// shown is a value that is not an object, as a line prints it.
func shown(v json.RawMessage) string {
	if len(v) > 0 && v[0] == '"' {
		return textOf(v)
	}
	return string(v)
}

// encode writes back what was read from valid JSON, which cannot fail.
func encode[T string | []json.RawMessage | map[string]json.RawMessage](v T) json.RawMessage {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(v) != nil {
		return nil
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// safeValue escapes what a terminal would act on in every text of v, keys
// included. A new line inside a text is kept as an indented continuation, so
// it cannot pass for a line of its own.
func safeValue(v json.RawMessage) json.RawMessage {
	switch {
	case isObject(v):
		return safeObject(objectOf(v))
	case isArray(v):
		items := itemsOf(v)
		for i := range items {
			items[i] = safeValue(items[i])
		}
		return encode(items)
	case len(v) > 0 && v[0] == '"':
		lines := strings.Split(textOf(v), "\n")
		for i := range lines {
			lines[i] = terminalSafe(lines[i])
		}
		return encode(strings.Join(lines, "\n    "))
	}
	return v
}

func safeObject(fields map[string]json.RawMessage) json.RawMessage {
	safe := make(map[string]json.RawMessage, len(fields))
	for k, v := range fields {
		safe[terminalSafe(k)] = safeValue(v)
	}
	return encode(safe)
}

func label(key string) string { return strings.ReplaceAll(key, "_", " ") }

func empty(v json.RawMessage) bool {
	switch {
	case isObject(v):
		for _, item := range objectOf(v) {
			if !empty(item) {
				return false
			}
		}
		return true
	case isArray(v):
		return len(itemsOf(v)) == 0
	}
	return len(v) == 0 || string(v) == "null" || string(v) == `""`
}

// writeValue writes one field as indented "name: value" lines, all of it.
func writeValue(b *strings.Builder, indent, name string, v json.RawMessage) {
	if empty(v) {
		return
	}
	switch {
	case isObject(v):
		fmt.Fprintf(b, "%s%s:\n", indent, name)
		fields := objectOf(v)
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			writeValue(b, indent+"  ", label(k), fields[k])
		}
	case isArray(v):
		items := itemsOf(v)
		nested := func(item json.RawMessage) bool { return isObject(item) || isArray(item) }
		if !slices.ContainsFunc(items, nested) {
			texts := make([]string, len(items))
			for i, item := range items {
				texts[i] = shown(item)
			}
			fmt.Fprintf(b, "%s%s: %s\n", indent, name, strings.Join(texts, ", "))
			return
		}
		fmt.Fprintf(b, "%s%s:\n", indent, name)
		for i, item := range items {
			writeValue(b, indent+"  ", strconv.Itoa(i+1), item)
		}
	default:
		fmt.Fprintf(b, "%s%s: %s\n", indent, name, shown(v))
	}
}

// reasonKeys are the fields that say why something was refused, not checked or
// in doubt.
var reasonKeys = []string{"error", "errors", "failed", "findings", "issue", "issues", "not_checked", "problems", "reason", "refused", "warning", "warnings"}

// inWords is the sentence for a reason a person would otherwise read as a
// code, or "". witness_receipt_absent is agent-action-capsule's finding when a
// checkpoint has no list of receipts or an empty one. A receipt is not a
// countersignature, so the sentence names only the receipt.
func inWords(name string, v json.RawMessage) string {
	items := itemsOf(v)
	if name == "witnesses findings" && len(items) == 1 && textOf(items[0]) == "witness_receipt_absent" {
		return "No witness receipt was found in this file's checkpoint receipt list."
	}
	return ""
}

// failureLines is every reason the result carries, at any depth, but the
// fields at the covered paths.
func failureLines(result json.RawMessage, covered ...string) string {
	var b strings.Builder
	var walk func(path, at string, v json.RawMessage)
	walk = func(path, at string, v json.RawMessage) {
		fields := objectOf(v)
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			key := strings.TrimPrefix(at+"."+k, ".")
			if slices.Contains(covered, key) {
				continue
			}
			name := strings.TrimSpace(path + " " + label(k))
			if words := inWords(name, fields[k]); words != "" {
				b.WriteString(words + "\n")
				continue
			}
			if slices.Contains(reasonKeys, k) {
				writeValue(&b, "", name, fields[k])
				continue
			}
			walk(name, key, fields[k])
		}
		for _, item := range itemsOf(v) {
			walk(path, at, item)
		}
	}
	walk("", "", result)
	return strings.TrimRight(b.String(), "\n")
}

// genericForm is the form of a result with none of its own: what it says, with
// every reason, or else every field.
func genericForm(result json.RawMessage) string {
	fields := objectOf(result)
	if say := textOf(fields["say"]); say != "" {
		if failed := failureLines(result); failed != "" {
			return say + "\n" + failed
		}
		return say
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		writeValue(&b, "", label(k), fields[k])
	}
	if b.Len() == 0 {
		return "Done."
	}
	return b.String()
}
