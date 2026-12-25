// SPDX-License-Identifier: Apache-2.0

// Command check-allowlist is a minimal check plugin (docs/CHECK-PLUGIN.md): it
// reads one check-plugin-input/v0 object on stdin and answers allow for an
// action named by --allow, ask_human for one named by --ask, and refuse for
// every other. Copy it into a trusted plugin root (~/.local/lib/capsulectl/plugins)
// and pin it with `capsulectl profile update --rules-checker FILE`
// where FILE holds {"command":["/abs/check-allowlist","--allow","a,b"],"protocol":"check-plugin/v0"}.
package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-allowlist", flag.ContinueOnError)
	fs.SetOutput(stderr)
	allow := fs.String("allow", "", "comma-separated action names to allow")
	ask := fs.String("ask", "", "comma-separated action names that need a person")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected positional arguments")
		return 2
	}
	var in struct {
		Schema string `json:"schema"`
		Action struct {
			Name string `json:"name"`
		} `json:"action"`
	}
	dec := jsontext.NewDecoder(stdin)
	if err := jsonv2.UnmarshalDecode(dec, &in); err != nil || in.Schema != "check-plugin-input/v0" || in.Action.Name == "" {
		fmt.Fprintln(stderr, "not a check-plugin-input/v0 object")
		return 2
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr, "not a check-plugin-input/v0 object")
		return 2
	}
	decision, code, text := "refuse", "not_on_allow_list", in.Action.Name+" is not on the allow-list"
	switch {
	case slices.Contains(parseList(*allow), in.Action.Name):
		decision, code, text = "allow", "on_allow_list", in.Action.Name+" is on the allow-list"
	case slices.Contains(parseList(*ask), in.Action.Name):
		decision, code, text = "ask_human", "needs_person", in.Action.Name+" needs a person's answer"
	}
	out := map[string]any{
		"schema":   "check-plugin-result/v0",
		"decision": decision,
		"reasons":  []map[string]string{{"code": code, "text": text}},
		"plugin":   map[string]string{"name": "allowlist", "version": version},
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

// parseList skips empty segments so unset flags and stray commas cannot match "".
func parseList(s string) []string {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}
