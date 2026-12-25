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
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
)

const version = "0.1.0"

func main() {
	allow := flag.String("allow", "", "comma-separated action names to allow")
	ask := flag.String("ask", "", "comma-separated action names that need a person")
	flag.Parse()
	var in struct {
		Schema string `json:"schema"`
		Action struct {
			Name string `json:"name"`
		} `json:"action"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil || in.Schema != "check-plugin-input/v0" {
		fmt.Fprintln(os.Stderr, "not a check-plugin-input/v0 object")
		os.Exit(2)
	}
	decision, code, text := "refuse", "not_on_allow_list", in.Action.Name+" is not on the allow-list"
	switch {
	case slices.Contains(strings.Split(*allow, ","), in.Action.Name):
		decision, code, text = "allow", "on_allow_list", in.Action.Name+" is on the allow-list"
	case slices.Contains(strings.Split(*ask, ","), in.Action.Name):
		decision, code, text = "ask_human", "needs_person", in.Action.Name+" needs a person's answer"
	}
	out := map[string]any{
		"schema":   "check-plugin-result/v0",
		"decision": decision,
		"reasons":  []map[string]string{{"code": code, "text": text}},
		"plugin":   map[string]string{"name": "allowlist", "version": version},
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(1)
	}
}
