// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// actionsOf is the actions named in a printed failure object.
func actionsOf(t *testing.T, stdout string) []string {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &obj), stdout)
	assert.NoError(t, resultSchema(t).Validate(obj), stdout)
	list, ok := obj["available_actions"].([]any)
	require.True(t, ok, "available_actions is a list, never null: %s", stdout)
	out := []string{}
	for _, a := range list {
		out = append(out, a.(map[string]any)["action"].(string))
	}
	return out
}

// A failure whose error names a local command carries that command in
// available_actions (capsule-evidence#1042), with the R1 fields and exit code
// the failure always had.
func TestFailureOffersTheLocalCommandItNames(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	for _, tc := range []struct {
		name    string
		args    []string
		class   string
		message string
		actions []string
	}{
		{"missing profile", []string{"record", "action"}, "invalid_input", "record action needs --profile NAME (see `capsulectl profile list`)", []string{"profile list"}},
		{"unknown profile", []string{"get", "--profile", "nope", "--capsule-id", "ab"}, "invalid_input", "see `capsulectl profile list`", []string{"profile list"}},
		{"unknown command", []string{"status"}, "invalid_input", "`capsulectl plugin ls` lists the installed ones", []string{"plugin ls", "help"}},
		{"verify a missing file", []string{"verify", "--bundle", "/nonexistent.json"}, "invalid_input", "input file not found: /nonexistent.json", []string{}},
		{"verify with a file argument", []string{"verify", "/nonexistent.json"}, "invalid_input", "verify takes no positional arguments (got 1); every input is a --flag, see --help", []string{"help"}},
		{"unknown flag", []string{"verify", "--bogus"}, "invalid_input", "see --help", []string{"help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, _ := runCapsulectl(t, tc.args...)
			assert.Equal(t, 2, code, "exit code is unchanged")
			var obj map[string]any
			require.NoError(t, json.Unmarshal([]byte(stdout), &obj), stdout)
			assert.Equal(t, tc.class, obj["error_class"])
			assert.Contains(t, obj["error"], tc.message)
			if tc.name != "unknown command" {
				assert.NotContains(t, obj["error"], "unknown command", "verify and record say what is wrong, not that the verb is unknown")
			}
			assert.Equal(t, tc.actions, actionsOf(t, stdout))
		})
	}
}

// `status` is a plugin verb: its unknown-command line is the one that really
// says so.
func TestUnknownVerbOfAPluginStillSaysUnknownCommand(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	_, stdout, _ := runCapsulectl(t, "status")
	assert.Contains(t, stdout, "unknown command")
}

func TestUninitializedStoreOffersStoreInit(t *testing.T) {
	out, code := runFailing(t, func(*cobra.Command) error { return notInitialized("it has no log \"x\"") })
	assert.Equal(t, 1, code)
	assert.Equal(t, []string{"store init"}, actionsOf(t, out))
	assert.Contains(t, out, `"error_class":"not_set_up"`)
}

// Only the producer's own typed actions are offered. A command a caller typed
// into a name, an error that names none and a hint that does not say --help
// offer nothing.
func TestAvailableActionsNeverComeFromErrorText(t *testing.T) {
	for name, err := range map[string]error{
		"quoted command in a caller's name": InputError("\"capsulectl profile list\" is not a plugin name"),
		"no command named":                  InputError("flag --x needs a value"),
		"hint without actions":              Hint(ErrConflict, "capsulectl plugin ls"),
		"one argument expected":             OneArg(&cobra.Command{Use: "x"}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			out, _ := runFailing(t, func(*cobra.Command) error { return err })
			assert.Equal(t, []string{}, actionsOf(t, out))
		})
	}
	// The real command: the caller's name is quoted and nothing is offered.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	_, stdout, _ := runCapsulectl(t, "plugin", "remove", "capsulectl profile list")
	assert.Equal(t, []string{}, actionsOf(t, stdout))
}

// A hint joined into a longer chain keeps its actions, whatever the class
// of the failure.
func TestJoinedHintKeepsItsActions(t *testing.T) {
	out, _ := runFailing(t, func(*cobra.Command) error {
		return errors.Join(HintActions(errPluginStopped, "plugin x could not be started; check it with `capsulectl plugin ls`", actionPluginLs), errPluginNotStarted)
	})
	assert.Equal(t, []string{"plugin ls"}, actionsOf(t, out))
	assert.Contains(t, out, `"error_class":"operation_failed"`)
}

// commandNames are the local commands and flag a hint can offer; a message
// that names one without passing it as an action drifts from this file.
var offeredByHint = []string{"`capsulectl profile list`", "`capsulectl plugin ls`", "capsulectl store init", "run 'store init'", "--help"}

// helperBuiltReasons are the reasons built by a helper, not written as a
// literal at the call: each is checked by its own test above.
var helperBuiltReasons = map[string]bool{"jsonDecodeError": true, "unknownCommandError": true, "refusedPluginError": true}

// TestHintsNameTheirActions fails when a message literal handed to
// InputError or Hint names one of the commands above but the call does not
// pass its action, so the producers cannot drift from the failure object.
func TestHintsNameTheirActions(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			if fn != nil && helperBuiltReasons[fn.Name.Name] {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := exprName(call.Fun)
				if callee != "inputError" && callee != "hint" {
					return true
				}
				var lits []string
				for _, a := range call.Args {
					ast.Inspect(a, func(m ast.Node) bool {
						if lit, ok := m.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							s, _ := strconv.Unquote(lit.Value)
							lits = append(lits, s)
						}
						return true
					})
				}
				for _, s := range lits {
					for _, want := range offeredByHint {
						if strings.Contains(s, want) {
							t.Errorf("%s: %s names %s but passes no action: use InputErrorActions or HintActions", fset.Position(call.Pos()), callee, want)
						}
					}
				}
				return true
			})
		}
	}
}

// A joined chain offers the actions of the hint the error line shows, not of
// a later one.
func TestOnlyTheShownHintOffersActions(t *testing.T) {
	out, _ := runFailing(t, func(*cobra.Command) error {
		return errors.Join(InputError("flag --x needs a value"), InputErrorActions("see `capsulectl profile list`", actionProfileList))
	})
	assert.Equal(t, []string{}, actionsOf(t, out))
}

func TestJSONDecodeOffersHelpOnlyWhenItNamesIt(t *testing.T) {
	var v struct{ A string }
	for name, tc := range map[string]struct {
		in      string
		actions []string
	}{
		"unknown field": {`{"b":1}`, []string{"help"}},
		"syntax":        {`{,}`, []string{}},
		"wrong type":    {`{"A":1}`, []string{}},
		"empty":         {``, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			d := json.NewDecoder(strings.NewReader(tc.in))
			d.DisallowUnknownFields()
			e := d.Decode(&v)
			require.Error(t, e)
			out, _ := runFailing(t, func(*cobra.Command) error { return jsonDecodeError("--in", e) })
			assert.Equal(t, tc.actions, actionsOf(t, out))
		})
	}
}

// A refusal that ends in its own fix does not name `plugin ls`.
func TestPluginRefusalOffersPluginLsOnlyWithItsNextStep(t *testing.T) {
	plain := refusedPluginError("x", []refusedPlugin{{Path: "/p/capsulectl-x", Reason: "it did not answer"}})
	require.Error(t, plain)
	out, _ := runFailing(t, func(*cobra.Command) error { return plain })
	assert.Equal(t, []string{"plugin ls"}, actionsOf(t, out))
	fixed := refusedPluginError("x", []refusedPlugin{{Path: "/p/capsulectl-x", Reason: "/p/capsulectl-x is on a path another user could change (/p); fix: chmod go-w /p"}})
	require.Error(t, fixed)
	out, _ = runFailing(t, func(*cobra.Command) error { return fixed })
	assert.Equal(t, []string{}, actionsOf(t, out))
}

func TestJSONDecodeFallbackOffersHelp(t *testing.T) {
	out, _ := runFailing(t, func(*cobra.Command) error { return jsonDecodeError("--in", errors.New("decode failed")) })
	assert.Equal(t, []string{"help"}, actionsOf(t, out))
}
