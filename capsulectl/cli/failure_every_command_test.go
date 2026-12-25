// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// R4.1 (evidencebook#2426): every documented capsulectl command's failure
// paths print exactly one object that validates against the published
// capsule-cli-result/v1 schema. The commands are read from the CLI's own
// tree, so a new command is covered the day it is added.

// publishedResultSchemaSHA256 pins the schema bytes the check validates
// against: the file served as
// https://agentactioncapsule.org/schemas/capsule-cli-result-v1.json. A change
// to the schema is a one-way door: it moves this pin in the same pull request.
const publishedResultSchemaSHA256 = "c03debb950bbde5bee0f271ddbb91e329b0877297dbfec09c49e47387e9694fd"

func TestResultSchemaIsThePublishedOne(t *testing.T) {
	raw, err := os.ReadFile("../schemas/capsule-cli-result-v1.json")
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	assert.Equal(t, publishedResultSchemaSHA256, hex.EncodeToString(sum[:]))
}

// failureObjects decodes what a failed command printed and returns an error
// unless it is exactly one object that validates as a failure result.
func checkOneFailureObject(t *testing.T, stdout string) error {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	var objects []map[string]any
	for {
		var obj map[string]any
		if err := dec.Decode(&obj); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("stdout is not a stream of JSON objects (%v): %q", err, stdout)
		}
		objects = append(objects, obj)
	}
	if len(objects) != 1 {
		return fmt.Errorf("want exactly one object, got %d: %q", len(objects), stdout)
	}
	if err := resultSchema(t).Validate(objects[0]); err != nil {
		return fmt.Errorf("object does not validate as a result: %w", err)
	}
	if err := failureSchema(t).Validate(objects[0]); err != nil {
		return fmt.Errorf("object does not validate as a failure: %w", err)
	}
	return nil
}

// commandPaths lists every runnable command of the CLI's own tree, the
// default help and completion commands cobra adds at execute included.
func commandPaths() [][]string {
	root, _ := buildTree(false, nil)
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	var paths [][]string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c != root && c.Runnable() {
			paths = append(paths, strings.Fields(strings.TrimPrefix(c.CommandPath(), root.Name()+" ")))
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	return paths
}

// Each command is run with two uniform failing inputs: a flag no command
// has, and a profile that does not exist with no other argument. Every
// command fails the first way; a failed run must print one valid object.
func TestEveryCommandFailurePrintsOneValidObject(t *testing.T) {
	paths := commandPaths()
	require.Greater(t, len(paths), 30, "the tree was not enumerated: %v", paths)
	for _, path := range paths {
		name := strings.Join(path, " ")
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("CAPSULE_PROFILE", "")
			for i, tail := range [][]string{{"--no-such-flag-r41"}, {"--profile", "r41-missing-profile"}} {
				code, stdout, stderr := runCapsulectl(t, append(append([]string{}, path...), tail...)...)
				if i == 0 {
					require.NotZero(t, code, "%s: an unknown flag must fail every command", name)
				}
				if code == 0 {
					continue // a missing profile is not a failure for this command (profile list)
				}
				assert.NoError(t, checkOneFailureObject(t, stdout), "%s %v (exit %d, stderr %q)", name, tail, code, stderr)
			}
		})
	}
}

// The check itself rejects two objects, none and an object that is not a failure.
func TestFailureCheckRejectsABadOutput(t *testing.T) {
	good := `{"spec_version":"capsule-cli-result/v1","voice":"error","hold":true,"say":"x","error":"x","error_class":"operation_failed","requirement":"other","reason":"x","retryable":false,"available_actions":[]}`
	assert.NoError(t, checkOneFailureObject(t, good+"\n"))
	assert.Error(t, checkOneFailureObject(t, good+"\n"+good+"\n"), "two objects")
	assert.Error(t, checkOneFailureObject(t, ""), "no object")
	assert.Error(t, checkOneFailureObject(t, `{"spec_version":"capsule-cli-result/v1","voice":"error","error":"x"}`+"\n"), "an old-style failure")
	assert.Error(t, checkOneFailureObject(t, "plain text\n"), "not JSON")
}

func runExtra(t *testing.T, extra *cobra.Command, args ...string) (int, string, string) {
	t.Helper()
	root, _ := buildTree(false, []*cobra.Command{extra})
	root.SetArgs(args)
	var stderr bytes.Buffer
	f, err := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	code := runTo(t.Context(), root, "capsulectl", f, &stderr)
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	return code, string(b), stderr.String()
}

// The four producers of a failure object, each seeded.
func TestFailureProducerCategories(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	t.Run("core fallback: the command printed nothing", func(t *testing.T) {
		code, out, _ := runExtra(t, &cobra.Command{Use: "r41", RunE: func(*cobra.Command, []string) error { return ErrConflict }}, "r41")
		assert.Equal(t, 5, code)
		require.NoError(t, checkOneFailureObject(t, out))
		assert.Contains(t, out, `"error_class":"conflict"`)
	})

	t.Run("command-specific: verify prints its report and the fields join it", func(t *testing.T) {
		path := producedBundle(t, func(b map[string]interface{}) {
			b["records"].([]interface{})[0].(map[string]interface{})["operator"] = "someone-else"
		})
		code, out, _ := runCapsulectl(t, "verify", "--bundle", path)
		assert.Equal(t, 1, code)
		require.NoError(t, checkOneFailureObject(t, out))
		assert.Contains(t, out, `"verdict":"INVALID"`, "the command's own report is the object that carries the fields")
	})

	t.Run("plugin: one that fails without a word gets the core's object", func(t *testing.T) {
		writeLauncher(t, pluginRoot(t), "capsulectl-guard", strings.Replace(fakePlugin, `echo "guard ran: $*"`, "exit 1", 1), 0o755)
		code, out, _ := runCapsulectl(t, "guard", "decide")
		assert.Equal(t, 1, code)
		require.NoError(t, checkOneFailureObject(t, out))
	})

	t.Run("plugin: one that spoke for itself is not spoken for again", func(t *testing.T) {
		own := `{"spec_version":"capsule-cli-result/v1","voice":"error","hold":true,"say":"no","error":"no","error_class":"refused","requirement":"other","reason":"no","retryable":false,"available_actions":[]}`
		writeLauncher(t, pluginRoot(t), "capsulectl-guard", strings.Replace(fakePlugin, `echo "guard ran: $*"`, "echo '"+own+"'; exit 8", 1), 0o755)
		code, out, _ := runCapsulectl(t, "guard", "decide")
		assert.Equal(t, 8, code)
		require.NoError(t, checkOneFailureObject(t, out))
		assert.JSONEq(t, own, out, "the plugin's object passes through")
	})

	t.Run("narration-exempt: a producer that prints its own object", func(t *testing.T) {
		own := map[string]any{"voice": "error", "hold": true, "say": "no", "error": "no",
			"error_class": "alarm", "requirement": "other", "reason": "no", "retryable": false, "available_actions": []any{}}
		exempt := &cobra.Command{Use: "r41", Annotations: map[string]string{NarrationExempt: "true"}}
		exempt.AddCommand(&cobra.Command{Use: "watch", RunE: func(c *cobra.Command, _ []string) error {
			if err := Output(c, own); err != nil {
				return err
			}
			return ErrAlarm
		}})
		code, out, stderr := runExtra(t, exempt, "r41", "watch")
		assert.Equal(t, 6, code, stderr)
		require.NoError(t, checkOneFailureObject(t, out), stderr)
	})

	t.Run("narration-exempt: a silent one gets no object from the core", func(t *testing.T) {
		exempt := &cobra.Command{Use: "r41", Annotations: map[string]string{NarrationExempt: "true"}}
		exempt.AddCommand(&cobra.Command{Use: "watch", RunE: func(*cobra.Command, []string) error { return ErrAlarm }})
		code, out, stderr := runExtra(t, exempt, "r41", "watch")
		assert.Equal(t, 6, code)
		assert.Empty(t, out, "an operator command keeps its plain line and no object")
		assert.NotEmpty(t, stderr)
	})
}
