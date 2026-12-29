// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An extension kind the core does not read, a plugin's deal profile included
// (capsule-cli#428 step 5), is integrity-covered and listed uninterpreted. It
// adds no claim, so the verdict is the generic checks', and the line that says
// so names the kinds next to it (VALID is what this verifier checked, never
// alone).
func TestVerifyBundleListsAnExtensionItDoesNotReadAndSaysSo(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{
			"x-deal-v0":        map[string]interface{}{"sealed_report": "capsule-x"},
			"x-deal-v1":        map[string]interface{}{},
			"x-vendor-other/1": map[string]interface{}{},
		}
	})
	result, _, err := verifyAsPlugin(t, path)
	require.NoError(t, err)
	assert.Equal(t, "VALID", result["verdict"])
	kinds := map[string]string{}
	for _, raw := range result["extensions"].([]interface{}) {
		entry := raw.(map[string]interface{})
		kinds[entry["kind"].(string)] = entry["status"].(string)
	}
	assert.Equal(t, map[string]string{"x-deal-v0": "uninterpreted", "x-deal-v1": "uninterpreted", "x-vendor-other/1": "uninterpreted"}, kinds)
	assert.Equal(t, "Not checked: 3 parts of this file that this tool does not read (x-deal-v0, x-deal-v1, x-vendor-other/1). For a deal file, run capsulectl deal verify --bundle "+shellPath(path)+", which checks the deal's records (needs capsulectl from actionstate 0.47.0 or newer). Checked: the 1 record this file lists is unchanged since locked.", result["say"])
	assert.Equal(t, []interface{}{
		map[string]interface{}{"kind": "x-deal-v0"},
		map[string]interface{}{"kind": "x-deal-v1", "command": "capsulectl deal verify --bundle " + shellPath(path)},
		map[string]interface{}{"kind": "x-vendor-other/1"},
	}, result["not_read"])
}

// A bundle with no extension the core skips keeps the plain line.
func TestVerifyBundleSaysNothingExtraWithoutUninterpretedExtensions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := invoke(t, "", "verify", "--bundle", producedBundle(t, nil))
	require.NoError(t, err, out)
	result := decodeResult(t, out)
	assert.Equal(t, "Checked: unchanged since it was locked.", result["say"])
	assert.NotContains(t, result, "not_read")
}

// The cadence chain (x-cadence-witness/v0) is plugin-local: the core reads no
// witness or as-of claim from it. The extension is listed uninterpreted, and
// the witness claim stays what it is for a bundle with no receipt, never a
// pass (capsule-cli#428 step 5; the neutral form is
// parent-log-witness/v1, capsule-cli#608).
func TestVerifyBundleReadsNoWitnessClaimFromACadenceChain(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{
			"x-cadence-witness/v0": map[string]interface{}{"state": "witnessed", "receipts": []interface{}{map[string]interface{}{"ts_url": testWitness, "receipt_b64": "AA=="}}},
		}
	})
	result, err := verifyBundleOutput(t, path)
	require.ErrorIs(t, err, ErrPartial)
	witnesses := result["witnesses"].(map[string]interface{})
	assert.NotEqual(t, "pass", witnesses["status"])
	assert.Empty(t, witnesses["receipts"])
	assert.Nil(t, result["registered_at"])
	ext := result["extensions"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, "uninterpreted", ext["status"])
}

func decodeResult(t *testing.T, out string) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	return result
}

// The line names what was not read on a verdict that is not VALID too.
func TestVerifyNarrationNamesUninterpretedKindsOnEveryVerdict(t *testing.T) {
	result := map[string]any{"extensions": []any{map[string]any{"kind": "x-vendor/1", "status": "uninterpreted"}, map[string]any{"kind": "x-vendor/1", "status": "uninterpreted"}, map[string]any{"kind": "composed/v1", "status": "pass"}}}
	for _, err := range []error{ErrPartial, ErrBundleInvalid} {
		n := verifyNarration(&cobra.Command{}, result, err)
		assert.Contains(t, n.Say, "Not checked here: x-vendor/1, which this tool does not interpret", err.Error())
		assert.Equal(t, 1, strings.Count(n.Say, "x-vendor/1"), "each kind once")
	}
	assert.NotContains(t, verifyNarration(&cobra.Command{}, map[string]any{}, ErrPartial).Say, "Not checked here")
}

// An unread extension inside a composed member is named too: a valid
// composition must not hide it.
func TestUninterpretedKindsReachComposedMembers(t *testing.T) {
	result := map[string]any{
		"extensions": []any{map[string]any{"kind": "composed/v1", "status": "pass", "composed": map[string]any{
			"members": []any{
				map[string]any{"bundle": map[string]any{"extensions": []any{map[string]any{"kind": "x-vendor/2", "status": "uninterpreted"}}}},
				map[string]any{"bundle": map[string]any{"extensions": []any{map[string]any{"kind": "x-vendor/2", "status": "uninterpreted"}, map[string]any{"kind": "x-vendor/3", "status": "uninterpreted"}}}},
			}}}},
	}
	assert.Equal(t, []string{"x-vendor/2", "x-vendor/3"}, uninterpretedKinds(result))
}

// Only a bundle report's own extension entries count: a producer's body text
// that looks like one names no kind.
func TestUninterpretedKindsIgnoreProducerText(t *testing.T) {
	fake := map[string]any{"extensions": []any{map[string]any{"kind": "x-fake/1", "status": "uninterpreted"}}}
	result := map[string]any{
		"extensions": []any{map[string]any{"kind": "composed/v1", "status": "pass", "composed": map[string]any{
			"members": []any{map[string]any{"body": fake, "bundle": map[string]any{"extensions": []any{}}}}}}},
		"other": fake,
	}
	assert.Empty(t, uninterpretedKinds(result))
}

// A deal file (capsule-evidence#1395): the line says first what was not
// checked, then how many listed records were. A record that part holds
// can be altered and the verdict stays VALID; a failed check of a listed
// record keeps its own sentence, verdict and error, and names the command too.
func TestVerifyBundleSaysWhatItDidNotCheckInADealFile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	unread := func(path string) string {
		return "Not checked: 1 part of this file that this tool does not read (x-deal-v1). For a deal file, run capsulectl deal verify --bundle " + path + ", which checks the deal's records (needs capsulectl from actionstate 0.47.0 or newer)."
	}
	deal := func(held string) func(map[string]interface{}) {
		return func(v map[string]interface{}) {
			v["extensions"] = map[string]interface{}{"x-deal-v1": map[string]interface{}{"book": map[string]interface{}{"relied_on": held}}}
		}
	}
	for _, held := range []string{"as recorded", "altered"} {
		path := producedBundle(t, deal(held))
		result, _, err := verifyAsPlugin(t, path)
		require.NoError(t, err)
		assert.Equal(t, "VALID", result["verdict"])
		assert.Equal(t, unread(shellPath(path))+" Checked: the 1 record this file lists is unchanged since locked.", result["say"])
	}
	changed := producedBundle(t, func(v map[string]interface{}) {
		deal("as recorded")(v)
		records := v["records"].([]interface{})
		records[0].(map[string]interface{})["capsule_id"] = strings.Repeat("0", 64)
	})
	out, err := invoke(t, "", "verify", "--bundle", changed)
	require.ErrorIs(t, err, ErrBundleInvalid, out)
	result := decodeResult(t, out)
	assert.Equal(t, "INVALID", result["verdict"])
	say := result["say"].(string)
	assert.True(t, strings.HasPrefix(say, "This file was changed after it was locked."), say)
	assert.True(t, strings.HasSuffix(say, unread(shellPath(changed))), say)
}

// The deal line on outcomes a one-record bundle does not reach.
func TestDealLineCountsRecordsAndKeepsOtherOutcomesFirst(t *testing.T) {
	part := func(kind string) map[string]any { return map[string]any{"kind": kind, "status": "uninterpreted"} }
	result := map[string]any{
		"extensions":      []any{part("x-deal-v1"), part("x-vendor/1")},
		"record_identity": map[string]any{"a": "passed", "b": "passed"},
	}
	const unread = "Not checked: 2 parts of this file that this tool does not read (x-deal-v1, x-vendor/1). For a deal file, run capsulectl deal verify --bundle <file>, which checks the deal's records (needs capsulectl from actionstate 0.47.0 or newer)."
	assert.Equal(t, unread+" Checked: the 2 records this file lists are unchanged since locked.", verifyNarration(&cobra.Command{}, result, nil).Say)
	incomplete := VerifyNarration(&cobra.Command{}, result, ErrPartial).Say
	assert.True(t, strings.HasSuffix(incomplete, unread), incomplete)
	assert.False(t, strings.HasPrefix(incomplete, "Not checked: 2 parts"), incomplete)
	assert.NotContains(t, incomplete, "unchanged since locked")

	// A deal part inside a composed member only: the file is not a deal file.
	member := map[string]any{"extensions": []any{map[string]any{"kind": "composed/v1", "status": "pass", "composed": map[string]any{
		"members": []any{map[string]any{"bundle": map[string]any{"extensions": []any{part("x-deal-v1")}}}},
	}}}}
	assert.Contains(t, verifyNarration(&cobra.Command{}, member, nil).Say, "Not checked here: x-deal-v1,")

	// A pack that words these with a placeholder they do not get.
	pack := BuiltinWording()
	entries := maps.Clone(pack.Entries)
	entries["say.verify.deal_command"] = "Run {tool}."
	entries["say.verify.deal_unchanged"] = "All {records} fine."
	pack.Entries = entries
	assert.Equal(t, unread+" Checked: the 2 records this file lists are unchanged since locked.",
		dealSay(pack, result, []string{"x-deal-v1", "x-vendor/1"}, "say.verify.unchanged", nil, "unused", dealVerify("")))

	// An outcome line the pack cannot word (empty here) keeps the built-in one.
	say := dealSay(pack, result, []string{"x-deal-v1", "x-vendor/1"}, "say.verify.changed", nil, "", dealVerify(""))
	assert.True(t, strings.HasPrefix(say, "This file was changed"), say)
	assert.True(t, strings.HasSuffix(say, unread), say)
}

// A deal file that carries payloads says those contents were not checked, then
// names the command that checks them.
func TestDealLineSaysTheCarriedContentsWereNotChecked(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{
			"evidencebook/payloads": map[string]interface{}{strings.Repeat("0", 64): "e30"},
			"x-deal-v1":             map[string]interface{}{},
		}
	})
	result, _, err := verifyAsPlugin(t, path)
	require.NoError(t, err)
	assert.Equal(t, "VALID", result["verdict"])
	assert.Equal(t, "Not checked: the contents this file carries. If one of them was replaced, this tool does not notice. (2 parts this tool does not read: evidencebook/payloads, x-deal-v1.) For a deal file, run capsulectl deal verify --bundle "+shellPath(path)+", which checks the deal's records (needs capsulectl from actionstate 0.47.0 or newer). Checked: the 1 record this file lists is unchanged since locked.", result["say"])
}

// Any kind ending in "/payloads" carries contents; a name that only holds the
// word does not.
func TestDealLineMatchesAPayloadsKindByItsSuffix(t *testing.T) {
	const carried = "Not checked: the contents this file carries."
	for kind, want := range map[string]bool{"vendor/payloads": true, "vendor/payloads/v1": false, "vendor-payloads": false} {
		result := map[string]any{"extensions": []any{
			map[string]any{"kind": "x-deal-v1", "status": "uninterpreted"},
			map[string]any{"kind": kind, "status": "uninterpreted"},
		}}
		say := verifyNarration(&cobra.Command{}, result, nil).Say
		assert.Equal(t, want, strings.HasPrefix(say, carried), "%s: %s", kind, say)
	}
}

// Every entry to the assessment returns the report `verify --bundle` prints, so
// each carries not_read, and a kind a reader consumes is not in it.
func TestAssessBundleListsWhatWasNotRead(t *testing.T) {
	value := bundleWithExtensions(t, "x-deal-v1", "x-vendor/1")
	_, report := BundleVerdict(value, nil)
	assert.Equal(t, []notReadPart{{Kind: "x-deal-v1", Command: dealVerify("")}, {Kind: "x-vendor/1"}}, report["not_read"])
	_, _, report, err := assessWith(t, value, &fakeReader{name: "r", read: map[string]fakeRead{"x-vendor/1": {entry: ExtensionEntry{Status: "pass", Fields: []ExtensionField{{Name: "n", Value: json.RawMessage("1e400")}}}}}})
	require.NoError(t, err)
	assert.Equal(t, []notReadPart{{Kind: "x-deal-v1", Command: dealVerify("")}}, report["not_read"])
}

// The command names the file the user gave, quoted where a shell would split
// or expand it.
func TestDealVerifyNamesThePathAsAShellReadsIt(t *testing.T) {
	for path, want := range map[string]string{
		"":                  "<file>",
		"deals/keep-1.json": "deals/keep-1.json",
		"my deal.json":      "'my deal.json'",
		"a'b;$x.json":       `'a'\''b;$x.json'`,
		"~/keep.json":       "'~/keep.json'",
	} {
		assert.Equal(t, "capsulectl deal verify --bundle "+want, dealVerify(path), path)
	}
}

// verifyAsPlugin verifies path as a plugin's own verb does, over the core's
// assessor: the line names what that did not read, and no plugin is run.
func verifyAsPlugin(t *testing.T, path string) (map[string]interface{}, string, error) {
	t.Helper()
	verb := NarrateByOutcome(&cobra.Command{Use: "verify", SilenceUsage: true, SilenceErrors: true, RunE: func(c *cobra.Command, _ []string) error {
		return VerifyBundleFileWith(c, path, nil)
	}}, VerifyNarration)
	verb.Flags().String("bundle", path, "")
	verb.SetArgs([]string{})
	var printed bytes.Buffer
	verb.SetOut(&printed)
	err := verb.Execute()
	return decodeResult(t, printed.String()), printed.String(), err
}

// shellPath is path as the command writes it.
func shellPath(path string) string {
	return strings.TrimPrefix(dealVerify(path), "capsulectl deal verify --bundle ")
}

// A file name a shell would split reads the same in the line and in not_read,
// for a plugin that passes the path itself.
func TestDealCommandQuotesTheFileNameEverywhere(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	raw, err := os.ReadFile(producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{"x-deal-v1": map[string]interface{}{}}
	}))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "bob's deal.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	const quoted = `bob'\''s deal.json'`

	check := func(out string) {
		result := decodeResult(t, out)
		command := result["not_read"].([]interface{})[0].(map[string]interface{})["command"].(string)
		assert.True(t, strings.HasSuffix(command, quoted), command)
		assert.Contains(t, verifyNarration(&cobra.Command{}, result, nil).Say, "run "+command+", which checks")
	}
	result, printed, err := verifyAsPlugin(t, path)
	require.NoError(t, err)
	check(printed)
	assert.Contains(t, result["say"], quoted)
}
