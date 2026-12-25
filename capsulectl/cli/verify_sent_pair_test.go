// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sentPairFile writes the {record, agent_input} file a profile's plugin writes
// for an offer, a decline or a cancellation. The core reads none of its
// members, so the kind is only a label in agent_input.
func sentPairFile(t *testing.T, kind, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), kind+".json")
	body := `{"record":{"capsule_id":"x","signature":"00","key_id":"00"},"agent_input":{"kind":"` + kind + `","note":"` + extra + `"}}`
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	return path
}

// A plugin stand-in whose verify refuses a file that says TAMPERED, as the
// deal verifier refuses a pair whose agent_input is not the record committed.
func verifyingLauncher(name string) string {
	return `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"` + name + `","vendor":"action-state-group","version":"test","plugin_api":"cli-plugin/v1"}'
  exit 0
fi
for a in "$@"; do
  case "$a" in --capsule=*) f="${a#--capsule=}";; esac
done
if grep -q TAMPERED "$f"; then
  echo "capsulectl-` + name + `: sent file verification failed" >&2
  exit 1
fi
echo "ran capsulectl-` + name + `: $* | profile=$CAPSULECTL_PROFILE"
`
}

// Each kind of sent pair reaches the owner plugin's verify, the one verifier
// of the pair, with the profile it was asked under.
func TestVerifyCapsuleHandsASentPairToTheLogOwner(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-deal", verifyingLauncher("deal"), 0o755)
	p := ownedProfile(t, "jsonl", "deal")
	for _, kind := range []string{"offer", "decline", "cancellation"} {
		t.Run(kind, func(t *testing.T) {
			file := sentPairFile(t, kind, "ok")
			out, err := invoke(t, "", "verify", "--profile", p.Name, "--capsule", file)
			require.NoError(t, err, out)
			assert.Contains(t, out, "ran capsulectl-deal: verify --capsule="+file)
			assert.Contains(t, out, "profile="+p.Name)
		})
	}
}

// The owner's verdict is the core's: a pair that does not verify there fails
// here with the plugin's exit status, never a pass.
func TestVerifyCapsuleReturnsTheOwnersRefusalOfATamperedSentPair(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-deal", verifyingLauncher("deal"), 0o755)
	p := ownedProfile(t, "jsonl", "deal")
	file := sentPairFile(t, "offer", "TAMPERED")
	out, err := invoke(t, "", "verify", "--profile", p.Name, "--capsule", file)
	require.Error(t, err)
	var exit *PluginExit
	require.True(t, errors.As(err, &exit), "the plugin's exit is the verdict: %v", err)
	assert.Equal(t, 1, exit.Code)
	assert.NotContains(t, out, "ran capsulectl-deal")
}

// With no plugin to hand it to, the pair is reported as not checked here and
// the command that checks it is named: partial, never passed.
func TestVerifyCapsuleNamesTheVerifierOfASentPairItDoesNotCheck(t *testing.T) {
	pluginRoot(t)
	file := sentPairFile(t, "offer", "ok")
	for name, p := range map[string]Profile{
		"core-owned profile": ownedProfile(t, "jsonl", LogCLL),
		"owner's own process": func() Profile {
			p := ownedProfile(t, "jsonl", "deal")
			previous := runningPlugin
			runningPlugin = "deal"
			t.Cleanup(func() { runningPlugin = previous })
			return p
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := invoke(t, "", "verify", "--profile", p.Name, "--capsule", file)
			require.ErrorIs(t, err, ErrPartial)
			assert.Contains(t, out, `"shape":"sent-pair"`)
			assert.Contains(t, out, "not_performed: checked by capsulectl deal verify --capsule "+file)
			assert.NotContains(t, out, "passed")

			code, _, stderr := runCapsulectl(t, "verify", "--profile", p.Name, "--capsule", file)
			assert.Equal(t, 3, code)
			assert.Equal(t, "capsulectl: verification incomplete: a sent pair is not checked here\n", stderr)
		})
	}
}

// A file with the pair's members and a wrapper's is no pair: still refused.
func TestVerifyCapsuleKeepsRefusingAMixedFile(t *testing.T) {
	pluginRoot(t)
	p := ownedProfile(t, "jsonl", LogCLL)
	path := filepath.Join(t.TempDir(), "mixed.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"record":{},"agent_input":{},"capsule_id":"x"}`), 0o644))
	_, err := invoke(t, "", "verify", "--profile", p.Name, "--capsule", path)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "is neither shape")
}

// pluginResultLine is the one-line result a stand-in plugin speaks for itself,
// as the deal verifier does: its own voice and say, once.
const pluginRefusalLine = `{"error":"sent file verification failed","hold":true,"say":"The plugin own words.","spec_version":"capsule-cli-result/v1","voice":"error"}`
const pluginPassLine = `{"say":"The plugin own pass.","sent_pair":"passed","voice":"report"}`

func speakingLauncher(name string) string {
	return `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"` + name + `","vendor":"action-state-group","version":"test","plugin_api":"cli-plugin/v1"}'
  exit 0
fi
for a in "$@"; do
  case "$a" in --capsule=*) f="${a#--capsule=}";; esac
done
if grep -q TAMPERED "$f"; then
  echo '` + pluginRefusalLine + `'
  exit 1
fi
echo '` + pluginPassLine + `'
`
}

// memberCount counts a JSON object's top-level members by name, repeats
// included, which decoding into a map would hide.
func memberCount(t *testing.T, line string) map[string]int {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	tok, err := dec.Token()
	require.NoError(t, err)
	require.Equal(t, json.Delim('{'), tok)
	counts := map[string]int{}
	for dec.More() {
		key, err := dec.Token()
		require.NoError(t, err)
		counts[key.(string)]++
		var skip json.RawMessage
		require.NoError(t, dec.Decode(&skip))
	}
	return counts
}

// A forwarded verify prints what the plugin printed run directly: each
// member once, byte for byte, for a refusal and for a pass (capsule-cli#679).
func TestVerifyCapsuleForwardPrintsThePluginsOwnOutput(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-deal", speakingLauncher("deal"), 0o755)
	p := ownedProfile(t, "jsonl", "deal")
	for name, tc := range map[string]struct {
		extra, direct string
		code          int
	}{
		"refusal": {"TAMPERED", pluginRefusalLine, 1},
		"pass":    {"ok", pluginPassLine, 0},
	} {
		t.Run(name, func(t *testing.T) {
			file := sentPairFile(t, "offer", tc.extra)
			out, err := invoke(t, "", "verify", "--profile", p.Name, "--capsule", file)
			if tc.code == 0 {
				require.NoError(t, err, out)
			} else {
				var exit *PluginExit
				require.ErrorAs(t, err, &exit)
				assert.Equal(t, tc.code, exit.Code)
			}
			assert.Equal(t, tc.direct+"\n", out)
			for member, n := range memberCount(t, strings.TrimSpace(out)) {
				assert.Equal(t, 1, n, "%s appears once", member)
			}
		})
	}
}
