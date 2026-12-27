// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The second extension point of docs/EXTENSION-SEAM.md: a capsulectl-<name>
// plugin that runs after the work reads a record through the core, writes its
// result as a capsule-seal-request/v1 chained to that record, and has
// `publish` seal it. The core knows no plugin by name: the launcher below is a
// script outside this package, found on a trusted root.
const afterWorkLauncher = `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"after","vendor":"example","version":"1.0.0","plugin_api":"cli-plugin/v1","subcommands":["run"]}'
  exit 0
fi
# after run SUBJECT_CAPSULE_ID: read the subject, answer, publish the result.
subject="$2"
"$CAPSULECTL_BIN" get --profile agent --capsule-id "$subject" --raw --output "$TMPDIR_AFTER/subject.json" >/dev/null || exit 1
cat > "$TMPDIR_AFTER/request.json" <<JSON
{"spec_version":"capsule-seal-request/v1",
 "capsule":{"ActionID":"after-result","ActionType":"fyi","Operator":"example-operator","Developer":"example-developer","Timestamp":"2026-12-15T00:00:00Z"},
 "chain":{"parent_capsule_id":"$subject","relation":"confirms"},
 "payload":{"kind":"example-result/v0","subject":"$subject","result":"recorded"}}
JSON
"$CAPSULECTL_BIN" publish --profile agent --request "$TMPDIR_AFTER/request.json"
`

// capsulectl, built once per test run, in a folder TestMain removes.
var (
	capsulectlBinDir  string
	capsulectlBinOnce sync.Once
	capsulectlBinErr  error
)

func buildCapsulectl(t *testing.T) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	capsulectlBinOnce.Do(func() {
		if capsulectlBinDir, capsulectlBinErr = os.MkdirTemp("", "capsulectl-bin-"); capsulectlBinErr != nil {
			return
		}
		build := exec.Command(goTool, "build", "-o", filepath.Join(capsulectlBinDir, "capsulectl"), "../cmd/capsulectl")
		build.Env = append(os.Environ(), "GOFLAGS=")
		if output, err := build.CombinedOutput(); err != nil {
			capsulectlBinErr = fmt.Errorf("build failed: %w\n%s", err, output)
		}
	})
	require.NoError(t, capsulectlBinErr)
	return filepath.Join(capsulectlBinDir, "capsulectl")
}

func removeCapsulectlBinary() {
	if capsulectlBinDir != "" {
		os.RemoveAll(capsulectlBinDir)
	}
}

func TestAfterWorkPluginResultIsSealedByPublishAndVerifies(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	rig := newCheckRig(t, nil)
	scratch := t.TempDir()
	t.Setenv("TMPDIR_AFTER", scratch)
	t.Setenv("CAPSULECTL_BIN", buildCapsulectl(t))
	writeLauncher(t, rig.root, "capsulectl-after", afterWorkLauncher, 0o755)

	// The work: any record of the profile's log.
	request := filepath.Join(scratch, "work.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0o600))
	out, err := invoke(t, "", "publish", "--profile", "agent", "--request", request)
	require.NoError(t, err, out)
	var work Publication
	require.NoError(t, json.Unmarshal([]byte(out), &work))

	// The plugin runs through core dispatch and its result is published.
	out, err = invoke(t, "", "after", "run", work.CapsuleID)
	require.NoError(t, err, out)
	var result Publication
	require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &result))
	assert.Equal(t, "appended", result.State)
	assert.NotEqual(t, work.CapsuleID, result.CapsuleID)

	// The sealed result names the record it is about and passes verify.
	assertChainedTo(t, result.CapsuleID, work.CapsuleID)
}

// assertChainedTo reads a sealed capsule from the profile's log, checks it
// verifies, and checks that its signed chain names parent: the payload also
// carries the id, so only the capsule's own chain member proves the link.
func assertChainedTo(t *testing.T, id, parent string) {
	t.Helper()
	got := filepath.Join(t.TempDir(), "sealed.json")
	_, err := invoke(t, "", "get", "--profile", "agent", "--capsule-id", id, "--raw", "--output", got)
	require.NoError(t, err)
	rec, err := readRecord(got)
	require.NoError(t, err)
	var capsule struct {
		Chain struct {
			Parent   string `json:"parent_capsule_id"`
			Relation string `json:"relation"`
		} `json:"chain"`
	}
	require.NoError(t, json.Unmarshal(rec.Capsule, &capsule))
	assert.Equal(t, parent, capsule.Chain.Parent)
	assert.Equal(t, "confirms", capsule.Chain.Relation)
	out, err := invoke(t, "", "verify", "--profile", "agent", "--capsule", got)
	require.NoError(t, err, out)
	assert.Contains(t, out, "passed")
}

const seamVectors = "../schemas/extension-seam-vectors/"

func memberNames(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// The before-the-action point: a real conforming plugin's sealed answer has
// the members the vector names, nested answer included.
func TestExtensionSeamBeforeAnswerVector(t *testing.T) {
	rig := newCheckRig(t, nil)
	bin := rig.plugin(t, "checker", "cat >/dev/null; echo '"+allowAnswer+"'\n")
	pin := filepath.Join(t.TempDir(), "pin.json")
	b, _ := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "timeout": "2s"})
	require.NoError(t, os.WriteFile(pin, b, 0o600))
	_, err := invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pin)
	require.NoError(t, err)
	result, err := rig.act(t)
	require.NoError(t, err)
	sealed := rig.payloadOf(t, result["answer_capsule_id"].(string))

	want, err := os.ReadFile(seamVectors + "before-answer-allow.json")
	require.NoError(t, err)
	got, _ := json.Marshal(sealed)
	assert.Equal(t, memberNames(t, want), memberNames(t, got))
	var wantM, gotM map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(want, &wantM))
	require.NoError(t, json.Unmarshal(got, &gotM))
	assert.Equal(t, memberNames(t, wantM["answer"]), memberNames(t, gotM["answer"]))
	assert.JSONEq(t, string(wantM["answer"]), string(gotM["answer"]), "the plugin's answer is sealed verbatim")
}

// The after-the-work point: every request vector parses and seals, a request
// naming a real record verifies, and each invalid one is refused.
func TestExtensionSeamAfterRequestVectors(t *testing.T) {
	rig := newCheckRig(t, nil)
	_ = rig
	scratch := t.TempDir()
	work := filepath.Join(scratch, "work.json")
	require.NoError(t, os.WriteFile(work, requestFixture(t), 0o600))
	out, err := invoke(t, "", "publish", "--profile", "agent", "--request", work)
	require.NoError(t, err, out)
	var subject Publication
	require.NoError(t, json.Unmarshal([]byte(out), &subject))

	files, err := filepath.Glob(seamVectors + "*.json")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	refusedBecause := map[string]string{
		"invalid-after-request-wrong-version.json":        "spec_version must be capsule-seal-request/v1",
		"invalid-after-request-unknown-member.json":       "extra",
		"invalid-after-request-chain-without-parent.json": "chain parent capsule id must be 64 lowercase hex",
		"invalid-after-request-float-payload.json":        "forbids floating-point values",
	}
	placeholder := regexp.MustCompile(`<id of the record the result is about>`)
	for _, f := range files {
		name := filepath.Base(f)
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		req := filepath.Join(scratch, name)
		require.NoError(t, os.WriteFile(req, placeholder.ReplaceAll(raw, []byte(subject.CapsuleID)), 0o600))
		switch {
		case strings.HasPrefix(name, "before-answer-"):
		case strings.HasPrefix(name, "after-request-"):
			out, err := invoke(t, "", "publish", "--profile", "agent", "--request", req)
			require.NoError(t, err, name+": "+out)
			var res Publication
			require.NoError(t, json.Unmarshal([]byte(out), &res))
			assert.Equal(t, "appended", res.State, name)
			assertChainedTo(t, res.CapsuleID, subject.CapsuleID)
		case strings.HasPrefix(name, "invalid-after-request-"):
			_, err := invoke(t, "", "publish", "--profile", "agent", "--request", req)
			require.Error(t, err, name)
			require.NotEmpty(t, refusedBecause[name], name+" needs its expected refusal")
			assert.Contains(t, SafeError(err), refusedBecause[name], name)
		default:
			t.Errorf("vector %s has an unknown prefix", name)
		}
	}
}

// Donated material carries no judgment framing: the seam is neutral.
func TestExtensionSeamDocAndVectorsCarryNoJudgmentWords(t *testing.T) {
	words := regexp.MustCompile(`(?i)\b(judge[sd]?|judging|judgment|judgement|verdict|calibration)\b`)
	files, err := filepath.Glob(seamVectors + "*")
	require.NoError(t, err)
	files = append(files, "../docs/EXTENSION-SEAM.md")
	for _, f := range files {
		raw, err := os.ReadFile(f)
		require.NoError(t, err, f)
		assert.Empty(t, words.FindAllString(string(raw), -1), f)
	}
}
