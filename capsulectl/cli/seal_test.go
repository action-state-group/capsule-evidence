// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decisionRequest is requestFixture with extra top-level members spliced in.
func decisionRequest(t *testing.T, members string) []byte {
	t.Helper()
	base := string(requestFixture(t))
	return []byte(strings.Replace(base, `"payload"`, members+`"payload"`, 1))
}

func TestSealAcceptsDecisionIDAndVerifyCatchesATamperedOne(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	dir := t.TempDir()
	request, recordPath := filepath.Join(dir, "request.json"), filepath.Join(dir, "capsule.json")
	require.NoError(t, os.WriteFile(request, decisionRequest(t, `"decision_id":"decision-77",`), 0600))
	_, e := invoke(t, "", "seal", "--profile", p.Name, "--request", request, "--output", recordPath)
	require.NoError(t, e)
	record, e := readRecord(recordPath)
	require.NoError(t, e)
	var payload struct {
		DecisionID *string `json:"decision_id"`
		Effect     any     `json:"effect"`
	}
	require.NoError(t, json.Unmarshal(record.Capsule, &payload))
	require.NotNil(t, payload.DecisionID, "the id must reach the sealed capsule")
	assert.Equal(t, "decision-77", *payload.DecisionID)
	assert.Nil(t, payload.Effect, "a no-effect capsule")
	out, e := invoke(t, "", "verify", "--profile", p.Name, "--capsule", recordPath)
	require.NoError(t, e, out)

	require.True(t, bytes.Contains(record.Capsule, []byte("decision-77")))
	record.Capsule = bytes.Replace(record.Capsule, []byte("decision-77"), []byte("decision-78"), 1)
	tampered, e := json.Marshal(record)
	require.NoError(t, e)
	tamperedPath := filepath.Join(dir, "tampered.json")
	require.NoError(t, os.WriteFile(tamperedPath, tampered, 0600))
	_, e = invoke(t, "", "verify", "--profile", p.Name, "--capsule", tamperedPath)
	require.Error(t, e)
}

func TestParseRequestRefusesBadDecisionIDMembers(t *testing.T) {
	for name, members := range map[string]string{
		"null":            `"decision_id":null,`,
		"empty":           `"decision_id":"",`,
		"number":          `"decision_id":7,`,
		"array":           `"decision_id":[],`,
		"case variant":    `"DECISION_ID":"d-1",`,
		"case variant nl": `"Decision_Id":null,`,
		"duplicate":       `"decision_id":"d-1","decision_id":"d-2",`,
		"null then value": `"decision_id":null,"decision_id":"d-1",`,
	} {
		t.Run(name, func(t *testing.T) {
			_, e := ParseRequest(decisionRequest(t, members))
			require.ErrorIs(t, e, ErrInput)
			assert.NotContains(t, e.Error(), "d-1", "a refusal never repeats a value")
		})
	}
}

func TestParseRequestDecisionIDOnBothTheRequestAndTheCapsuleIsRefused(t *testing.T) {
	raw := strings.Replace(string(decisionRequest(t, `"decision_id":"d-1",`)), `"ActionID"`, `"DecisionID":"d-2","ActionID"`, 1)
	_, e := ParseRequest([]byte(raw))
	require.ErrorIs(t, e, ErrInput)
	assert.Contains(t, e.Error(), "set it in only one")
}

func TestParseRequestKeepsANestedNullDecisionIDAndRoundTrips(t *testing.T) {
	// An ordinary marshaled Request carries "DecisionID":null (no omitempty on
	// emit.Input), so a nested null stays accepted.
	r, e := ParseRequest(requestFixture(t))
	require.NoError(t, e)
	raw, e := json.Marshal(r)
	require.NoError(t, e)
	assert.Contains(t, string(raw), `"DecisionID":null`)
	_, e = ParseRequest(raw)
	require.NoError(t, e)

	// A merged top-level id marshals once, in the capsule, and reparses.
	r, e = ParseRequest(decisionRequest(t, `"decision_id":"d-1",`))
	require.NoError(t, e)
	require.NotNil(t, r.Capsule.DecisionID)
	assert.Equal(t, "d-1", *r.Capsule.DecisionID)
	raw, e = json.Marshal(r)
	require.NoError(t, e)
	assert.NotContains(t, string(raw), `"decision_id"`)
	_, e = ParseRequest(raw)
	require.NoError(t, e)
}

// A Request built in Go, not parsed, seals with its top-level DecisionID, and
// one that sets it in both places is refused.
func TestSealWithMergesADirectRequestsDecisionID(t *testing.T) {
	_, key := profileFixture(t)
	request, e := ParseRequest(requestFixture(t))
	require.NoError(t, e)
	id := "decision-direct"
	request.DecisionID = &id
	record, e := Seal(request, key)
	require.NoError(t, e)
	var payload struct {
		DecisionID string `json:"decision_id"`
	}
	require.NoError(t, json.Unmarshal(record.Capsule, &payload))
	assert.Equal(t, id, payload.DecisionID)

	other := "decision-other"
	request.Capsule.DecisionID = &other
	_, e = Seal(request, key)
	require.ErrorIs(t, e, ErrInput)
}

// The seal and emit help say what a request's top-level decision_id is, so the
// feature can be found from the tool (#1011).
func TestSealAndEmitHelpDescribeDecisionID(t *testing.T) {
	for _, verb := range []string{"seal", "emit"} {
		code, stdout, _ := runCapsulectl(t, verb, "--help")
		assert.Zero(t, code, verb)
		assert.Contains(t, stdout, `top-level "decision_id"`, verb)
		assert.Contains(t, stdout, "refused", verb)
	}
}

// `emit` is deprecated for `seal`: it still writes the record and the same
// output, says so on standard error, and is out of the help.
func TestEmitIsDeprecatedForSeal(t *testing.T) {
	_, help, _ := runCapsulectl(t, "help", "all")
	assert.NotRegexp(t, `(?m)^\s+emit\s`, help)
	assert.Regexp(t, `(?m)^\s+seal\s`, help)

	code, stdout, stderr := runCapsulectl(t, "emit")
	assert.NotZero(t, code)
	assert.NotContains(t, stdout, "deprecated")
	assert.Contains(t, stderr, "use `capsulectl seal --request <file> --output <file>`")
	assert.Contains(t, stderr, "will be removed after January 31, 2027")

	// A run that succeeds prints what `seal` prints, and the line once.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	dir := t.TempDir()
	request := filepath.Join(dir, "request.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0600))
	record := filepath.Join(dir, "capsule.json")
	code, stdout, stderr = runCapsulectl(t, "emit", "--profile", p.Name, "--request", request, "--seal-output", record)
	require.Zero(t, code, stderr)
	assert.Equal(t, "capsulectl: `capsulectl emit` is deprecated; use `capsulectl seal --request <file> --output <file>` (`emit` will be removed after January 31, 2027)\n", stderr)
	require.NoError(t, os.Remove(record))
	code, sealed, stderr := runCapsulectl(t, "seal", "--profile", p.Name, "--request", request, "--output", record)
	require.Zero(t, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, sealed, stdout)
}
