// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func failureDefSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile("../schemas/capsule-cli-result-v1.json")
	require.NoError(t, err)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("capsule-cli-result-v1.json", doc))
	schema, err := c.Compile("capsule-cli-result-v1.json#/$defs/failure")
	require.NoError(t, err)
	return schema
}

// A Go surface outside package cli (an MCP tool result, an HTTP error body)
// builds the R1 failure object with FailureResult (action-state-group/
// capsule-evidence#1046). The shared fixture is InputError("x") and its exact
// object: no extra key, one of status or error_class, never narration or policy.
func TestFailureResultExactObjectFromOutsideThePackage(t *testing.T) {
	got := cli.FailureResult(cli.InputError("x"))
	assert.Equal(t, map[string]any{
		"spec_version":      "capsule-cli-result/v1",
		"error":             "x",
		"error_class":       "invalid_input",
		"requirement":       "input",
		"reason":            "Something in the request was not right.",
		"retryable":         false,
		"available_actions": []any{},
	}, got)
	assert.NoError(t, failureDefSchema(t).Validate(got))
}

func TestFailureResultOfEvidenceMissingIsAStatusNotAClass(t *testing.T) {
	got := cli.FailureResult(cli.ErrPending)
	assert.Equal(t, "UNRESOLVED", got["status"])
	assert.NotContains(t, got, "error_class")
	assert.Equal(t, true, got["retryable"])
	assert.NoError(t, failureDefSchema(t).Validate(got))
}

// A hint that names local commands offers exactly those commands.
func TestFailureResultOffersTheHintsActions(t *testing.T) {
	got := cli.FailureResult(cli.InputErrorActions("no profile yet", "profile list", "help"))
	assert.Equal(t, []any{
		map[string]any{"action": "profile list"},
		map[string]any{"action": "help"},
	}, got["available_actions"])
	assert.NoError(t, failureDefSchema(t).Validate(got))
}

// A raw upstream error is masked: no text of it reaches any field, and it
// offers no action.
func TestFailureResultMasksARawUpstreamError(t *testing.T) {
	raw := errors.New("Error 1045 (28000): Access denied for user 'root'@'10.0.0.5' dsn=postgres://admin:hunter2@db.internal/ledger")
	got := cli.FailureResult(raw)
	assert.Equal(t, "operation_failed", got["error_class"])
	assert.Equal(t, false, got["retryable"])
	assert.Equal(t, []any{}, got["available_actions"])
	assert.NotContains(t, got["error"], "hunter2")
	assert.NotContains(t, got["error"], "Access denied")
	assert.NoError(t, failureDefSchema(t).Validate(got))
}

// A plugin that exited on its own has no core line: no error key.
func TestFailureResultOfAPluginExitHasNoErrorKey(t *testing.T) {
	got := cli.FailureResult(&cli.PluginExit{Code: 8})
	assert.NotContains(t, got, "error")
	assert.Equal(t, "refused", got["error_class"])
	assert.NoError(t, failureDefSchema(t).Validate(got))
}

// nil is a caller bug (ExitCode(nil) is success); it gets the operation_failed
// fallback rather than a panic.
func TestFailureResultOfNilIsTheFallback(t *testing.T) {
	got := cli.FailureResult(nil)
	assert.Equal(t, "operation_failed", got["error_class"])
	assert.NoError(t, failureDefSchema(t).Validate(got))
}
