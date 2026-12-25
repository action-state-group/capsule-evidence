// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rules of docs/json-rules.md: the other languages test the same inputs.

func jsonRulesInput() Input {
	return Input{
		ActionID:   "json-rules",
		ActionType: ActionTypeFYI,
		Operator:   "example-org",
		Developer:  "example-agent@v1",
		Timestamp:  time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC),
	}
}

// nested returns JSON text of arrays nested depth levels deep.
func nested(depth int) string {
	return strings.Repeat("[", depth) + strings.Repeat("]", depth)
}

func TestByteOrderMarkIsRefused(t *testing.T) {
	built, err := Build(jsonRulesInput())
	require.NoError(t, err)
	_, err = VerifyCapsule(built.JSON)
	require.NoError(t, err)

	marked := append([]byte{0xef, 0xbb, 0xbf}, built.JSON...)
	_, err = DecodePayload(marked)
	require.Error(t, err)
	_, err = VerifyCapsule(marked)
	require.Error(t, err)
}

func TestNumberWithFractionOrExponentIsNotSealed(t *testing.T) {
	for _, text := range []string{`1.0`, `1e0`, `1.00000000000000001`} {
		_, err := DigestJSON(json.RawMessage(`{"x":` + text + `}`))
		assert.Error(t, err, text)
	}
	// A native whole-number value is not JSON text: it digests as the integer.
	fromFloat, err := DigestJSON(map[string]any{"x": float64(1)})
	require.NoError(t, err)
	fromInt, err := DigestJSON(map[string]any{"x": 1})
	require.NoError(t, err)
	assert.Equal(t, fromInt, fromFloat)
	// Only within the safe integer range.
	_, err = DigestJSON(map[string]any{"x": float64(1 << 53)})
	assert.Error(t, err)
}

func TestNestingPast128LevelsIsRefusedBySealAndVerify(t *testing.T) {
	// The object around the arrays is one level.
	_, err := DigestJSON(json.RawMessage(`{"x":` + nested(127) + `}`))
	require.NoError(t, err)
	_, err = DigestJSON(json.RawMessage(`{"x":` + nested(128) + `}`))
	require.ErrorContains(t, err, "nest")

	input := jsonRulesInput()
	input.Extensions = []Extension{{Name: "deep", Value: json.RawMessage(nested(127))}}
	built, err := Build(input)
	require.NoError(t, err)
	_, err = VerifyCapsule(built.JSON)
	require.NoError(t, err)

	input.Extensions = []Extension{{Name: "deep", Value: json.RawMessage(nested(128))}}
	_, err = Build(input)
	require.ErrorContains(t, err, "nest")

	// A Capsule one level too deep, made from the valid one: depth is the
	// only finding, before any other check.
	tooDeep := []byte(strings.Replace(string(built.JSON), nested(127), nested(128), 1))
	result, err := VerifyCapsule(tooDeep)
	require.Error(t, err)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "verifier_internal_error", result.Findings[0].Code)
	// The bare decoder reads deeper than a Capsule may nest.
	_, err = DecodePayload(tooDeep)
	require.NoError(t, err)
}
