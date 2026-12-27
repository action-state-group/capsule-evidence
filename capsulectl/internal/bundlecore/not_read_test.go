// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The parts `deal verify` checks carry its command; the payloads, which it
// does not check, carry none, and without a deal part no part does.
func TestNotReadGivesTheDealCommandToThePartsItChecks(t *testing.T) {
	part := func(kind string) map[string]any { return map[string]any{"kind": kind, "status": "uninterpreted"} }
	kinds := []any{part("evidencebook/payloads"), part("x-deal-report/v0"), part("x-deal-v1"), part("x-deal-v1-counterparty-half")}
	got, err := NotRead(map[string]any{"extensions": kinds}, "keep.json")
	require.NoError(t, err)
	const command = "capsulectl deal verify --bundle keep.json"
	assert.Equal(t, []NotReadPart{{Kind: "evidencebook/payloads"}, {Kind: "x-deal-report/v0", Command: command}, {Kind: "x-deal-v1", Command: command}, {Kind: "x-deal-v1-counterparty-half", Command: command}}, got)
	got, err = NotRead(map[string]any{"extensions": []any{part("x-deal-report/v0")}}, "keep.json")
	require.NoError(t, err)
	assert.Equal(t, []NotReadPart{{Kind: "x-deal-report/v0"}}, got)
}
