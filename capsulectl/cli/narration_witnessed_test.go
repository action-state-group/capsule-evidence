// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The first line says when a witness check a reader reported on an extension
// failed, though the verdict stands (#1648).
func TestVerifyLineSaysAFailedWitnessCheck(t *testing.T) {
	const failed = `{"kind":"x-deal-v1","status":"pass","witnessed":{"status":"failed","reason":"a witness receipt does not verify under the witness directory"}}`
	const note = " The witness check failed. The verdict does not depend on it."
	say := func(report string) string {
		var result map[string]any
		require.NoError(t, json.Unmarshal([]byte(report), &result))
		return VerifyNarration(&cobra.Command{}, result, nil).Say
	}
	plain := say(`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass"}]}`)
	assert.NotContains(t, plain, note)
	assert.Equal(t, plain+note, say(`{"verdict":"VALID","extensions":[`+failed+`]}`))
	member := `{"verdict":"VALID","extensions":[{"kind":"composed/v1","status":"pass","composed":{"members":[{"bundle":{"extensions":[` + failed + `]}}]}}]}`
	assert.Equal(t, plain+note, say(member), "a composed member's")
	for _, status := range []string{"verified", "withheld"} {
		assert.Equal(t, plain, say(`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","witnessed":{"status":"`+status+`"}}]}`), status)
	}
}
