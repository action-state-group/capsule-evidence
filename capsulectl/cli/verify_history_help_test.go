// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The History file's messages are objects, not the JSON itself
// (capsule-evidence#1078).
func TestVerifyHistoryHelpStatesTheMessageShape(t *testing.T) {
	verify, _, err := NewCommandFor([]string{"verify"}).Find([]string{"verify"})
	if err != nil {
		t.Fatal(err)
	}
	usage := verify.Flags().Lookup("history").Usage
	assert.Contains(t, usage, "{media_type, octets_text}")
	assert.Contains(t, usage, `"media_type": "application/json"`)
	// The printed staple holds the JSON itself: wrapping it would change what is checked.
	assert.Contains(t, usage, "given unchanged")
}
