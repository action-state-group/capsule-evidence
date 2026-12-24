// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// history_card/1 staples a cadence issued under evidence-interop/0 (it builds
// none now). They are neither malformed nor refused: this version has no
// check for them, and says so. The Rust and Python checkers read the same
// file.
func TestAStapleOfAnEarlierProfileIsNotChecked(t *testing.T) {
	raw, err := os.ReadFile("testdata/staple/cadence-history-card-1.json")
	require.NoError(t, err)
	var issued []struct {
		Holder  string `json:"holder"`
		Request string `json:"request"`
		Reply   string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(raw, &issued))
	require.Len(t, issued, 3)
	for _, v := range issued {
		_, err := CheckStaple(Staple{
			Request: Message{Octets: []byte(v.Request), MediaType: MediaTypeJSON},
			Reply:   Reply{Message: Message{Octets: []byte(v.Reply), MediaType: MediaTypeJSON}},
		}, v.Holder)
		require.ErrorIs(t, err, ErrCardNotChecked)
		assert.NotErrorIs(t, err, ErrInvalid)
		assert.ErrorContains(t, err, "issued under evidence-interop/0 and this version checks evidence-interop/3 only")
	}
}
