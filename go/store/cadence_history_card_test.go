// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The history_card/1 staples a cadence issued (the cadence builds none now):
// one per anchor tick, one entry per finished tick through it, each
// checkpoint signed under the shelf's checkpoint key and linked to the one
// before by a consistency proof. The Rust and Python checkers read the same
// file.
func TestCheckStapleReadsIssuedCadenceHistoryCards(t *testing.T) {
	raw, err := os.ReadFile("testdata/staple/cadence-history-card-1.json")
	require.NoError(t, err)
	var issued []struct {
		Ticks         int    `json:"ticks"`
		Holder        string `json:"holder"`
		CheckpointKey string `json:"checkpoint_key"`
		Request       string `json:"request"`
		Reply         string `json:"reply"`
		Anchor        string `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(raw, &issued))
	require.Len(t, issued, 3)

	for _, v := range issued {
		staple := Staple{
			Request: Message{Octets: []byte(v.Request), MediaType: MediaTypeJSON},
			Reply:   Reply{Message: Message{Octets: []byte(v.Reply), MediaType: MediaTypeJSON}},
		}
		got, err := CheckStaple(staple, v.Holder)
		require.NoError(t, err, "tick %d", v.Ticks)
		assert.Equal(t, DerivationHistoryCard, got.Derivation)
		assert.Equal(t, v.Anchor, got.Anchor)

		reply, err := ParseReply(staple.Reply.Message)
		require.NoError(t, err)
		last, err := verifyCheckpointChain(*reply.Envelope, v.CheckpointKey)
		require.NoError(t, err, "tick %d", v.Ticks)
		assert.Equal(t, v.Anchor, digestBytes(last))

		card, err := evidencerequest.DecodeJSON(got.Artifact)
		require.NoError(t, err)
		fields := card.(map[string]any)
		assert.Equal(t, "deal-cadence/0123456789abcdef", fields["evidence_stream"])
		history := fields["history"].([]any)
		require.Len(t, history, v.Ticks)
		assert.Nil(t, history[0].(map[string]any)["consistency_from_previous"])
		for _, item := range history[1:] {
			proof, _ := item.(map[string]any)["consistency_from_previous"].(string)
			_, err := hex.DecodeString(proof)
			assert.NoError(t, err)
			assert.NotEmpty(t, proof)
		}

		_, err = CheckStaple(staple, hex.EncodeToString(make([]byte, 32)))
		assert.ErrorIs(t, err, ErrInvalid, "another holder's key")
	}
}
