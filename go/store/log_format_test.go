// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readNewerLog(t *testing.T, name string, v any) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/newer-log/" + name)
	require.NoError(t, err)
	if v != nil {
		require.NoError(t, json.Unmarshal(raw, v))
	}
	return raw
}

// The counterparty's half of a real deal page, over a log in either format:
// its stamp proof verifies, its record recomputes the book checkpoint, and
// the holder can build a Bundle of the counterparty's log from them. A
// changed proof or record does none of it.
func TestACounterpartyHalfIsReadInEitherLogFormat(t *testing.T) {
	for name, leaf := range map[string]any{"newer": "mmr-profile-01", "older": nil} {
		t.Run(name, func(t *testing.T) {
			var c struct {
				Proof    StampProof        `json:"stamp_proof"`
				RecordID string            `json:"record_id"`
				Capsule  string            `json:"capsule"`
				Envelope string            `json:"envelope"`
				Header   string            `json:"agent_input"`
				Payloads map[string]string `json:"payloads"`
			}
			readNewerLog(t, "counterparty-half-"+name+".json", &c)
			v, err := VerifyStampProof(c.Proof)
			require.NoError(t, err)
			ok, err := StampProofRecomputes(v, []string{c.RecordID})
			require.NoError(t, err)
			assert.True(t, ok)
			ok, err = StampProofRecomputes(v, []string{hex.EncodeToString(make([]byte, 32))})
			require.NoError(t, err)
			assert.False(t, ok, "another record")
			moved := c.Proof
			moved.Inclusion.Seq++
			_, err = VerifyStampProof(moved)
			assert.ErrorIs(t, err, ErrInvalid)

			record := ForeignRecord{Capsule: []byte(c.Capsule), Header: []byte(c.Header), Payloads: map[string][]byte{}}
			record.Envelope, err = hex.DecodeString(c.Envelope)
			require.NoError(t, err)
			for d, p := range c.Payloads {
				record.Payloads[d], err = base64.RawURLEncoding.DecodeString(p)
				require.NoError(t, err)
			}
			data, err := ForeignBundle(context.Background(), c.Proof.BookCheckpoint, []ForeignRecord{record}, c.RecordID)
			require.NoError(t, err)
			var built struct {
				Certificate map[string]any `json:"completeness_certificate"`
			}
			require.NoError(t, json.Unmarshal(data, &built))
			assert.Equal(t, leaf, built.Certificate["leaf"])
			_, err = ForeignBundle(context.Background(), c.Proof.ShelfCheckpoint, []ForeignRecord{record}, c.RecordID)
			assert.ErrorIs(t, err, ErrInvalid, "another checkpoint")
		})
	}
}

// Records and proofs received from a sender on newer logs are kept and judged
// as the version that wrote them says.
func TestRecordsFromNewerLogsAreReceived(t *testing.T) {
	var v receiveVectors
	script := readNewerLog(t, "receive-script.json", &v)
	dump := runReceiveVectors(t, &v)
	got, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	assert.JSONEq(t, string(script), string(got))
	assert.JSONEq(t, string(readNewerLog(t, "receive-after.json", nil)), string(dump))
}

// The entry of a witness host's log is checked in either format.
func TestAHostEntryIsReadInEitherLogFormat(t *testing.T) {
	for _, format := range logFormats {
		tree, err := mmr.NewWithLeafFormat(nil, format)
		require.NoError(t, err)
		entries := [][]byte{{1, 31: 0}, {2, 31: 0}, {3, 31: 0}}
		for _, entry := range entries {
			_, err = tree.Append(entry)
			require.NoError(t, err)
		}
		root, err := tree.Root()
		require.NoError(t, err)
		proof, err := tree.InclusionProof(1, tree.Size())
		require.NoError(t, err)
		hexes := func(values [][]byte) []string {
			out := make([]string, len(values))
			for i, v := range values {
				out[i] = hex.EncodeToString(v)
			}
			return out
		}
		wire, err := json.Marshal(MMRInclusion{V: proof.V, Kind: proof.Kind, Size: proof.Size, LeafIndex: proof.LeafIndex,
			Witness: hexes(proof.Witness), PeaksLeft: hexes(proof.PeaksLeft), PeaksRight: hexes(proof.PeaksRight)})
		require.NoError(t, err)
		cp := Checkpoint{Root: hex.EncodeToString(root), TreeSize: tree.Size()}
		assert.True(t, verifyInclusionJSON(cp, 1, entries[1], wire), format)
		assert.False(t, verifyInclusionJSON(cp, 1, entries[2], wire), format)
	}
}
