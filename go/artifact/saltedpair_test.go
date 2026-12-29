// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func TestIsSaltedPair(t *testing.T) {
	salt := "000102030405060708090a0b0c0d0e0f"
	for content, want := range map[string]bool{
		`{"salt":"` + salt + `","value":"yes"}`:                 true,
		`{"salt":"` + salt + `","value":null}`:                  true,
		`{"salt":"` + salt + `","value":1,"extra":1}`:           false,
		`{"salt":"000102","value":1}`:                           false,
		`{"salt":"000102030405060708090A0B0C0D0E0F","value":1}`: false,
		`"yes"`: false,
	} {
		if got := isSaltedPair([]byte(content)); got != want {
			t.Errorf("isSaltedPair(%s) = %v", content, got)
		}
	}
}

// signedRecord is a record whose capsule commits committed as its agent input
// under mark, holding content as the retained original. The capsule is put
// together by hand, so a mark no builder writes can be tested.
func signedRecord(t *testing.T, mark string, committed, content []byte) (Record, ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	identity, err := emit.NewEd25519SigningIdentity(private)
	require.NoError(t, err)
	sealed, err := emit.Seal(emit.SealInput{Capsule: emit.Input{ActionID: "a", ActionType: "fyi", Operator: "o",
		Developer: "d", Timestamp: time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)}, Payload: json.RawMessage(committed), Identity: identity})
	require.NoError(t, err)
	var capsule map[string]any
	require.NoError(t, json.Unmarshal(sealed.Payload, &capsule))
	delete(capsule, "capsule_id")
	if mark != "" {
		// Seal writes both members as objects for a record with a payload.
		capsule["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)["agent_input_commitment"] = mark
	}
	id, err := emit.DigestJSON(capsule)
	require.NoError(t, err)
	capsule["capsule_id"] = id
	encoded, err := json.Marshal(capsule)
	require.NoError(t, err)
	envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: id, Value: capsule, JSON: encoded}, identity)
	require.NoError(t, err)
	return Record{CapsuleID: id, Capsule: encoded, ProducerEnvelope: envelope, Artifacts: []Artifact{
		{Name: "payload", Binding: PayloadDigest, State: Present, Content: content}}}, public
}

func TestVerifyFollowsTheCommitmentMark(t *testing.T) {
	pair := []byte(`{"salt":"000102030405060708090a0b0c0d0e0f","value":"yes"}`)
	bare := []byte(`"yes"`)
	for name, c := range map[string]struct {
		mark               string
		committed, content []byte
		verified, refused  bool
	}{
		"marked pair":           {"salted-pair/1", pair, pair, true, false},
		"marked bare value":     {"salted-pair/1", bare, bare, false, true},
		"unmarked value":        {"", bare, bare, true, false},
		"unknown mark, same":    {"other/1", bare, bare, false, false},
		"unknown mark, differs": {"other/1", pair, bare, false, false},
	} {
		record, public := signedRecord(t, c.mark, c.committed, c.content)
		results, err := Verify(record, []ed25519.PublicKey{public})
		if c.refused {
			require.ErrorIs(t, err, ErrDigestMismatch, name)
			continue
		}
		require.NoError(t, err, name)
		require.Equal(t, c.verified, results["payload"].Verified, name)
	}
}
