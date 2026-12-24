package cli

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// olderCardReply is the reply octets of the stapled card made under
// evidence-interop/0.
func olderCardReply(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "older-profile", "history-card-2.json"))
	require.NoError(t, err)
	var f struct {
		Reply struct {
			OctetsText string `json:"octets_text"`
		} `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	return []byte(f.Reply.OctetsText)
}

// A History or a stapled card made under an older profile is said to be one,
// with no report: a FAIL in it would say its signer did something wrong.
func TestVerifyHistoryNamesAnOlderProfile(t *testing.T) {
	for _, name := range []string{"staple-card", "history-card-2", "personal-history-basic"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("testdata", "older-profile", name+".json")
			out, err := invoke(t, "", "verify", "--history", path)
			require.ErrorIs(t, err, ErrInput)
			assert.Equal(t, 2, ExitCode(err))
			assert.ErrorContains(t, err, "made under evidence-interop/0, an older version this capsulectl cannot check; it reads evidence-interop/3. Nothing in it was checked. Ask the agent for a new one")
			assert.Empty(t, out)
		})
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "older-profile", "history-card-2.json"))
	require.NoError(t, err)
	_, err = StapleVerdict(raw, nil, nil)
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "an older version")
}

// An older reply to a current request answers another question than the one
// asked: a failed check, not an older file.
func TestOlderReplyToACurrentRequestIsAFailedCheck(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "older-profile", "history-card-2.json"))
	require.NoError(t, err)
	var f map[string]any
	require.NoError(t, json.Unmarshal(raw, &f))
	request := f["request"].(map[string]any)
	var asked map[string]any
	require.NoError(t, json.Unmarshal([]byte(request["octets_text"].(string)), &asked))
	asked["profile"] = "evidence-interop/3"
	octets, err := json.Marshal(asked)
	require.NoError(t, err)
	request["octets_text"] = string(octets)
	mixed, err := json.Marshal(f)
	require.NoError(t, err)
	assert.Empty(t, olderProfileIn(mixed))
	_, err = invoke(t, "", "verify", "--history", writeHistory(t, mixed))
	require.ErrorIs(t, err, ErrHistoryNotAccepted)
}

func TestOlderProfileInReadsNothingElse(t *testing.T) {
	for _, raw := range []string{"", "[]", `{"request":1,"reply":{}}`, `{"history_cards":[{"bytes":"%"}]}`,
		`{"request":{"media_type":"application/json","octets_text":"{\"profile\":\"evidence-interop/9\"}"}}`} {
		assert.Empty(t, olderProfileIn([]byte(raw)), raw)
	}
}

// commitment find says the same of a commitment whose card is an older one,
// names no failed check of the card and does not contact the agent.
func TestCommitmentFindNamesAnOlderCard(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reply := resignEnvelope(t, olderCardReply(t), private)
	path := writeHistory(t, resignWith(t, private, func(doc map[string]any) {
		doc["history_cards"] = []any{stapledEntry("older", "history_card/2", reply)}
	}))
	rep, _ := find(t, "--file", path, "--no-pin", "--node-key", hex.EncodeToString(private.Public().(ed25519.PublicKey)))
	require.Len(t, rep.Nodes, 1)
	node := rep.Nodes[0]
	assert.Equal(t, verdictNotVerified, node.Verdict)
	assert.Equal(t, []string{"older_version"}, node.Reasons)
	require.Len(t, node.Findings, 1)
	assert.Contains(t, node.Findings[0], "made under evidence-interop/0, an older version")
	assert.Contains(t, node.Findings[0], "publish a new commitment")
	assert.Empty(t, node.Staples)
	assert.Contains(t, node.Live, "NOT_CHECKED")
}
