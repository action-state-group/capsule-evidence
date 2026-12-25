// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zeroKey is a well-formed key that signed nothing here.
var zeroKey = hex.EncodeToString(make([]byte, 32))

// A staple answers under one key: given several, StapleVerdict returns the
// result under the key the staple is answered with, whatever the order, and
// names that key. A caller whose deal is with the other listed key (zeroKey
// here) sees the staple is not its counterparty's (#638 review).
func TestStapleVerdictTakesSeveralCounterpartyKeys(t *testing.T) {
	path := filepath.Join("testdata", "goose-commitment-v1", "commitment.json")
	raw := checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)
	key := checkpointKeyOf(t, path)
	for _, keys := range [][]string{{zeroKey, gooseNodeKey}, {gooseNodeKey, zeroKey}} {
		got, err := StapleVerdict(raw, keys, []string{key})
		require.NoError(t, err)
		require.ErrorIs(t, got.Outcome, ErrHistoryAnswersNoRequest, "a clean commitment answers no request")
		assert.Equal(t, "PASS", got.Report.Staples[0].Properties["responder_trust"])
		assert.Equal(t, "NOT_PRESENT", got.Report.Staples[0].Properties["request_binding"])
		assert.Equal(t, []string{"history_card/1"}, got.Derivations)
		assert.Equal(t, gooseNodeKey, got.CounterpartyKey, "the result names the key the staple answered under")
		assert.Empty(t, got.NotRun)
	}
	got, err := StapleVerdict(raw, []string{zeroKey}, []string{key})
	require.NoError(t, err)
	assert.ErrorIs(t, got.Outcome, ErrHistoryNotAccepted, "no listed key answered the staple")
	assert.Equal(t, zeroKey, got.CounterpartyKey)
	assert.NotErrorIs(t, got.Outcome, ErrPartial)
	assert.NotEmpty(t, got.Report.Findings)
}

// A check a missing key leaves unrun is named, so a caller can say which.
func TestStapleVerdictNamesTheChecksNotRun(t *testing.T) {
	raw := checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)
	got, err := StapleVerdict(raw, []string{gooseNodeKey}, nil)
	require.NoError(t, err)
	require.ErrorIs(t, got.Outcome, ErrPartial)
	assert.NotErrorIs(t, got.Outcome, ErrHistoryAnswersNoRequest)
	assert.Equal(t, []string{"checkpoint_key"}, got.NotRun)

	got, err = StapleVerdict(raw, nil, nil)
	require.NoError(t, err)
	require.ErrorIs(t, got.Outcome, ErrPartial)
	assert.Contains(t, got.NotRun, "responder_trust", "no counterparty key: the responder is not checked")
}

// stapledEntry is one history_cards member stapling reply as derivation.
func stapledEntry(stream, derivation string, reply []byte) map[string]any {
	sum := sha256.Sum256(reply)
	return map[string]any{"stream": stream, "derivation": derivation,
		"bytes": base64.StdEncoding.EncodeToString(reply), "sha256": hex.EncodeToString(sum[:])}
}

func commitmentOf(t *testing.T, cards ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"profile": "evidence-commitment/1", "history_cards": cards})
	require.NoError(t, err)
	return raw
}

// card1Reply is the history_card/1 reply of the staple vectors.
func card1Reply(t *testing.T) []byte {
	t.Helper()
	var vectors []struct {
		Name  string `json:"name"`
		Reply string `json:"reply"`
	}
	require.NoError(t, json.Unmarshal(checkedFile(t, "staple-v0/vectors.json", stapleVectorsSHA256), &vectors))
	for _, v := range vectors {
		if v.Name == "history_card/1" {
			return []byte(v.Reply)
		}
	}
	t.Fatal("no history_card/1 vector")
	return nil
}

// history_card/2, as a {history, request, reply} file and stapled in a
// commitment: the derivation and the report's kind are the card's.
func TestStapleVerdictReadsHistoryCard2(t *testing.T) {
	for _, v := range card2Vectors(t) {
		if v.Name != "history_card/2" {
			continue
		}
		key := lastCheckpointKey(t, v.Reply)
		raw, err := os.ReadFile(card2File(t, v))
		require.NoError(t, err)
		got, err := StapleVerdict(raw, []string{zeroKey, v.Holder}, []string{key})
		require.NoError(t, err)
		require.NoError(t, got.Outcome, "%v", got.Report.Findings)
		assert.Equal(t, "ACCEPTED", got.Report.Verdict)
		assert.Equal(t, "history_card/2", got.Report.Kind)
		assert.Equal(t, []string{"history_card/2"}, got.Derivations)
		assert.Equal(t, "PASS", got.Report.Staples[0].Properties["request_binding"])

		card2 := stapledEntry("book-sh-log", "history_card/2", []byte(v.Reply))
		commitment := commitmentOf(t, card2)
		got, err = StapleVerdict(commitment, []string{v.Holder}, []string{key})
		require.NoError(t, err)
		assert.Equal(t, []string{"history_card/2"}, got.Derivations)
		assert.Equal(t, "history_card/2", got.Report.Kind)
		path := writeHistory(t, commitment)
		assert.Equal(t, "history_card/2", runStaple(t, path, "--counterparty-key", v.Holder, "--checkpoint-key", key).Kind)

		got, err = StapleVerdict(commitmentOf(t, card2, card2), []string{v.Holder}, []string{key})
		require.NoError(t, err)
		require.Len(t, got.Report.Staples, 2)
		assert.Equal(t, "history_card/2", got.Report.Kind, "every card is /2")

		// The envelope names the derivation even when its checks fail.
		var envelope map[string]any
		require.NoError(t, json.Unmarshal([]byte(v.Reply), &envelope))
		require.Contains(t, envelope, "sig")
		envelope["sig"] = "AA"
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		got, err = StapleVerdict(commitmentOf(t, stapledEntry("book-sh-log", "history_card/2", tampered)), []string{v.Holder}, []string{key})
		require.NoError(t, err)
		assert.Equal(t, "FAIL", got.Report.Staples[0].Properties["envelope_signature"])
		assert.Equal(t, "NOT_ACCEPTED", got.Report.Verdict)
		assert.Equal(t, "history_card/2", got.Report.Kind)

		// Cards that differ leave the default kind.
		got, err = StapleVerdict(commitmentOf(t, card2, stapledEntry("other", "history_card/1", card1Reply(t))), []string{v.Holder}, []string{key})
		require.NoError(t, err)
		assert.Equal(t, []string{"history_card/2", "history_card/1"}, got.Derivations)
		assert.Equal(t, "history_card/1", got.Report.Kind)
		return
	}
	t.Fatal("no history_card/2 vector")
}

// What is not a staple, and a key that is not one, are input errors.
func TestStapleVerdictRefusesWhatIsNotAStaple(t *testing.T) {
	for name, raw := range map[string]string{
		"a History":    `{"history":"personal_history_basic/1"}`,
		"not JSON":     `nope`,
		"another kind": `{"history":"standard_history/1","request":{},"reply":{}}`,
	} {
		_, err := StapleVerdict([]byte(raw), []string{gooseNodeKey}, nil)
		assert.ErrorIs(t, err, ErrInput, name)
	}
	raw := checkedFile(t, "goose-commitment-v1/commitment.json", gooseCommitmentSHA256)

	// A clean commitment that also names another History kind is that kind
	// to the verb, so the entry does not read it as a staple either.
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	doc["history"] = "unknown/1"
	conflicting, err := json.Marshal(doc)
	require.NoError(t, err)
	_, err = StapleVerdict(conflicting, []string{gooseNodeKey}, []string{checkpointKeyOf(t, filepath.Join("testdata", "goose-commitment-v1", "commitment.json"))})
	assert.ErrorIs(t, err, ErrInput, "the verb reads it as unknown/1")
	out, verr := invoke(t, "", "verify", "--history", writeHistory(t, conflicting))
	assert.NotContains(t, out, `"staples"`, "nor does the verb check it as a staple")
	assert.ErrorIs(t, verr, ErrHistoryNotAccepted)

	for _, keys := range [][]string{{""}, {strings.ToUpper(gooseNodeKey)}, {"abc"}} {
		_, err := StapleVerdict(raw, keys, nil)
		assert.ErrorIs(t, err, ErrInput, "counterparty %q", keys)
		_, err = StapleVerdict(raw, []string{gooseNodeKey}, keys)
		assert.ErrorIs(t, err, ErrInput, "checkpoint %q", keys)
	}
}

// A malformed key is refused with the verb's own words (the invoke parity
// hook compares them).
func TestStapleVerdictKeyErrorIsTheVerbs(t *testing.T) {
	path := filepath.Join("testdata", "goose-commitment-v1", "commitment.json")
	_, err := invoke(t, "", "verify", "--history", path, "--counterparty-key", strings.ToUpper(gooseNodeKey))
	assert.ErrorIs(t, err, ErrInput)
}
