// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoreProfileAsksAndChecksTheAnswer(t *testing.T) {
	r := newStoreRig(t)
	published := r.run(t, "publish", "--request", r.request, "--counterparty", buyerKey)
	recordID := published["capsule_id"].(string)
	responderKey, checkpointKey := r.public, r.public
	ask := func(name string) (string, string) {
		request := filepath.Join(r.dir, name+".ask.json")
		require.NoError(t, os.WriteFile(request, []byte(`{"subject":{"record":"`+recordID+`"},"coverage":{"min_freshness":1}}`), 0o600))
		sent := filepath.Join(r.dir, name+".request")
		out, err := invoke(t, "", "request", "--profile", r.p.Name, "--request", request, "--responder", "seller", "--output", sent)
		require.NoError(t, err, out)
		return decodeOut(t, out)["record_id"].(string), sent
	}
	answer := func(sent, requester string) string {
		reply := sent + ".reply"
		out, err := invoke(t, "", "respond", "--profile", r.p.Name, "--request", sent, "--requester", requester, "--output", reply)
		require.NoError(t, err, out)
		return reply
	}
	check := func(id, reply, signer string) (map[string]any, error) {
		out, err := invoke(t, "", "request", "--profile", r.p.Name, "--for", id, "--response", reply, "--responder-key", signer, "--responder-checkpoint-key", checkpointKey)
		if out == "" {
			return nil, err
		}
		return decodeOut(t, out), err
	}

	first, sent := ask("first")
	reply := answer(sent, buyerKey)
	second, secondSent := ask("second")

	_, err := check(first, reply, otherKey)
	require.ErrorIs(t, err, ErrAnswerNotVerified, "another key")
	_, err = check(second, reply, responderKey)
	require.ErrorIs(t, err, ErrAnswerNotVerified, "another request's answer")

	third, thirdSent := ask("third")
	raw, err := os.ReadFile(answer(thirdSent, buyerKey))
	require.NoError(t, err)
	var envelope map[string]any
	require.NoError(t, json.Unmarshal(raw, &envelope))
	artifact, ok := envelope["artifact"].(string)
	require.True(t, ok, string(raw))
	altered := "A" + artifact[1:]
	if altered == artifact {
		altered = "B" + artifact[1:]
	}
	envelope["artifact"] = altered
	changed, err := json.Marshal(envelope)
	require.NoError(t, err)
	alteredReply := filepath.Join(r.dir, "altered.reply")
	require.NoError(t, os.WriteFile(alteredReply, changed, 0o600))
	_, err = check(third, alteredReply, responderKey)
	require.ErrorIs(t, err, ErrAnswerNotVerified, "an altered record")

	got, err := check(first, reply, responderKey)
	require.NoError(t, err)
	assert.Equal(t, "artifact", got["outcome"])
	assert.Contains(t, mustJSON(t, got["capsule"]), published["sealed_id"].(string))

	refused, err := check(second, answer(secondSent, otherKey), responderKey)
	require.NoError(t, err)
	assert.Equal(t, "refusal", refused["outcome"])
	assert.Nil(t, refused["capsule"])
}

// However a request ends, the outcome printed is the one the record holds: a
// reply that verifies, no reply, or a reply that does not verify.
func TestStoreProfilePrintsTheRecordedOutcome(t *testing.T) {
	r := newStoreRig(t)
	r.run(t, "cll", "checkpoint", "create")
	path := func(name string) string { return filepath.Join(r.dir, name) }
	require.NoError(t, os.WriteFile(path("ask"), []byte(`{"subject":{"checkpoints":null},"coverage":{"min_freshness":1}}`), 0o600))
	require.NoError(t, os.WriteFile(path("junk"), []byte(`{"reason":"no_records"}`), 0o600))
	ask := func(name string) string {
		return r.run(t, "request", "--request", path("ask"), "--responder", "seller", "--output", path(name))["record_id"].(string)
	}
	keys := []string{"--responder-key", r.public, "--responder-checkpoint-key", r.public}
	quiet, verified, failed := ask("quiet"), ask("verified"), ask("failed")
	r.run(t, "respond", "--request", path("verified"), "--requester", buyerKey, "--output", path("reply"))
	_, err := invoke(t, "", append([]string{"request", "--profile", r.p.Name, "--for", failed, "--response", path("junk")}, keys...)...)
	require.ErrorIs(t, err, ErrAnswerNotVerified)

	end := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	storeNow = func() time.Time { return end.Add(time.Minute) } //nolint:antislop // storeNow is the store clock's test seam (store_log.go)
	t.Cleanup(func() { storeNow = nil })                        //nolint:antislop // restores the test seam
	closed := end.Format(time.RFC3339)
	for want, args := range map[string][]string{
		evidencestore.OutcomeArtifact:                append([]string{"--for", verified, "--response", path("reply")}, keys...),
		evidencestore.RecordTypeAbsence:              {"--for", quiet, "--absent-until", closed},
		evidencestore.RecordTypeReplyUnverifiedClose: {"--for", failed, "--absent-until", closed},
	} {
		printed := r.run(t, append([]string{"request"}, args...)...)
		var recorded struct {
			Outcome string `json:"outcome"`
		}
		require.NoError(t, withStore(t.Context(), r.p, func(s *storeLog) error {
			record, err := s.book.Get(t.Context(), printed["record_id"].(string))
			if err != nil {
				return err
			}
			return json.Unmarshal(record.Header.Statement, &recorded)
		}))
		assert.Equal(t, want, recorded.Outcome)
		assert.Equal(t, recorded.Outcome, printed["outcome"], "printed beside a record that says %s", recorded.Outcome)
	}
}

// A signed refusal whose unsigned detail cannot be read is recorded: the
// command prints what was recorded, and a second try adds nothing.
func TestStoreProfilePrintsARefusalWithAnUnreadableDetail(t *testing.T) {
	const warning = "the refusal's detail is not text"
	r := newStoreRig(t)
	key, err := PrivateKey(r.p.Signing)
	require.NoError(t, err)
	signer, err := evidencestore.NewEd25519Signer(key)
	require.NoError(t, err)
	request := filepath.Join(r.dir, "ask")
	require.NoError(t, os.WriteFile(request, []byte(`{"subject":{"checkpoints":null},"coverage":{"min_freshness":1}}`), 0o600))
	records := func() (n int) {
		require.NoError(t, withStore(t.Context(), r.p, func(s *storeLog) error {
			all, err := s.book.Query(t.Context(), evidencestore.Filter{})
			n = len(all)
			return err
		}))
		return n
	}
	for _, tc := range []struct {
		reason, outcome string
		failure         error
	}{
		{evidencestore.ReasonNotAuthorized, evidencestore.OutcomeRefusal, nil},
		{"made_up", evidencestore.OutcomeRefusalNonconforming, ErrAnswerNotVerified},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			sent := r.run(t, "request", "--request", request, "--responder", "seller", "--output", filepath.Join(r.dir, tc.reason+".request"))
			refusal, err := evidencestore.Refusal{RequestDigest: sent["request_digest"].(string), Reason: tc.reason, IssuedAt: "2026-12-29T00:00:00Z", KeyID: evidencestore.KeyID(signer)}.Sign(t.Context(), signer)
			require.NoError(t, err)
			octets, err := json.Marshal(refusal)
			require.NoError(t, err)
			var members map[string]any
			require.NoError(t, json.Unmarshal(octets, &members))
			members["detail"] = 7
			reply := filepath.Join(r.dir, tc.reason+".reply")
			require.NoError(t, os.WriteFile(reply, []byte(mustJSON(t, members)), 0o600))
			try := func() (string, error) {
				return invoke(t, "", "request", "--profile", r.p.Name, "--for", sent["record_id"].(string), "--response", reply, "--responder-key", r.public, "--responder-checkpoint-key", r.public)
			}

			before := records()
			out, err := try()
			require.ErrorIs(t, err, tc.failure, out)
			got := decodeOut(t, out)
			assert.Equal(t, tc.outcome, got["outcome"])
			assert.Equal(t, tc.reason, got["reason"])
			assert.NotContains(t, got, "detail")
			assert.Contains(t, out, warning)
			assert.Equal(t, before+1, records())

			_, err = try()
			require.ErrorIs(t, err, ErrAnswerNotVerified)
			require.ErrorContains(t, err, "already recorded")
			assert.Equal(t, before+1, records(), "a second try adds no record")
		})
	}
}

func decodeOut(t *testing.T, out string) map[string]any {
	t.Helper()
	var result map[string]any
	require.NoError(t, json.NewDecoder(strings.NewReader(out)).Decode(&result), out)
	return result
}

// A request file that names another profile, or carries a member the request
// would not be sent with, is refused and nothing is written.
func TestStoreProfileRefusesARequestItWouldSendDifferently(t *testing.T) {
	r := newStoreRig(t)
	before := r.records(t)
	for name, request := range map[string]string{
		"another profile": `{"profile":"evidence-interop/1","subject":{"full_history":null},"coverage":{"min_freshness":1}}`,
		"an extension":    `{"audience":"x","subject":{"full_history":null},"coverage":{"min_freshness":1}}`,
	} {
		path, sent := filepath.Join(r.dir, "ask.json"), filepath.Join(r.dir, "sent")
		require.NoError(t, os.WriteFile(path, []byte(request), 0o600))
		_, err := invoke(t, "", "request", "--profile", r.p.Name, "--request", path, "--responder", "seller", "--output", sent)
		require.ErrorIs(t, err, ErrInput, name)
		if name == "another profile" {
			assert.ErrorContains(t, err, `--request is under the profile "evidence-interop/1", not the one this command asks under (evidence-interop/3): leave profile out`)
		}
		assert.NoFileExists(t, sent, name)
	}
	assert.Equal(t, before, r.records(t))
}

// An --output that exists is refused by name, before anything is recorded.
func TestStoreProfileRefusesAnExistingOutput(t *testing.T) {
	r := newStoreRig(t)
	r.run(t, "cll", "checkpoint", "create")
	path, taken := filepath.Join(r.dir, "ask.json"), filepath.Join(r.dir, "taken")
	require.NoError(t, os.WriteFile(path, []byte(`{"subject":{"full_history":null},"coverage":{"min_freshness":1}}`), 0o600))
	require.NoError(t, os.WriteFile(taken, []byte("x"), 0o600))
	before := r.records(t)
	for _, args := range [][]string{
		{"request", "--request", path, "--responder", "seller"},
		{"respond", "--request", path},
	} {
		_, err := invoke(t, "", append(args, "--profile", r.p.Name, "--output", taken)...)
		require.ErrorIs(t, err, ErrInput, args[0])
		assert.Contains(t, SafeError(err), taken, args[0])
	}
	assert.Equal(t, before, r.records(t))
}
