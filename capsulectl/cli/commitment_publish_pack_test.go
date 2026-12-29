// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publishedPolicy publishes a draft and returns the disclosure policy's octets,
// the commitment, and the report's node id.
func publishedPolicy(t *testing.T, f publishFixture, extra ...string) ([]byte, map[string]any) {
	t.Helper()
	out, err := f.publish(t, extra...)
	require.NoError(t, err, out)
	var rep publishReport
	require.NoError(t, json.Unmarshal([]byte(out), &rep))
	policy, err := os.ReadFile(filepath.Join(f.dir, "out", "policies", rep.NodeID+".json"))
	require.NoError(t, err)
	octets, err := os.ReadFile(filepath.Join(f.dir, "out", rep.NodeID+".json"))
	require.NoError(t, err)
	var commitment map[string]any
	require.NoError(t, decodeObject(octets, &commitment))
	return policy, commitment
}

// verifyPolicyDocument is what any reader does before it reads the member,
// whatever the member's shape: the file has the digest the commitment names and
// the node key signed it.
func verifyPolicyDocument(t *testing.T, f publishFixture, policy []byte, commitment map[string]any) map[string]any {
	t.Helper()
	assert.Equal(t, sha(policy), commitment["lcap"].(map[string]any)["policy_digest"])
	var doc map[string]any
	require.NoError(t, decodeObject(policy, &doc))
	assert.Equal(t, "disclosure-policy/0", doc["profile"])
	assert.Equal(t, f.public, doc["key_id"])
	sig, err := base64.RawURLEncoding.DecodeString(doc["sig"].(map[string]any)["value"].(string))
	require.NoError(t, err)
	body := maps.Clone(doc)
	delete(body, "sig")
	signed, err := canonical.JCS(body)
	require.NoError(t, err)
	assert.True(t, ed25519.Verify(f.seed.Public().(ed25519.PublicKey), signed, sig))
	return doc["policy"].(map[string]any)
}

func TestPublishSignsADisclosurePack(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         []string
		counterparty []string
	}{
		{"the default shares the deal half", nil, []string{"deal_half"}},
		{"an empty --share-deal-half shares it with no one", []string{"--share-deal-half", ""}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishFixture(t)
			policy, commitment := publishedPolicy(t, f, tc.args...)
			member, err := json.Marshal(verifyPolicyDocument(t, f, policy, commitment))
			require.NoError(t, err)
			pack, err := store.ParseDisclosurePack(member)
			require.NoError(t, err)
			require.NoError(t, pack.Adoptable(nil))
			assert.Equal(t, []string{"history_card/1"}, pack.Tiers.Stranger.Answers, "strangers get the stapled card and nothing else")
			assert.Empty(t, pack.Tiers.Identified.Answers)
			assert.Equal(t, tc.counterparty, pack.Tiers.Counterparty.Answers)
			assert.Empty(t, pack.Tiers.UnderContract.Answers)
			assert.Empty(t, pack.Judged)
			assert.Nil(t, pack.Tiers.Stranger.Budget.Asks, "no limit, as before")
		})
	}
}

// strangerSafeMismatch is the rule a reader that predates disclosure-pack/0
// applies to a stranger refused as unsupported (Mesh-LLM/capsules-plugin
// peer_commitments.rs policy_check before 1174f824): the refusal contradicts
// the policy when its stranger_safe list names what was asked.
func strangerSafeMismatch(member map[string]any, asked string) string {
	if slices.Contains(asList(member["stranger_safe"]), any(asked)) {
		return "MISMATCH"
	}
	return "NOT_CHECKED"
}

// A reader that does not know the member still accepts the signature and the
// digest, and no longer finds the MISMATCH it could find in the earlier shape
// (design 117 §11: readers move before writers).
func TestAReaderThatDoesNotKnowThePackLosesTheStrangerMismatch(t *testing.T) {
	f := newPublishFixture(t)
	policy, commitment := publishedPolicy(t, f)
	member := verifyPolicyDocument(t, f, policy, commitment)

	earlier := map[string]any{"stranger_safe": []any{"history_card/1"}, "share_deal_half": "counterparty"}
	assert.Equal(t, "MISMATCH", strangerSafeMismatch(earlier, "history_card/1"))
	assert.Equal(t, "NOT_CHECKED", strangerSafeMismatch(member, "history_card/1"))
}

// A reader that knows the member finds the MISMATCH again, for either card a
// node may staple: the pack lists exactly that card for strangers.
func TestAReaderOfThePackFindsTheStrangerMismatch(t *testing.T) {
	for derivation, f := range map[string]func(*testing.T) publishFixture{
		"history_card/1": newPublishFixture,
		"history_card/2": newCard2PublishFixture,
	} {
		t.Run(derivation, func(t *testing.T) {
			fixture := f(t)
			policy, commitment := publishedPolicy(t, fixture, "--derivation", derivation)
			member, err := json.Marshal(verifyPolicyDocument(t, fixture, policy, commitment))
			require.NoError(t, err)
			pack, err := store.ParseDisclosurePack(member)
			require.NoError(t, err)
			assert.Equal(t, []string{derivation}, pack.Tiers.Stranger.Answers)

			var subjects []string
			for _, s := range asList(commitment["answers"].(map[string]any)["subjects"]) {
				subjects = append(subjects, s.(string))
			}
			got := store.PolicyCheck(store.PolicyCheckInput{
				Retained: &store.RetainedPolicy{PolicyDigest: sha(policy), Subjects: subjects, Policy: member},
				Request:  json.RawMessage(`{"subject":{"checkpoints":null},"derivation":"` + derivation + `","coverage":{"min_freshness":1}}`),
				Reason:   "derivation_unsupported",
			})
			assert.Equal(t, store.PolicyMismatch, got.Status, got.Why)
		})
	}
}
