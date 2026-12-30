// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComposedOutputRepeatedMemberIDFirstMatchWins(t *testing.T) {
	const obsKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const otherKey = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	container := map[string]interface{}{
		"extensions": map[string]interface{}{
			aacbundle.ComposedKind: map[string]interface{}{
				"members": []interface{}{
					// Repeated refusal member: first matches observer and three-member profile;
					// second carries another key and whole-refusal shape.
					map[string]interface{}{
						"id": "dup-refusal",
						"refusal": map[string]interface{}{
							"key_id":         obsKey,
							"issued_at":      "2026-01-01T00:00:00Z",
							"reason":         "withheld",
							"request_digest": obsKey,
							"sig":            obsKey + obsKey,
						},
					},
					map[string]interface{}{
						"id": "dup-refusal",
						"refusal": map[string]interface{}{
							"key_id": otherKey,
						},
					},
					// Repeated response member: first matches observer (digest-bound);
					// second carries interop responder with a different key.
					map[string]interface{}{
						"id": "dup-response",
						"response": map[string]interface{}{
							"key_id": obsKey,
						},
					},
					map[string]interface{}{
						"id": "dup-response",
						"response": map[string]interface{}{
							"responder": otherKey,
						},
					},
					// Repeated member where only the second entry carries a refusal:
					// first match still wins and yields no refusal.
					map[string]interface{}{
						"id": "dup-empty-first",
					},
					map[string]interface{}{
						"id": "dup-empty-first",
						"refusal": map[string]interface{}{
							"key_id": obsKey,
						},
					},
				},
			},
		},
	}

	result := &aacbundle.ComposedResult{
		Status:             "pass",
		ComposedDigest:     &aacbundle.ComposedDigestResult{},
		CompositionClosure: &aacbundle.CompositionClosureResult{},
		Members: []aacbundle.ComposedMemberResult{
			{
				ID:               "dup-refusal",
				Observer:         obsKey,
				Outcome:          "refusal",
				RefusalSignature: aacbundle.RefusalSignatureVerified,
			},
			{
				ID:                "dup-response",
				Observer:          obsKey,
				Outcome:           "served",
				ResponseSignature: aacbundle.RefusalSignatureVerified,
			},
			{
				ID:               "dup-empty-first",
				Observer:         obsKey,
				Outcome:          "refusal",
				RefusalSignature: aacbundle.RefusalSignatureVerified,
			},
		},
	}

	out, verdicts, served := composedOutput(container, result, &AssessEnv{})
	members, ok := out["members"].([]map[string]any)
	require.True(t, ok)
	require.Len(t, members, 3)

	// dup-refusal: first member's observer key and three-member profile win.
	assert.Equal(t, true, members[0]["served_answer"])
	assert.Equal(t, []string{}, members[0]["findings"])
	assert.Equal(t, map[string]any{
		"status":  aacbundle.RefusalSignatureVerified,
		"profile": ThreeMemberRefusalProfile,
	}, members[0]["refusal_signature"])

	// dup-response: first member's digest-bound response and observer key win.
	assert.Equal(t, []string{}, members[1]["findings"])
	assert.Equal(t, map[string]any{
		"status":  aacbundle.RefusalSignatureVerified,
		"profile": DigestBoundResponseProfile,
	}, members[1]["response_signature"])

	// dup-empty-first: first member has no refusal, so key != observer -> refused.
	assert.Nil(t, members[2]["served_answer"])
	assert.Equal(t, []string{"refusal_key_not_observer"}, members[2]["findings"])
	assert.Equal(t, map[string]any{
		"status":  aacbundle.RefusalSignatureVerified,
		"profile": WholeRefusalProfile,
	}, members[2]["refusal_signature"])

	assert.Equal(t, 1, served)
	assert.Equal(t, []string{"INVALID"}, verdicts)
}
