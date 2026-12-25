// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decisionID(value string) *string { return &value }

// noEffectInput is validInput without its effect: a step that records a
// decision but changes nothing outside.
func noEffectInput() Input {
	input := validInput()
	input.Effect = nil
	return input
}

func TestNoEffectCapsuleCarriesDecisionIDAndVerifies(t *testing.T) {
	input := noEffectInput()
	input.DecisionID = decisionID("purchase-7f3a")
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "purchase-7f3a", built.Value["decision_id"])
	assert.NotContains(t, built.Value, "effect")
	class1, err := VerifyCapsule(built.JSON)
	require.NoError(t, err)
	assert.True(t, class1.OK, "%v", class1.Findings)

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	identity, err := NewEd25519SigningIdentity(privateKey)
	require.NoError(t, err)
	envelope, err := Sign(built, identity)
	require.NoError(t, err)
	verified, err := VerifyEnvelope(built.CapsuleID, envelope)
	require.NoError(t, err)
	assert.True(t, verified.OK)
}

func TestTamperedDecisionIDFailsVerification(t *testing.T) {
	input := noEffectInput()
	input.DecisionID = decisionID("purchase-7f3a")
	built, err := Build(input)
	require.NoError(t, err)
	tampered := strings.Replace(string(built.JSON), "purchase-7f3a", "purchase-other", 1)
	require.NotEqual(t, string(built.JSON), tampered)
	class1, err := VerifyCapsule([]byte(tampered))
	if err == nil {
		assert.False(t, class1.OK, "a changed decision_id must not verify")
	}
}

func TestDecisionIDRidesWithAnEffectAndLeavesExternalRefAlone(t *testing.T) {
	input := validInput()
	input.DecisionID = decisionID("purchase-7f3a")
	input.Effect = &Effect{Type: "payment", Status: EffectPlanned, IrreversibilityClass: IrreversibilityTwoWay, ExternalRef: "psp-991"}
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "purchase-7f3a", built.Value["decision_id"])
	assert.Equal(t, "psp-991", built.Value["effect"].(map[string]any)["external_ref"])
	class1, err := VerifyCapsule(built.JSON)
	require.NoError(t, err)
	assert.True(t, class1.OK, "%v", class1.Findings)
}

func TestWithoutDecisionIDTheMemberIsAbsent(t *testing.T) {
	built, err := Build(validInput())
	require.NoError(t, err)
	assert.NotContains(t, built.Value, "decision_id")
}

func TestEmptyDecisionIDIsRefusedNotDropped(t *testing.T) {
	input := validInput()
	input.DecisionID = decisionID("")
	_, err := Build(input)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decision id")
}

func TestDecisionIDExtensionFollowsTheSameRules(t *testing.T) {
	for name, value := range map[string]string{
		"number": `7`, "bool": `true`, "empty": `""`, "array": `["a"]`, "object": `{"a":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			input := validInput()
			input.Extensions = []Extension{{Name: "decision_id", Value: json.RawMessage(value)}}
			_, err := Build(input)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "decision_id")
		})
	}
	input := validInput()
	input.Extensions = []Extension{{Name: "decision_id", Value: json.RawMessage(`"purchase-7f3a"`)}}
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "purchase-7f3a", built.Value["decision_id"])

	input.DecisionID = decisionID("purchase-7f3a")
	_, err = Build(input)
	require.Error(t, err, "the field and an extension must not both name the id")
	assert.Contains(t, err.Error(), "more than once")
}

func TestCompositionCarriesDecisionIDAndItsMembersDoNot(t *testing.T) {
	who := buildMember(t, "who")
	input := validInput()
	input.DecisionID = decisionID("purchase-7f3a")
	composed, err := BuildComposition(input, Who(who))
	require.NoError(t, err)
	assert.Equal(t, "purchase-7f3a", composed.Value["decision_id"])
	assert.NotContains(t, who.Value, "decision_id")
	class1, err := VerifyCapsule(composed.JSON)
	require.NoError(t, err)
	assert.True(t, class1.OK, "%v", class1.Findings)
}

func TestSealCarriesDecisionID(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	identity, err := NewEd25519SigningIdentity(privateKey)
	require.NoError(t, err)
	capsule := validInput()
	capsule.DecisionID = decisionID("purchase-7f3a")
	result, err := Seal(SealInput{Capsule: capsule, Payload: map[string]any{"step": 1}, Identity: identity})
	require.NoError(t, err)
	decoded, err := DecodePayload(result.Payload)
	require.NoError(t, err)
	assert.Equal(t, "purchase-7f3a", decoded["decision_id"])
}
