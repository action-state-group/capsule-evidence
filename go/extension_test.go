// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const settlementMember = `{"version":"0","leg":"payee_observed","sealer_role":"payee","received":{"value":"1500000","assetCode":"eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913","assetScale":6}}`

func TestBuildCommitsExtensionIntoCapsuleID(t *testing.T) {
	input := validInput()
	input.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(settlementMember)}}
	built, err := Build(input)
	require.NoError(t, err)

	settlement := built.Value["settlement"].(map[string]any)
	assert.Equal(t, "payee_observed", settlement["leg"])
	assert.Equal(t, json.Number("6"), settlement["received"].(map[string]any)["assetScale"])

	withoutID := make(map[string]any, len(built.Value))
	for key, value := range built.Value {
		if key != "capsule_id" {
			withoutID[key] = value
		}
	}
	expectedID, err := canonical.ComputeCapsuleID(withoutID)
	require.NoError(t, err)
	assert.Equal(t, expectedID, built.CapsuleID)

	plain, err := Build(validInput())
	require.NoError(t, err)
	assert.NotEqual(t, plain.CapsuleID, built.CapsuleID, "the extension participates in capsule_id")

	result, err := VerifyCapsule(built.JSON)
	require.NoError(t, err)
	assert.True(t, result.OK, "a Capsule with an extension member passes AAC Class 1")
}

func TestBuildExtensionIsByteStableAcrossKeyOrderAndWhitespace(t *testing.T) {
	first := validInput()
	first.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(`{"leg":"terms","version":"0"}`)}}
	second := validInput()
	second.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage("{ \"version\": \"0\",\n \"leg\": \"terms\" }")}}
	a, err := Build(first)
	require.NoError(t, err)
	b, err := Build(second)
	require.NoError(t, err)
	assert.Equal(t, a.CapsuleID, b.CapsuleID)
	assert.Equal(t, a.JSON, b.JSON)
}

func TestSealCarriesExtensionAndSignsItsCapsuleID(t *testing.T) {
	input := validInput()
	input.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(settlementMember)}}
	result, err := Seal(SealInput{Capsule: input, Payload: map[string]any{"note": "x"}, Identity: sealIdentityForTest(t)})
	require.NoError(t, err)
	assert.Contains(t, string(result.Payload), `"settlement":{`)
	envelope, err := VerifyEnvelope(result.CapsuleID, result.Envelope)
	require.NoError(t, err)
	assert.True(t, envelope.OK)
}

func TestBuildRejectsInvalidExtensions(t *testing.T) {
	for name, extensions := range map[string][]Extension{
		"base member":           {{Name: "effect", Value: json.RawMessage(`{}`)}},
		"capsule_id":            {{Name: "capsule_id", Value: json.RawMessage(`"x"`)}},
		"unwritten base member": {{Name: "cross_party", Value: json.RawMessage(`{}`)}},
		"bad name":              {{Name: "Settlement", Value: json.RawMessage(`{}`)}},
		"empty name":            {{Name: "", Value: json.RawMessage(`{}`)}},
		"duplicate":             {{Name: "settlement", Value: json.RawMessage(`{}`)}, {Name: "settlement", Value: json.RawMessage(`{}`)}},
		"no value":              {{Name: "settlement"}},
		"null":                  {{Name: "settlement", Value: json.RawMessage(`null`)}},
		"malformed":             {{Name: "settlement", Value: json.RawMessage(`{"a":`)}},
		"trailing value":        {{Name: "settlement", Value: json.RawMessage(`{} {}`)}},
		"duplicate key":         {{Name: "settlement", Value: json.RawMessage(`{"a":"1","a":"2"}`)}},
		"float":                 {{Name: "settlement", Value: json.RawMessage(`{"amount":{"value":1.5}}`)}},
		"exponent":              {{Name: "settlement", Value: json.RawMessage(`[1e3]`)}},
		"unsafe integer":        {{Name: "settlement", Value: json.RawMessage(`{"n":9007199254740993}`)}},
		"invalid utf-8":         {{Name: "settlement", Value: json.RawMessage("\"\xff\"")}},
	} {
		t.Run(name, func(t *testing.T) {
			input := validInput()
			input.Extensions = extensions
			_, err := Build(input)
			assert.Error(t, err)
		})
	}
}

func TestExtensionAndComputeMemberPresenceAndNull(t *testing.T) {
	t.Run("top-level extension present vs absent with null", func(t *testing.T) {
		absentNull := validInput()
		absentNull.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(`null`)}}
		_, err := Build(absentNull)
		require.EqualError(t, err, `extension "settlement" must not be null`)

		presentThenNull := validInput()
		presentThenNull.Extensions = []Extension{
			{Name: "settlement", Value: json.RawMessage(`{"ok":true}`)},
			{Name: "settlement", Value: json.RawMessage(`null`)},
		}
		_, err = Build(presentThenNull)
		require.EqualError(t, err, `extension "settlement" is given more than once`)

		withNullMember := validInput()
		withNullMember.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(`{"a":null}`)}}
		builtNull, err := Build(withNullMember)
		require.NoError(t, err)
		gotMap := builtNull.Value["settlement"].(map[string]any)
		val, present := gotMap["a"]
		assert.True(t, present, "member present with value null must stay present")
		assert.Nil(t, val)
		assert.Contains(t, string(builtNull.JSON), `"settlement":{"a":null}`)

		withAbsentMember := validInput()
		withAbsentMember.Extensions = []Extension{{Name: "settlement", Value: json.RawMessage(`{}`)}}
		builtAbsent, err := Build(withAbsentMember)
		require.NoError(t, err)
		assert.NotEqual(t, builtAbsent.CapsuleID, builtNull.CapsuleID)
	})

	t.Run("compute member present vs absent with null", func(t *testing.T) {
		base := func() Input {
			in := validInput()
			in.Compute = &ComputeAttestation{Runtime: "example"}
			return in
		}

		absentNull := base()
		absentNull.ComputeMembers = []Extension{{Name: "x-meta", Value: json.RawMessage(`null`)}}
		_, err := Build(absentNull)
		require.EqualError(t, err, `compute member "x-meta" must not be null`)

		presentThenNull := base()
		presentThenNull.ComputeMembers = []Extension{
			{Name: "x-meta", Value: json.RawMessage(`{"ok":true}`)},
			{Name: "x-meta", Value: json.RawMessage(`null`)},
		}
		_, err = Build(presentThenNull)
		require.EqualError(t, err, `compute member "x-meta" is given more than once`)

		withNullMember := base()
		withNullMember.ComputeMembers = []Extension{{Name: "x-meta", Value: json.RawMessage(`{"a":null}`)}}
		builtNull, err := Build(withNullMember)
		require.NoError(t, err)
		compute := builtNull.Value["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)
		gotMap := compute["x-meta"].(map[string]any)
		val, present := gotMap["a"]
		assert.True(t, present, "compute member field present with value null must stay present")
		assert.Nil(t, val)
		assert.Contains(t, string(builtNull.JSON), `"x-meta":{"a":null}`)

		withAbsentMember := base()
		withAbsentMember.ComputeMembers = []Extension{{Name: "x-meta", Value: json.RawMessage(`{}`)}}
		builtAbsent, err := Build(withAbsentMember)
		require.NoError(t, err)
		assert.NotEqual(t, builtAbsent.CapsuleID, builtNull.CapsuleID)
	})
}

func TestExtensionAndComputeMemberRefusalsExactText(t *testing.T) {
	computeCases := []struct {
		name    string
		members []Extension
		wantErr string
	}{
		{
			name:    "invalid compute member name",
			members: []Extension{{Name: "Ext.A", Value: json.RawMessage(`1`)}},
			wantErr: `compute member name "Ext.A" must be dot-separated lowercase segments of letters, digits and underscores, with single hyphens between them`,
		},
		{
			name:    "base compute member already present",
			members: []Extension{{Name: "runtime", Value: json.RawMessage(`"x"`)}},
			wantErr: `compute member "runtime" is a base compute_attestation member`,
		},
		{
			name:    "base compute member absent",
			members: []Extension{{Name: "carried_artifact", Value: json.RawMessage(`{}`)}},
			wantErr: `compute member "carried_artifact" is a base compute_attestation member`,
		},
		{
			name: "duplicate compute member",
			members: []Extension{
				{Name: "ext.a", Value: json.RawMessage(`1`)},
				{Name: "ext.a", Value: json.RawMessage(`2`)},
			},
			wantErr: `compute member "ext.a" is given more than once`,
		},
	}
	for _, tc := range computeCases {
		t.Run(tc.name, func(t *testing.T) {
			in := validInput()
			in.Compute = &ComputeAttestation{Runtime: "r"}
			in.ComputeMembers = tc.members
			_, err := Build(in)
			require.EqualError(t, err, tc.wantErr)
		})
	}

	extCases := []struct {
		name       string
		extensions []Extension
		wantErr    string
	}{
		{
			name:       "invalid extension name",
			extensions: []Extension{{Name: "Settlement", Value: json.RawMessage(`{}`)}},
			wantErr:    `extension name "Settlement" must be lowercase letters, digits and underscores, starting with a letter`,
		},
		{
			name:       "base profile member absent",
			extensions: []Extension{{Name: "cross_party", Value: json.RawMessage(`{}`)}},
			wantErr:    `extension "cross_party" is a base-profile member`,
		},
		{
			name: "duplicate extension",
			extensions: []Extension{
				{Name: "settlement", Value: json.RawMessage(`{}`)},
				{Name: "settlement", Value: json.RawMessage(`{}`)},
			},
			wantErr: `extension "settlement" is given more than once`,
		},
		{
			name: "base member effect given twice keeps base-member refusal",
			extensions: []Extension{
				{Name: "effect", Value: json.RawMessage(`{}`)},
				{Name: "effect", Value: json.RawMessage(`{}`)},
			},
			wantErr: `extension "effect" is a base-profile member`,
		},
		{
			name:       "duplicate key and float refuses for duplicate key",
			extensions: []Extension{{Name: "settlement", Value: json.RawMessage(`{"a":1.5,"a":2}`)}},
			wantErr:    `extension "settlement": duplicate object key "a"`,
		},
		{
			name:       "unsafe integer inside array",
			extensions: []Extension{{Name: "settlement", Value: json.RawMessage(`{"items":[1,9007199254740992]}`)}},
			wantErr:    `integer at $.settlement.items[1] is outside the interoperable range`,
		},
	}
	for _, tc := range extCases {
		t.Run(tc.name, func(t *testing.T) {
			in := validInput()
			in.Extensions = tc.extensions
			_, err := Build(in)
			require.EqualError(t, err, tc.wantErr)
		})
	}
}
