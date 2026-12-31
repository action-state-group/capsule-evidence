// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"fmt"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDigestAtAllFieldsAndErrors(t *testing.T) {
	valid := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name    string
		capsule map[string]any
		field   DigestField
		want    string
		wantErr string
	}{
		{
			name:    "payload_present",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_input_digest": valid}}},
			field:   PayloadDigest,
			want:    valid,
		},
		{
			name:    "agent_output_present",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_output_digest": valid}}},
			field:   AgentOutputDigest,
			want:    valid,
		},
		{
			name:    "effect_request_present",
			capsule: map[string]any{"effect": map[string]any{"request_digest": valid}},
			field:   EffectRequestDigest,
			want:    valid,
		},
		{
			name:    "effect_response_present",
			capsule: map[string]any{"effect": map[string]any{"response_digest": valid}},
			field:   EffectResponseDigest,
			want:    valid,
		},
		{
			name:    "nil_capsule",
			capsule: nil,
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "missing_top_intermediate",
			capsule: map[string]any{},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_top_intermediate",
			capsule: map[string]any{"model_attestation": nil},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("missing %s", AgentOutputDigest),
		},
		{
			name:    "non_object_top_intermediate",
			capsule: map[string]any{"effect": "nope"},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("missing %s", EffectRequestDigest),
		},
		{
			name:    "missing_nested_intermediate",
			capsule: map[string]any{"model_attestation": map[string]any{}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_nested_intermediate",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": nil}},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("missing %s", AgentOutputDigest),
		},
		{
			name:    "missing_leaf",
			capsule: map[string]any{"effect": map[string]any{}},
			field:   EffectResponseDigest,
			wantErr: fmt.Sprintf("missing %s", EffectResponseDigest),
		},
		{
			name:    "missing_leaf_model",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{}}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_leaf_effect",
			capsule: map[string]any{"effect": map[string]any{"request_digest": nil}},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("malformed %s", EffectRequestDigest),
		},
		{
			name:    "null_leaf_model",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_input_digest": nil}}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("malformed %s", PayloadDigest),
		},
		{
			name:    "non_string_leaf",
			capsule: map[string]any{"effect": map[string]any{"response_digest": 123}},
			field:   EffectResponseDigest,
			wantErr: fmt.Sprintf("malformed %s", EffectResponseDigest),
		},
		{
			name:    "invalid_hex_leaf",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_output_digest": strings.Repeat("A", 64)}}},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("malformed %s", AgentOutputDigest),
		},
		{
			name:    "unsupported_field",
			capsule: map[string]any{},
			field:   DigestField("effect.other"),
			wantErr: "unsupported digest field effect.other",
		},
		{
			name:    "wrong_case_top_intermediate",
			capsule: map[string]any{"Effect": map[string]any{"request_digest": valid}},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("missing %s", EffectRequestDigest),
		},
		{
			name:    "wrong_case_leaf",
			capsule: map[string]any{"effect": map[string]any{"Request_Digest": valid}},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("missing %s", EffectRequestDigest),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := digestAt(tc.capsule, tc.field)
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
				return
			}
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, fmt.Sprintf("%s: %s", ErrInvalid, tc.wantErr), err.Error())
		})
	}
}

func TestVerifyCapsuleBytesDecodeAndPadding(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"invalid_json", []byte("{")},
		{"non_object_json", []byte(`["not-an-object"]`)},
		{"null_json", []byte("null")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, verifyErr := emit.VerifyCapsule(tc.raw)
			require.Error(t, verifyErr)
			want := fmt.Errorf("%w: capsule verification: %v", ErrInvalid, verifyErr)

			decoded, err := verifyCapsuleBytes(Record{CapsuleID: strings.Repeat("0", 64), Capsule: tc.raw})
			assert.Nil(t, decoded)
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, want.Error(), err.Error())
		})
	}

	nonce := strings.Repeat("b", 64)
	body := map[string]any{
		"record_type":    PaddingRecordType,
		"epistemic_type": "producer_claim",
		"store_nonce":    nonce,
	}
	id, err := emit.DigestJSON(body)
	require.NoError(t, err)
	raw := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, id, nonce))

	decoded, err := verifyCapsuleBytes(Record{CapsuleID: id, Capsule: raw})
	require.NoError(t, err)
	assert.Equal(t, PaddingRecordType, decoded["record_type"])

	// An unsigned_capsule record carrying record_type=padding must not take the
	// padding branch; it falls through to emit.VerifyCapsule.
	decoded, err = verifyCapsuleBytes(Record{CapsuleID: id, Class: ClassUnsignedCapsule, Capsule: raw})
	assert.Nil(t, decoded)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "capsule verification:")

	// Padding refusal edge cases: exact error text and precedence across missing,
	// null, wrong-type, duplicate record_type, trailing data, and invalid UTF-8.
	for _, tc := range []struct {
		name      string
		capsuleID string
		raw       []byte
		wantErr   string
	}{
		{
			name:      "epistemic_type_missing",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","store_nonce":%q}`, id, nonce)),
			wantErr:   "invalid artifact record: padding record epistemic_type",
		},
		{
			name:      "epistemic_type_null",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":null,"store_nonce":%q}`, id, nonce)),
			wantErr:   "invalid artifact record: padding record epistemic_type",
		},
		{
			name:      "epistemic_type_number",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":123,"store_nonce":%q}`, id, nonce)),
			wantErr:   "invalid artifact record: padding record epistemic_type",
		},
		{
			name:      "store_nonce_uppercase_hex",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, id, strings.Repeat("B", 64))),
			wantErr:   "invalid artifact record: padding record store_nonce",
		},
		{
			name:      "capsule_id_missing",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, nonce)),
			wantErr:   "invalid artifact record: padding record capsule id",
		},
		{
			name:      "capsule_id_null",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":null,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, nonce)),
			wantErr:   "invalid artifact record: padding record capsule id",
		},
		{
			name:      "capsule_id_null_against_empty_id",
			capsuleID: "",
			raw:       []byte(fmt.Sprintf(`{"capsule_id":null,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, nonce)),
			wantErr:   "invalid artifact record: padding record capsule id",
		},
		{
			name:      "capsule_id_number",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":123,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, nonce)),
			wantErr:   "invalid artifact record: padding record capsule id",
		},
		{
			name:      "capsule_id_mismatch",
			capsuleID: strings.Repeat("c", 64),
			raw:       raw,
			wantErr:   "invalid artifact record: padding record capsule id",
		},
		{
			name:      "duplicate_record_type_padding_first",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","record_type":"other","epistemic_type":"producer_claim","store_nonce":%q}`, id, nonce)),
			wantErr:   `invalid artifact record: capsule verification: decode capsule payload: duplicate object key "record_type"`,
		},
		{
			name:      "duplicate_record_type_padding_second",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"other","record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, id, nonce)),
			wantErr:   `invalid artifact record: capsule verification: decode capsule payload: duplicate object key "record_type"`,
		},
		{
			name:      "padding_invalid_utf8",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf("{\"capsule_id\":%q,\"record_type\":\"padding\",\"epistemic_type\":\"producer_claim\",\"store_nonce\":\"\xff\"}", id)),
			wantErr:   "invalid artifact record: capsule verification: decode capsule payload: JSON must be UTF-8",
		},
		{
			name:      "padding_trailing_data",
			capsuleID: id,
			raw:       append(append([]byte{}, raw...), []byte(" {}")...),
			wantErr:   "invalid artifact record: capsule verification: decode capsule payload: trailing JSON value",
		},
		{
			name:      "wrong_case_record_type",
			capsuleID: id,
			raw:       []byte(fmt.Sprintf(`{"capsule_id":%q,"Record_Type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, id, nonce)),
			wantErr:   `invalid artifact record: capsule verification: unsupported Capsule profile: only AAC format 4 with canonicalization_id "jcs" is supported`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verifyCapsuleBytes(Record{CapsuleID: tc.capsuleID, Capsule: tc.raw})
			assert.Nil(t, got)
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, tc.wantErr, err.Error())
		})
	}
}
