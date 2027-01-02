// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStoreS2Pins pins exact output bytes and full error texts across the
// cut S2 files on untouched main / cut S1 (26b15bbf) before replacing untyped
// JSON maps, ad-hoc type switches, any returns, and unguarded type assertions.
func TestStoreS2Pins(t *testing.T) {
	t.Run("capsule_inline_header_and_binding", func(t *testing.T) {
		hdr := []byte(`{"a":1,"b":"ok"}`)
		// Capsule with inline header matching header passes; mismatched fails; both inline and matching digest fails.
		withInline := []byte(`{"evidence_record_header":{"b":"ok","a":1},"model_attestation":{"compute_attestation":{"agent_input_digest":"0000"}}}`)
		got, inline, err := inlineHeader(withInline)
		require.NoError(t, err)
		require.True(t, inline)
		require.Equal(t, `{"a":1,"b":"ok"}`, string(got))
		require.NoError(t, capsuleBindsHeader(withInline, hdr))

		// Both inline header and matching agent_input_digest (unmarked) -> commits twice.
		both := []byte(`{"evidence_record_header":{"a":1,"b":"ok"},"model_attestation":{"compute_attestation":{"agent_input_digest":"` + digestBytes(hdr) + `"}}}`)
		require.EqualError(t, capsuleBindsHeader(both, hdr), "it commits its header twice")

		// Both inline header and matching agent_input_digest WITH agent_input_commitment mark -> passes (only inline commits).
		marked := []byte(`{"evidence_record_header":{"a":1,"b":"ok"},"model_attestation":{"compute_attestation":{"agent_input_digest":"` + digestBytes(hdr) + `","agent_input_commitment":"salted-pair/1"}}}`)
		require.NoError(t, capsuleBindsHeader(marked, hdr))

		// Non-object capsule fails.
		_, _, err = inlineHeader([]byte(`[]`))
		require.EqualError(t, err, "capsule is not a JSON object")
	})

	t.Run("conduct_pack_contract_refs", func(t *testing.T) {
		// Case-insensitive contract_ref nested inside arrays and objects.
		h := Header{RecordType: "observation", Statement: json.RawMessage(`{"items":[{"CONTRACT_REF":"pack-a@1"}]}`)}
		pack, err := conductPackCited("r1", h, []string{"pack-a"})
		require.NoError(t, err)
		require.Equal(t, "pack-a", pack)

		// Non-string contract_ref (number, null, object) fails closed with ErrCorrupt.
		for _, stmt := range []string{`{"contract_ref":123}`, `{"nested":[{"Contract_Ref":null}]}`, `{"contract_ref":{}}`} {
			_, err := conductPackCited("r1", Header{RecordType: "observation", Statement: json.RawMessage(stmt)}, []string{"pack-a"})
			require.ErrorIs(t, err, ErrCorrupt, "stmt=%s", stmt)
			require.EqualError(t, err, "evidencebook: corrupt: contract_ref is not a string: observation r1", "stmt=%s", stmt)
		}
	})

	t.Run("folded_key_conflict", func(t *testing.T) {
		dec := func(s string) jsonNode {
			v, err := decodeJSON([]byte(s))
			require.NoError(t, err)
			return jsonNode{value: v}
		}
		require.NoError(t, rejectFoldedKeys(dec(`{"a":1,"b":[{"c":2,"d":3}]}`), "$"))
		err := rejectFoldedKeys(dec(`{"a":1,"A":2}`), "$")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, `evidencerequest: invalid: $ holds keys "A" and "a" that differ only by case`)
		err = rejectFoldedKeys(dec(`{"list":[{"ok":1,"OK":2}]}`), "$")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, `evidencerequest: invalid: $.list[0] holds keys "OK" and "ok" that differ only by case`)
	})

	t.Run("bundle_request_and_extensions", func(t *testing.T) {
		ctx := context.Background()
		book, records := linkedBook(t)
		_, err := book.Bundle(ctx, BundleRequest{
			Root:       records[0].RecordID,
			Extensions: map[string]json.RawMessage{"x-custom": json.RawMessage(`{"k":1}`)},
		})
		require.NoError(t, err)

		// Reserved extension refused; non-canonical float extension refused; lone surrogate refused.
		for _, tc := range []struct {
			raw  string
			want string
		}{
			{`{"x":1.5}`, `evidencerequest: invalid: extension x-custom has no canonical form: float at $.x: §5.1 forbids floating-point values in digest-bearing fields`},
			{`{"x":"\ud800"}`, `evidencerequest: invalid: extension x-custom is not JSON: unpaired high surrogate escape at byte 12`},
			{`not-json`, `evidencerequest: invalid: extension x-custom is not JSON: invalid character 'o' in literal null (expecting 'u')`},
		} {
			_, err := book.Bundle(ctx, BundleRequest{
				Root:       records[0].RecordID,
				Extensions: map[string]json.RawMessage{"x-custom": json.RawMessage(tc.raw)},
			})
			require.ErrorIs(t, err, ErrInvalid, "raw=%s", tc.raw)
			require.EqualError(t, err, tc.want, "raw=%s", tc.raw)
		}
		_, err = book.Bundle(ctx, BundleRequest{
			Root:       records[0].RecordID,
			Extensions: map[string]json.RawMessage{producerKeyKind: json.RawMessage(`{}`)},
		})
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: set the producer key with BundleRequest.ProducerKey, not the producer-key/v1 extension")
	})

	t.Run("exact_bundle_receipt_and_carried_receipts", func(t *testing.T) {
		b64 := base64.StdEncoding.EncodeToString([]byte("sig-byte"))

		// Exact byte-for-byte output pins: key order, HTML <&> escaping, large-integer precision, and repeated member (last wins).
		okCases := []struct {
			name string
			raw  string
			want string
		}{
			{
				name: "numeric_positions",
				raw:  `{"ts_url":"https://w.example","entry_hash":"abcd","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1}`,
				want: `{"entry_hash":"abcd","leaf_index":0,"receipt_b64":"c2lnLWJ5dGU=","tree_size":1,"ts_url":"https://w.example"}`,
			},
			{
				name: "number_positions",
				raw:  `{"ts_url":"https://w.example","entry_hash":"abcd","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1}`,
				want: `{"entry_hash":"abcd","leaf_index":0,"receipt_b64":"c2lnLWJ5dGU=","tree_size":1,"ts_url":"https://w.example"}`,
			},
			{
				name: "html_escaping_and_large_integers",
				raw:  `{"ts_url":"https://w.example/?a=1&b=<2>","entry_hash":"abcd","receipt_b64":"` + b64 + `","leaf_index":9007199254740993,"tree_size":9223372036854775807}`,
				want: `{"entry_hash":"abcd","leaf_index":9007199254740993,"receipt_b64":"c2lnLWJ5dGU=","tree_size":9223372036854775807,"ts_url":"https://w.example/?a=1\u0026b=\u003c2\u003e"}`,
			},
			{
				name: "repeated_member_last_wins",
				raw:  `{"ts_url":"old","ts_url":"new","entry_hash":"a","receipt_b64":"YQ==","leaf_index":0,"tree_size":1}`,
				want: `{"entry_hash":"a","leaf_index":0,"receipt_b64":"YQ==","tree_size":1,"ts_url":"new"}`,
			},
		}
		for _, tc := range okCases {
			out, err := exactBundleReceipt(json.RawMessage(tc.raw))
			require.NoError(t, err, tc.name)
			require.Equal(t, tc.want, string(out), tc.name)
		}

		// Wrong types, empty strings, non-canonical base64, extra member, case-differing member, non-object.
		badCases := []struct {
			name string
			raw  string
			want string
		}{
			{"non-object", `[]`, "evidencerequest: invalid: witness receipt is not an object"},
			{"number ts_url", `{"ts_url":7,"entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1}`, "evidencerequest: invalid: witness receipt: ts_url must be a non-empty text"},
			{"empty entry_hash", `{"ts_url":"https://w","entry_hash":"","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1}`, "evidencerequest: invalid: witness receipt: entry_hash must be a non-empty text"},
			{"non-canonical b64", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + strings.TrimRight(b64, "=") + `","leaf_index":0,"tree_size":1}`, "evidencerequest: invalid: witness receipt: receipt_b64 is not canonical standard base64"},
			{"bool leaf_index", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":true,"tree_size":1}`, "evidencerequest: invalid: witness receipt: leaf_index must be an unsigned integer"},
			{"null tree_size", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":null}`, "evidencerequest: invalid: witness receipt: tree_size must be an unsigned integer"},
			{"text leaf_index", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":"0","tree_size":1}`, "evidencerequest: invalid: witness receipt: leaf_index must be an unsigned integer"},
			{"minus one leaf_index", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":-1,"tree_size":1}`, "evidencerequest: invalid: witness receipt: leaf_index must be an unsigned integer"},
			{"negative tree_size", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":-1}`, "evidencerequest: invalid: witness receipt: tree_size must be an unsigned integer"},
			{"extra member", `{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1,"extra":1}`, "evidencerequest: invalid: witness receipt has a member besides ts_url, entry_hash, receipt_b64, leaf_index and tree_size"},
			{"case member", `{"TS_URL":"https://w","ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":0,"tree_size":1}`, "evidencerequest: invalid: witness receipt has a member besides ts_url, entry_hash, receipt_b64, leaf_index and tree_size"},
		}
		for _, tc := range badCases {
			_, err := exactBundleReceipt(json.RawMessage(tc.raw))
			require.ErrorIs(t, err, ErrInvalid, tc.name)
			require.EqualError(t, err, tc.want, tc.name)
		}

		_, err := exactBundleReceipt(json.RawMessage(`{"ts_url":"https://w","entry_hash":"a","receipt_b64":"` + b64 + `","leaf_index":-0,"tree_size":1}`))
		require.NoError(t, err)

		// carriedReceipts skips malformed entries, preserves exact bytes (HTML escaping, large integer as string, key order), ignores wrong-type positions.
		reply := Message{
			MediaType: MediaTypeJSON,
			Octets: []byte(`{"witness_receipts":[` +
				`{"checkpoint":"anc","witness":{"ts_url":"https://w/?a=1&b=<2>","entry_hash":"ab","receipt_b64":"` + b64 + `","leaf_index":9007199254740993,"tree_size":4}},` +
				`{"checkpoint":"anc","witness":{"ts_url":"https://w","entry_hash":"ab","receipt_b64":"` + b64 + `","leaf_index":true,"tree_size":null}},` +
				`{"checkpoint":"anc","witness":{"TS_URL":"https://w","entry_hash":"ab","receipt_b64":"` + b64 + `"}},` +
				`{"checkpoint":"other","witness":{"ts_url":"https://w","entry_hash":"ab","receipt_b64":"` + b64 + `","leaf_index":1,"tree_size":2}}` +
				`]}`),
		}
		carried, err := carriedReceipts(reply, "anc")
		require.NoError(t, err)
		require.Len(t, carried, 2)
		require.Equal(t, `{"entry_hash":"ab","leaf_index":9007199254740993,"receipt_b64":"c2lnLWJ5dGU=","tree_size":4,"ts_url":"https://w/?a=1\u0026b=\u003c2\u003e"}`, string(carried[0]))
		require.Equal(t, `{"entry_hash":"ab","receipt_b64":"c2lnLWJ5dGU=","ts_url":"https://w"}`, string(carried[1]))
		rec, url, err := decodeWitnessReceipt(carried[0])
		require.NoError(t, err)
		require.Equal(t, "https://w/?a=1&b=<2>", url)
		require.Equal(t, int64(9007199254740993), rec.LeafIndex)
		require.Equal(t, int64(4), rec.TreeSize)
		_, _, err = decodeWitnessReceipt(carried[1])
		require.EqualError(t, err, "leaf_index: missing")
	})

	t.Run("status_value_and_earlier_policy_settings", func(t *testing.T) {
		// Empty/whitespace status -> {}; object passes; null/array/number/string refused.
		v, err := statusValue(nil)
		require.NoError(t, err)
		jcs, err := canonicalJSON(v)
		require.NoError(t, err)
		require.Equal(t, `{}`, string(jcs))

		v, err = statusValue(json.RawMessage(`{"count":2}`))
		require.NoError(t, err)
		jcs, err = canonicalJSON(v)
		require.NoError(t, err)
		require.Equal(t, `{"count":2}`, string(jcs))

		for _, bad := range []string{`null`, `[]`, `42`, `"text"`} {
			_, err := statusValue(json.RawMessage(bad))
			require.ErrorIs(t, err, ErrInvalid, "bad=%s", bad)
			require.EqualError(t, err, "evidencerequest: invalid: a fact's status is a JSON object", "bad=%s", bad)
		}

		// ReadEarlierPolicy populates Settings with exact non-nil pointer types for disclosure fields.
		r, err := ReadEarlierPolicy([]byte(`{"holder":"h1","name":"n1","round":3,"asked_log_retention_days":14}`), EarlierDefinitions{})
		require.NoError(t, err)
		require.Len(t, r.Settings, 4)
		holderPtr, ok := r.Settings["holder"].(*string)
		require.True(t, ok)
		require.Equal(t, "h1", *holderPtr)
		namePtr, ok := r.Settings["name"].(*string)
		require.True(t, ok)
		require.Equal(t, "n1", *namePtr)
		roundPtr, ok := r.Settings["round"].(*uint64)
		require.True(t, ok)
		require.Equal(t, uint64(3), *roundPtr)
		daysPtr, ok := r.Settings["asked_log_retention_days"].(*int)
		require.True(t, ok)
		require.Equal(t, 14, *daysPtr)
	})

	t.Run("history_card_form_and_history_card2_errors", func(t *testing.T) {
		// historyCardForm rejects extra member, non-null subject.checkpoints, non-string anchor with empty expected anchor, non-null first proof.
		err := historyCardForm([]byte(`{"anchor":"a","derivation":"history_card/1","evidence_stream":"s","history":[],"subject":{"checkpoints":null},"extra":1}`), "a")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the stapled history_card/1 has members other than the card's")

		err = historyCardForm([]byte(`{"anchor":"a","derivation":"history_card/1","evidence_stream":"s","history":[],"subject":{"checkpoints":"bad"}}`), "a")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the stapled history_card/1 does not name its derivation, anchor, stream and subject")

		err = historyCardForm([]byte(`{"anchor":null,"derivation":"history_card/1","evidence_stream":"s","history":[],"subject":{"checkpoints":null}}`), "")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the stapled history_card/1 does not name its derivation, anchor, stream and subject")

		err = historyCardForm([]byte(`{"anchor":"a","derivation":"history_card/1","evidence_stream":"s","history":[{"checkpoint":"aa","consistency_from_previous":"bb"}],"subject":{"checkpoints":null}}`), "a")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the stapled history_card/1 entry 0 is not a hex checkpoint with its consistency proof")

		// CheckHistoryCard2 rejects extra top member, non-string anchor with empty expected anchor, extra entry member.
		err = CheckHistoryCard2([]byte(`{"anchor":"a","derivation":"history_card/2","evidence_stream":"s","history":[],"subject":{"checkpoints":null},"window":1,"extra":1}`), "a")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the history_card/2 has members other than the card's")

		err = CheckHistoryCard2([]byte(`{"anchor":null,"derivation":"history_card/2","evidence_stream":"s","history":[],"subject":{"checkpoints":null},"window":1}`), "")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the history_card/2 does not name its derivation, anchor, stream and subject")

		err = CheckHistoryCard2([]byte(`{"anchor":"a","derivation":"history_card/2","evidence_stream":"s","history":[{"position":0,"checkpoint":"aa","receipts":[],"consistency_from_previous":null,"extra":1}],"subject":{"checkpoints":null},"window":1}`), "a")
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: the history_card/2 entry 0 has members other than a position, checkpoint, receipts and consistency proof")
	})

	t.Run("subject_bundle_definition_and_registration", func(t *testing.T) {
		book := newFixture(t, "s2-sub-pin", 1).open(t)
		// Full definition builds canonical doc and registers cleanly.
		fullDef, err := SubjectBundleDefinition(SubjectBundleFull, []string{"bob", "alice"}, nil)
		require.NoError(t, err)
		require.Equal(t, `{"derivation":"subject_bundle/0","fields":"whole_header","form":"full","recipients":["alice","bob"]}`, string(fullDef.Document))
		id, err := book.RegisterDerivation(fullDef)
		require.NoError(t, err)
		require.NotEmpty(t, id)

		// Full definition with wrong document.fields value refused on RegisterDerivation.
		badFull := fullDef
		badFull.Document = []byte(`{"derivation":"` + DerivationSubjectBundle + `","fields":["record_type"],"form":"full","recipients":["alice","bob"]}`)
		_, err = book.RegisterDerivation(badFull)
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, `evidencerequest: invalid: a full subject bundle discloses whole headers: its document's fields are "whole_header"`)

		// Projection declaring seq or links refused.
		_, err = SubjectBundleDefinition(SubjectBundleProjection, []string{"alice"}, []string{"seq"})
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: a subject bundle projection carries no position or record id, so it cannot declare seq")
		_, err = SubjectBundleDefinition(SubjectBundleProjection, []string{"alice"}, []string{"links"})
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: a subject bundle projection carries no position or record id, so it cannot declare links")

		// Unknown or non-string form in derivation document refused.
		badForm := fullDef
		badForm.Document = []byte(`{"derivation":"` + DerivationSubjectBundle + `","form":42}`)
		_, err = book.RegisterDerivation(badForm)
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, `evidencerequest: invalid: subject bundle form "?" is neither full nor projection`)
	})

	t.Run("derived_report_check_result", func(t *testing.T) {
		inputs := DerivedInputs{Response: strings.Repeat("a", 64), Proven: false}
		validRes, err := evaluatePack(inputs)
		require.NoError(t, err)
		_, err = checkDerivedResult(validRes, inputs)
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, `evidencerequest: invalid: the inputs are not proven, so the Result's view title must begin "Inputs not proven: the holder's word only. "`)

		inputs.Proven = true
		contract, err := checkDerivedResult(validRes, inputs)
		require.NoError(t, err)
		require.Equal(t, packContract, contract)
	})

	t.Run("unavailable_window_receipt_non_object", func(t *testing.T) {
		book, records := linkedBook(t)
		bundle, err := book.Bundle(context.Background(), BundleRequest{Root: records[0].RecordID})
		require.NoError(t, err)
		vb, err := VerifyBundle(bundle.JSON)
		require.NoError(t, err)
		vb.Witnesses = []json.RawMessage{json.RawMessage(`[]`)}
		_, err = vb.registrationReceipts("", nil)
		require.ErrorIs(t, err, ErrInvalid)
		require.EqualError(t, err, "evidencerequest: invalid: witness receipt 0: not an object")
	})

	t.Run("subject_header_value_at_pointer", func(t *testing.T) {
		h := Header{RecordType: "observation", Statement: json.RawMessage(`{"a/b":{"c~d":["v0",42]}}`)}
		got, ok := headerValueAt(h, "/statement/a~1b/c~0d/0")
		require.True(t, ok)
		require.Equal(t, "v0", got)
		_, ok = headerValueAt(h, "/statement/a~1b/c~0d/1")
		require.False(t, ok)
		_, ok = headerValueAt(h, "/statement/a~1b/c~0d/01")
		require.False(t, ok)
		_, ok = headerValueAt(h, "/statement/a~1b/c~0d/99")
		require.False(t, ok)
		_, ok = headerValueAt(h, "/statement/missing")
		require.False(t, ok)
	})
}
