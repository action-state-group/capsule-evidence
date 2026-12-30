// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func storeS3MeasureAlloc(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

func mustCoreCBOR(t *testing.T, v any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	raw, err := mode.Marshal(v)
	require.NoError(t, err)
	return raw
}

// TestStoreS3PinCleanReplyAndRecordResponse pins claimsAnAnswer,
// withoutUnreadDetail, RecordResponse's unverified-reply notes (both JSON and
// CBOR), adversarial inputs, exact error texts, and nesting-cost allocation
// bounds on untouched main.
func TestStoreS3PinCleanReplyAndRecordResponse(t *testing.T) {
	t.Run("claimsAnAnswer on JSON and CBOR valid and adversarial inputs", func(t *testing.T) {
		// JSON cases.
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"artifact_digest":"abc"}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":"denied"}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":123}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":null}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"artifact_digest":null}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"":"x","unknown":1,"reason":"y"}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":"a","Reason":"b"}`)}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"":"x","unknown":1}`)}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"Reason":"a","Artifact_Digest":"b"}`)}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`[]`)}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`"reason"`)}))
		// Duplicate member -> refused by DecodeJSON -> false.
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":"a","reason":"b"}`)}))
		// > 2^53 and 1e400 -> DecodeJSON uses json.UseNumber(), so both decode as clean JSON objects on main.
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":"a","n":9007199254740993}`)}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte(`{"reason":"a","n":1e400}`)}))
		// Invalid UTF-8 and two faults at once -> refused -> false.
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte("{\"reason\":\"bad-\xff\"}")}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: []byte("{\"reason\":\"a\",\"reason\":\"b\",\"x\":\"\xff\"}")}))
		// Unknown media type -> false.
		assert.False(t, claimsAnAnswer(Message{MediaType: "text/plain", Octets: []byte(`{"reason":"a"}`)}))

		// CBOR valid cases covering every replyItem branch: nil, bool, string, []byte, uint64<=MaxSafeInteger, []any, map[any]any.
		validCBOR := mustCoreCBOR(t, map[string]any{
			"reason":  "denied",
			"":        nil,
			"bool":    true,
			"bytes":   []byte{0xde, 0xad},
			"max_int": uint64(evidencerequest.MaxSafeInteger),
			"arr":     []any{nil, false, "s", []byte{1}, uint64(7)},
			"nested":  map[string]any{"k": "v"},
		})
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: validCBOR}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"artifact_digest": "abc"})}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"reason": nil})}))
		assert.True(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"artifact_digest": nil})}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"Reason": "denied", "": "x", "unknown": uint64(1)})}))
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, []any{"reason"})}))

		// CBOR refused by replyItem or deterministic encoding checks.
		// uint64 > 2^53 - 1
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"reason": "a", "n": uint64(evidencerequest.MaxSafeInteger + 1)})}))
		// float64
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"reason": "a", "f": 1.5})}))
		// negative integer
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[string]any{"reason": "a", "neg": int64(-1)})}))
		// integer map key (non-string key)
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, map[any]any{uint64(1): "x", "reason": "a"})}))
		// trailing byte after valid CBOR
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: append(bytes.Clone(validCBOR), 0x00)}))
		// non-canonical CBOR map (indefinite-length map: 0xbf "reason" "a" 0xff)
		indefMap := append([]byte{0xbf, 0x66}, []byte("reason")...)
		indefMap = append(indefMap, 0x61, 'a', 0xff)
		assert.False(t, claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: indefMap}))
	})

	t.Run("RecordResponse unverified notes, carriedReceipts cleanFields guard, and withoutUnreadDetail", func(t *testing.T) {
		ctx := context.Background()
		responder, requester := historyBook(t)
		keys := responderKeys(responder, 1)

		// 1. Clean JSON object with over-limit witness_receipts -> noted with empty reply_digest.
		sent1, _ := askFor(t, requester, responder, historyCard)
		overReceipts := make([]any, MaxReplyReceipts+1)
		for i := range overReceipts {
			overReceipts[i] = map[string]any{}
		}
		overJSON, err := json.Marshal(map[string]any{WitnessReceiptsMember: overReceipts})
		require.NoError(t, err)
		_, err = requester.RecordResponse(ctx, sent1.RecordID, Message{MediaType: MediaTypeJSON, Octets: overJSON}, keys)
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, fmt.Sprintf("evidencerequest: invalid: limit: witness receipts: %d over %d", MaxReplyReceipts+1, MaxReplyReceipts), err.Error())
		lastNote := requester.log[len(requester.log)-1]
		assert.Equal(t, RecordTypeUnverifiedReply, lastNote.Header.RecordType)
		assert.Equal(t, fmt.Sprintf(`{"request_digest":%q,"sender":"unknown"}`, sent1.Digest), string(lastNote.Header.Statement))

		// 2. Non-clean CBOR reply (float inside witness_receipts) over limit -> NOT noted!
		sent2, _ := askFor(t, requester, responder, historyCard)
		overCBORBad := mustCoreCBOR(t, map[string]any{WitnessReceiptsMember: overReceipts, "bad": 1.5})
		before2 := len(requester.log)
		_, err = requester.RecordResponse(ctx, sent2.RecordID, Message{MediaType: MediaTypeCBOR, Octets: overCBORBad}, keys)
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, fmt.Sprintf("evidencerequest: invalid: limit: witness receipts: %d over %d", MaxReplyReceipts+1, MaxReplyReceipts), err.Error())
		assert.Equal(t, before2, len(requester.log), "non-clean CBOR over receipt limit must not write a note")

		// 3. Clean CBOR object over witness_receipts limit -> noted with empty reply_digest.
		overCBORClean := mustCoreCBOR(t, map[string]any{WitnessReceiptsMember: overReceipts})
		_, err = requester.RecordResponse(ctx, sent2.RecordID, Message{MediaType: MediaTypeCBOR, Octets: overCBORClean}, keys)
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, before2+1, len(requester.log))
		assert.Equal(t, fmt.Sprintf(`{"request_digest":%q,"sender":"unknown"}`, sent2.Digest), string(requester.log[len(requester.log)-1].Header.Statement))

		// 3b. Clean CBOR reply {"reason": null} -> noted with its reply_digest.
		sentNullCBOR, _ := askFor(t, requester, responder, historyCard)
		nullReasonCBOR := mustCoreCBOR(t, map[string]any{"reason": nil})
		beforeNull := len(requester.log)
		_, err = requester.RecordResponse(ctx, sentNullCBOR.RecordID, Message{MediaType: MediaTypeCBOR, Octets: nullReasonCBOR}, keys)
		require.Error(t, err)
		require.Equal(t, beforeNull+1, len(requester.log))
		assert.Equal(t, RecordTypeUnverifiedReply, requester.log[len(requester.log)-1].Header.RecordType)
		assert.Equal(t, fmt.Sprintf(`{"reply_digest":%q,"request_digest":%q,"sender":"unknown"}`, digestBytes(nullReasonCBOR), sentNullCBOR.Digest), string(requester.log[len(requester.log)-1].Header.Statement))

		// 4. Forged JSON reply claiming an answer -> noted with exact reply_digest; duplicate-key reply -> NOT noted.
		sent3, honestRefusal := askFor(t, requester, responder, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Coverage: fresh()})
		require.NotNil(t, honestRefusal.Refusal)

		before3 := len(requester.log)
		dupReply := []byte(`{"reason":"denied","reason":"denied"}`)
		_, err = requester.RecordResponse(ctx, sent3.RecordID, Message{MediaType: MediaTypeJSON, Octets: dupReply}, keys)
		require.Error(t, err)
		assert.Equal(t, before3, len(requester.log), "duplicate-key reply is not clean, must not be noted")

		forgedCBOR := mustCoreCBOR(t, map[string]any{"reason": "denied", "sig": strings.Repeat("00", 64)})
		_, err = requester.RecordResponse(ctx, sent3.RecordID, Message{MediaType: MediaTypeCBOR, Octets: forgedCBOR}, keys)
		require.Error(t, err)
		assert.Equal(t, before3+1, len(requester.log))
		assert.Equal(t,
			fmt.Sprintf(`{"reply_digest":%q,"request_digest":%q,"sender":"unknown"}`, digestBytes(forgedCBOR), sent3.Digest),
			string(requester.log[len(requester.log)-1].Header.Statement))

		// 5. withoutUnreadDetail: signed refusal with numeric/null detail (both JSON and CBOR) succeeds with Unread=["detail"],
		//    whereas non-clean CBOR (indefinite length) is refused by withoutUnreadDetail.
		refNumDetail := withMember(t, honestRefusal.Message, "detail", 123)
		parsedRef, ok := withoutUnreadDetail(refNumDetail)
		require.True(t, ok)
		require.NotNil(t, parsedRef.Refusal)
		assert.Equal(t, honestRefusal.Refusal.Reason, parsedRef.Refusal.Reason)

		refNullDetail := withMember(t, honestRefusal.Message, "detail", nil)
		parsedNull, ok := withoutUnreadDetail(refNullDetail)
		require.True(t, ok)
		require.NotNil(t, parsedNull.Refusal)

		// Record the refusal with numeric detail and verify exact ResponseStatement.Unread.
		rec, err := requester.RecordResponse(ctx, sent3.RecordID, refNumDetail, keys)
		require.NoError(t, err)
		st := statementOf(t, rec)
		assert.Equal(t, OutcomeRefusal, st.Outcome)
		assert.Equal(t, []string{"detail"}, st.Unread)

		// Non-clean CBOR refusal (float detail) is refused by withoutUnreadDetail because cleanFields rejects floats.
		var refMap map[string]any
		require.NoError(t, json.Unmarshal(honestRefusal.Message.Octets, &refMap))
		refMap["detail"] = 1.5
		_, ok = withoutUnreadDetail(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, refMap)})
		assert.False(t, ok)
		// Clean CBOR refusal with uint64 detail succeeds in withoutUnreadDetail.
		refMap["detail"] = uint64(7)
		parsedCBOR, ok := withoutUnreadDetail(Message{MediaType: MediaTypeCBOR, Octets: mustCoreCBOR(t, refMap)})
		require.True(t, ok)
		require.NotNil(t, parsedCBOR.Refusal)
	})

	t.Run("nesting cost allocation bounds for claimsAnAnswer on JSON and CBOR", func(t *testing.T) {
		const jDepth = 120
		key := strings.Repeat("k", 400)
		deepJSON := []byte(`{"reason":"x","a":` + strings.Repeat(`{"`+key+`":`, jDepth) + `"v"` + strings.Repeat(`}`, jDepth) + `}`)
		var gotJSON bool
		allocJSON := storeS3MeasureAlloc(func() {
			gotJSON = claimsAnAnswer(Message{MediaType: MediaTypeJSON, Octets: deepJSON})
		})
		t.Logf("claimsAnAnswer(JSON) depth=%d input=%dB alloc=%dB ratio=%.1fx", jDepth, len(deepJSON), allocJSON, float64(allocJSON)/float64(len(deepJSON)))
		assert.True(t, gotJSON)
		assert.Less(t, allocJSON, 100*uint64(len(deepJSON)), "claimsAnAnswer(JSON) must stay under 100x input size")

		// CBOR nested 120 deep (~50 KiB).
		var leaf any = "v"
		for range jDepth {
			leaf = map[string]any{key: leaf}
		}
		deepCBOR := mustCoreCBOR(t, map[string]any{"reason": "x", "a": leaf})
		var gotCBOR bool
		allocCBOR := storeS3MeasureAlloc(func() {
			gotCBOR = claimsAnAnswer(Message{MediaType: MediaTypeCBOR, Octets: deepCBOR})
		})
		t.Logf("claimsAnAnswer(CBOR) depth=%d input=%dB alloc=%dB ratio=%.1fx", jDepth, len(deepCBOR), allocCBOR, float64(allocCBOR)/float64(len(deepCBOR)))
		assert.True(t, gotCBOR)
		assert.Less(t, allocCBOR, 100*uint64(len(deepCBOR)), "claimsAnAnswer(CBOR) must stay under 100x input size")
	})
}

// TestStoreS3PinShelfReceiveDiskStateAndProofAdversarial pins byte-for-byte
// on-disk persistence after normal Receive, on-disk rollback after mid-write
// SQLite failures on both shelf_received and shelf_received_proofs, and
// VerifyStampProof adversarial Fact JSON inputs + allocation bound.
func TestStoreS3PinShelfReceiveDiskStateAndProofAdversarial(t *testing.T) {
	t.Run("exact on-disk state after mid-write proof failure and mid-write record failure", func(t *testing.T) {
		ctx := context.Background()
		h := newProofHolder(t, "1", "2")
		f, s := newReceiveFixture(t, ReceiveConfig{})
		p := h.proof(t, AudienceCounterparty)
		f.profile.proofKeys[keyOf(t, p)] = "alice"
		records := h.records(t, "alice", "deal-1")
		require.Len(t, records, 4)
		var lastRec testRecord
		require.NoError(t, json.Unmarshal(records[len(records)-1], &lastRec))

		// Receive records 1..N-1 cleanly.
		for _, raw := range records[:len(records)-1] {
			r := mustReceive(t, s, raw, nil)
			assert.True(t, r.Record.Stored)
		}

		// Inject a real SQLite failure during the proof insert transaction (no monkeypatch!).
		_, err := s.db.Exec(`CREATE TRIGGER pin_fail_proof BEFORE INSERT ON shelf_received_proofs BEGIN SELECT RAISE(ABORT, 'injected proof write failure'); END`)
		require.NoError(t, err)

		got, err := s.Receive(ctx, records[len(records)-1], &p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "injected proof write failure")
		assert.True(t, got.Record.Stored)
		assert.Equal(t, []string{"deal-1"}, got.Changes.Grew)
		assert.Empty(t, got.Changes.Covered)
		assert.Nil(t, got.Proof)

		// Drop trigger, release shelf, reopen from disk, and verify exact byte-for-byte disk state.
		_, err = s.db.Exec(`DROP TRIGGER pin_fail_proof`)
		require.NoError(t, err)
		require.NoError(t, s.Release())

		s2 := f.open(t)
		assert.Equal(t, len(records), receivedCount(t, s2))
		assert.Zero(t, proofRows(t, s2))
		assert.Equal(t, CountedPrefix{Size: uint64(len(records)), Last: lastRec.Digest}, prefixOf(t, s2, "alice", lastRec.Log))
		for i, raw := range records {
			var tr testRecord
			require.NoError(t, json.Unmarshal(raw, &tr))
			held, err := s2.ReceivedRecordOf(ctx, tr.Digest)
			require.NoError(t, err)
			assert.Equal(t, raw, held.Record, "stored bytes on disk for record %d", i)
		}

		// Now inject a real SQLite failure during a record insert transaction and confirm clean rollback on disk.
		_, err = s2.db.Exec(`CREATE TRIGGER pin_fail_rec BEFORE INSERT ON shelf_received BEGIN SELECT RAISE(ABORT, 'injected record write failure'); END`)
		require.NoError(t, err)
		recNext := rec(t, testRecord{Digest: dg("next"), Sender: "alice", Log: lastRec.Log, Pos: uint64(len(records) + 1), Prev: lastRec.Digest, Deal: "deal-1"})
		gotNext, err := s2.Receive(ctx, recNext, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "injected record write failure")
		assert.Nil(t, gotNext.Record)
		assert.Empty(t, gotNext.Changes.Grew)

		_, err = s2.db.Exec(`DROP TRIGGER pin_fail_rec`)
		require.NoError(t, err)
		require.NoError(t, s2.Release())

		s3 := f.open(t)
		assert.Equal(t, len(records), receivedCount(t, s3))
		assert.Equal(t, CountedPrefix{Size: uint64(len(records)), Last: lastRec.Digest}, prefixOf(t, s3, "alice", lastRec.Log))
		_, err = s3.ReceivedRecordOf(ctx, dg("next"))
		require.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("VerifyStampProof adversarial Fact JSON inputs and full error texts", func(t *testing.T) {
		h := newProofHolder(t, "1")
		valid := h.proof(t, AudienceCounterparty)

		// Valid proof passes.
		v, err := VerifyStampProof(valid)
		require.NoError(t, err)
		assert.Equal(t, uint64(4), v.Fact.Size)

		// Adversarial Fact JSON inputs: duplicate, case-different, number/null for string, unknown & "", >2^53 & 1e400, invalid UTF-8, two faults at once.
		cases := []struct {
			name string
			fact string
			want string
		}{
			{"duplicate member", `{"log_id":"a","log_id":"b","book_size":1}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"case-different member", `{"Log_ID":"a","book_size":1}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"number where string expected", `{"log_id":123,"book_size":1}`, `evidencerequest: invalid: stamp proof: the fact: json: cannot unmarshal number into Go struct field BookFact.log_id of type string`},
			{"null where string expected", `{"log_id":null,"book_size":1}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"unknown member", `{"log_id":"a","extra":1}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"empty member name", `{"":1}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"number > 2^53", `{"book_size":9007199254740993}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"1e400 float overflow", `{"book_size":1e400}`, `evidencerequest: invalid: stamp proof: the fact: not its canonical JSON`},
			{"invalid UTF-8", "{\"log_id\":\"bad-\xff\"}", `evidencerequest: invalid: stamp proof: the fact: invalid UTF-8`},
			{"two faults: invalid UTF-8 + duplicate", "{\"log_id\":\"a\",\"log_id\":\"b\",\"x\":\"\xff\"}", `evidencerequest: invalid: stamp proof: the fact: invalid UTF-8`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := valid
				p.Fact = []byte(tc.fact)
				_, err := VerifyStampProof(p)
				require.ErrorIs(t, err, ErrInvalid)
				assert.Equal(t, tc.want, err.Error())
			})
		}

		// Nesting-cost allocation bound for VerifyStampProof on deeply nested Fact JSON (~50 KiB).
		const depth = 120
		key := strings.Repeat("k", 400)
		deepFact := []byte(strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth))
		p := valid
		p.Fact = deepFact
		alloc := storeS3MeasureAlloc(func() {
			_, _ = VerifyStampProof(p)
		})
		t.Logf("VerifyStampProof(deep Fact) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepFact), alloc, float64(alloc)/float64(len(deepFact)))
		assert.Less(t, alloc, 100*uint64(len(deepFact)), "VerifyStampProof must stay under 100x input size")
	})
}
