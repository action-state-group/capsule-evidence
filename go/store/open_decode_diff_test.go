// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decodeStoredOracle is the pre-optimization decodeStored + checkCapsuleCommitsHeader
// path kept here as the differential oracle.
func decodeStoredOracle(sr StoredRecord) (Record, error) {
	var header Header
	if err := json.Unmarshal(sr.Header, &header); err != nil {
		return Record{}, fmt.Errorf("%w: header of %s: %v", ErrCorrupt, sr.RecordID, err)
	}
	canonical, err := canonicalJSON(header)
	if err != nil || !bytes.Equal(canonical, sr.Header) {
		return Record{}, fmt.Errorf("%w: header of %s is not canonical", ErrCorrupt, sr.RecordID)
	}
	if header.Seq != sr.Seq {
		return Record{}, fmt.Errorf("%w: header seq of %s disagrees with store", ErrCorrupt, sr.RecordID)
	}
	result, err := emit.VerifyCapsule(sr.Capsule)
	if err != nil || !result.OK || result.CapsuleID == nil || *result.CapsuleID != sr.RecordID {
		return Record{}, fmt.Errorf("%w: capsule for %s does not verify as that id", ErrCorrupt, sr.RecordID)
	}
	if err := capsuleBindsHeader(sr.Capsule, sr.Header); err != nil {
		return Record{}, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, sr.RecordID, err)
	}
	marker, err := ReadTimeMarker(sr.Capsule)
	if err != nil {
		return Record{}, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, sr.RecordID, err)
	}
	if marker.Known {
		h, err := strictHeader(sr.Header)
		if err != nil {
			return Record{}, fmt.Errorf("%w: capsule %s: header: %v", ErrCorrupt, sr.RecordID, err)
		}
		if err := checkTimeMarkerHeader(marker, h); err != nil {
			return Record{}, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, sr.RecordID, err)
		}
	}
	return Record{RecordID: sr.RecordID, Seq: sr.Seq, Header: header}, nil
}

// TestCanonicalHeaderMatchesStrictHeader proves the invariant decodeStored
// relies on: any header bytes that round-trip through json.Unmarshal +
// canonicalJSON also pass strictDecode[Header] with an identical Header, so
// validateHeader is equivalent to strictHeader on canonical stored headers.
func TestCanonicalHeaderMatchesStrictHeader(t *testing.T) {
	raw, err := os.ReadFile("testdata/placement/headers.json")
	require.NoError(t, err)
	var vecs struct {
		Cases []struct {
			Name   string          `json:"name"`
			Header json.RawMessage `json:"header"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &vecs))

	inputs := make([]struct {
		name string
		raw  []byte
	}, 0, len(vecs.Cases)+16)
	for _, c := range vecs.Cases {
		inputs = append(inputs, struct {
			name string
			raw  []byte
		}{"vector-raw:" + c.Name, c.Header})
		// Vectors in headers.json are pretty-printed; also test their JCS form
		// so every canonicalizable vector exercises the decodeStored invariant.
		if dec, err := decodeJSON(c.Header); err == nil {
			if jcs, err := canonical.JCS(dec); err == nil {
				inputs = append(inputs, struct {
					name string
					raw  []byte
				}{"vector-jcs:" + c.Name, jcs})
			}
		}
	}
	edgeCases := []struct {
		name string
		raw  string
	}{
		{"unknown-member", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","extra":1,"links":[],"record_type":"obs","seq":1,"v":1}`},
		{"case-variant", `{"Book_ID":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"v":1}`},
		{"duplicate-key", `{"book_id":"a","book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"v":1}`},
		{"empty-omitempty-string", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","event_time_claim":"","links":[],"record_type":"obs","seq":1,"v":1}`},
		{"empty-omitempty-slice", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"payload_commitments":[],"record_type":"obs","seq":1,"v":1}`},
		{"empty-omitempty-map", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","field_commitments":{},"links":[],"record_type":"obs","seq":1,"v":1}`},
		{"null-links", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":null,"record_type":"obs","seq":1,"v":1}`},
		{"null-statement", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"statement":null,"v":1}`},
		{"empty-correlation", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","correlation":{},"epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"v":1}`},
		{"float-in-statement", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"statement":{"x":1.5},"v":1}`},
		{"dup-key-in-statement", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"statement":{"a":1,"a":2},"v":1}`},
		{"html-chars-in-statement", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"statement":{"s":"<a>&b"},"v":1}`},
		{"escaped-ascii", `{"book_id":"\u0062","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"v":1}`},
		{"unsafe-int-seq", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":9007199254740993,"v":1}`},
		{"trailing-data", `{"book_id":"b","committed_at":"2026-01-01T00:00:00Z","epistemic_type":"observed_event","links":[],"record_type":"obs","seq":1,"v":1}{}`},
	}
	for _, ec := range edgeCases {
		inputs = append(inputs, struct {
			name string
			raw  []byte
		}{ec.name, []byte(ec.raw)})
	}

	passedCanonical := 0
	rejectedByValidate := 0
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			var h Header
			if err := json.Unmarshal(tc.raw, &h); err != nil {
				return
			}
			canon, err := canonicalJSON(h)
			if err != nil || !bytes.Equal(canon, tc.raw) {
				return
			}
			passedCanonical++
			// Whenever decodeStored's canonicality check accepts tc.raw, strictHeader
			// and validateHeader must agree on accept/reject and decoded Header.
			strictH, strictErr := strictHeader(tc.raw)
			valErr := validateHeader(h)
			assert.Equal(t, strictErr == nil, valErr == nil, "accept/reject mismatch: strict=%v validate=%v", strictErr, valErr)
			if strictErr == nil {
				assert.Equal(t, strictH, h)
			} else {
				rejectedByValidate++
			}
		})
	}
	require.Greater(t, passedCanonical, 10, "expected canonical header cases to exercise the invariant")
	require.Greater(t, rejectedByValidate, 0, "expected canonical-but-invalid headers to be rejected identically")
}

func TestDecodeStoredSingleDecodeDifferential(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "alice", 11)
	b := f.open(t)
	defer func() { _ = b.Release() }()

	// Book-sealed record (with evidence_time_marker {"rule":1}).
	rec, err := b.Append(ctx, Entry{
		RecordType:    "observation",
		EpistemicType: ObservedEvent,
		SubjectRef:    "order-1",
		Payloads:      [][]byte{[]byte(`{"k":"v"}`)},
	})
	require.NoError(t, err)

	// Placed record + Close carrying placed_records.
	fPlaced := newFixture(t, "placed", 12)
	bp := placedBook(t, fPlaced)
	placedRec, err := bp.Append(ctx, placedEntry("one", placedDay))
	require.NoError(t, err)
	closePeriod := ClosePeriod{
		Start: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC),
	}
	closeRec, err := bp.Close(ctx, CloseInput{
		Reconcile:    ReconcileInput{Compare: SamePayloadCommitments},
		Counterparty: "party-b",
		Period:       closePeriod,
	})
	require.NoError(t, err)

	srPlain, err := b.store.GetRecord(ctx, rec.RecordID)
	require.NoError(t, err)
	srPlaced, err := bp.store.GetRecord(ctx, placedRec.RecordID)
	require.NoError(t, err)
	srClose, err := bp.store.GetRecord(ctx, closeRec.RecordID)
	require.NoError(t, err)

	// Synthetic valid & failing capsules sealed with the book's key.
	at := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	synthHeader := Header{
		Version: HeaderVersion, BookID: "alice", Seq: 2, RecordType: "observation",
		EpistemicType: ObservedEvent, CommittedAt: at.Format(time.RFC3339Nano), Links: []Link{},
	}
	synthHeaderBytes, err := canonicalJSON(synthHeader)
	require.NoError(t, err)
	otherHeader := synthHeader
	otherHeader.SubjectRef = "other"
	otherHeaderBytes, err := canonicalJSON(otherHeader)
	require.NoError(t, err)
	identity, err := signingIdentity(ctx, b.signer)
	require.NoError(t, err)
	sealSynth := func(payload json.RawMessage, ext map[string]json.RawMessage) StoredRecord {
		t.Helper()
		res, err := emit.Seal(emit.SealInput{
			Capsule: emit.Input{
				ActionID: recordLocator(b.id, synthHeader.Seq), ActionType: emit.ActionTypeFYI,
				Operator: b.operator, Developer: b.developer, Timestamp: at,
				Extensions: capsuleMembers(ext),
			},
			Payload:  payload,
			Identity: identity,
		})
		require.NoError(t, err)
		return StoredRecord{Seq: synthHeader.Seq, RecordID: res.CapsuleID, Header: synthHeaderBytes, Capsule: res.Payload}
	}

	srInlineOK := sealSynth(json.RawMessage(`{"caller":"payload"}`), map[string]json.RawMessage{
		RecordHeaderMember: json.RawMessage(synthHeaderBytes),
		TimeMarkerMember:   json.RawMessage(`{"rule":1}`),
	})
	srInlineNoMarker := sealSynth(json.RawMessage(`{"caller":"payload"}`), map[string]json.RawMessage{
		RecordHeaderMember: json.RawMessage(synthHeaderBytes),
	})
	srCommittedTwice := sealSynth(json.RawMessage(synthHeaderBytes), map[string]json.RawMessage{
		RecordHeaderMember: json.RawMessage(synthHeaderBytes),
	})
	srInlineMismatch := sealSynth(json.RawMessage(`{"caller":"payload"}`), map[string]json.RawMessage{
		RecordHeaderMember: json.RawMessage(otherHeaderBytes),
	})
	srMarkerDisagree := sealSynth(json.RawMessage(synthHeaderBytes), map[string]json.RawMessage{
		TimeMarkerMember: json.RawMessage(`{"placement":"stated","rule":1}`),
	})
	srMarkerMalformed := sealSynth(json.RawMessage(synthHeaderBytes), map[string]json.RawMessage{
		TimeMarkerMember: json.RawMessage(`{"rule":99}`),
	})

	cases := []struct {
		name string
		sr   StoredRecord
	}{
		{"plain", srPlain},
		{"placed", srPlaced},
		{"close-with-placed", srClose},
		{"inline-header-with-marker", srInlineOK},
		{"inline-header-no-marker", srInlineNoMarker},
		{"committed-twice", srCommittedTwice},
		{"inline-header-mismatch", srInlineMismatch},
		{"time-marker-disagrees", srMarkerDisagree},
		{"time-marker-malformed", srMarkerMalformed},
		{"wrong-seq", StoredRecord{Seq: srPlain.Seq + 1, RecordID: srPlain.RecordID, Header: srPlain.Header, Capsule: srPlain.Capsule}},
		{"wrong-id", StoredRecord{Seq: srPlain.Seq, RecordID: "0" + srPlain.RecordID[1:], Header: srPlain.Header, Capsule: srPlain.Capsule}},
		{"non-canonical-header", StoredRecord{Seq: srPlain.Seq, RecordID: srPlain.RecordID, Header: append([]byte(" "), srPlain.Header...), Capsule: srPlain.Capsule}},
		{"corrupt-capsule", StoredRecord{Seq: srPlain.Seq, RecordID: srPlain.RecordID, Header: srPlain.Header, Capsule: []byte(`{}`)}},
		{"header-mismatch-capsule", StoredRecord{Seq: srPlaced.Seq, RecordID: srPlaced.RecordID, Header: srPlain.Header, Capsule: srPlaced.Capsule}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantRec, wantErr := decodeStoredOracle(tc.sr)
			gotRec, gotErr := decodeStored(tc.sr)
			if wantErr != nil {
				require.Error(t, gotErr)
				assert.Equal(t, errors.Is(wantErr, ErrCorrupt), errors.Is(gotErr, ErrCorrupt))
				assert.Equal(t, wantErr.Error(), gotErr.Error())
				return
			}
			require.NoError(t, gotErr)
			assert.Equal(t, wantRec, gotRec)
		})
	}
}

// TestHandCraftedCapsuleBindingParity exercises capsules built outside emit.Seal
// (extra folded-case or wrong-typed model_attestation members, recomputed ID,
// signed with emit.Sign) through both decodeStored and AppendCapsule, proving
// exact parity with capsuleBindsHeader / decodeStoredOracle in both directions.
func TestHandCraftedCapsuleBindingParity(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "crafted", 19)
	b := f.open(t)
	defer func() { _ = b.Release() }()
	identity, err := signingIdentity(ctx, b.signer)
	require.NoError(t, err)

	// Build a hand-crafted valid AAC capsule carrying extra top-level members
	// that emit.Seal would not emit on its own, recompute capsule_id, and sign.
	craftCapsule := func(h Header, headerBytes []byte, inline bool, extra map[string]any) emit.Result {
		t.Helper()
		ext := map[string]json.RawMessage{}
		if inline {
			ext[RecordHeaderMember] = json.RawMessage(headerBytes)
		}
		at := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
		base, err := emit.Seal(emit.SealInput{
			Capsule: emit.Input{
				ActionID:   recordLocator(b.id, h.Seq),
				ActionType: emit.ActionTypeFYI,
				Operator:   b.operator,
				Developer:  b.developer,
				Timestamp:  at,
				Extensions: capsuleMembers(ext),
			},
			Payload:  json.RawMessage(`{"caller":"payload"}`),
			Identity: identity,
		})
		require.NoError(t, err)

		decoded, err := decodeJSON(base.Payload)
		require.NoError(t, err)
		doc := decoded.(map[string]any)
		delete(doc, "capsule_id")
		for k, v := range extra {
			doc[k] = v
		}
		id, err := canonical.ComputeCapsuleID(doc)
		require.NoError(t, err)
		doc["capsule_id"] = id
		raw, err := canonical.JCS(doc)
		require.NoError(t, err)
		env, err := emit.Sign(emit.BuiltPayload{CapsuleID: id, JSON: raw}, identity)
		require.NoError(t, err)
		return emit.Result{CapsuleID: id, Payload: raw, Envelope: env}
	}

	at := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	h := Header{
		Version: HeaderVersion, BookID: b.id, Seq: 1, RecordType: "observation",
		EpistemicType: ObservedEvent, CommittedAt: at.Format(time.RFC3339Nano), Links: []Link{},
	}
	headerBytes, err := canonicalJSON(h)
	require.NoError(t, err)
	headerDigest := digestBytes(headerBytes)

	const foldedKey = "model_atte\u017ftation" // U+017F folds to 's' in encoding/json v1

	cases := []struct {
		name        string
		inline      bool
		extraFn     func(headerDigest string) map[string]any
		wantErr     bool
		tryAppend   bool
		errContains string
	}{
		{
			name:   "folded-model-attestation-commits-twice",
			inline: true,
			extraFn: func(dg string) map[string]any {
				return map[string]any{foldedKey: map[string]any{"compute_attestation": map[string]any{"agent_input_digest": dg}}}
			},
			wantErr:     true,
			tryAppend:   true,
			errContains: "commits its header twice",
		},
		{
			name:        "wrong-type-Model_Attestation-array",
			inline:      true,
			extraFn:     func(string) map[string]any { return map[string]any{"Model_Attestation": []any{}} },
			wantErr:     true,
			tryAppend:   true,
			errContains: "cannot unmarshal",
		},
		{
			name:   "numeric-agent_input_digest-in-exact-member",
			inline: true,
			extraFn: func(string) map[string]any {
				return map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_input_digest": json.Number("123")}}}
			},
			wantErr:     true,
			tryAppend:   true,
			errContains: "cannot unmarshal",
		},
		{
			name:   "numeric-agent_input_digest-in-folded-member",
			inline: true,
			extraFn: func(string) map[string]any {
				return map[string]any{foldedKey: map[string]any{"compute_attestation": map[string]any{"agent_input_digest": json.Number("123")}}}
			},
			wantErr:     true,
			tryAppend:   true,
			errContains: "cannot unmarshal",
		},
		{
			name:   "digest-only-committed-via-folded-model-attestation",
			inline: false,
			extraFn: func(dg string) map[string]any {
				return map[string]any{foldedKey: map[string]any{"compute_attestation": map[string]any{"agent_input_digest": dg}}}
			},
			wantErr:   false,
			tryAppend: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			crafted := craftCapsule(h, headerBytes, tc.inline, tc.extraFn(headerDigest))
			sr := StoredRecord{Seq: h.Seq, RecordID: crafted.CapsuleID, Header: headerBytes, Capsule: crafted.Payload, Envelope: crafted.Envelope}

			bindErr := capsuleBindsHeader(crafted.Payload, headerBytes)
			wantRec, wantErr := decodeStoredOracle(sr)
			gotRec, gotErr := decodeStored(sr)
			if tc.wantErr {
				require.Error(t, bindErr)
				require.ErrorIs(t, wantErr, ErrCorrupt)
				require.ErrorIs(t, gotErr, ErrCorrupt)
				assert.Equal(t, wantErr.Error(), gotErr.Error())
				assert.Contains(t, gotErr.Error(), bindErr.Error())
				if tc.errContains != "" {
					assert.Contains(t, gotErr.Error(), tc.errContains)
				}
			} else {
				require.NoError(t, bindErr)
				require.NoError(t, wantErr)
				require.NoError(t, gotErr)
				assert.Equal(t, wantRec, gotRec)
			}

			if tc.tryAppend {
				sealer := func(ah Header, ahBytes []byte) (emit.Result, error) {
					return craftCapsule(ah, ahBytes, tc.inline, tc.extraFn(digestBytes(ahBytes))), nil
				}
				_, err := b.AppendCapsule(ctx, Entry{RecordType: "observation", EpistemicType: ObservedEvent}, nil, sealer)
				require.ErrorIs(t, err, ErrInvalid)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
			}
		})
	}
}
