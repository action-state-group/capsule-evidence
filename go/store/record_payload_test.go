// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// payloadBook is a book holding one record with one payload, opened for
// record_payload/1, and the facts an auditor would hold about it: the
// record's header, the pinned checkpoint and the keys.
type payloadBook struct {
	f       *bookFixture
	book    *Book
	record  Record
	payload []byte
	header  []byte
	pin     string
	keys    ResponderKeys
}

func newPayloadBook(t *testing.T, policy string, payload []byte) *payloadBook {
	t.Helper()
	f := newFixture(t, "book-payload", 7)
	cfg := f.config(t)
	cfg.Responder.RefusalPolicy = policy
	book, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	record := mustAppend(t, book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-1", Payloads: [][]byte{payload}})
	pb := &payloadBook{f: f, book: book, record: record, payload: payload, keys: responderKeys(book, 7)}
	pb.header = pb.headerOf(t, record)
	pb.pin = anchorPin(t, book)
	return pb
}

func (pb *payloadBook) headerOf(t *testing.T, r Record) []byte {
	t.Helper()
	stored, err := pb.book.store.GetRecord(context.Background(), r.RecordID)
	require.NoError(t, err)
	return stored.Header
}

// payloadRequest asks record_payload/1 of id under the registering profile.
func (pb *payloadBook) payloadRequest(t *testing.T, id, mediaType string) Message {
	t.Helper()
	return requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: id}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: pb.pin}}, mediaType)
}

func (pb *payloadBook) ask(t *testing.T, req Message, opts RespondOptions) Reply {
	t.Helper()
	if opts.Policy == (SharePolicy{}) {
		opts.Policy = DefaultSharePolicy()
	}
	reply, _, err := pb.book.Respond(context.Background(), req, opts)
	require.NoError(t, err)
	return reply
}

func (pb *payloadBook) open(requester string, ids ...string) RespondOptions {
	return RespondOptions{AuthenticatedRequester: requester, OpenPayloads: ids}
}

func TestRecordPayloadIsTheHeldBytesForEveryRequester(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte(`{"case":"c-1","records":[]}`))
	for _, mediaType := range []string{MediaTypeJSON, MediaTypeCBOR} {
		req := pb.payloadRequest(t, pb.record.RecordID, mediaType)
		var artifacts [][]byte
		for _, requester := range []string{"", "peer-1", "auditor", ""} {
			reply := pb.ask(t, req, pb.open(requester, pb.record.RecordID))
			e := mustEnvelope(t, reply)
			artifacts = append(artifacts, e.Artifact)
			assert.Equal(t, digestBytes(pb.payload), e.ArtifactDigest, "the artifact digest is the payload commitment")
			got, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, pb.header)
			require.NoError(t, err, mediaType)
			assert.Nil(t, got.Refusal)
			assert.Equal(t, pb.payload, got.Payload)
		}
		for _, a := range artifacts[1:] {
			assert.Equal(t, artifacts[0], a, "every requester and a repeated request get byte-identical artifacts")
		}
	}
}

// The plain record answer for an opened id is what it was: opening a
// payload changes no other answer.
func TestOpeningAPayloadLeavesThePlainRecordAnswer(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("bytes"))
	// The plain record is answered to its counterparty.
	theirs := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "c", CounterpartyRef: "peer-1", Payloads: [][]byte{[]byte("q")}})
	pb.pin = anchorPin(t, pb.book)
	plain := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: theirs.RecordID}, Coverage: Coverage{ExpectedPin: pb.pin}}, MediaTypeJSON)
	opts := RespondOptions{AuthenticatedRequester: "peer-1", Policy: policyWith("peers")}
	before := mustEnvelope(t, pb.ask(t, plain, opts))
	opts.OpenPayloads = []string{theirs.RecordID, pb.record.RecordID}
	after := mustEnvelope(t, pb.ask(t, plain, opts))
	assert.Equal(t, theirs.RecordID, after.ArtifactDigest)
	assert.Equal(t, before.Artifact, after.Artifact)
	assert.Equal(t, before.Verification, after.Verification)
	assert.Equal(t, before.VerificationContent, after.VerificationContent)
	// And a stranger asking the plain record of an opened id is refused as before.
	stranger := pb.ask(t, plain, RespondOptions{OpenPayloads: []string{theirs.RecordID}})
	mustRefusal(t, stranger, ReasonNotAuthorized)
}

func TestRecordPayloadIsAnsweredOnlyForOpenedServableRecords(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{RefusalPolicyUniform, RefusalPolicySpecific} {
		t.Run(policy, func(t *testing.T) {
			pb := newPayloadBook(t, policy, []byte("case"))
			other := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-2", CounterpartyRef: "peer-1", Payloads: [][]byte{[]byte("other")}})
			conduct := mustAppend(t, pb.book, Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "asg/everyday-rules@1", Payloads: [][]byte{[]byte("rules")}})
			_, answered, err := pb.book.Respond(ctx, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: fresh()}), RespondOptions{AuthenticatedRequester: "peer-1", Policy: DefaultSharePolicy()})
			require.NoError(t, err)
			require.NotEmpty(t, answered.RecordID, "an authenticated answer is sealed")
			pb.pin = anchorPin(t, pb.book)
			unknown := digestBytes([]byte("never recorded"))
			private := []string{"asg/everyday-rules"}
			opened := []string{pb.record.RecordID, unknown, conduct.RecordID, answered.RecordID}

			reason := func(id string, opts RespondOptions) string {
				opts.ConductPacks = private
				reply := pb.ask(t, pb.payloadRequest(t, id, MediaTypeJSON), opts)
				require.NotNil(t, reply.Refusal, "want a refusal for %s", id)
				require.NoError(t, reply.Refusal.Verify())
				return reply.Refusal.Reason
			}
			unknownReason := reason(unknown, pb.open("", opened...))
			notOpened := ReasonNotAuthorized
			if policy == RefusalPolicyUniform {
				notOpened = ReasonPolicyDeclined
				assert.Equal(t, ReasonPolicyDeclined, unknownReason)
			} else {
				assert.Equal(t, ReasonNoSuchSubject, unknownReason)
			}
			// A private record and the book's own bookkeeping are refused as an
			// unknown id is, though opened.
			assert.Equal(t, unknownReason, reason(conduct.RecordID, pb.open("", opened...)))
			assert.Equal(t, unknownReason, reason(answered.RecordID, pb.open("peer-1", opened...)))
			// An unrelated record nobody opened, and the opened one under no
			// opening: neither a counterparty, a share switch nor a host pack
			// opens it.
			assert.Equal(t, notOpened, reason(other.RecordID, pb.open("peer-1", opened...)))
			assert.Equal(t, notOpened, reason(pb.record.RecordID, RespondOptions{AuthenticatedRequester: "peer-1", Policy: policyWith("peers")}))
			if policy == RefusalPolicyUniform {
				assert.Equal(t, unknownReason, notOpened, "under the uniform policy an unopened id reads as an unknown one")
			}
		})
	}
}

func TestAHostPackDoesNotOpenAPayload(t *testing.T) {
	// A pack cannot list record_payload/1 (its schema has no such token);
	// one that answers its counterparty the record itself does not open
	// the payload either.
	pack := hostPack(t, nil)
	require.Contains(t, pack.Tiers.Counterparty.Answers, string(SubjectRecord))
	book, mine, _ := packBook(t, pack, nil)
	pin := anchorPin(t, book)
	req := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: mine.RecordID}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: pin}}, MediaTypeJSON)
	for _, requester := range []string{"", "peer"} {
		reply, _ := respondWith(t, book, req, RespondOptions{AuthenticatedRequester: requester, Policy: DefaultSharePolicy()})
		mustRefusal(t, reply, ReasonNotAuthorized)
	}
}

func TestOpenedPayloadAsksCountAgainstTheBudget(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger.Budget = &PackBudget{Asks: ptr(int64(1)), Per: "P1D", Placeholder: true, Shared: true}
	})
	book, _, _ := packBook(t, pack, nil)
	record := mustAppend(t, book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "c", Payloads: [][]byte{[]byte("p")}})
	pin := anchorPin(t, book)
	req := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: record.RecordID}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: pin}}, MediaTypeJSON)
	opts := RespondOptions{OpenPayloads: []string{record.RecordID}, Policy: DefaultSharePolicy()}
	first, _ := respondWith(t, book, req, opts)
	mustEnvelope(t, first)
	second, _ := respondWith(t, book, req, opts)
	mustRefusal(t, second, ReasonPolicyDeclined)
}

func TestAStrangerBudgetCountsOpenedPayloads(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("p"))
	held, _, err := pb.book.AdoptPolicy(context.Background(), "person")
	require.NoError(t, err)
	require.Positive(t, held.UnsignedAsksPerWeek)
	pb.pin = anchorPin(t, pb.book)
	req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
	for range held.UnsignedAsksPerWeek {
		mustEnvelope(t, pb.ask(t, req, pb.open("", pb.record.RecordID)))
	}
	mustRefusal(t, pb.ask(t, req, pb.open("", pb.record.RecordID)), ReasonPolicyDeclined)
}

// Over any subject form but record, record_payload/1 is no_such_subject (ER
// -05 "record_payload/1"), whoever asks.
func TestRecordPayloadIsForARecordOnly(t *testing.T) {
	specific := newPayloadBook(t, RefusalPolicySpecific, []byte("p"))
	req := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectExchange, Digest: specific.record.RecordID}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: specific.pin}}, MediaTypeJSON)
	mustRefusal(t, specific.ask(t, req, specific.open("", specific.record.RecordID)), ReasonNoSuchSubject)
	mustRefusal(t, specific.ask(t, req, RespondOptions{}), ReasonNoSuchSubject)
}

// specificOr is want under the specific refusal policy, policy_declined
// under the uniform one.
func specificOr(policy, want string) string {
	if policy == RefusalPolicySpecific {
		return want
	}
	return ReasonPolicyDeclined
}

// The refusals of ER -05 "When the payload is not served": a withheld
// payload is not_authorized, never a reason that says it is gone; a payload
// deleted, or whose bytes the store no longer holds, is no_such_subject;
// a record with no payload or two never answers.
func TestAPayloadNoLongerHeldIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{RefusalPolicyUniform, RefusalPolicySpecific} {
		t.Run(policy, func(t *testing.T) {
			for state, want := range map[RetentionState]string{Withheld: ReasonNotAuthorized, Deleted: ReasonNoSuchSubject} {
				pb := newPayloadBook(t, policy, []byte("text"))
				_, err := pb.book.SetRetention(ctx, pb.record.RecordID, state, "test")
				require.NoError(t, err)
				pb.pin = anchorPin(t, pb.book)
				reply := pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID))
				mustRefusal(t, reply, specificOr(policy, want))
			}
			// The store lost the bytes the record still says it holds.
			pb := newPayloadBook(t, policy, []byte("text"))
			require.NoError(t, pb.book.originals.Purge(ctx, pb.record.RecordID))
			mustRefusal(t, pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID)), specificOr(policy, ReasonNoSuchSubject))
			// A record that commits no payload, or two, has no one payload.
			none := mustAppend(t, pb.book, Entry{RecordType: "note", EpistemicType: ObservedEvent, SubjectRef: "n"})
			two := mustAppend(t, pb.book, Entry{RecordType: "note", EpistemicType: ObservedEvent, SubjectRef: "n", Payloads: [][]byte{[]byte("a"), []byte("b")}})
			pb.pin = anchorPin(t, pb.book)
			for _, r := range []Record{none, two} {
				mustRefusal(t, pb.ask(t, pb.payloadRequest(t, r.RecordID, MediaTypeJSON), pb.open("", r.RecordID)), specificOr(policy, ReasonNoSuchSubject))
			}
		})
	}
}

// Under a lapsed retention commitment a deleted payload is
// retention_expired, a withheld one still not_authorized: its bytes are not
// shown to be gone. The uniform policy says policy_declined for both.
func TestAGonePayloadUnderALapsedCommitmentIsRetentionExpired(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{RefusalPolicyUniform, RefusalPolicySpecific} {
		for state, want := range map[RetentionState]string{Deleted: ReasonRetentionExpired, Withheld: ReasonNotAuthorized} {
			pb := newPayloadBook(t, policy, []byte("text"))
			subject := Subject{Kind: SubjectRecord, Digest: pb.record.RecordID}
			_, err := pb.book.CommitRetention(ctx, subject, pb.f.clock.Now().Add(2*time.Second))
			require.NoError(t, err)
			pb.f.clock.mu.Lock()
			pb.f.clock.t = pb.f.clock.t.Add(time.Hour)
			pb.f.clock.mu.Unlock()
			_, err = pb.book.SetRetention(ctx, pb.record.RecordID, state, "test")
			require.NoError(t, err)
			pb.pin = anchorPin(t, pb.book)
			mustRefusal(t, pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID)), specificOr(policy, want))
		}
	}
}

// The payload is served exactly as sealed, whatever it holds: binary,
// deeply nested JSON with a long records list, a principal reference the
// book holds, and a case bundle whose records were sealed with their own
// payloads withheld, which stays without them.
func TestThePayloadIsServedAsSealed(t *testing.T) {
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	records := make([]string, MaxReplyItems+5)
	for i := range records {
		records[i] = `{"digest":"x"}`
	}
	withheld := `{"bundle":{"records":[{"header":{"payload_commitments":["` + digestBytes([]byte("conversation")) + `"],"retention_state":"withheld"}}]}}`
	cases := map[string][]byte{
		"binary":        {0x00, 0xff, 0x10, 0x80},
		"deep JSON":     []byte(`{"records":[` + strings.Join(records, ",") + `],"deep":` + deep + `}`),
		"principal":     []byte(`{"principal_ref":"principal-9"}`),
		"withheld text": []byte(withheld),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			pb := newPayloadBook(t, RefusalPolicyUniform, payload)
			mustAppend(t, pb.book, Entry{RecordType: "note", EpistemicType: ObservedEvent, SubjectRef: "n", PrincipalRef: "principal-9"})
			pb.pin = anchorPin(t, pb.book)
			req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
			reply := pb.ask(t, req, pb.open("", pb.record.RecordID))
			got, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, pb.header)
			require.NoError(t, err)
			assert.Equal(t, payload, got.Payload)
			assert.NotContains(t, string(got.Payload), "conversation", "a withheld inner payload stays withheld")
		})
	}
}

// A capsule its caller sealed carries its header inline. Served, the
// requester ties the payload through it; one whose inline header names a
// principal the book holds is declined, as its plain record answer is.
func TestACallerSealedRecordsPayload(t *testing.T) {
	ctx := context.Background()
	payload := `{"order":17}`
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("unused"))
	sealed, err := pb.book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), ownSealer(t, 7, payload, nil))
	require.NoError(t, err)
	named := publishedEntry()
	named.PrincipalRef = "principal-9"
	identified, err := pb.book.AppendCapsule(ctx, named, boundPayload(payload), ownSealer(t, 7, payload, nil))
	require.NoError(t, err)
	pb.pin = anchorPin(t, pb.book)

	req := pb.payloadRequest(t, sealed.RecordID, MediaTypeJSON)
	reply := pb.ask(t, req, pb.open("", sealed.RecordID, identified.RecordID))
	got, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, pb.headerOf(t, sealed))
	require.NoError(t, err)
	assert.Equal(t, []byte(payload), got.Payload)
	// The preimage carries its header, so the material carries none.
	parsed, err := ParseReply(reply.Message)
	require.NoError(t, err)
	for _, entry := range parsed.Envelope.Verification {
		assert.NotEqual(t, KindRecordHeader, entry.Kind)
	}
	notChecked, _, err := verifyRecordPayload(*parsed.Envelope, pb.keys.Checkpoint, nil)
	require.NoError(t, err)
	assert.Empty(t, notChecked)
	// Carrying the same header beside it is refused (profile §6.2.3).
	twice := *parsed.Envelope
	twice.Verification = append(slices.Clone(twice.Verification), VerificationEntry{Kind: KindRecordHeader, Digest: digestBytes(pb.headerOf(t, sealed))})
	twice.VerificationContent = append(slices.Clone(twice.VerificationContent), pb.headerOf(t, sealed))
	_, _, err = verifyRecordPayload(twice, pb.keys.Checkpoint, nil)
	assert.ErrorContains(t, err, "beside the one the record carries")

	mustRefusal(t, pb.ask(t, pb.payloadRequest(t, identified.RecordID, MediaTypeJSON), pb.open("", sealed.RecordID, identified.RecordID)), ReasonNotAuthorized)
}

// A book-sealed record commits its header by digest only, so the answer
// carries the header, which a requester with none of its own checks
// against the commitment. One whose header names a counterparty the book
// holds is refused, as the header is disclosed too.
func TestABookSealedRecordsHeaderIsCarried(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("p"))
	named := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "c", CounterpartyRef: "peer-1", Payloads: [][]byte{[]byte("q")}})
	pb.pin = anchorPin(t, pb.book)
	reply := pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID, named.RecordID))
	parsed, err := ParseReply(reply.Message)
	require.NoError(t, err)
	e := *parsed.Envelope
	// The preimage, then the header, then the CLL material.
	require.Greater(t, len(e.Verification), 3)
	assert.Equal(t, KindRecordPreimage, e.Verification[0].Kind)
	assert.Equal(t, KindRecordHeader, e.Verification[1].Kind)
	assert.Equal(t, KindCLLCheckpoint, e.Verification[2].Kind)
	assert.Equal(t, pb.header, e.VerificationContent[1])
	notChecked, anchor, err := verifyRecordPayload(e, pb.keys.Checkpoint, nil)
	require.NoError(t, err)
	assert.Empty(t, notChecked)
	assert.NotNil(t, anchor)

	// Without the header, or with another, the material proves nothing.
	dropped := e
	dropped.Verification, dropped.VerificationContent = slices.Delete(slices.Clone(e.Verification), 1, 2), slices.Delete(slices.Clone(e.VerificationContent), 1, 2)
	_, _, err = verifyRecordPayload(dropped, pb.keys.Checkpoint, nil)
	assert.ErrorIs(t, err, ErrInvalid)
	swapped := e
	swapped.VerificationContent = slices.Clone(e.VerificationContent)
	swapped.VerificationContent[1] = pb.headerOf(t, named)
	_, _, err = verifyRecordPayload(swapped, pb.keys.Checkpoint, nil)
	assert.ErrorIs(t, err, ErrInvalid)

	mustRefusal(t, pb.ask(t, pb.payloadRequest(t, named.RecordID, MediaTypeJSON), pb.open("", named.RecordID)), ReasonNotAuthorized)
}

func TestTheEncodedReplyIsHeldToTheLimit(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, bytes.Repeat([]byte{0xab}, 3000))
	req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
	reply := pb.ask(t, req, pb.open("", pb.record.RecordID))
	mustEnvelope(t, reply)
	size := len(reply.Message.Octets)
	assert.Greater(t, size, 4000, "the payload is counted encoded, not raw")
	defer func(old int) { payloadReplyLimit = old }(payloadReplyLimit)
	payloadReplyLimit = size
	mustEnvelope(t, pb.ask(t, req, pb.open("", pb.record.RecordID)))
	payloadReplyLimit = size - 1
	mustRefusal(t, pb.ask(t, req, pb.open("", pb.record.RecordID)), evidencerequest.ReasonCapacityExceeded)
}

func TestVerifyRecordPayloadReplyRejects(t *testing.T) {
	ctx := context.Background()
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("the case"))
	other := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-2", Payloads: [][]byte{[]byte("another case")}})
	pb.pin = anchorPin(t, pb.book)
	req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
	reply := pb.ask(t, req, pb.open("", pb.record.RecordID, other.RecordID))
	e := mustEnvelope(t, reply)
	_, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, pb.header)
	require.NoError(t, err)

	encode := func(e Envelope) Message {
		m, err := evidencerequest.EncodeReply(MediaTypeJSON, &e, nil)
		require.NoError(t, err)
		return m.Message
	}
	resign := func(e Envelope) Message {
		e, err := e.Sign(ctx, pb.book.signer)
		require.NoError(t, err)
		return encode(e)
	}
	tampered := e
	tampered.Artifact = []byte("the cast")
	mismatch := e
	mismatch.Artifact = []byte("not the case")
	mismatch.ArtifactDigest = digestBytes(mismatch.Artifact)
	otherReq := pb.payloadRequest(t, other.RecordID, MediaTypeJSON)
	otherReply := pb.ask(t, otherReq, pb.open("", other.RecordID))
	wrongKey := pb.keys
	wrongKey.Signer = responderKeys(newFixture(t, "x", 9).open(t), 9).Signer
	wrongCheckpoint := pb.keys
	wrongCheckpoint.Checkpoint = checkpointKeyID(9)
	big := Message{Octets: append(bytes.Clone(reply.Message.Octets), bytes.Repeat([]byte(" "), MaxReplyBytes)...), MediaType: MediaTypeJSON}
	var withReceipts map[string]any
	require.NoError(t, json.Unmarshal(reply.Message.Octets, &withReceipts))
	receipts := make([]any, MaxReplyReceipts+1)
	for i := range receipts {
		receipts[i] = map[string]any{"checkpoint": pb.pin}
	}
	withReceipts[WitnessReceiptsMember] = receipts
	carried, err := json.Marshal(withReceipts)
	require.NoError(t, err)
	nonconforming, err := Refusal{RequestDigest: digestBytes(req.Octets), Reason: "not_a_reason", IssuedAt: e.IssuedAt, KeyID: KeyID(pb.book.signer)}.Sign(ctx, pb.book.signer)
	require.NoError(t, err)
	nonconformingReply, err := evidencerequest.EncodeReply(MediaTypeJSON, nil, &nonconforming)
	require.NoError(t, err)

	for name, c := range map[string]struct {
		reply  Message
		keys   ResponderKeys
		header []byte
	}{
		"a tampered payload":           {encode(tampered), pb.keys, pb.header},
		"a signed commitment mismatch": {resign(mismatch), pb.keys, pb.header},
		"a substituted header":         {reply.Message, pb.keys, pb.headerOf(t, other)},
		"a substituted envelope":       {otherReply.Message, pb.keys, pb.header},
		"a wrong responder key":        {reply.Message, wrongKey, pb.header},
		"a wrong checkpoint key":       {reply.Message, wrongCheckpoint, pb.header},
		"an oversized reply":           {big, pb.keys, pb.header},
		"too many receipt carriers":    {Message{Octets: carried, MediaType: MediaTypeJSON}, pb.keys, pb.header},
		"a nonconforming refusal":      {nonconformingReply.Message, pb.keys, pb.header},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyRecordPayloadReply(req, c.reply, c.keys, pb.pin, c.header)
			assert.ErrorIs(t, err, ErrReplyUnverified)
		})
	}
	// A pin the reply's anchor is not: the request pinning it was not the
	// one answered.
	mustAppend(t, pb.book, observation("later", "x"))
	otherPin := anchorPin(t, pb.book)
	require.NotEqual(t, pb.pin, otherPin)
	pinned := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: pb.record.RecordID}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: otherPin}}, MediaTypeJSON)
	_, err = VerifyRecordPayloadReply(pinned, reply.Message, pb.keys, otherPin, pb.header)
	assert.ErrorIs(t, err, ErrReplyUnverified)

	// The caller's own mistakes are ErrInvalid, never a failed reply.
	plain := requestIn(t, EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: pb.record.RecordID}, Coverage: Coverage{ExpectedPin: pb.pin}}, MediaTypeJSON)
	for name, call := range map[string]func() error{
		"no pin": func() error {
			_, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, "", pb.header)
			return err
		},
		"another pin": func() error {
			_, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, otherPin, pb.header)
			return err
		},
		"no header": func() error { _, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, nil); return err },
		"a malformed header": func() error {
			_, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, []byte("{"))
			return err
		},
		"no keys": func() error {
			_, err := VerifyRecordPayloadReply(req, reply.Message, ResponderKeys{}, pb.pin, pb.header)
			return err
		},
		"another question": func() error {
			_, err := VerifyRecordPayloadReply(plain, reply.Message, pb.keys, pb.pin, pb.header)
			return err
		},
		"a malformed request": func() error {
			_, err := VerifyRecordPayloadReply(Message{Octets: []byte("{"), MediaType: MediaTypeJSON}, reply.Message, pb.keys, pb.pin, pb.header)
			return err
		},
	} {
		err := call()
		assert.ErrorIs(t, err, ErrInvalid, name)
		assert.NotErrorIs(t, err, ErrReplyUnverified, name)
	}
}

// A signed refusal that binds the request is the holder's answer, not a
// failed reply.
func TestVerifyRecordPayloadReplyReturnsAVerifiedRefusal(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicyUniform, []byte("p"))
	req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
	reply := pb.ask(t, req, RespondOptions{})
	got, err := VerifyRecordPayloadReply(req, reply.Message, pb.keys, pb.pin, pb.header)
	require.NoError(t, err)
	require.NotNil(t, got.Refusal)
	assert.Equal(t, ReasonPolicyDeclined, got.Refusal.Reason)
	assert.Nil(t, got.Payload)
}

// The shared record_payload/1 vectors, for every reader of Evidence Request
// replies: each a request as sent, the reply, what the auditor holds (the
// two keys, the pin, the record header) and the verdict. EB_WRITE_RECORD_PAYLOAD_VECTORS=1
// writes them anew, for an intended change only; SHA256SUMS pins them.
const recordPayloadVectorsPath = "testdata/record_payload/replies.json"

type recordPayloadVector struct {
	Name          string `json:"name"`
	Request       string `json:"request"`
	Reply         string `json:"reply"`
	ResponderKey  string `json:"responder_key"`
	CheckpointKey string `json:"checkpoint_key"`
	Pin           string `json:"pin"`
	Header        string `json:"header"`
	// Verdict is payload, refusal or unverified.
	Verdict string `json:"verdict"`
	// Payload is the verified payload, base64url without padding, for a
	// payload verdict; Reason the refusal's reason for a refusal verdict.
	Payload string `json:"payload,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func TestRecordPayloadVectors(t *testing.T) {
	if os.Getenv("EB_WRITE_RECORD_PAYLOAD_VECTORS") == "1" {
		writeRecordPayloadVectors(t)
	}
	raw, err := os.ReadFile(recordPayloadVectorsPath)
	require.NoError(t, err)
	sums, err := os.ReadFile(filepath.Join(filepath.Dir(recordPayloadVectorsPath), "SHA256SUMS"))
	require.NoError(t, err)
	assert.Equal(t, digestBytes(raw)+"  replies.json\n", string(sums), "the vectors are what SHA256SUMS pins")
	var vectors []recordPayloadVector
	readJSONFile(t, recordPayloadVectorsPath, &vectors)
	require.Len(t, vectors, 6)
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			got, err := VerifyRecordPayloadReply(Message{Octets: []byte(v.Request), MediaType: MediaTypeJSON}, Message{Octets: []byte(v.Reply), MediaType: MediaTypeJSON},
				ResponderKeys{Signer: v.ResponderKey, Checkpoint: v.CheckpointKey}, v.Pin, []byte(v.Header))
			switch v.Verdict {
			case "payload":
				require.NoError(t, err)
				assert.Equal(t, v.Payload, base64.RawURLEncoding.EncodeToString(got.Payload))
			case "refusal":
				require.NoError(t, err)
				require.NotNil(t, got.Refusal)
				assert.Equal(t, v.Reason, got.Refusal.Reason)
			default:
				assert.ErrorIs(t, err, ErrReplyUnverified)
			}
		})
	}
}

func writeRecordPayloadVectors(t *testing.T) {
	ctx := context.Background()
	pb := newPayloadBook(t, RefusalPolicyUniform, []byte(`{"case_bundle":"example","records":[]}`))
	other := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-2", Payloads: [][]byte{[]byte("another case")}})
	gone := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-3", Payloads: [][]byte{[]byte("a deleted case")}})
	_, err := pb.book.SetRetention(ctx, gone.RecordID, Deleted, "vectors")
	require.NoError(t, err)
	withheld := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-4", Payloads: [][]byte{[]byte("a withheld case")}})
	_, err = pb.book.SetRetention(ctx, withheld.RecordID, Withheld, "vectors")
	require.NoError(t, err)
	pb.pin = anchorPin(t, pb.book)
	opts := pb.open("", pb.record.RecordID, other.RecordID, gone.RecordID, withheld.RecordID)
	vector := func(name string, req, reply Message, header []byte, verdict string) recordPayloadVector {
		return recordPayloadVector{Name: name, Request: string(req.Octets), Reply: string(reply.Octets), ResponderKey: pb.keys.Signer, CheckpointKey: pb.keys.Checkpoint, Pin: pb.pin, Header: string(header), Verdict: verdict}
	}
	req := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
	reply := pb.ask(t, req, opts)
	granted := vector("granted", req, reply.Message, pb.header, "payload")
	granted.Payload = base64.RawURLEncoding.EncodeToString(pb.payload)

	e := mustEnvelope(t, reply)
	e.Artifact = []byte(`{"case_bundle":"substituted","records":[]}`)
	e.ArtifactDigest = digestBytes(e.Artifact)
	e, err = e.Sign(ctx, pb.book.signer)
	require.NoError(t, err)
	mismatch, err := evidencerequest.EncodeReply(MediaTypeJSON, &e, nil)
	require.NoError(t, err)

	goneReq := pb.payloadRequest(t, gone.RecordID, MediaTypeJSON)
	goneVector := vector("payload no longer held", goneReq, pb.ask(t, goneReq, opts).Message, pb.headerOf(t, gone), "refusal")
	goneVector.Reason = ReasonPolicyDeclined
	withheldReq := pb.payloadRequest(t, withheld.RecordID, MediaTypeJSON)
	withheldVector := vector("payload withheld", withheldReq, pb.ask(t, withheldReq, opts).Message, pb.headerOf(t, withheld), "refusal")
	withheldVector.Reason = ReasonPolicyDeclined
	closedVector := vector("not opened", req, pb.ask(t, req, RespondOptions{}).Message, pb.header, "refusal")
	closedVector.Reason = ReasonPolicyDeclined

	vectors := []recordPayloadVector{
		granted,
		vector("commitment mismatch", req, mismatch.Message, pb.header, "unverified"),
		vector("substituted header", req, reply.Message, pb.headerOf(t, other), "unverified"),
		goneVector,
		withheldVector,
		closedVector,
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(recordPayloadVectorsPath), 0o755))
	writeJSONFile(t, recordPayloadVectorsPath, vectors)
	raw, err := os.ReadFile(recordPayloadVectorsPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(recordPayloadVectorsPath), "SHA256SUMS"), []byte(digestBytes(raw)+"  replies.json\n"), 0o644))
}

// A record with no payload or two never answers, never retention_expired,
// whatever its retention commitment says: its payloads may all be held.
func TestAPayloadCountOtherThanOneIsDeclinedUnderALapsedCommitment(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{RefusalPolicyUniform, RefusalPolicySpecific} {
		pb := newPayloadBook(t, policy, []byte("text"))
		none := mustAppend(t, pb.book, Entry{RecordType: "note", EpistemicType: ObservedEvent, SubjectRef: "n"})
		two := mustAppend(t, pb.book, Entry{RecordType: "note", EpistemicType: ObservedEvent, SubjectRef: "n", Payloads: [][]byte{[]byte("a"), []byte("b")}})
		for _, r := range []Record{none, two} {
			_, err := pb.book.CommitRetention(ctx, Subject{Kind: SubjectRecord, Digest: r.RecordID}, pb.f.clock.Now().Add(time.Second))
			require.NoError(t, err)
		}
		pb.f.clock.mu.Lock()
		pb.f.clock.t = pb.f.clock.t.Add(time.Hour)
		pb.f.clock.mu.Unlock()
		pb.pin = anchorPin(t, pb.book)
		for _, r := range []Record{none, two} {
			mustRefusal(t, pb.ask(t, pb.payloadRequest(t, r.RecordID, MediaTypeJSON), pb.open("", r.RecordID)), specificOr(policy, ReasonNoSuchSubject))
		}
	}
}

// The book's own requester path asks record_payload/1 under the profile
// that registers it and records the answer fully checked, whether the
// preimage carries its header or commits it and the material carries it.
func TestABookAsksForARecordPayload(t *testing.T) {
	ctx := context.Background()
	payload := `{"order":17}`
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("book-sealed"))
	sealed, err := pb.book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), ownSealer(t, 7, payload, nil))
	require.NoError(t, err)
	pb.pin = anchorPin(t, pb.book)
	f := newFixture(t, "auditor", 40)
	auditor := f.open(t)
	for _, c := range []struct {
		id         string
		notChecked []string
	}{{sealed.RecordID, nil}, {pb.record.RecordID, nil}} {
		sent, err := auditor.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: c.id}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: pb.pin}}, "book-payload")
		require.NoError(t, err)
		reply := pb.ask(t, sent.Message(), pb.open("", c.id))
		mustEnvelope(t, reply)
		recorded, err := auditor.RecordResponse(ctx, sent.RecordID, reply.Message, pb.keys)
		require.NoError(t, err)
		var statement ResponseStatement
		require.NoError(t, json.Unmarshal(recorded.Header.Statement, &statement))
		assert.Equal(t, OutcomeArtifact, statement.Outcome)
		assert.Equal(t, c.notChecked, statement.NotChecked)
	}
}

// A reply under another profile than the one asked for fails, even signed and
// otherwise sound.
func TestARecordPayloadUnderAnotherProfileFails(t *testing.T) {
	ctx := context.Background()
	payload := `{"order":17}`
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("unused"))
	sealed, err := pb.book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), ownSealer(t, 7, payload, nil))
	require.NoError(t, err)
	pb.pin = anchorPin(t, pb.book)
	req := pb.payloadRequest(t, sealed.RecordID, MediaTypeJSON)
	e := mustEnvelope(t, pb.ask(t, req, pb.open("", sealed.RecordID)))
	asked := EvidenceRequest{Profile: ProfileID, Subject: Subject{Kind: SubjectRecord, Digest: sealed.RecordID}, Derivation: DerivationRecordPayload, Coverage: Coverage{ExpectedPin: pb.pin}}
	octets, err := EncodeRequest(asked, MediaTypeJSON)
	require.NoError(t, err)
	e.Profile, e.RequestDigest = "evidence-interop/1", digestBytes(octets)
	e, err = e.Sign(ctx, pb.book.signer)
	require.NoError(t, err)
	statement, err := verifyReply(sentRequest{bytes: octets, digest: digestBytes(octets), request: asked}, Reply{Envelope: &e}, pb.keys, nil)
	require.NoError(t, err)
	assert.Equal(t, OutcomeArtifactFailed, statement.Outcome)
	assert.Contains(t, statement.Failure, "profile_version")
}

// failingOriginals is an artifact store whose Get reports err, as an
// integrity-checking backend does for a copy that no longer matches.
type failingOriginals struct {
	ArtifactStore
	err error
}

func (f failingOriginals) Get(context.Context, string) (artifact.Record, error) {
	return artifact.Record{}, f.err
}

// A store that reports its copy corrupt holds no intact payload: the answer
// is a signed refusal, never a Go error; any other store error stays one.
func TestACorruptStoredPayloadIsRefused(t *testing.T) {
	for _, err := range []error{artifact.ErrCorrupt, artifact.ErrDigestMismatch} {
		pb := newPayloadBook(t, RefusalPolicySpecific, []byte("text"))
		pb.book.originals = failingOriginals{ArtifactStore: pb.book.originals, err: err}
		mustRefusal(t, pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID)), ReasonNoSuchSubject)
	}
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("text"))
	pb.book.originals = failingOriginals{ArtifactStore: pb.book.originals, err: errors.New("disk gone")}
	opts := pb.open("", pb.record.RecordID)
	opts.Policy = DefaultSharePolicy()
	_, _, err := pb.book.Respond(context.Background(), pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), opts)
	assert.ErrorContains(t, err, "disk gone")
}

// Under a live retention commitment the book reads LEGAL_HOLD, but the
// payload's own state decides: a partial payload is not held.
func TestALegalHoldDoesNotServeAPartialPayload(t *testing.T) {
	ctx := context.Background()
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte("text"))
	_, err := pb.book.SetRetention(ctx, pb.record.RecordID, Partial, "test")
	require.NoError(t, err)
	// The latest until a profile time can state holds it longest.
	_, err = pb.book.CommitRetention(ctx, Subject{Kind: SubjectRecord, Digest: pb.record.RecordID}, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	require.NoError(t, err)
	state, err := pb.book.Retention(ctx, pb.record.RecordID)
	require.NoError(t, err)
	require.Equal(t, LegalHold, state)
	pb.pin = anchorPin(t, pb.book)
	mustRefusal(t, pb.ask(t, pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON), pb.open("", pb.record.RecordID)), ReasonNoSuchSubject)
	// A record held with its payload available is served.
	other := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "c", Payloads: [][]byte{[]byte("held")}})
	_, err = pb.book.CommitRetention(ctx, Subject{Kind: SubjectRecord, Digest: other.RecordID}, pb.f.clock.Now().Add(time.Hour))
	require.NoError(t, err)
	pb.pin = anchorPin(t, pb.book)
	mustEnvelope(t, pb.ask(t, pb.payloadRequest(t, other.RecordID, MediaTypeJSON), pb.open("", other.RecordID)))
}

// Over MCP and A2A a payload the host opens is answered and any other is
// refused as over the native stream, and a server that lists the derivation
// and opens nothing is not made.
func TestRecordPayloadOverTheCarriages(t *testing.T) {
	pb := newPayloadBook(t, RefusalPolicySpecific, []byte(`{"case":"c-1"}`))
	closed := mustAppend(t, pb.book, Entry{RecordType: "case_bundle", EpistemicType: ProducerClaim, SubjectRef: "case-2", Payloads: [][]byte{[]byte("withheld")}})
	pb.pin = anchorPin(t, pb.book)
	listed := ManifestOptions{Bindings: a2aBindings, RecordPayload: true}
	var opened []string
	open := func() []string { return opened }
	mcp, err := pb.book.MCP(MCPOptions{Manifest: listed, Policy: DefaultSharePolicy(), OpenPayloads: open})
	require.NoError(t, err)
	a2a, err := pb.book.A2A(A2AOptions{Manifest: listed, Policy: DefaultSharePolicy(), OpenPayloads: open, Name: "responder", URL: "https://responder.example/a2a"})
	require.NoError(t, err)
	carriages := map[string]func(Message) Reply{
		"mcp": func(m Message) Reply { return mcpReply(t, mcp, m, "") },
		"a2a": func(m Message) Reply { return a2aReply(t, a2a, m, "") },
	}
	for name, ask := range carriages {
		opened = nil
		held := pb.payloadRequest(t, pb.record.RecordID, MediaTypeJSON)
		require.NotNil(t, ask(held).Refusal, name)
		opened = []string{pb.record.RecordID}
		got, err := VerifyRecordPayloadReply(held, ask(held).Message, pb.keys, pb.pin, pb.header)
		require.NoError(t, err, name)
		assert.Equal(t, pb.payload, got.Payload, name)
		require.NotNil(t, ask(pb.payloadRequest(t, closed.RecordID, MediaTypeJSON)).Refusal, name)
	}
	_, err = pb.book.MCP(MCPOptions{Manifest: listed, Policy: DefaultSharePolicy()})
	require.ErrorIs(t, err, ErrInvalid)
	_, err = pb.book.A2A(A2AOptions{Manifest: listed, Policy: DefaultSharePolicy(), Name: "responder", URL: "https://responder.example/a2a"})
	require.ErrorIs(t, err, ErrInvalid)
}
