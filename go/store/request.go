// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/fxamacker/cbor/v2"
)

// RequestStatement is the body of the record a requester seals before it
// sends a request. The responder is named here, not in counterparty_ref:
// asking a party does not make it a counterparty of this book.
type RequestStatement struct {
	Request      json.RawMessage `json:"request"`
	ResponderRef string          `json:"responder_ref,omitempty"`
	// ComposedElsewhere marks a request RequestSent recorded: another tool
	// composed it, and the book checked only that it is a well-formed
	// request. Members it does not define, such as a deployment profile's
	// audience or requester authentication, are kept as sent and never
	// checked, so the record does not vouch for them.
	ComposedElsewhere bool `json:"composed_elsewhere,omitempty"`
	// Commitment is a JSON object the requester held from the responder when
	// it asked, such as the commitment the responder advertised, kept so a
	// later fetch never changes what the ask is judged against. The book
	// keeps its members and values as given (the sealed header is JCS, so
	// member order and whitespace are not kept) and never reads or checks
	// it, so the record does not vouch for it. It is the requester's own
	// copy, and the responder does not sign it in this record: no card,
	// count or check may read it as "the responder committed to X". Only a
	// later step that verifies the object under the responder's key can
	// give it that weight. Absent when none was held
	// (RequestSentWithCommitment).
	Commitment json.RawMessage `json:"commitment,omitempty"`
}

// SentRequest is a request as transmitted: its octets (JCS JSON), their
// digest, and the id of the record of having asked. RecordResponse and
// RecordAbsence re-derive everything else from that committed record.
type SentRequest struct {
	Bytes    []byte
	Digest   string
	RecordID string
}

// Message is the request as carried.
func (s SentRequest) Message() Message {
	return Message{Octets: s.Bytes, MediaType: MediaTypeJSON}
}

// newProfileRequest fills ProfileID, generates a fresh 16-byte nonce when
// empty, and encodes req as a JSON Message under this profile.
func newProfileRequest(req EvidenceRequest) (Message, string, error) {
	req.Profile = ProfileID
	if req.Nonce == "" {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return Message{}, "", err
		}
		req.Nonce = hex.EncodeToString(nonce)
	}
	octets, err := EncodeRequest(req, MediaTypeJSON)
	if err != nil {
		return Message{}, "", err
	}
	return Message{Octets: octets, MediaType: MediaTypeJSON}, req.Nonce, nil
}

// Request records that this book is asking responder for evidence and
// returns the octets to transmit: the request map under this profile (its
// profile member set to ProfileID), in JCS (profile §6.1, P-9). An empty
// nonce is filled with a fresh random one, and a nonce this book already
// used is refused. Recording happens before sending, so "I asked" is
// committed whatever comes back.
func (b *Book) Request(ctx context.Context, req EvidenceRequest, responder string) (SentRequest, error) {
	if err := b.load(ctx); err != nil {
		return SentRequest{}, err
	}
	msg, nonce, err := newProfileRequest(req)
	if err != nil {
		return SentRequest{}, err
	}
	return b.recordRequest(ctx, RequestStatement{Request: msg.Octets, ResponderRef: responder}, nonce)
}

// RequestSent records a request that another tool composed and sent to
// responder, exactly as given: every member is kept, including those the
// request draft does not define (a deployment profile's audience or
// requester authentication, ER §3), and no nonce or profile is added. The
// octets must be a well-formed request (profile §6.1 steps 1 to 5) in JCS,
// the form a requester transmits JSON in (P-9), so the recorded digest is
// the one the responder signs its reply over. A nonce this book already
// used is refused. RecordResponse and RecordAbsence then work on the record
// as they do on one Request made.
func (b *Book) RequestSent(ctx context.Context, request Message, responder string) (SentRequest, error) {
	return b.RequestSentWithCommitment(ctx, request, responder, nil)
}

// RequestSentWithCommitment is RequestSent that also keeps commitment, a
// JSON object the requester held from the responder when it asked, in the
// record's statement beside the request (RequestStatement.Commitment). A
// nil commitment records none; anything other than a JSON object is
// refused.
func (b *Book) RequestSentWithCommitment(ctx context.Context, request Message, responder string, commitment json.RawMessage) (SentRequest, error) {
	if err := b.load(ctx); err != nil {
		return SentRequest{}, err
	}
	if commitment != nil && !isJSONObject(commitment) {
		return SentRequest{}, fmt.Errorf("%w: a request's commitment must be a JSON object", ErrInvalid)
	}
	if request.MediaType != MediaTypeJSON {
		return SentRequest{}, fmt.Errorf("%w: a sent request is recorded in JSON, not %q", ErrInvalid, request.MediaType)
	}
	check := readRequest(request)
	if check.reason != "" {
		return SentRequest{}, fmt.Errorf("%w: not a well-formed request (%s): %s", ErrInvalid, check.reason, check.why)
	}
	// The record's statement embeds the octets as JSON, so octets in any
	// other form than JCS would not survive as sent.
	value, err := evidencerequest.DecodeJSON(request.Octets)
	if err != nil {
		return SentRequest{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if jcs, err := evidencerequest.EncodeJCS(value); err != nil || !bytes.Equal(jcs, request.Octets) {
		return SentRequest{}, fmt.Errorf("%w: a sent request must be in JCS (RFC 8785), as it was transmitted", ErrInvalid)
	}
	statement := RequestStatement{Request: slices.Clone(request.Octets), ResponderRef: responder, ComposedElsewhere: true, Commitment: slices.Clone(commitment)}
	return b.recordRequest(ctx, statement, check.request.Nonce)
}

// isJSONObject reports whether raw is one well-formed JSON object, read as
// a request is (evidencerequest.DecodeJSON): a duplicate member is refused,
// so the sealed record keeps the object as given.
func isJSONObject(raw json.RawMessage) bool {
	value, err := evidencerequest.DecodeJSON(raw)
	_, object := value.(map[string]any)
	return err == nil && object
}

// recordedNonce is the nonce of the request in a request record's statement,
// or "". It is read by its exact member name: a struct would also take, or
// fail on, an extension member named in another case.
func recordedNonce(statement json.RawMessage) string {
	var members, request map[string]json.RawMessage
	var nonce string
	if json.Unmarshal(statement, &members) != nil || json.Unmarshal(members["request"], &request) != nil ||
		json.Unmarshal(request["nonce"], &nonce) != nil {
		return ""
	}
	return nonce
}

// recordRequest commits statement, whose request octets are as transmitted,
// refusing a nonce this book already used.
func (b *Book) recordRequest(ctx context.Context, statement RequestStatement, nonce string) (SentRequest, error) {
	// The record holds the transmitted bytes exactly: encoding/json would
	// rewrite <, > and & inside them as \u escapes, and the request read back
	// from the record would no longer be the request that was sent.
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(statement); err != nil {
		return SentRequest{}, err
	}
	body := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	b.mu.Lock()
	defer b.mu.Unlock()
	// A unique nonce gives every request unique bytes and so a unique digest;
	// a response to an earlier identical request can never be replayed onto it.
	// A sent request without a nonce has nothing to compare.
	for _, r := range b.log {
		id := r.RecordID
		if nonce == "" || r.Header.RecordType != RecordTypeRequest {
			continue
		}
		// Read as recorded: a request in a form no longer read still used its
		// nonce.
		if recordedNonce(r.Header.Statement) == nonce {
			return SentRequest{}, fmt.Errorf("%w: nonce already used by request %s", ErrInvalid, id)
		}
	}
	record, err := b.appendLocked(ctx, Entry{RecordType: RecordTypeRequest, EpistemicType: ObservedEvent, Statement: body})
	if err != nil {
		return SentRequest{}, err
	}
	return SentRequest{Bytes: statement.Request, Digest: digestBytes(statement.Request), RecordID: record.RecordID}, nil
}

// sentRequest is a request re-read from its committed record.
type sentRequest struct {
	record    Record
	bytes     []byte
	digest    string
	request   EvidenceRequest
	floorTime time.Time
	// payloadHeader is the canonical record header a record_payload/1
	// requester holds (VerifyRecordPayloadReply); nil for a book's own
	// request, which holds none.
	payloadHeader []byte
}

func (b *Book) sentLocked(requestRecordID string) (sentRequest, error) {
	record, ok := b.records[requestRecordID]
	if !ok || record.Header.RecordType != RecordTypeRequest {
		return sentRequest{}, fmt.Errorf("%w: %s is not a request this book recorded", ErrNotFound, requestRecordID)
	}
	var statement RequestStatement
	if err := json.Unmarshal(record.Header.Statement, &statement); err != nil {
		return sentRequest{}, fmt.Errorf("%w: request record %s: %v", ErrCorrupt, requestRecordID, err)
	}
	check := readRecordedRequest(Message{Octets: statement.Request, MediaType: MediaTypeJSON})
	if check.reason != "" {
		return sentRequest{}, fmt.Errorf("%w: request record %s holds no well-formed request: %s", ErrCorrupt, requestRecordID, check.reason)
	}
	return sentRequest{record: record, bytes: statement.Request, digest: digestBytes(statement.Request), request: check.request, floorTime: check.floorTime}, nil
}

// refuseOtherProfile refuses to record an answer to a recorded request that
// was not sent under ProfileID; a request naming no profile is
// evidence-interop/0. An id that is no request of this book passes, for the
// caller to report.
func (b *Book) refuseOtherProfile(requestRecordID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	sent, err := b.sentLocked(requestRecordID)
	if err != nil {
		return nil
	}
	var members map[string]any
	if err := json.Unmarshal(sent.bytes, &members); err != nil {
		return fmt.Errorf("%w: request record %s: %v", ErrCorrupt, requestRecordID, err)
	}
	// Only an absent member is evidence-interop/0: an empty one names a
	// version no release reads.
	profile := "evidence-interop/0"
	if named, ok := members["profile"]; ok {
		profile, _ = named.(string)
	}
	if profile == ProfileID {
		return nil
	}
	reader := "no release reads it"
	if profile == "evidence-interop/0" || profile == "evidence-interop/1" {
		reader = "capsulectl v0.1.27 reads it"
	}
	return fmt.Errorf("%w: profile_version: the request was sent under %s, which this store does not read, so its answer is not recorded. This call keeps no copy of the reply, so keep the file; %s", ErrInvalid, profile, reader)
}

// ResponseStatement is the body of the record a requester seals on receipt.
// KeyID is always the pinned responder key the reply verified under.
type ResponseStatement struct {
	RequestDigest string `json:"request_digest"`
	Outcome       string `json:"outcome"`
	Reason        string `json:"reason,omitempty"`
	KeyID         string `json:"key_id"`
	CheckpointKey string `json:"checkpoint_key_id"`
	Artifact      string `json:"artifact_digest,omitempty"`
	Anchor        string `json:"anchor,omitempty"`
	// NotChecked names the profile properties (§7.2) this requester could
	// not check for a recorded artifact, for example anchor_inclusion where
	// the profile defines no material kind for the subject (P-13).
	NotChecked []string `json:"not_checked,omitempty"`
	// Witness is Witnessed or Unwitnessed for an artifact that verified,
	// and absent otherwise.
	Witness string `json:"witness,omitempty"`
	Failure string `json:"failure,omitempty"`
	// Unread names the unsigned members of a signed refusal that could not
	// be read and are not stated here. The signed members verified.
	Unread []string `json:"unread,omitempty"`
}

// Response outcomes as recorded by a requester. Artifact and refusal are two
// of the request draft's three outcomes; the other two values are sub-states
// of a received reply that did not verify (a response received and failed,
// profile P-21), named as the request-draft vectors name them. None is ever
// an absence.
const (
	OutcomeArtifact             = "artifact"
	OutcomeRefusal              = "refusal"
	OutcomeArtifactFailed       = "artifact_verification_failed"
	OutcomeRefusalNonconforming = "refusal_nonconformant"
)

// ResponderKeys are the responder's keys as the requester obtained them,
// independently of any reply: Signer signs refusals and envelopes,
// Checkpoint signs the checkpoints an artifact is anchored to.
type ResponderKeys struct {
	Signer     string
	Checkpoint string
	// Witnesses is the requester's witness directory: the witnesses whose
	// receipts it counts, on a reply's anchor (RecordResponse) and on an
	// Evidence Bundle's (VerifyBundleAnswer).
	Witnesses []WitnessRow
}

// UnverifiedReplyStatement is the body of the note RecordResponse writes for
// a reply that does not verify. The sender is unknown: nothing the reply says
// about itself is taken. ReplyDigest is the SHA-256 of the octets received,
// absent for a reply over a carrier limit, which is not read.
type UnverifiedReplyStatement struct {
	RequestDigest string `json:"request_digest"`
	ReplyDigest   string `json:"reply_digest,omitempty"`
	Sender        string `json:"sender"`
}

// SenderUnknown is UnverifiedReplyStatement.Sender.
const SenderUnknown = "unknown"

// claimsAnAnswer reports whether a reply within the carrier limits decodes
// cleanly to an object carrying a member that makes it an envelope or a
// refusal. Only such a refused reply is noted: any other is a transport
// condition.
func claimsAnAnswer(reply Message) bool {
	_, answer := cleanReply(reply)
	return answer
}

// replyNesting is how many arrays and maps a clean CBOR reply may hold one
// inside another (profile §5.2).
const replyNesting = 128

// cleanReply reports whether reply decodes cleanly to an object and whether
// that object carries an envelope ("artifact_digest") or refusal ("reason")
// member.
func cleanReply(reply Message) (object, answer bool) {
	switch reply.MediaType {
	case MediaTypeJSON:
		root, err := evidencerequest.DecodeJSON(reply.Octets)
		if fields, ok := root.(map[string]any); err == nil && ok {
			_, envelope := fields["artifact_digest"]
			_, refusal := fields["reason"]
			return true, envelope || refusal
		}
	case MediaTypeCBOR:
		// Core deterministic encoding of the items a reply is made of: the
		// same octets back, so no repeated key and nothing trailing.
		decoding, err := cbor.DecOptions{MaxNestedLevels: replyNesting}.DecMode()
		if err != nil {
			return false, false
		}
		var root any
		if decoding.Unmarshal(reply.Octets, &root) != nil || !replyItem(root) {
			return false, false
		}
		mode, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			return false, false
		}
		if again, err := mode.Marshal(root); err != nil || !bytes.Equal(again, reply.Octets) {
			return false, false
		}
		if items, ok := root.(map[any]any); ok {
			_, envelope := items["artifact_digest"]
			_, refusal := items["reason"]
			return true, envelope || refusal
		}
	}
	return false, false
}

// replyItem reports whether a decoded CBOR item is null, a boolean, a text or
// byte string, an unsigned integer up to 2^53 - 1, or an array or text-keyed
// map of them.
func replyItem(item any) bool {
	switch v := item.(type) { //nolint:antislop // walks any CBOR value decoded by cbor.DecMode.Unmarshal to check reply item types
	case nil, bool, string, []byte:
		return true
	case uint64:
		return v <= evidencerequest.MaxSafeInteger
	case []any:
		for _, each := range v {
			if !replyItem(each) {
				return false
			}
		}
		return true
	case map[any]any:
		for key, value := range v {
			if _, ok := key.(string); !ok || !replyItem(value) {
				return false
			}
		}
		return true
	}
	return false
}

// noteUnverifiedLocked writes the request's one note, and nothing for a
// request this book did not record or one already closed. It returns cause,
// the reason the reply was refused, with the note's own failure if any.
func (b *Book) noteUnverifiedLocked(ctx context.Context, requestRecordID, replyDigest string, cause error) error {
	sent, err := b.sentLocked(requestRecordID)
	if err != nil {
		return cause
	}
	// A record left pending counts, a note or an outcome.
	if err := b.flushPendingLocked(ctx); err != nil {
		return errors.Join(cause, err)
	}
	if b.outcomeRecordedLocked(requestRecordID) || b.replyNotedLocked(requestRecordID) {
		return cause
	}
	body, err := canonicalJSON(UnverifiedReplyStatement{RequestDigest: sent.digest, ReplyDigest: replyDigest, Sender: SenderUnknown})
	if err == nil {
		_, err = b.appendLocked(ctx, Entry{RecordType: RecordTypeUnverifiedReply, EpistemicType: ObservedEvent, Links: []Link{{Type: Cites, Target: requestRecordID}}, Statement: body})
	}
	return errors.Join(cause, err)
}

func (b *Book) noteUnverified(ctx context.Context, requestRecordID, replyDigest string, cause error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.noteUnverifiedLocked(ctx, requestRecordID, replyDigest, cause)
}

func (b *Book) replyNotedLocked(requestRecordID string) bool {
	return slices.ContainsFunc(b.log, func(r Record) bool {
		return r.Header.RecordType == RecordTypeUnverifiedReply && slices.Contains(r.Header.LinksTo(Cites), requestRecordID)
	})
}

// RecordResponse verifies and records the reply that came back for the
// request recorded as requestRecordID, keeping the reply's octets as the
// response record's payload (ReplyOctets reads them back). Both responder keys are required. A
// reply that is not signed under the pinned signer key for this request's
// digest is refused and is not an outcome: an unauthenticated message can
// neither become one nor foreclose the real one. It is noted beside the
// request (RecordTypeUnverifiedReply), which stays open. A reply genuinely
// signed by the responder that fails a check of profile §7.2 is recorded as
// received-and-failed, never as a grant and never as an absence. The
// requester's limits (MaxReplyBytes and the rest) apply first: over one on
// the reply's unauthenticated octets, the reply is refused and the request
// stays open; over one on what the responder signed, the answer is
// received-and-failed naming the limit.
//
// A request sent under another profile version than ProfileID is refused
// with ErrInvalid before the reply is read: nothing is recorded or noted, the
// reply is not kept, and the request stays open.
func (b *Book) RecordResponse(ctx context.Context, requestRecordID string, reply Message, keys ResponderKeys) (Record, error) {
	if err := b.load(ctx); err != nil {
		return Record{}, err
	}
	if keys.Signer == "" || keys.Checkpoint == "" {
		return Record{}, fmt.Errorf("%w: pinned responder signer and checkpoint keys are required", ErrInvalid)
	}
	// A request sent under another profile version is refused before the reply
	// is read, so nothing is recorded for it (capsule-evidence#1245).
	if err := b.refuseOtherProfile(requestRecordID); err != nil {
		return Record{}, err
	}
	// Over a carrier limit, the reply is noted without being read.
	if err := checkReplyOctets(reply); err != nil {
		return Record{}, b.noteUnverified(ctx, requestRecordID, "", err)
	}
	if _, err := carriedReceipts(reply, ""); err != nil {
		if ok, _ := cleanReply(reply); ok {
			err = b.noteUnverified(ctx, requestRecordID, "", err)
		}
		return Record{}, err
	}
	var unread []string
	parsed, err := ParseReply(reply)
	if err != nil {
		if refusal, ok := withoutUnreadDetail(reply); ok {
			parsed, unread, err = refusal, []string{"detail"}, nil
		}
	}
	if err != nil {
		if claimsAnAnswer(reply) {
			err = b.noteUnverified(ctx, requestRecordID, digestBytes(reply.Octets), err)
		}
		return Record{}, err
	}
	// The carrier's size is refused on any reply, a refusal too: nothing
	// signs it, so over the limit nothing may be recorded.
	anchor := ""
	if parsed.Envelope != nil {
		anchor = parsed.Envelope.Anchor.Digest
	}
	carried, err := carriedReceipts(reply, anchor)
	if err != nil {
		return Record{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sent, err := b.sentLocked(requestRecordID)
	if err != nil {
		return Record{}, err
	}
	statement, err := verifyReply(sent, parsed, keys, carried)
	if err != nil {
		if claimsAnAnswer(reply) {
			err = b.noteUnverifiedLocked(ctx, requestRecordID, digestBytes(reply.Octets), err)
		}
		return Record{}, err
	}
	statement.Unread = unread
	body, err := json.Marshal(statement)
	if err != nil {
		return Record{}, err
	}
	// An outcome left pending counts.
	if err := b.flushPendingLocked(ctx); err != nil {
		return Record{}, err
	}
	if b.outcomeRecordedLocked(requestRecordID) {
		return Record{}, fmt.Errorf("%w: an outcome is already recorded for request %s", ErrInvalid, sent.digest)
	}
	// The reply's octets, exactly as received, are the record's one original:
	// the record that observes them keeps them in the artifact store, so
	// whoever later composes or re-checks the answer reads them from there.
	return b.appendLocked(ctx, Entry{RecordType: RecordTypeResponse, EpistemicType: ObservedEvent, Links: []Link{{Type: Cites, Target: requestRecordID}}, Statement: body, Payloads: [][]byte{reply.Octets}})
}

// verifyReply checks a parsed reply against the request it answers under
// the pinned responder keys. A reply not signed under the pinned signer key
// for this request's digest is an error; a genuinely signed artifact that
// fails a check of profile §7.2, or is over a limit, is returned as
// received-and-failed. carried is the witness receipts the reply carries
// for its anchor.
func verifyReply(sent sentRequest, parsed Reply, keys ResponderKeys, carried []json.RawMessage) (ResponseStatement, error) {
	statement := ResponseStatement{RequestDigest: sent.digest, KeyID: keys.Signer, CheckpointKey: keys.Checkpoint}
	switch {
	case parsed.Refusal != nil:
		r := parsed.Refusal
		if r.RequestDigest != sent.digest || r.KeyID != keys.Signer {
			return ResponseStatement{}, fmt.Errorf("%w: refusal is not for this request under the pinned responder key", ErrInvalid)
		}
		// Which members the signature covers follows from the profile asked for
		// (profile §6.3).
		if err := r.VerifyUnder(sent.request.Profile); err != nil {
			return ResponseStatement{}, err
		}
		statement.Outcome, statement.Reason = OutcomeRefusal, r.Reason
		// A refusal names no profile: its reason conforms under the one the
		// request asked for (v1 §6.3), so /1's two ER -02 reasons only there.
		if !r.ConformingUnder(sent.request.Profile) {
			statement.Outcome = OutcomeRefusalNonconforming
		}
	case parsed.Envelope != nil:
		e := parsed.Envelope
		if e.RequestDigest != sent.digest || e.Responder != keys.Signer {
			return ResponseStatement{}, fmt.Errorf("%w: envelope is not for this request under the pinned responder key", ErrInvalid)
		}
		body, err := e.SigningBody()
		if err != nil {
			return ResponseStatement{}, err
		}
		sig, err := hex.DecodeString(e.Sig)
		if err != nil || len(sig) != 64 {
			return ResponseStatement{}, fmt.Errorf("%w: envelope signature is malformed", ErrInvalid)
		}
		if err := evidencerequest.VerifySignature(e.Responder, body, sig); err != nil {
			return ResponseStatement{}, err
		}
		statement.Outcome, statement.Artifact, statement.Anchor = OutcomeArtifact, e.ArtifactDigest, e.Anchor.Digest
		notChecked, anchor, err := verifyEnvelopeContent(sent, *e, keys)
		statement.NotChecked = notChecked
		if err != nil {
			// An answer that is not checked is never recorded as one to rely
			// on; NotChecked says it did not fail a check.
			statement.Outcome, statement.Failure = OutcomeArtifactFailed, err.Error()
			if errors.Is(err, errProfileNotImplemented) {
				statement.NotChecked = slices.Clone(contentProperties)
			}
		} else {
			statement.Witness = witnessStanding(anchor, carried, keys.Witnesses)
		}
	}
	return statement, nil
}

// errProfileNotImplemented marks an envelope under the profile asked for,
// which this requester does not implement.
var errProfileNotImplemented = errors.New("is not implemented")

// contentProperties are the envelope properties verifyEnvelopeContent checks
// (profile §7.2).
var contentProperties = []string{"profile_version", "issued_at_form", "subject_binding", "artifact_digest",
	"verification_binding", "anchor_match", "anchor_inclusion"}

// verifyEnvelopeContent runs the checks of profile §7.3 that follow the
// envelope signature: profile_version, issued_at_form, subject_binding,
// artifact_digest, verification_binding, anchor_match and anchor_inclusion.
// It returns the properties it could not check (never failures), the
// anchor's signed checkpoint statement when the material carried and
// verified it, and an error naming the first check that failed.
func verifyEnvelopeContent(sent sentRequest, e Envelope, keys ResponderKeys) ([]string, []byte, error) {
	req := sent.request
	if e.Profile != req.Profile {
		return nil, nil, fmt.Errorf("%w: profile_version: requested %s, got %s", ErrInvalid, req.Profile, e.Profile)
	}
	if e.Profile != ProfileID {
		// Not checked under any other version's rules (profile §3.3 step 5).
		return nil, nil, fmt.Errorf("%w: profile_version: %s %w, so the answer is not checked", ErrInvalid, e.Profile, errProfileNotImplemented)
	}
	if _, ok := evidencerequest.ParseProfileTime(e.IssuedAt); !ok {
		return nil, nil, fmt.Errorf("%w: issued_at_form: %q", ErrInvalid, e.IssuedAt)
	}
	if e.Subject != req.Subject || e.Derivation != req.Derivation {
		return nil, nil, fmt.Errorf("%w: subject_binding: the envelope answers a different subject or derivation", ErrInvalid)
	}
	if digestBytes(e.Artifact) != e.ArtifactDigest {
		return nil, nil, fmt.Errorf("%w: artifact_digest: the artifact does not hash to the signed digest", ErrInvalid)
	}
	// The artifact is now what the responder signed, so a limit it exceeds
	// is the responder's: received-and-failed, before any proof is checked.
	if err := checkEnvelopeLimits(req, e); err != nil {
		return nil, nil, err
	}
	if len(e.Verification) != len(e.VerificationContent) {
		return nil, nil, fmt.Errorf("%w: verification_binding: %d entries, %d items", ErrInvalid, len(e.Verification), len(e.VerificationContent))
	}
	for i, item := range e.VerificationContent {
		if digestBytes(item) != e.Verification[i].Digest {
			return nil, nil, fmt.Errorf("%w: verification_binding: item %d", ErrInvalid, i)
		}
	}
	// anchor_match.
	if pin := req.Coverage.ExpectedPin; pin != "" {
		if e.Anchor.Digest != pin {
			return nil, nil, fmt.Errorf("%w: anchor_match: the anchor is not the pinned one", ErrInvalid)
		}
	} else if floor := req.Coverage.MinFreshness; floor != nil {
		switch {
		case floor.Size != nil && (e.Anchor.FreshnessSize == nil || *e.Anchor.FreshnessSize < *floor.Size):
			return nil, nil, fmt.Errorf("%w: anchor_match: the anchor does not state a size meeting the floor", ErrInvalid)
		case floor.Size == nil:
			attained, ok := evidencerequest.ParseProfileTime(e.Anchor.FreshnessTime)
			if !ok || attained.Before(sent.floorTime) {
				return nil, nil, fmt.Errorf("%w: anchor_match: the anchor does not state a time meeting the floor", ErrInvalid)
			}
		}
	}
	if req.Subject.Kind == SubjectRecord && req.Derivation == DerivationRecordPayload {
		return verifyRecordPayload(e, keys.Checkpoint, sent.payloadHeader)
	}
	return verifyAnchorInclusion(req, e, keys.Checkpoint)
}

// recordBodyMatches reports whether a record-set entry's body is the record
// its digest names. A book serves the capsule preimage, whose SHA-256 is the
// record id; the capsules plugin serves the capsule as its ledger holds it,
// carrying that id as capsule_id with the signature and key_id that are no
// part of it. Either way the body hashes to the digest by the capsule_id
// rule, and nothing else is accepted.
func recordBodyMatches(body []byte, digest string) bool {
	if digestBytes(body) == digest {
		return true
	}
	capsule, err := evidencerequest.DecodeJSON(body)
	fields, ok := capsule.(map[string]any)
	if err != nil || !ok || fields["capsule_id"] != digest {
		return false
	}
	preimage, err := capsulePreimage(body, digest)
	return err == nil && digestBytes(preimage) == digest
}

// verifyAnchorInclusion checks the artifact against its anchor by the method
// its form allows (profile §6.2 point 4, §6.2.1), and returns the anchor's
// signed checkpoint statement when that method verified it.
func verifyAnchorInclusion(req EvidenceRequest, e Envelope, checkpointKey string) ([]string, []byte, error) {
	halfPin := req.Subject.Kind == SubjectExchange && req.Coverage.ExpectedPin == req.Subject.Digest
	switch {
	case req.Subject.Kind == SubjectRecord && req.Derivation == "":
		anchor, err := verifyRecordInclusion(e, checkpointKey)
		return nil, anchor, err
	case req.Subject.Kind == SubjectCheckpointRange && req.Derivation == "":
		anchor, err := verifyCheckpointRange(req, e, checkpointKey)
		return nil, anchor, err
	case req.Derivation == DerivationHistoryCard2:
		anchor, err := checkHistoryCard2(e.Artifact, e.Anchor.Digest, checkpointKey)
		if err == nil {
			err = freshnessOfStatement(e, anchor)
		}
		return nil, anchor, err
	case req.Subject.Kind == SubjectCheckpoints || req.Derivation == DerivationHistoryCard:
		anchor, err := verifyCheckpointChain(e, checkpointKey)
		return nil, anchor, err
	}
	// Record sets and registered derivations: the profile defines no material
	// kind for them (P-13). Their bodies and their anchor member are checked.
	// A registered derivation's answer from this package also carries the
	// anchor's checkpoint and one inclusion proof per record
	// (cllSetMaterial), which are checked; without them inclusion is not.
	artifact, err := evidencerequest.DecodeJSON(e.Artifact)
	fields, ok := artifact.(map[string]any)
	if err != nil || !ok {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the artifact is not a JSON object", ErrInvalid)
	}
	if anchor, _ := fields["anchor"].(string); !halfPin && anchor != e.Anchor.Digest {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the artifact names another anchor", ErrInvalid)
	}
	records, isList := fields["records"].([]any)
	if req.Derivation != "" && len(e.Verification) > 0 && !isList {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the artifact holds no records list", ErrInvalid)
	}
	for i, item := range records {
		entry, _ := item.(map[string]any)
		digest, _ := entry["digest"].(string)
		if body, present := entry["body"]; present {
			text, _ := body.(string)
			raw, err := hex.DecodeString(text)
			if err != nil || !recordBodyMatches(raw, digest) {
				return nil, nil, fmt.Errorf("%w: anchor_inclusion: record %d does not hash to its digest", ErrInvalid, i)
			}
		}
	}
	if req.Derivation != "" && len(e.Verification) > 0 {
		// A request pinning its own exchange half is answered with that
		// half's digest as the envelope's anchor and the checkpoint's in the
		// artifact (halfPin above): the checkpoint the proofs are under is
		// the artifact's.
		want := e.Anchor.Digest
		if halfPin {
			want, _ = fields["anchor"].(string)
		}
		anchor, err := verifySetInclusion(e, records, want, checkpointKey)
		return nil, anchor, err
	}
	return []string{"anchor_inclusion"}, nil, nil
}

// verifySetInclusion is the anchor_inclusion procedure of §6.2.1 over a
// record set (see cllSetMaterial): the checkpoint is anchor and signed
// under the pinned key, and each record's digest is the entry at its
// leaf_index under that checkpoint. The artifact's records and the proofs
// are the same list in the same order, so a record cannot be added, dropped
// or moved without a proof that fails. It returns the anchor's checkpoint
// statement.
func verifySetInclusion(e Envelope, records []any, anchor, checkpointKey string) ([]byte, error) {
	var checkpointItem []byte
	var inclusions [][]byte
	for i, entry := range e.Verification {
		switch entry.Kind {
		case KindCLLCheckpoint:
			if checkpointItem != nil {
				return nil, fmt.Errorf("%w: anchor_inclusion: more than one checkpoint", ErrInvalid)
			}
			checkpointItem = e.VerificationContent[i]
		case KindCLLInclusionProof:
			inclusions = append(inclusions, e.VerificationContent[i])
		default:
			return nil, fmt.Errorf("%w: anchor_inclusion: kind %q is not one this requester implements", ErrInvalid, entry.Kind)
		}
	}
	if checkpointItem == nil || len(inclusions) != len(records) {
		return nil, fmt.Errorf("%w: anchor_inclusion: the checkpoint is absent or the proofs are not one per record", ErrInvalid)
	}
	if digestBytes(checkpointItem) != anchor {
		return nil, fmt.Errorf("%w: anchor_inclusion: the checkpoint is not the anchor", ErrInvalid)
	}
	cp, err := readAnswerCheckpoint(checkpointItem, checkpointKey)
	if err != nil {
		return nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	if err := checkFreshnessCommitted(e, cp.Checkpoint); err != nil {
		return nil, err
	}
	for i, item := range records {
		entry, _ := item.(map[string]any)
		digest, _ := entry["digest"].(string)
		leaf, leafOK := evidencerequest.UintValue(entry["leaf_index"])
		raw, hexErr := hex.DecodeString(digest)
		if !leafOK || hexErr != nil {
			return nil, fmt.Errorf("%w: anchor_inclusion: record %d names no leaf and digest", ErrInvalid, i)
		}
		if err := checkProofLeaf(inclusions[i], leaf); err != nil {
			return nil, fmt.Errorf("%w: anchor_inclusion: record %d: %v", ErrInvalid, i, err)
		}
		if err := checkAnswerInclusion(cp, raw, inclusions[i]); err != nil {
			return nil, fmt.Errorf("anchor_inclusion: record %d: %w", i, err)
		}
	}
	return checkpointItem, nil
}

// checkProofLeaf requires an inclusion proof to be for the leaf the answer
// names the record at.
func checkProofLeaf(inclusion []byte, leaf uint64) error {
	decoded, err := evidencerequest.DecodeCBOR(inclusion)
	pair, ok := decoded.([]any)
	if err != nil || !ok || len(pair) != 2 {
		return fmt.Errorf("the inclusion proof is not [index, path]")
	}
	if index, ok := evidencerequest.UintValue(pair[0]); !ok || index != evidencerequest.MMRLeafIndex(leaf) {
		return fmt.Errorf("the inclusion proof is not for leaf %d", leaf)
	}
	return nil
}

// checkFreshnessCommitted checks that the freshness an envelope states for
// its anchor is what the anchor's signed checkpoint commits, so a responder
// cannot sign a newer size or time than its checkpoint holds.
func checkFreshnessCommitted(e Envelope, cp Checkpoint) error {
	if e.Anchor.FreshnessSize != nil && *e.Anchor.FreshnessSize != cp.TreeSize ||
		e.Anchor.FreshnessTime != "" && e.Anchor.FreshnessTime != evidencerequest.ProfileTime(cp.IssuedAt) {
		return fmt.Errorf("%w: anchor_inclusion: anchor.freshness is not what the checkpoint commits", ErrInvalid)
	}
	return nil
}

// verifyRecordInclusion is the §6.2.1 procedure, steps 2 to 13, under the
// pinned checkpoint key. It returns the anchor's checkpoint statement.
func verifyRecordInclusion(e Envelope, checkpointKey string) ([]byte, error) {
	items := map[string][]byte{}
	for i, entry := range e.Verification {
		if _, repeated := items[entry.Kind]; repeated {
			return nil, fmt.Errorf("%w: anchor_inclusion: kind %s appears more than once", ErrInvalid, entry.Kind)
		}
		if !slices.Contains([]string{KindCLLCheckpoint, KindCLLInclusionProof}, entry.Kind) {
			return nil, fmt.Errorf("%w: anchor_inclusion: kind %q is not one this requester implements", ErrInvalid, entry.Kind)
		}
		items[entry.Kind] = e.VerificationContent[i]
	}
	if items[KindCLLCheckpoint] == nil || items[KindCLLInclusionProof] == nil {
		return nil, fmt.Errorf("%w: anchor_inclusion: the checkpoint or the inclusion proof is not present", ErrInvalid)
	}
	if e.Subject.Digest != e.ArtifactDigest {
		return nil, fmt.Errorf("%w: anchor_inclusion: the record is not named by its artifact digest", ErrInvalid)
	}
	if digestBytes(items[KindCLLCheckpoint]) != e.Anchor.Digest {
		return nil, fmt.Errorf("%w: anchor_inclusion: the checkpoint is not the anchor", ErrInvalid)
	}
	cp, err := readAnswerCheckpoint(items[KindCLLCheckpoint], checkpointKey)
	if err != nil {
		return nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	if err := checkFreshnessCommitted(e, cp.Checkpoint); err != nil {
		return nil, err
	}
	entry, err := hex.DecodeString(e.ArtifactDigest)
	if err != nil {
		return nil, fmt.Errorf("%w: anchor_inclusion: artifact digest", ErrInvalid)
	}
	if err := checkAnswerInclusion(cp, entry, items[KindCLLInclusionProof]); err != nil {
		return nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	return items[KindCLLCheckpoint], nil
}

// verifyCheckpointChain checks a checkpoints or history_card/1 artifact,
// which is its own verification material (ER §4.1): every checkpoint signed
// under the pinned key for one log, sizes strictly growing, each consistency
// proof present in a history card reaching the next commitment and each
// history entry's signed prev_size and prev_root naming the entry before, and the
// last checkpoint the envelope's anchor, whose statement it returns. The
// freshness the envelope states must be what that anchor commits (#521).
func verifyCheckpointChain(e Envelope, checkpointKey string) ([]byte, error) {
	artifact, err := evidencerequest.DecodeJSON(e.Artifact)
	fields, ok := artifact.(map[string]any)
	if err != nil || !ok {
		return nil, fmt.Errorf("%w: anchor_inclusion: the artifact is not a JSON object", ErrInvalid)
	}
	var statements, proofs []string
	if history, isCard := fields["history"].([]any); isCard {
		for _, item := range history {
			entry, _ := item.(map[string]any)
			statement, _ := entry["checkpoint"].(string)
			proof, _ := entry["consistency_from_previous"].(string)
			statements, proofs = append(statements, statement), append(proofs, proof)
		}
	} else {
		list, _ := fields["checkpoints"].([]any)
		for _, item := range list {
			statement, _ := item.(string)
			statements, proofs = append(statements, statement), append(proofs, "")
		}
	}
	if len(statements) == 0 {
		return nil, fmt.Errorf("%w: anchor_inclusion: no checkpoints", ErrInvalid)
	}
	var previous signedCheckpoint
	var last []byte
	var listed []Checkpoint
	for i, text := range statements {
		raw, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("%w: anchor_inclusion: checkpoint %d is not hex", ErrInvalid, i)
		}
		cp, err := readAnswerCheckpoint(raw, checkpointKey)
		if err != nil {
			return nil, fmt.Errorf("anchor_inclusion: checkpoint %d: %w", i, err)
		}
		if i > 0 {
			if cp.LogID != previous.LogID || !advances(previous.Checkpoint, cp.Checkpoint) {
				return nil, fmt.Errorf("%w: anchor_inclusion: checkpoint %d does not extend the log", ErrInvalid, i)
			}
			if _, isCard := fields["history"]; isCard && (cp.prevSize != previous.TreeSize || cp.prevRoot != previous.Root) {
				return nil, fmt.Errorf("%w: anchor_inclusion: checkpoint %d's signed prev_size and prev_root are not checkpoint %d's", ErrInvalid, i, i-1)
			}
			if proofs[i] != "" {
				proof, err := hex.DecodeString(proofs[i])
				if err != nil {
					return nil, fmt.Errorf("%w: anchor_inclusion: consistency proof %d is not hex", ErrInvalid, i)
				}
				if !equalSizeProofSpans(proof, previous.TreeSize, cp.TreeSize) {
					return nil, fmt.Errorf("%w: anchor_inclusion: consistency proof %d is not between the sizes of the two checkpoints", ErrInvalid, i)
				}
				if err := checkCLLConsistency(previous.commitment, cp.commitment, proof); err != nil {
					return nil, fmt.Errorf("anchor_inclusion: checkpoint %d: %w", i, err)
				}
			} else if _, isCard := fields["history"]; isCard {
				return nil, fmt.Errorf("%w: anchor_inclusion: history entry %d has no consistency proof", ErrInvalid, i)
			}
		}
		if i == len(statements)-1 && digestBytes(raw) != e.Anchor.Digest {
			return nil, fmt.Errorf("%w: anchor_inclusion: the last checkpoint is not the anchor", ErrInvalid)
		}
		previous = cp
		last = raw
		listed = append(listed, cp.Checkpoint)
	}
	if repeatsSigned(listed) {
		return nil, fmt.Errorf("%w: anchor_inclusion: one signed checkpoint is listed twice", ErrInvalid)
	}
	if err := checkFreshnessCommitted(e, previous.Checkpoint); err != nil {
		return nil, err
	}
	return last, nil
}

func (b *Book) outcomeRecordedLocked(requestRecordID string) bool {
	for _, r := range b.log {
		h := r.Header
		if (h.RecordType == RecordTypeResponse || h.RecordType == RecordTypeAbsence || h.RecordType == RecordTypeReplyUnverifiedClose) && slices.Contains(h.LinksTo(Cites), requestRecordID) {
			return true
		}
	}
	return false
}

// AbsenceRecord is the requester's own record that neither an envelope nor a
// refusal arrived in its waiting window (ER §4.4, profile §6.4). It is the
// statement of a recorded_absence record, so the book's signature over the
// record attributes it to the requester; it carries no responder act.
type AbsenceRecord struct {
	Outcome       string        `json:"outcome"`
	RequestDigest string        `json:"request_digest"`
	Route         string        `json:"route,omitempty"`
	Window        AbsenceWindow `json:"window"`
	RecordedAt    string        `json:"recorded_at"`
}

// AbsenceWindow is when the request was transmitted and when the waiting
// window closed.
type AbsenceWindow struct {
	Opened string `json:"opened"`
	Closed string `json:"closed"`
}

// MinimumAbsenceWindow is the shortest waiting window an absence may claim,
// measured from when the request was recorded.
const MinimumAbsenceWindow = time.Minute

// RecordAbsence commits that no reply arrived for the recorded request
// between its recording and windowEnd. The request digest, its deadline and
// the window's opening come from the committed request record, and so does
// the route when the request named one: a different route is refused. When
// the request named none, route is the route the binding attempted, if any.
// It refuses while the request is still pending (window not closed, or
// closing before the request's own deadline) and once any reply has been
// recorded, so an outcome is never converted into another. The record's
// statement is the profile's absence record (AbsenceRecord), in JCS.
//
// A request with a noted unverified reply is never recorded as absent: the
// record written is a RecordTypeReplyUnverifiedClose, with the same members
// and that token as its outcome. Read the returned record's type.
func (b *Book) RecordAbsence(ctx context.Context, requestRecordID string, windowEnd time.Time, route string) (Record, error) {
	if err := b.load(ctx); err != nil {
		return Record{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sent, err := b.sentLocked(requestRecordID)
	if err != nil {
		return Record{}, err
	}
	now := b.now()
	if windowEnd.After(now) {
		return Record{}, fmt.Errorf("%w: the waiting window has not closed; the request is pending", ErrInvalid)
	}
	asked, err := time.Parse(time.RFC3339Nano, sent.record.Header.CommittedAt)
	if err != nil {
		return Record{}, fmt.Errorf("%w: committed_at of request %s: %v", ErrCorrupt, requestRecordID, err)
	}
	if windowEnd.Before(asked.Add(MinimumAbsenceWindow)) {
		return Record{}, fmt.Errorf("%w: a waiting window must end at least %s after the request was recorded", ErrInvalid, MinimumAbsenceWindow)
	}
	if sent.request.Deadline != "" {
		deadline, ok := evidencerequest.ParseRequestTime(sent.request.Deadline)
		if !ok {
			return Record{}, fmt.Errorf("%w: committed deadline %q", ErrCorrupt, sent.request.Deadline)
		}
		if windowEnd.Before(deadline) {
			return Record{}, fmt.Errorf("%w: the window closes before the request's own deadline", ErrInvalid)
		}
	}
	if committed := sent.request.Route; committed != "" {
		if route != "" && route != committed {
			return Record{}, fmt.Errorf("%w: the request named route %q, not %q", ErrInvalid, committed, route)
		}
		route = committed
	}
	// A pending note decides which record closes the request.
	if err := b.flushPendingLocked(ctx); err != nil {
		return Record{}, err
	}
	if b.outcomeRecordedLocked(requestRecordID) {
		return Record{}, fmt.Errorf("%w: an outcome is already recorded for request %s", ErrInvalid, sent.digest)
	}
	kind := RecordTypeAbsence
	if b.replyNotedLocked(requestRecordID) {
		kind = RecordTypeReplyUnverifiedClose
	}
	record := AbsenceRecord{
		Outcome: kind, RequestDigest: sent.digest, Route: route,
		Window:     AbsenceWindow{Opened: evidencerequest.ProfileTime(asked), Closed: evidencerequest.ProfileTime(windowEnd)},
		RecordedAt: evidencerequest.ProfileTime(now),
	}
	body, err := canonicalJSON(record)
	if err != nil {
		return Record{}, err
	}
	return b.appendLocked(ctx, Entry{RecordType: kind, EpistemicType: ObservedEvent, Links: []Link{{Type: Cites, Target: requestRecordID}}, Statement: body})
}

// ReplyOctets returns the reply a response record observed, as received, from
// the artifact store. It is the response record's one payload.
func (b *Book) ReplyOctets(ctx context.Context, responseRecordID string) ([]byte, error) {
	if err := b.load(ctx); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	record, ok := b.records[responseRecordID]
	if !ok || record.Header.RecordType != RecordTypeResponse {
		return nil, fmt.Errorf("%w: %s is not a response this book recorded", ErrNotFound, responseRecordID)
	}
	if len(record.Header.PayloadCommitments) == 0 {
		return nil, fmt.Errorf("%w: response %s was recorded without its reply octets", ErrNotFound, responseRecordID)
	}
	return b.resolveLocked(ctx, responseRecordID, record.Header.PayloadCommitments[0])
}

// withoutUnreadDetail reads a refusal whose detail is not a text string as the
// refusal without it. detail is outside the signed members (profile §6.3), so
// the signature is still checked over everything it covers.
func withoutUnreadDetail(reply Message) (Reply, bool) {
	// Strictly first, as the other two stores do: in CBOR, deterministic encoding.
	if ok, _ := cleanReply(reply); !ok {
		return Reply{}, false
	}
	value, err := evidencerequest.Decode(reply)
	members, ok := value.(map[string]any)
	if err != nil || !ok || members["artifact_digest"] != nil {
		return Reply{}, false
	}
	detail, present := members["detail"]
	if _, text := detail.(string); !present || text {
		return Reply{}, false
	}
	delete(members, "detail")
	// Every other member is text, as decoded: re-encoding would turn a CBOR
	// byte string into text and so mend a reply that is wrong elsewhere.
	for _, member := range members {
		if _, text := member.(string); !text {
			return Reply{}, false
		}
	}
	octets, err := evidencerequest.EncodeJCS(members)
	if err != nil {
		return Reply{}, false
	}
	parsed, err := ParseReply(Message{Octets: octets, MediaType: MediaTypeJSON})
	return parsed, err == nil && parsed.Refusal != nil
}
