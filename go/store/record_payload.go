// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// record_payload/1 (agent-action-capsule#1032) asks a different question of
// a record subject than the plain record answer: its artifact is the one
// payload the record's header commits, exactly as the holder holds it, so
// its digest is that payload commitment, not the record id. The material is
// the record's capsule preimage, the anchor checkpoint and the record's
// inclusion proof under it (and the checkpoint's consistency proof, as the
// plain record answer carries). A requester ties the bytes to the record
// through the header it already holds (VerifyRecordPayloadReply).
//
// Nothing answers it but the holder's own opening of a record
// (RespondOptions.OpenPayloads): no share switch, tier, host pack member or
// grant does.
const DerivationRecordPayload = "record_payload/1"

// recordPayloadProfile is the evidence-interop revision under which
// record_payload/1 is answered and verified; under any other profile it is
// derivation_unsupported. Provisional: the draft (agent-action-capsule#1032)
// leaves the profile and the material kinds to the evidence-interop
// profile, whose next revision (evidence-interop/3,
// agent-action-capsule#1023) names them; this and the two kinds below
// follow it.
const recordPayloadProfile = ProfileIDv1

// KindRecordHeader is the verification-material kind of the record's
// header in canonical bytes, carried when the preimage only commits it
// (agent_input_digest). Provisional, as recordPayloadProfile is.
const KindRecordHeader = "record-header"

// KindRecordPreimage is the verification-material kind of the record's
// capsule preimage in a record_payload/1 answer: the record's octets as the
// log commits them, whose SHA-256 is the record id. Provisional, as
// recordPayloadProfile is.
const KindRecordPreimage = "record-preimage"

// payloadReplyLimit is the most octets a record_payload/1 reply may take
// once encoded: MaxReplyBytes, the limit a requester applies. Tests lower it
// to reach the boundary with small payloads.
var payloadReplyLimit = MaxReplyBytes

// ErrReplyUnverified is VerifyRecordPayloadReply's failure for a reply that
// failed verification: its size, its envelope, its signature, its proof or
// its payload commitment did not check. It is never a refusal: a refusal
// whose signature verified and which binds the request is returned as one.
var ErrReplyUnverified = errors.New("reply failed verification")

// payloadOpen reports whether req asks record_payload/1 of a record the
// holder opened.
func (g gate) payloadOpen(req EvidenceRequest) bool {
	return req.Subject.Kind == SubjectRecord && slices.Contains(g.openPayloads, req.Subject.Digest)
}

// A record_payload/1 refusal (ER -04 "record_payload/1", When the payload
// is not served), in the order the responder decides them.
const (
	// payloadClosed: the payload is withheld, or the record or its header
	// may not be disclosed: not_authorized (policy_declined under the
	// uniform policy), never a reason that says the payload is gone.
	payloadClosed = iota + 1
	// payloadNoAnswer: the record binds no single header, or its header
	// names no single payload: no_such_subject.
	payloadNoAnswer
	// payloadNotHeld: the holder does not hold the committed bytes:
	// retention_expired under a lapsed retention commitment, otherwise
	// no_such_subject.
	payloadNotHeld
)

// recordPayload builds the record_payload/1 answer for the record at leaf:
// the payload as held, with the preimage, the header when the preimage
// only commits it, and the CLL material as verification material. The
// payload is the derivation's declared disclosure and is not scanned; the
// preimage and the header are scanned as the plain record answer's artifact
// is, and either failing the scan refuses the whole answer. It never answers
// with missing, partial or substituted bytes.
func (b *Book) recordPayload(ctx context.Context, view *bookView, leaf uint64, anchor Checkpoint) (builtArtifact, error) {
	record := view.log[leaf]
	commitments := record.Header.PayloadCommitments
	stored, err := b.store.GetRecord(ctx, record.RecordID)
	if err != nil {
		return builtArtifact{}, err
	}
	preimage, err := capsulePreimage(stored.Capsule, record.RecordID)
	if err != nil {
		return builtArtifact{}, err
	}
	_, inline, err := inlineHeader(preimage)
	if err != nil {
		return builtArtifact{}, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, record.RecordID, err)
	}
	held, err := b.heldPayload(ctx, record)
	if err != nil {
		return builtArtifact{}, err
	}
	if held.withheld || !view.disclosureClean(preimage, nil) || !inline && !view.disclosureClean(stored.Header, nil) {
		return builtArtifact{payloadRefusal: payloadClosed}, nil
	}
	if len(commitments) != 1 || capsuleBindsHeader(preimage, stored.Header) != nil {
		return builtArtifact{payloadRefusal: payloadNoAnswer}, nil
	}
	if held.bytes == nil {
		return builtArtifact{payloadRefusal: payloadNotHeld}, nil
	}
	payload := held.bytes
	prover, err := b.commitments.(cllMaterialSource).cllProver(ctx, anchor)
	if err != nil {
		return builtArtifact{}, err
	}
	verification, material, err := cllMaterial(prover, leaf+1)
	if err != nil {
		return builtArtifact{}, err
	}
	head, items := []VerificationEntry{{Kind: KindRecordPreimage, Digest: digestBytes(preimage)}}, [][]byte{preimage}
	if !inline {
		head, items = append(head, VerificationEntry{Kind: KindRecordHeader, Digest: digestBytes(stored.Header)}), append(items, stored.Header)
	}
	return builtArtifact{artifact: payload, verification: append(head, verification...), material: append(items, material...)}, nil
}

// heldState is what the book holds of a record's one payload, read at one
// moment: whether it is withheld, and its bytes when they are held (nil
// when it is deleted or partial, or the artifact store holds no intact
// copy of them).
type heldState struct {
	withheld bool
	bytes    []byte
}

// noLiveCommitment is a time after every retention commitment's until, so
// retentionOf reads a record's lifecycle state with no commitment holding
// it: under a legal hold the payload's own state decides (ER -04).
var noLiveCommitment = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// heldPayload reads a record's retention state and its payload under the
// book's lock, as ResolvePayload does, so a state set at the same time
// cannot let bytes out that it withholds. A record that commits no payload,
// or several, has nothing read. An artifact store that reports its copy
// corrupt holds no intact copy: the payload is not held, never an error.
func (b *Book) heldPayload(ctx context.Context, record Record) (heldState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	commitments := record.Header.PayloadCommitments
	if len(commitments) == 0 {
		return heldState{}, nil
	}
	state, _, _, err := retentionOf(b.records, b.log, record.RecordID, noLiveCommitment)
	if err != nil {
		return heldState{}, err
	}
	if state == Withheld {
		return heldState{withheld: true}, nil
	}
	if len(commitments) != 1 || state == Deleted || state == Partial {
		return heldState{}, nil
	}
	original, err := b.originals.Get(ctx, record.RecordID)
	if errors.Is(err, artifact.ErrNotFound) || errors.Is(err, artifact.ErrCorrupt) || errors.Is(err, artifact.ErrDigestMismatch) {
		return heldState{}, nil
	}
	if err != nil {
		return heldState{}, err
	}
	data, _, present := originalBytes(original, commitments[0])
	if !present {
		return heldState{}, nil
	}
	return heldState{bytes: data}, nil
}

// payloadReason is the reason a record_payload/1 refusal carries. Under the
// uniform policy every one of them is policy_declined, retention_expired
// included (ER -04: the uniform responder "does so in the first two cases").
func payloadReason(refusal int, view *bookView, req EvidenceRequest, g gate, now time.Time) string {
	reason := ReasonNoSuchSubject
	switch {
	case refusal == payloadClosed:
		reason = ReasonNotAuthorized
	case refusal == payloadNotHeld && view.Lapsed(req.Subject, now):
		reason = ReasonRetentionExpired
	}
	if g.refusalPolicy != RefusalPolicySpecific {
		return ReasonPolicyDeclined
	}
	return reason
}

// verifyRecordPayload is the requester's record_payload/1 procedure (ER -04
// "record_payload/1", Verifying) over an envelope already checked for its
// signature, request and anchor_match: the checkpoint is the anchor, signed
// by the pinned checkpoint key; the preimage is the subject and is included
// under it; the preimage binds exactly one header, carried inline or, when
// it only commits it, in the material; that header is the one the requester
// holds, when it holds one (canonical bytes); it names exactly one payload;
// and the artifact is that payload. It returns the anchor's checkpoint
// statement.
func verifyRecordPayload(e Envelope, checkpointKey string, held []byte) ([]string, []byte, error) {
	items := map[string][]byte{}
	for i, entry := range e.Verification {
		if _, repeated := items[entry.Kind]; repeated {
			return nil, nil, fmt.Errorf("%w: anchor_inclusion: kind %s appears more than once", ErrInvalid, entry.Kind)
		}
		if !slices.Contains([]string{KindRecordPreimage, KindRecordHeader, KindCLLCheckpoint, KindCLLInclusionProof, KindCLLConsistencyProof}, entry.Kind) {
			return nil, nil, fmt.Errorf("%w: anchor_inclusion: kind %q is not one this requester implements", ErrInvalid, entry.Kind)
		}
		items[entry.Kind] = e.VerificationContent[i]
	}
	preimage := items[KindRecordPreimage]
	if preimage == nil || items[KindCLLCheckpoint] == nil || items[KindCLLInclusionProof] == nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the preimage, the checkpoint or the inclusion proof is not present", ErrInvalid)
	}
	if digestBytes(items[KindCLLCheckpoint]) != e.Anchor.Digest {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the checkpoint is not the anchor", ErrInvalid)
	}
	cp, err := readSignedCheckpoint(items[KindCLLCheckpoint], checkpointKey)
	if err != nil {
		return nil, nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	if err := checkFreshnessCommitted(e, cp.Checkpoint); err != nil {
		return nil, nil, err
	}
	if digestBytes(preimage) != e.Subject.Digest {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the preimage is not the subject record", ErrInvalid)
	}
	entry, err := hex.DecodeString(e.Subject.Digest)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: subject digest", ErrInvalid)
	}
	if err := checkCLLInclusion(cp, entry, items[KindCLLInclusionProof], items[KindCLLConsistencyProof]); err != nil {
		return nil, nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	header, err := boundHeader(preimage, items[KindRecordHeader])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the record header: %v", ErrInvalid, err)
	}
	if held != nil && !bytes.Equal(held, header) {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the record header is not the one the requester holds", ErrInvalid)
	}
	h, err := strictHeader(header)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the record header: %v", ErrInvalid, err)
	}
	if len(h.PayloadCommitments) != 1 {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the record header names %d payloads, not one", ErrInvalid, len(h.PayloadCommitments))
	}
	if digestBytes(e.Artifact) != h.PayloadCommitments[0] {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the payload is not the one the record commits", ErrInvalid)
	}
	return nil, items[KindCLLCheckpoint], nil
}

// boundHeader is the one header the preimage binds, in canonical bytes:
// the one it carries, or, when it only commits one, the header carried in
// the material, which must be the one committed. A carried header that is
// not the preimage's own is refused.
func boundHeader(preimage, carried []byte) ([]byte, error) {
	inlined, inline, err := inlineHeader(preimage)
	if err != nil {
		return nil, err
	}
	header := inlined
	if !inline {
		if carried == nil {
			return nil, errors.New("the record only commits its header and the material does not carry it")
		}
		if header, err = canonicalJSON(json.RawMessage(carried)); err != nil {
			return nil, err
		}
	} else if carried != nil {
		other, err := canonicalJSON(json.RawMessage(carried))
		if err != nil || !bytes.Equal(other, inlined) {
			return nil, errors.New("the material carries a header other than the one the record carries")
		}
	}
	return header, capsuleBindsHeader(preimage, header)
}

// RecordPayloadReply is a record_payload/1 reply that verified: the payload
// the record commits, or a signed refusal that binds the request.
type RecordPayloadReply struct {
	// Payload is the record's payload, exactly as its header commits it;
	// nil when the reply is a refusal.
	Payload []byte
	// Refusal is the responder's signed refusal; nil when the reply is a
	// payload.
	Refusal *Refusal
}

// VerifyRecordPayloadReply verifies a record_payload/1 reply with no book:
// request is the request's octets exactly as sent, reply the reply received,
// keys the responder's signer and checkpoint keys, each obtained
// independently of the reply (a book signs replies and checkpoints with
// different keys), pin the checkpoint digest the requester pinned, and
// header the record's header as the requester already holds it (for a case
// listed on a page, the header the page carries).
//
// A request that does not ask record_payload/1 of a record under its
// profile, pinning pin, and a missing key or header, are the caller's
// mistakes: ErrInvalid. A reply that fails verification is an error wrapping
// ErrReplyUnverified, which is never a refusal. A refusal whose signature
// verified, which binds this request under the pinned signer key and whose
// reason conforms under the request's profile, is returned as Refusal.
func VerifyRecordPayloadReply(request, reply Message, keys ResponderKeys, pin string, header []byte) (RecordPayloadReply, error) {
	if keys.Signer == "" || keys.Checkpoint == "" {
		return RecordPayloadReply{}, fmt.Errorf("%w: the responder's signer and checkpoint keys are required", ErrInvalid)
	}
	check := readRequest(request)
	if check.reason != "" {
		return RecordPayloadReply{}, fmt.Errorf("%w: the request sent is not well formed: %s", ErrInvalid, check.reason)
	}
	req := check.request
	if req.Subject.Kind != SubjectRecord || req.Derivation != DerivationRecordPayload || req.Profile != recordPayloadProfile {
		return RecordPayloadReply{}, fmt.Errorf("%w: the request does not ask %s of a record under %s", ErrInvalid, DerivationRecordPayload, recordPayloadProfile)
	}
	if pin == "" || req.Coverage.ExpectedPin != pin {
		return RecordPayloadReply{}, fmt.Errorf("%w: the request does not pin the checkpoint %q", ErrInvalid, pin)
	}
	if len(header) == 0 {
		return RecordPayloadReply{}, fmt.Errorf("%w: the record header is required", ErrInvalid)
	}
	canonicalHeader, err := canonicalJSON(json.RawMessage(header))
	if err != nil {
		return RecordPayloadReply{}, fmt.Errorf("%w: the record header: %v", ErrInvalid, err)
	}
	failed := func(err error) (RecordPayloadReply, error) {
		return RecordPayloadReply{}, fmt.Errorf("%w: %w", ErrReplyUnverified, err)
	}
	if err := checkReplyOctets(reply); err != nil {
		return failed(err)
	}
	parsed, err := ParseReply(reply)
	if err != nil {
		return failed(err)
	}
	anchor := ""
	if parsed.Envelope != nil {
		anchor = parsed.Envelope.Anchor.Digest
	}
	carried, err := carriedReceipts(reply, anchor)
	if err != nil {
		return failed(err)
	}
	sent := sentRequest{bytes: request.Octets, digest: digestBytes(request.Octets), request: req, floorTime: check.floorTime, payloadHeader: canonicalHeader}
	statement, err := verifyReply(sent, parsed, keys, carried)
	if err != nil {
		return failed(err)
	}
	switch statement.Outcome {
	case OutcomeRefusal:
		return RecordPayloadReply{Refusal: parsed.Refusal}, nil
	case OutcomeArtifact:
		if len(statement.NotChecked) > 0 {
			return failed(fmt.Errorf("%w: not checked: %v", ErrInvalid, statement.NotChecked))
		}
		return RecordPayloadReply{Payload: parsed.Envelope.Artifact}, nil
	case OutcomeRefusalNonconforming:
		return failed(fmt.Errorf("%w: the refusal's reason %q does not conform under %s", ErrInvalid, parsed.Refusal.Reason, req.Profile))
	}
	return failed(fmt.Errorf("%w: %s", ErrInvalid, statement.Failure))
}
