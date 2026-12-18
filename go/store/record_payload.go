// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
// derivation_unsupported. Provisional: agent-action-capsule#1032 names the
// revision that registers the derivation, and this follows it.
const recordPayloadProfile = ProfileIDv1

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

// recordPayload builds the record_payload/1 answer for the record at leaf.
// A record whose header commits no payload or several is declined; one whose
// payload the holder no longer holds is refused (payloadGone), never
// answered with missing bytes. The payload is the derivation's declared disclosure and is
// not scanned; the preimage carried as material is, as the plain record
// answer's artifact is.
func (b *Book) recordPayload(ctx context.Context, view *bookView, leaf uint64, anchor Checkpoint) (builtArtifact, error) {
	record := view.log[leaf]
	if len(record.Header.PayloadCommitments) != 1 {
		return builtArtifact{declined: true}, nil
	}
	payload, err := b.ResolvePayload(ctx, record.RecordID, record.Header.PayloadCommitments[0])
	if errors.Is(err, ErrUnavailable) {
		return builtArtifact{payloadGone: true}, nil
	}
	if err != nil {
		return builtArtifact{}, err
	}
	stored, err := b.store.GetRecord(ctx, record.RecordID)
	if err != nil {
		return builtArtifact{}, err
	}
	preimage, err := capsulePreimage(stored.Capsule, record.RecordID)
	if err != nil {
		return builtArtifact{}, err
	}
	if !view.disclosureClean(preimage, nil) {
		return builtArtifact{declined: true}, nil
	}
	prover, err := b.commitments.(cllMaterialSource).cllProver(ctx, anchor)
	if err != nil {
		return builtArtifact{}, err
	}
	verification, material, err := cllMaterial(prover, leaf+1)
	if err != nil {
		return builtArtifact{}, err
	}
	verification = append([]VerificationEntry{{Kind: KindRecordPreimage, Digest: digestBytes(preimage)}}, verification...)
	material = append([][]byte{preimage}, material...)
	return builtArtifact{artifact: payload, verification: verification, material: material}, nil
}

// payloadRefusal is the reason a record_payload/1 answer whose payload is
// gone is refused: retention_expired where the subject's retention
// commitment has lapsed (ER §4.2), policy_declined otherwise, which says
// nothing of why.
func payloadRefusal(view *bookView, req EvidenceRequest, a *answer) string {
	if view.Lapsed(req.Subject, a.now) {
		return ReasonRetentionExpired
	}
	return ReasonPolicyDeclined
}

// verifyRecordPayload is the requester's record_payload/1 procedure over an
// envelope already checked for its signature, request and anchor_match: the
// preimage is the subject, it is included under the anchor checkpoint signed
// by the pinned checkpoint key, and, given the record header the requester
// holds (its canonical bytes), the preimage commits that header, which names
// exactly one payload, whose SHA-256 the artifact has. Without a header it
// uses the header the preimage carries inline; when there is none, the
// payload's tie to the record is not checked and it reports anchor_inclusion
// not checked. It returns the anchor's checkpoint statement once the
// checkpoint verified.
func verifyRecordPayload(e Envelope, checkpointKey string, header []byte) ([]string, []byte, error) {
	items := map[string][]byte{}
	for i, entry := range e.Verification {
		if _, repeated := items[entry.Kind]; repeated {
			return nil, nil, fmt.Errorf("%w: anchor_inclusion: kind %s appears more than once", ErrInvalid, entry.Kind)
		}
		if !slices.Contains([]string{KindRecordPreimage, KindCLLCheckpoint, KindCLLInclusionProof, KindCLLConsistencyProof}, entry.Kind) {
			return nil, nil, fmt.Errorf("%w: anchor_inclusion: kind %q is not one this requester implements", ErrInvalid, entry.Kind)
		}
		items[entry.Kind] = e.VerificationContent[i]
	}
	preimage := items[KindRecordPreimage]
	if preimage == nil || items[KindCLLCheckpoint] == nil || items[KindCLLInclusionProof] == nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the preimage, the checkpoint or the inclusion proof is not present", ErrInvalid)
	}
	if digestBytes(preimage) != e.Subject.Digest {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the preimage is not the subject record", ErrInvalid)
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
	entry, err := hex.DecodeString(e.Subject.Digest)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: subject digest", ErrInvalid)
	}
	if err := checkCLLInclusion(cp, entry, items[KindCLLInclusionProof], items[KindCLLConsistencyProof]); err != nil {
		return nil, nil, fmt.Errorf("anchor_inclusion: %w", err)
	}
	anchor := items[KindCLLCheckpoint]
	if header == nil {
		carried, inline, err := inlineHeader(preimage)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: anchor_inclusion: the preimage: %v", ErrInvalid, err)
		}
		if !inline {
			return []string{"anchor_inclusion"}, anchor, nil
		}
		header = carried
	}
	if err := capsuleBindsHeader(preimage, header); err != nil {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion: the record header: %v", ErrInvalid, err)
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
	return nil, anchor, nil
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
