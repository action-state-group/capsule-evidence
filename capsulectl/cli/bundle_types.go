// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// Bundle is an Evidence Bundle as DecodeBundleJSON decodes it. A bundle is an
// open object: what is digested, signed, written and sent is the whole decoded
// value, members this package does not read included.
type Bundle struct{ value any }

// BundleOf is the bundle held in a decoded map. It shares the map.
func BundleOf(members map[string]interface{}) Bundle { //nolint:antislop // a bundle keeps every member, read or not
	return Bundle{members}
}

// AttachCountersignatures is the function AttachCountersignatures.
func (b Bundle) AttachCountersignatures(entries []CountersignatureEntry) error {
	members, _ := b.value.(map[string]interface{})
	return AttachCountersignatures(members, entries)
}

// VerifyCountersignatures is the function VerifyCountersignatures.
func (b Bundle) VerifyCountersignatures(ctx context.Context, client *http.Client, directoryURL string, trustedProducerKeys []ed25519.PublicKey) (string, []CountersignatureReport, string, error) {
	members, _ := b.value.(map[string]interface{})
	return VerifyCountersignatures(ctx, client, directoryURL, members, trustedProducerKeys)
}

// ProducerKey is DeclaredProducerKey.
func (b Bundle) ProducerKey() (ed25519.PublicKey, bool) {
	members, _ := b.value.(map[string]interface{})
	return DeclaredProducerKey(members)
}

// VerifyProduced is VerifyProducedBundle.
func (b Bundle) VerifyProduced(disclosuresRequired bool) error {
	members, _ := b.value.(map[string]interface{})
	return VerifyProducedBundle(members, disclosuresRequired)
}

// DisclosedRecord is what a disclose of the bundle commits to: the root, the
// payloads mode, the suppressed fields and, for every member revealed, the
// digest it is bound to and not its content.
func (b Bundle) DisclosedRecord() (DisclosedRecord, error) {
	members, _ := b.value.(map[string]interface{})
	completeness, _ := members["completeness"].(map[string]interface{})
	overlay, _ := members["disclosures"].(map[string]interface{})
	revealed, err := DisclosureViewOf(overlay).Digests()
	if err != nil {
		return DisclosedRecord{}, err
	}
	return DisclosedRecord{
		PayloadsMode:     completeness["payloads_mode"],
		Revealed:         revealed,
		Root:             members["root"],
		SuppressedFields: completeness["suppressed_fields"],
		Type:             "disclosure_record",
	}, nil
}

// DisclosedRecord is a disclosure record. The members it copies from a bundle
// hold whatever the bundle holds there.
type DisclosedRecord struct {
	// The fields are in the order of their JSON names, which is the order the
	// sealed payload has.
	Nonce            string                       `json:"nonce,omitempty"`
	PayloadsMode     any                          `json:"payloads_mode"`
	Revealed         map[string]map[string]string `json:"revealed"`
	Root             any                          `json:"root"`
	SuppressedFields any                          `json:"suppressed_fields"`
	Type             string                       `json:"type"`
}

// AppendDigest is AppendRecordDigest of the record.
func (r DisclosedRecord) AppendDigest(ctx context.Context, log cll.Backend) (cll.Entry, error) {
	encoded, err := json.Marshal(r)
	if err != nil {
		return cll.Entry{}, err
	}
	var members map[string]interface{}
	if err := unmarshalNumbers(encoded, &members); err != nil {
		return cll.Entry{}, err
	}
	return AppendRecordDigest(ctx, log, members)
}

// DisclosureView is a bundle's disclosures: the originals shown, by capsule id
// and member name.
type DisclosureView struct{ value any }

// DisclosureViewOf reads a disclosures member, or DisclosureOverlay's result.
func DisclosureViewOf(overlay map[string]interface{}) DisclosureView { //nolint:antislop // an original may be any JSON value
	return DisclosureView{overlay}
}

// DisclosureViewOfLeaves reads the result of the function Disclosures.
func DisclosureViewOfLeaves(overlay map[string]map[string]interface{}) DisclosureView {
	members := make(map[string]any, len(overlay))
	for id, originals := range overlay {
		members[id] = originals
	}
	return DisclosureView{members}
}

// Digests is, for every original shown, the digest DE-3 binds it to.
func (v DisclosureView) Digests() (map[string]map[string]string, error) {
	overlay, _ := v.value.(map[string]interface{})
	digests := make(map[string]map[string]string, len(overlay))
	for _, id := range slices.Sorted(maps.Keys(overlay)) {
		members, _ := overlay[id].(map[string]interface{})
		digests[id] = make(map[string]string, len(members))
		for _, member := range slices.Sorted(maps.Keys(members)) {
			digest, err := canonical.JSONDigest(members[member])
			if err != nil {
				return nil, fmt.Errorf("digest disclosed %s of %s: %w", member, id, err)
			}
			digests[id][member] = digest
		}
	}
	return digests, nil
}

// Capsule is a stored record as GetCapsule reads it. It keeps every member.
type Capsule struct{ value any }

// CapsuleOf is the capsule held in a decoded map. It shares the map.
func CapsuleOf(members map[string]interface{}) Capsule { //nolint:antislop // a capsule keeps every member, read or not
	return Capsule{members}
}

// ActionID is action_id, "" when it is not a string.
func (c Capsule) ActionID() string {
	members, _ := c.value.(map[string]interface{})
	id, _ := members["action_id"].(string)
	return id
}

// ActionType is action_type, "" when it is not a string.
func (c Capsule) ActionType() string {
	members, _ := c.value.(map[string]interface{})
	kind, _ := members["action_type"].(string)
	return kind
}

// RecordType is record_type, "" when it is not a string.
func (c Capsule) RecordType() string {
	members, _ := c.value.(map[string]interface{})
	kind, _ := members["record_type"].(string)
	return kind
}

// recordHeader is what the countersign request reads of an Evidence Record
// header, a member of a record or a disclosed original. Each has… is the
// member being there, whatever its value, null included.
type recordHeader struct {
	// complete: every member schemas/record-header.schema.json requires is
	// there and seq is a number.
	complete        bool
	hasPlacement    bool
	hasReproduction bool
	hasPlaced       bool
	placedRecords   any
	recordType      string
	bookID          string
	seq             json.Number
	hasSeq          bool
}

// readRecordHeader reads a decoded JSON value; one that is not an object has no
// members.
func readRecordHeader(value any) recordHeader {
	members, _ := value.(map[string]interface{})
	var h recordHeader
	_, h.hasPlacement = members["placement"]
	_, h.hasReproduction = members["reproduction"]
	h.placedRecords, h.hasPlaced = members["placed_records"]
	h.recordType, _ = members["record_type"].(string)
	h.bookID, _ = members["book_id"].(string)
	h.seq, h.hasSeq = members["seq"].(json.Number)
	h.complete = h.hasSeq
	for _, member := range []string{"v", "book_id", "seq", "record_type", "epistemic_type", "committed_at", "links"} {
		if _, ok := members[member]; !ok {
			h.complete = false
		}
	}
	return h
}
