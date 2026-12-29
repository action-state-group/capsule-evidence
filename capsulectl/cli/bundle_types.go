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
type Bundle struct {
	members map[string]interface{} //nolint:antislop // a bundle keeps every member, read or not
}

// BundleOf is the bundle held in a decoded map. It shares the map.
func BundleOf(members map[string]interface{}) Bundle { //nolint:antislop // a bundle keeps every member, read or not
	return Bundle{members}
}

// AttachCountersignatures is the function AttachCountersignatures.
func (b Bundle) AttachCountersignatures(entries []CountersignatureEntry) error {
	return AttachCountersignatures(b.members, entries)
}

// VerifyCountersignatures is the function VerifyCountersignatures.
func (b Bundle) VerifyCountersignatures(ctx context.Context, client *http.Client, directoryURL string, trustedProducerKeys []ed25519.PublicKey) (string, []CountersignatureReport, string, error) {
	return VerifyCountersignatures(ctx, client, directoryURL, b.members, trustedProducerKeys)
}

// ProducerKey is DeclaredProducerKey.
func (b Bundle) ProducerKey() (ed25519.PublicKey, bool) {
	return DeclaredProducerKey(b.members)
}

// VerifyProduced is VerifyProducedBundle.
func (b Bundle) VerifyProduced(disclosuresRequired bool) error {
	return VerifyProducedBundle(b.members, disclosuresRequired)
}

// DisclosedRecord is what a disclose of the bundle commits to: the root, the
// payloads mode, the suppressed fields and, for every member revealed, the
// digest it is bound to and not its content.
func (b Bundle) DisclosedRecord() (DisclosedRecord, error) {
	completeness, _ := b.members["completeness"].(map[string]interface{})
	overlay, _ := b.members["disclosures"].(map[string]interface{})
	revealed, err := DisclosureViewOf(overlay).Digests()
	if err != nil {
		return DisclosedRecord{}, err
	}
	return DisclosedRecord{
		PayloadsMode:     completeness["payloads_mode"],
		Revealed:         revealed,
		Root:             b.members["root"],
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
	return AppendRecordDigest(ctx, log, r.asMap())
}

// asMap is the record with the values as they are: nothing is re-encoded, so
// a value the digest refuses stays refused.
func (r DisclosedRecord) asMap() map[string]interface{} { //nolint:antislop // builds the map DisclosureRecord returns and AppendRecordDigest takes
	// A nil map stays null, as the record is written.
	var revealed any
	if r.Revealed != nil {
		ids := make(map[string]interface{}, len(r.Revealed))
		for id, digests := range r.Revealed {
			ids[id] = nil
			if digests == nil {
				continue
			}
			members := make(map[string]interface{}, len(digests))
			for member, digest := range digests {
				members[member] = digest
			}
			ids[id] = members
		}
		revealed = ids
	}
	record := map[string]interface{}{
		"type":              r.Type,
		"root":              r.Root,
		"payloads_mode":     r.PayloadsMode,
		"suppressed_fields": r.SuppressedFields,
		"revealed":          revealed,
	}
	if r.Nonce != "" {
		record["nonce"] = r.Nonce
	}
	return record
}

// DisclosureView is a bundle's disclosures: the originals shown, by capsule id
// and member name.
type DisclosureView struct {
	overlay map[string]interface{} //nolint:antislop // an original may be any JSON value
}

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
	digests := make(map[string]map[string]string, len(v.overlay))
	for _, id := range slices.Sorted(maps.Keys(v.overlay)) {
		members, _ := v.overlay[id].(map[string]interface{})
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
type Capsule struct {
	members map[string]interface{} //nolint:antislop // a capsule keeps every member, read or not
}

// CapsuleOf is the capsule held in a decoded map. It shares the map.
func CapsuleOf(members map[string]interface{}) Capsule { //nolint:antislop // a capsule keeps every member, read or not
	return Capsule{members}
}

// ActionID is action_id, "" when it is not a string.
func (c Capsule) ActionID() string {
	id, _ := c.members["action_id"].(string)
	return id
}

// ActionType is action_type, "" when it is not a string.
func (c Capsule) ActionType() string {
	kind, _ := c.members["action_type"].(string)
	return kind
}

// RecordType is record_type, "" when it is not a string.
func (c Capsule) RecordType() string {
	kind, _ := c.members["record_type"].(string)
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
