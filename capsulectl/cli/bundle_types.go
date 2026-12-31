// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// typedBundle is an Evidence Bundle as DecodeBundleJSON decodes it. A bundle is an
// open object: what is digested, signed, written and sent is the whole decoded
// value, members this package does not read included.
type typedBundle struct {
	members map[string]interface{} //nolint:antislop // a bundle keeps every member, read or not
}

// bundleOf is the bundle held in a decoded map. It shares the map.
func bundleOf(members map[string]interface{}) typedBundle { //nolint:antislop // a bundle keeps every member, read or not
	return typedBundle{members}
}

// disclosedRecord is what a disclose of the bundle commits to: the root, the
// payloads mode, the suppressed fields and, for every member revealed, the
// digest it is bound to and not its content.
func (b typedBundle) disclosedRecord() (disclosureRecord, error) {
	completeness, _ := b.members["completeness"].(map[string]interface{})
	overlay, _ := b.members["disclosures"].(map[string]interface{})
	revealed, err := disclosureViewOf(overlay).digests()
	if err != nil {
		return disclosureRecord{}, err
	}
	return disclosureRecord{
		PayloadsMode:     completeness["payloads_mode"],
		Revealed:         revealed,
		Root:             b.members["root"],
		SuppressedFields: completeness["suppressed_fields"],
		Type:             "disclosure_record",
	}, nil
}

// disclosureRecord is a disclosure record. The members it copies from a bundle
// hold whatever the bundle holds there.
type disclosureRecord struct {
	// The fields are in the order of their JSON names, which is the order the
	// sealed payload has.
	Nonce            string                       `json:"nonce,omitempty"`
	PayloadsMode     any                          `json:"payloads_mode"`
	Revealed         map[string]map[string]string `json:"revealed"`
	Root             any                          `json:"root"`
	SuppressedFields any                          `json:"suppressed_fields"`
	Type             string                       `json:"type"`
}

// asMap is the record with the values as they are: nothing is re-encoded, so
// a value the digest refuses stays refused.
func (r disclosureRecord) asMap() map[string]interface{} { //nolint:antislop // builds the map DisclosureRecord returns and AppendRecordDigest takes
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

// disclosureView is a bundle's disclosures: the originals shown, by capsule id
// and member name.
type disclosureView struct {
	overlay map[string]interface{} //nolint:antislop // an original may be any JSON value
}

// disclosureViewOf reads a disclosures member, or DisclosureOverlay's result.
func disclosureViewOf(overlay map[string]interface{}) disclosureView { //nolint:antislop // an original may be any JSON value
	return disclosureView{overlay}
}

// digests is, for every original shown, the digest DE-3 binds it to.
func (v disclosureView) digests() (map[string]map[string]string, error) {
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

// typedCapsule is a stored record as GetCapsule reads it. It keeps every member.
type typedCapsule struct {
	members map[string]interface{} //nolint:antislop // a capsule keeps every member, read or not
}

// capsuleOf is the capsule held in a decoded map. It shares the map.
func capsuleOf(members map[string]interface{}) typedCapsule { //nolint:antislop // a capsule keeps every member, read or not
	return typedCapsule{members}
}

// actionID is action_id, "" when it is not a string.
func (c typedCapsule) actionID() string {
	id, _ := c.members["action_id"].(string)
	return id
}

// actionType is action_type, "" when it is not a string.
func (c typedCapsule) actionType() string {
	kind, _ := c.members["action_type"].(string)
	return kind
}

// recordType is record_type, "" when it is not a string.
func (c typedCapsule) recordType() string {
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
