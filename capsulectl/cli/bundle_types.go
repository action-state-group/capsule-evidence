// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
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
