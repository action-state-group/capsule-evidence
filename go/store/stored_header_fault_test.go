// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A stored header is checked whole before a derivation reads any field of it.
func TestStoredHeaderFaultInAnUnprojectedMemberIsCorrupt(t *testing.T) {
	good, err := canonicalJSON(Header{Version: 1, BookID: "b", Links: []Link{}, Statement: json.RawMessage(`"S"`)})
	if err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"duplicate name two levels down": `{"a":{"b":1,"b":2}}`,
		"unpaired surrogate escape":      `{"a":"\ud800"}`,
		"nesting past the limit":         strings.Repeat("[", 200) + strings.Repeat("]", 200),
	} {
		header := strings.Replace(string(good), `"statement":"S"`, `"statement":`+statement, 1)
		_, err := decodeStored(StoredRecord{RecordID: "r", Header: []byte(header)})
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "header of r") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
