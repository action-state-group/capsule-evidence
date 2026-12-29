// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// canonicalJSON returns UTF8(JCS(v)) for any value that marshals to JSON.
// CONTRACT: encoding/json.Marshal, which this wraps, sets this parameter.
func canonicalJSON(v any) ([]byte, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeJSON(encoded)
	if err != nil {
		return nil, err
	}
	return canonical.JCS(decoded)
}

// canonicalStrictJSON is canonicalJSON of a received text, refusing what
// decodeStrictJSON refuses.
func canonicalStrictJSON(data []byte) ([]byte, error) {
	if err := canonical.CheckJSONText(data); err != nil {
		return nil, err
	}
	return canonicalJSON(json.RawMessage(data))
}

// decodeStrictJSON is decodeJSON for a text that is not already a stored
// record: it refuses a lone surrogate escape, which encoding/json reads as
// U+FFFD, so that two different texts never give one value and one digest.
func decodeStrictJSON(data []byte) (jsonNode, error) {
	if err := canonical.CheckJSONText(data); err != nil {
		return jsonNode{}, err
	}
	value, err := decodeJSON(data)
	if err != nil {
		return jsonNode{}, err
	}
	return jsonNode{value: value}, nil
}

// decodeJSON decodes with json.Number so JCS sees integers, not floats.
// CONTRACT: agent-action-capsule canonical.JCS and bundle.VerifyBundle take decoded JSON as interface{}.
func decodeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	// More reports false before a stray ] or }, so only a second read that
	// ends the input proves nothing follows the value.
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return value, nil
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
