// SPDX-License-Identifier: Apache-2.0

package emit

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// DigestJSON marshals value as JSON and returns its AAC JSON-DIGEST: lowercase
// hexadecimal SHA-256 over RFC 8785 JCS. It accepts ordinary JSON-tagged Go
// values and types with custom MarshalJSON methods using encoding/json v2
// semantics. It rejects invalid UTF-8, invalid surrogate pairs, duplicate object
// names, excessive depth, floats, and integers outside the interoperable JSON
// safe range. Negative zero is canonicalized to zero as required by RFC 8785.
func DigestJSON(value any) (string, error) {
	decoded, err := marshalDigestValue(value)
	if err != nil {
		return "", err
	}
	digest, err := canonical.JSONDigest(decoded)
	if err != nil {
		return "", fmt.Errorf("canonicalize JSON digest input: %w", withFloatRemedy(err))
	}
	return digest, nil
}

// withFloatRemedy adds to a refused float's error what the caller can do
// about it. Every other error is returned as it is.
func withFloatRemedy(err error) error {
	var float *canonical.FloatError
	if errors.As(err, &float) {
		return fmt.Errorf("%w; send a decimal value as a string", err)
	}
	return err
}

// marshalDigestValue prepares caller-owned JSON for AAC's number-preserving
// canonicalizer, shared by standalone digests and opaque reference coordinates.
func marshalDigestValue(value any) (any, error) { //nolint:antislop // returns strict-decoded JSON values for canonical.JSONDigest (exported DigestJSON) and exported BuiltPayload.Value log_coordinates
	encoded, err := jsonv2.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal JSON digest input: %w", err)
	}
	decoded, err := decodeStrictJSON(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode JSON digest input: %w", err)
	}
	return decoded, nil
}
