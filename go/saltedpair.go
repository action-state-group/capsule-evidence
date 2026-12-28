// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
)

// CommitmentSaltedPair is the commitment mark of a digest taken over a
// SaltedPair (Agent Action Capsule registry, commitment marks).
const CommitmentSaltedPair = "salted-pair/1"

// saltBytes is the length of a new salt, the registry's minimum.
const saltBytes = 16

// SaltedPair is what a salted commitment is the JSON-DIGEST of. It is kept
// outside the Capsule; whoever is given it can check it against the digest.
type SaltedPair struct {
	Salt  string         `json:"salt"`
	Value jsontext.Value `json:"value"`
}

// commitSaltedPair makes a pair for value under a new salt and returns it with
// its digest.
func commitSaltedPair(value any) (*SaltedPair, string, error) {
	encoded, err := jsonv2.Marshal(value)
	if err != nil {
		return nil, "", fmt.Errorf("marshal JSON digest input: %w", err)
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, "", fmt.Errorf("read salt: %w", err)
	}
	pair := &SaltedPair{Salt: hex.EncodeToString(salt), Value: encoded}
	digest, err := DigestJSON(pair)
	if err != nil {
		return nil, "", err
	}
	return pair, digest, nil
}
