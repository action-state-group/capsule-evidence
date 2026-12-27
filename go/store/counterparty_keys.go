// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Sizes of the inputs of [DeriveCounterpartyKeys].
const (
	CounterpartyRootSize  = 32
	CounterpartyIndexSize = 16
)

// counterpartyKeyDomain names this derivation: it is HKDF's salt, so nothing
// else derived from the same secret can equal what is derived here.
const counterpartyKeyDomain = "capsule-evidence/counterparty-keys/v1"

// The purposes, one for each value derived. A value's HKDF info is its
// purpose, a zero byte and the index; no purpose holds a zero byte.
const (
	purposeRecordEd25519     = "record-key/ed25519"
	purposeRecordMLDSA       = "record-key/ml-dsa"
	purposeCheckpointEd25519 = "checkpoint-key/ed25519"
	purposeLogID             = "log-id"
	purposeOperator          = "operator"
)

// CounterpartyKeys is what one counterparty's store is made with, so that no
// value in its records is shared with the holder's stores for others.
type CounterpartyKeys struct {
	Record ed25519.PrivateKey
	// RecordMLDSASeed is the seed of an ML-DSA record key, for a store that
	// signs its records with one instead of Record.
	RecordMLDSASeed [32]byte
	Checkpoint      ed25519.PrivateKey
	// LogID and Operator are 32 hex digits each; the holder adds what its
	// own log names need around LogID.
	LogID    string
	Operator string
}

// DeriveCounterpartyKeys derives one counterparty's keys, log id and operator
// name from the holder's kept secret and a random index, with HKDF-SHA256
// (RFC 5869). Keeping root alone restores every store's keys. root is a
// secret of its own, 32 random bytes, never a signing seed already in use;
// index is 16 random bytes and is not secret. The same inputs always give the
// same values, and the values of one index say nothing about those of
// another, or about root.
func DeriveCounterpartyKeys(root, index []byte) (CounterpartyKeys, error) {
	if len(root) != CounterpartyRootSize {
		return CounterpartyKeys{}, fmt.Errorf("%w: the counterparty root is %d bytes", ErrInvalid, CounterpartyRootSize)
	}
	if len(index) != CounterpartyIndexSize {
		return CounterpartyKeys{}, fmt.Errorf("%w: a counterparty index is %d bytes", ErrInvalid, CounterpartyIndexSize)
	}
	prk, err := hkdf.Extract(sha256.New, root, []byte(counterpartyKeyDomain))
	if err != nil {
		return CounterpartyKeys{}, err
	}
	expand := func(purpose string, length int) []byte {
		// Expand fails only for a length over 255 hashes.
		out, e := hkdf.Expand(sha256.New, prk, purpose+"\x00"+string(index), length)
		if e != nil {
			err = e
		}
		return out
	}
	keys := CounterpartyKeys{
		Record:     ed25519.NewKeyFromSeed(expand(purposeRecordEd25519, ed25519.SeedSize)),
		Checkpoint: ed25519.NewKeyFromSeed(expand(purposeCheckpointEd25519, ed25519.SeedSize)),
		LogID:      hex.EncodeToString(expand(purposeLogID, CounterpartyIndexSize)),
		Operator:   hex.EncodeToString(expand(purposeOperator, CounterpartyIndexSize)),
	}
	copy(keys.RecordMLDSASeed[:], expand(purposeRecordMLDSA, len(keys.RecordMLDSASeed)))
	return keys, err
}
