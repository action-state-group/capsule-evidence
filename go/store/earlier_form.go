// SPDX-License-Identifier: Apache-2.0

package store

import (
	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// VerifyCheckpointSignature checks a checkpoint statement under the key it
// carries, in either claims form: checkpoint.ErrEarlierForm, the draft -01
// form, comes only after every check passed. Every other failure is returned
// unchanged.
func VerifyCheckpointSignature(statement []byte) error {
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return err
	}
	return eitherForm(record.VerifySignature())
}

// ParseSignedCheckpoint is aacwitness.ParseSignedCheckpoint, reading a
// statement in the earlier form of draft -01 too.
func ParseSignedCheckpoint(statement []byte) (aacwitness.SignedCheckpoint, error) {
	return parseSignedCheckpoint(statement)
}
