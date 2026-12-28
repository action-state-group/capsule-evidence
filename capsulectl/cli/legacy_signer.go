// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// newCheckpointSigner signs the checkpoints of a log the core keeps itself (`--log cll`) in the current
// claims form, also on a log that already holds draft -01 checkpoints, whose leaves stay as they are
// (capsule-evidence#1356 step 2).
func newCheckpointSigner(key ed25519.PrivateKey) (*checkpoint.Ed25519Signer, error) {
	return checkpoint.NewEd25519Signer(key)
}
