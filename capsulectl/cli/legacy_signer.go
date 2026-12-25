// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// legacyCheckpointSigner signs every checkpoint of a log the core keeps itself (`--log cll`) in the
// draft -01 claim form (each commitment a CBOR array of peaks, the consistency proof a map), beside
// the older leaf its runner writes (capsule-evidence#995). Such a log answers no evidence request, so
// it needs nothing the -04 form has, and every released verifier and page reads the older one.
type legacyCheckpointSigner struct{ *checkpoint.Ed25519Signer }

func newCheckpointSigner(key ed25519.PrivateKey) (*legacyCheckpointSigner, error) {
	signer, err := checkpoint.NewEd25519Signer(key)
	if err != nil {
		return nil, err
	}
	return &legacyCheckpointSigner{signer}, nil
}

func (s *legacyCheckpointSigner) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.Ed25519Signer.SignCheckpointLegacy(ctx, payload, newPeaks, prevPeaks, proof)
}

func (s *legacyCheckpointSigner) SignCheckpointWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.Ed25519Signer.SignCheckpointLegacyWithCadence(ctx, payload, newPeaks, prevPeaks, proof, cadence)
}
