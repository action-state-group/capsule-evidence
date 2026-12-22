// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// legacyStaple builds the history_card/1 or standard_history/1 staple a book
// no longer builds, as the releases that issued them did, so that reading
// them stays tested. For any other derivation it asks over full_history.
func legacyStaple(ctx context.Context, b *Book, derivation string) (Staple, error) {
	checkpoint, err := b.Checkpoint(ctx)
	if err != nil {
		return Staple{}, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return Staple{}, err
	}
	subject := SubjectFullHistory
	if derivation == DerivationHistoryCard {
		subject = SubjectCheckpoints
	}
	octets, err := EncodeRequest(EvidenceRequest{
		Subject: Subject{Kind: subject}, Derivation: derivation,
		Coverage: Coverage{ExpectedPin: anchorDigest(checkpoint)},
		Nonce:    hex.EncodeToString(nonce), Profile: ProfileID,
	}, MediaTypeJSON)
	if err != nil {
		return Staple{}, err
	}
	request := Message{Octets: octets, MediaType: MediaTypeJSON}
	opts := RespondOptions{Policy: DefaultSharePolicy()}
	if derivation == DerivationStandardHistory {
		// The holder answers itself: standard_history/1 is answered only to
		// an authenticated requester.
		opts.AuthenticatedRequester = KeyID(b.signer)
	}
	reply, _, err := b.respond(ctx, request, opts, true)
	if err != nil {
		return Staple{}, err
	}
	if reply.Envelope == nil {
		return Staple{}, fmt.Errorf("%w: the book refused its own %s request", ErrInvalid, derivation)
	}
	return Staple{Request: request, Reply: reply}, nil
}
