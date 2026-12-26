// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// The whole-shelf handover (evidencebook#461, docs/design/461-shelf-facts.md
// §2.7) of the scripted shelf after MigratePhase: every language hands the
// shelf over to the same bytes (testdata/shelf/handover.json), and replays
// any language's handover to the same result (handover-result.json).

// HandoverJSON is the handover of the shelf at dir/shelf.db at its newest
// finished stamp, in marshal's encoding. It reads a copy, as Dump does: a
// handover opens the books whose consistency it proves.
func HandoverJSON(ctx context.Context, dir string) ([]byte, error) {
	var out []byte
	err := withVacuumCopy(ctx, filepath.Join(dir, FileName), "", "shelf-handover-", func(path string) error {
		e, err := open(ctx, path, "evidencebook shelf vectors/handover", Start.Add(3*time.Hour))
		if err != nil {
			return err
		}
		h, err := e.cadence.Handover(ctx, 0)
		if err := errors.Join(err, e.release()); err != nil {
			return err
		}
		out, err = marshal(h)
		return err
	})
	return out, err
}

// VerifyHandoverJSON replays a handover under the script's checkpoint key
// and witness directory, and returns its result in marshal's encoding.
func VerifyHandoverJSON(raw []byte) ([]byte, error) {
	var h store.Handover
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	directory, err := Directory()
	if err != nil {
		return nil, err
	}
	result, err := store.VerifyHandover(h, hex.EncodeToString(CheckpointKey.Public().(ed25519.PublicKey)), directory)
	if err != nil {
		return nil, err
	}
	return marshal(result)
}
