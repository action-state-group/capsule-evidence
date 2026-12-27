// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// The two formats of a log. A log has one, from its first entry on (profile
// P-75): the older leaf, or the leaf of CLL -04. Checkpoints of both are signed
// in the -04 claims; an older log may also hold ones an earlier release signed
// in the -01 claims. A new log is started in logFormatNew; only a book on such
// a log answers a request for a record under the profile.
const (
	logFormatOlder = mmr.LeafFormatCLL02
	logFormatNew   = mmr.LeafFormatMMR01
)

var logFormats = []mmr.LeafFormat{logFormatNew, logFormatOlder}

// olderLogDetail is why a book on a log in the older format refuses a request.
const olderLogDetail = "this book cannot answer " + ProfileID + ": its log uses the older log format. " +
	"Its owner can start a new, empty log (with capsulectl: `capsulectl profile retire NAME --new-log LOG_ID`), and the old log stays readable"

// ErrOlderLog is returned for what only a log in the newer format has: a
// manifest, or a history card made under the profile. The log, its records
// and its checkpoints stay usable.
var ErrOlderLog = errors.New(olderLogDetail)

// formatOfLog is the format of the log in store, read from its first leaf as
// CLL's runner reads it, and whether the log has an indexed entry. A log
// with none has signed nothing, so its runner starts it in start.
func formatOfLog(ctx context.Context, store cll.Backend, start mmr.LeafFormat) (format mmr.LeafFormat, indexed bool, err error) {
	state, err := store.LoadCLL(ctx)
	if err != nil {
		return "", false, err
	}
	if len(state.Nodes) == 0 {
		return start, false, nil
	}
	entries, err := store.ScanEntries(ctx, 0, 1)
	if err != nil {
		return "", false, err
	}
	if len(entries) != 1 {
		return "", false, fmt.Errorf("%w: the CLL log holds nodes and no entry", ErrCorrupt)
	}
	format, err = mmr.DetectLeafFormat(state.Nodes[0], entries[0].Value)
	if err != nil {
		return "", false, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return format, true, nil
}

// logFormat is the format of the snapshot's log, read from its first leaf.
func (p *proofSnapshot) logFormat() (mmr.LeafFormat, error) {
	first, err := p.tree.PeakHashesAt(1)
	if err != nil || len(first) != 1 || len(p.leaves) == 0 {
		return "", fmt.Errorf("%w: the log has no first leaf", ErrCorrupt)
	}
	format, err := mmr.DetectLeafFormat(first[0], p.leaves[0])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return format, nil
}

// onOlderLog reports whether the book commits to a log in the older format.
func (b *Book) onOlderLog(ctx context.Context) (bool, error) {
	log, ok := b.commitments.(interface {
		logFormat(context.Context) (mmr.LeafFormat, error)
	})
	if !ok {
		return false, nil
	}
	format, err := log.logFormat(ctx)
	return format == logFormatOlder, err
}

// OnOlderLog reports whether the cadence log is in the older format. No card
// is made as of such a log under the profile (ErrOlderLog); its host starts a
// new cadence log with another log id.
func (c *Cadence) OnOlderLog(ctx context.Context) (bool, error) {
	format, err := c.log.logFormat(ctx)
	return format == logFormatOlder, err
}

// treeWithRoot is the MMR over entries in the format under which it has root
// at size, or nil when it has it under neither. The two leaves hash inputs
// of different lengths, so one log cannot pass as the other's.
func treeWithRoot(entries [][]byte, size uint64, root string) (*mmr.Tree, error) {
	for _, format := range logFormats {
		tree, err := mmr.NewWithLeafFormat(nil, format)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if _, err := tree.Append(entry); err != nil {
				return nil, err
			}
		}
		if size > tree.Size() {
			return nil, nil
		}
		peaks, err := tree.PeakHashesAt(size)
		if err != nil {
			return nil, err
		}
		if hex.EncodeToString(mmr.RootFromPeaks(peaks)) == root {
			return tree, nil
		}
	}
	return nil, nil
}

// verifyInclusionAnyFormat checks an inclusion proof under a log whose
// format the verifier is not told.
func verifyInclusionAnyFormat(root []byte, size, index uint64, entry []byte, proof mmr.InclusionProof) bool {
	for _, format := range logFormats {
		if mmr.VerifyInclusionWithLeafFormat(format, root, size, index, entry, proof) {
			return true
		}
	}
	return false
}
