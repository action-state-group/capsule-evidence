// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/hex"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// logFormats are the two leaf formats a received proof or set of entries may
// be over. This version starts no log in the newer one; it reads what a later
// version made. The two leaves hash inputs of different lengths, so one log
// cannot pass as the other's.
var logFormats = []mmr.LeafFormat{mmr.LeafFormatMMR01, mmr.LeafFormatCLL02}

// treeWithRoot is the MMR over entries in the format under which it has root
// at size, or nil when it has it under neither.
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

// verifyInclusionAnyFormat checks an inclusion proof under a log whose format
// the verifier is not told.
func verifyInclusionAnyFormat(root []byte, size, index uint64, entry []byte, proof mmr.InclusionProof) bool {
	for _, format := range logFormats {
		if mmr.VerifyInclusionWithLeafFormat(format, root, size, index, entry, proof) {
			return true
		}
	}
	return false
}
