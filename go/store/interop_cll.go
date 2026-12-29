// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// cllMaterialSource is implemented by a substrate whose evidence stream is a
// Checkpointed Local Log. Only such a substrate's anchors and proofs are
// served under the profile; every other substrate answers no request whose
// answer would need them (FR-20: a receipt held but never verified is not
// presented as a checkpoint or a proof).
type cllMaterialSource interface {
	// cllProver restores the log's MMR once, checked against at, for every
	// proof one answer needs. A restore reads the whole log under the log
	// store's lock, which the book's own appends also take, so an answer
	// restores it once rather than once per proof (evidencebook#208).
	cllProver(ctx context.Context, at Checkpoint) (*cllProver, error)
}

var _ cllMaterialSource = (*CLLSubstrate)(nil)

// cllProver builds the profile's CLL proofs under one anchor from one
// restored MMR.
type cllProver struct {
	at   Checkpoint
	tree *mmr.Tree
}

func (s *CLLSubstrate) cllProver(ctx context.Context, at Checkpoint) (*cllProver, error) {
	tree, err := s.tree(ctx, at)
	if err != nil {
		return nil, err
	}
	return &cllProver{at: at, tree: tree}, nil
}

// inclusionProof is the cll-inclusion-proof octets for the record at seq:
// deterministic CBOR of [index, inclusion-path].
func (p *cllProver) inclusionProof(seq uint64) ([]byte, error) {
	if !p.at.Covers(seq) {
		return nil, fmt.Errorf("%w: seq %d under checkpoint %s", ErrNotCovered, seq, p.at.ID)
	}
	proof, err := p.tree.InclusionProofAt(seq-1, p.at.TreeSize)
	if err != nil {
		return nil, err
	}
	return evidencerequest.EncodeCLLInclusionProof(seq-1, proof.Witness)
}

// consistencyProof is the cll-consistency-proof octets proving the tree at
// newSize extends the tree at oldSize: deterministic CBOR of [tree-size-1,
// tree-size-2, consistency-paths, right-peaks].
func (p *cllProver) consistencyProof(oldSize, newSize uint64) ([]byte, error) {
	at, tree := p.at, p.tree
	if oldSize == 0 || oldSize > newSize || newSize > at.TreeSize {
		return nil, fmt.Errorf("%w: consistency from %d to %d under %s", ErrInvalid, oldSize, newSize, at.ID)
	}
	proof, err := tree.ConsistencyProofAt(oldSize, newSize)
	if err != nil {
		return nil, err
	}
	roots, err := evidencerequest.MMRConsistentRoots(oldSize, newSize, proof.OldPeaks, proof.Witness)
	if err != nil {
		return nil, err
	}
	if len(roots) > len(proof.NewPeaks) {
		return nil, fmt.Errorf("%w: consistency roots exceed the new peaks", ErrCorrupt)
	}
	right := proof.NewPeaks[len(roots):]
	if !slices.EqualFunc(append(slices.Clone(roots), right...), proof.NewPeaks, bytes.Equal) {
		return nil, fmt.Errorf("%w: consistency proof from %d to %d does not reach the new peaks", ErrCorrupt, oldSize, newSize)
	}
	return evidencerequest.EncodeCLLConsistencyProof(oldSize, newSize, proof.Witness, right)
}

// anchorDigest identifies a checkpoint as a coverage anchor: SHA-256 over
// its signed statement octets (profile §6.2.1, P-31). It is the value a
// requester pins in expected_pin.
func anchorDigest(cp Checkpoint) string {
	return digestBytes(cp.Statement)
}

// cllMaterial builds the §6.2.1 material for the record at seq under the
// prover's anchor: the anchor checkpoint, which carries its own consistency
// proof, and the record's inclusion proof.
func cllMaterial(prover *cllProver, seq uint64) ([]VerificationEntry, [][]byte, error) {
	at := prover.at
	inclusion, err := prover.inclusionProof(seq)
	if err != nil {
		return nil, nil, err
	}
	items := [][]byte{at.Statement, inclusion}
	kinds := []string{KindCLLCheckpoint, KindCLLInclusionProof}
	entries := make([]VerificationEntry, len(items))
	for i, item := range items {
		entries[i] = VerificationEntry{Kind: kinds[i], Digest: digestBytes(item)}
	}
	return entries, items, nil
}

// cllSetMaterial is the material for a set of records under the prover's
// anchor: the anchor checkpoint once and the inclusion proof of each record
// at its leaf, in the order of leaves. It uses the kinds of §6.2.1 as they
// are; the profile defines no material for a record set (P-13), so this is
// how this book carries one until it does.
func cllSetMaterial(prover *cllProver, leaves []uint64) ([]VerificationEntry, [][]byte, error) {
	items, kinds := [][]byte{prover.at.Statement}, []string{KindCLLCheckpoint}
	for _, leaf := range leaves {
		inclusion, err := prover.inclusionProof(leaf + 1)
		if err != nil {
			return nil, nil, err
		}
		items, kinds = append(items, inclusion), append(kinds, KindCLLInclusionProof)
	}
	entries := make([]VerificationEntry, len(items))
	for i, item := range items {
		entries[i] = VerificationEntry{Kind: kinds[i], Digest: digestBytes(item)}
	}
	return entries, items, nil
}

// signedCheckpoint is a CLL checkpoint read from its signed statement, with
// the peak lists the anchor_inclusion procedure needs.
type signedCheckpoint struct {
	Checkpoint
	prevSize       uint64
	prevRoot       string
	commitment     [][]byte
	prevCommitment [][]byte
}

// readSignedCheckpoint parses a cll-checkpoint item, checks its signature,
// and requires the pinned checkpoint key.
func readSignedCheckpoint(statement []byte, pinnedKey string) (signedCheckpoint, error) {
	cp, err := checkpointFromStatement(statement)
	if err != nil {
		return signedCheckpoint{}, err
	}
	if pinnedKey == "" || cp.KeyID != pinnedKey {
		return signedCheckpoint{}, fmt.Errorf("%w: checkpoint is signed by %s, not the pinned key", ErrInvalid, cp.KeyID)
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return signedCheckpoint{}, fmt.Errorf("%w: checkpoint: %v", ErrInvalid, err)
	}
	return signedCheckpoint{Checkpoint: cp, prevSize: record.PrevSize, prevRoot: record.PrevRoot, commitment: record.NewPeaks, prevCommitment: record.PrevPeaks}, nil
}

// readAnswerCheckpoint is readSignedCheckpoint for a checkpoint in a reply:
// it must be in the form of CLL -04, and its own consistency proof must hold
// (profile §6.2.1 steps 3 and 12).
func readAnswerCheckpoint(statement []byte, pinnedKey string) (signedCheckpoint, error) {
	cp, err := readSignedCheckpoint(statement, pinnedKey)
	if err != nil {
		return signedCheckpoint{}, err
	}
	claims, err := evidencerequest.DecodeCLLCheckpoint(statement)
	if err != nil {
		return signedCheckpoint{}, fmt.Errorf("%w: checkpoint: %v", ErrInvalid, err)
	}
	if err := claims.VerifyConsistency(); err != nil {
		return signedCheckpoint{}, fmt.Errorf("%w: checkpoint: %v", ErrInvalid, err)
	}
	return cp, nil
}

// checkAnswerInclusion checks inclusion proof octets for entry under cp, a
// checkpoint in the form of CLL -04: the path reaches a peak of its
// commitment from a leaf below its log_size (profile §6.2.1 step 13). The
// library's check is given no size.
func checkAnswerInclusion(cp signedCheckpoint, entry, proof []byte) error {
	if err := evidencerequest.VerifyCLLInclusion(cp.commitment, entry, proof); err != nil {
		return err
	}
	decoded, err := evidencerequest.DecodeCBOR(proof)
	if err != nil {
		return fmt.Errorf("%w: inclusion proof: %v", ErrInvalid, err)
	}
	parts, ok := decoded.([]any)
	if !ok || len(parts) == 0 {
		return fmt.Errorf("%w: inclusion proof is not a non-empty array", ErrInvalid)
	}
	if index, ok := evidencerequest.UintValue(parts[0]); !ok || index >= cp.TreeSize {
		return fmt.Errorf("%w: inclusion index is not below the checkpoint's log_size", ErrInvalid)
	}
	return nil
}

// checkIncluded checks inclusion proof octets for entry under cp, whose log
// may be in either format: a window chain is over the holder's own log, not
// an answer under the profile.
func checkIncluded(cp signedCheckpoint, entry, proof []byte) error {
	err := checkAnswerInclusion(cp, entry, proof)
	if err == nil {
		return nil
	}
	decoded, decodeErr := evidencerequest.DecodeCBOR(proof)
	parts, ok := decoded.([]any)
	if decodeErr != nil || !ok || len(parts) != 2 {
		return err
	}
	index, okIndex := evidencerequest.UintValue(parts[0])
	raw, okPath := parts[1].([]any)
	if !okIndex || !okPath || index >= cp.TreeSize || len(raw) > 64 {
		return err
	}
	path := make([][]byte, len(raw))
	for i, item := range raw {
		if path[i], ok = item.([]byte); !ok || len(path[i]) != sha256.Size {
			return err
		}
	}
	older, leafErr := logFormatOlder.Leaf(index, entry)
	if leafErr != nil {
		return err
	}
	root := evidencerequest.MMRIncludedRoot(index, older, path)
	if !slices.ContainsFunc(cp.commitment, func(peak []byte) bool { return bytes.Equal(peak, root) }) {
		return err
	}
	return nil
}

// checkCLLConsistency checks cll-consistency-proof octets: that the
// commitment oldPeaks extends to newPeaks.
func checkCLLConsistency(oldPeaks, newPeaks [][]byte, consistency []byte) error {
	return evidencerequest.VerifyCLLConsistency(oldPeaks, newPeaks, consistency)
}
