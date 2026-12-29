// SPDX-License-Identifier: Apache-2.0

package store

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// DerivationHistoryCard2 is history_card/2 (ER -05 §8.1.2): a sample of the
// stream's checkpoints whose size grows with the logarithm of their number,
// where history_card/1 lists every one.
const DerivationHistoryCard2 = evidencerequest.DerivationHistoryCard2

// History card windows: the number of newest checkpoints a /2 card lists in
// full, chosen by the responder from 1 to 64 (ER -05 §8.1.2).
const (
	MinHistoryWindow     = 1
	MaxHistoryWindow     = evidencerequest.MaxHistoryWindow
	DefaultHistoryWindow = 16
)

// historyEntries2 is the history of a /2 card (or a ranged answer): one
// entry {position, checkpoint, receipts, consistency_from_previous} per
// position, each proof from the entry listed before it. chain[i] is the
// checkpoint at position i; positions ascend. This responder holds no
// witness receipts for its checkpoints, so every list is empty, and its cards
// and ranges date nothing: they show only that each listed checkpoint extends
// the one before.
func historyEntries2(ctx context.Context, src cllMaterialSource, chain []Checkpoint, anchor Checkpoint, positions []uint64) ([]any, error) {
	sampled := make([]Checkpoint, len(positions))
	for i, p := range positions {
		if p >= uint64(len(chain)) {
			return nil, fmt.Errorf("%w: checkpoint position %d is past the stream's %d checkpoints", ErrInvalid, p, len(chain))
		}
		sampled[i] = chain[p]
	}
	return buildHistoryEntries(ctx, src, positions, sampled, anchor)
}

// buildHistoryEntries builds history_card/1 entries (when positions is nil) or
// history_card/2 entries (when positions is non-nil) over sampled checkpoints.
// Passing only sampled checkpoints keeps Cadence.HistoryCard2 memory
// logarithmic in the stream's length.
func buildHistoryEntries(ctx context.Context, src cllMaterialSource, positions []uint64, sampled []Checkpoint, anchor Checkpoint) ([]any, error) {
	if positions != nil && len(sampled) != len(positions) {
		return nil, fmt.Errorf("%w: %d checkpoints for %d positions", ErrInvalid, len(sampled), len(positions))
	}
	if repeatsSigned(sampled) {
		return nil, fmt.Errorf("%w: one signed checkpoint would be listed twice", ErrCorrupt)
	}
	var prover *cllProver
	history := make([]any, len(sampled))
	for i, cp := range sampled {
		var consistency any
		if i > 0 {
			before := sampled[i-1]
			if !advances(before, cp) {
				cur, prev := uint64(i), uint64(i-1)
				if positions != nil {
					cur, prev = positions[i], positions[i-1]
				}
				return nil, fmt.Errorf("%w: checkpoint %d does not grow the log past checkpoint %d", ErrCorrupt, cur, prev)
			}
			if prover == nil {
				var err error
				if prover, err = src.cllProver(ctx, anchor); err != nil {
					return nil, err
				}
			}
			proof, err := prover.consistencyProof(before.TreeSize, cp.TreeSize)
			if err != nil {
				return nil, err
			}
			consistency = hex.EncodeToString(proof)
		}
		entry := map[string]any{"checkpoint": hex.EncodeToString(cp.Statement), "consistency_from_previous": consistency}
		if positions != nil {
			entry["position"] = positions[i]
			entry["receipts"] = []any{}
		}
		history[i] = entry
	}
	return history, nil
}

// historyCard2 is the history of a history_card/2 as of the chain's last
// checkpoint, which is the anchor: the entries at P(n, window).
func (b *Book) historyCard2(ctx context.Context, chain []Checkpoint, anchor Checkpoint, window int) ([]any, error) {
	src, err := b.cllSource()
	if err != nil {
		return nil, err
	}
	positions := evidencerequest.HistoryPositions(uint64(len(chain)-1), uint64(window))
	return historyEntries2(ctx, src, chain, anchor, positions)
}

// checkpointsRange is the answer to a checkpoint_range subject
// (SubjectCheckpointRange, ER -05 §8.1.3) for positions [first, last]: one
// entry per position from first through last, each proof from the position
// before it, none in the first, and `consistency_to_anchor` from last to the
// anchor, nil when last is the anchor's position.
func (b *Book) checkpointsRange(ctx context.Context, chain []Checkpoint, anchor Checkpoint, first, last uint64) (history []any, toAnchor *string, err error) {
	positions := make([]uint64, 0, last-first+1)
	for p := first; p <= last; p++ {
		positions = append(positions, p)
	}
	// The anchor travels beside a range that ends before it, so it must not
	// be one the range lists.
	if last != uint64(len(chain)-1) && repeatsSigned(append(slices.Clone(chain[first:last+1]), anchor)) {
		return nil, nil, fmt.Errorf("%w: one signed checkpoint would be listed twice", ErrCorrupt)
	}
	src, err := b.cllSource()
	if err != nil {
		return nil, nil, err
	}
	if history, err = historyEntries2(ctx, src, chain, anchor, positions); err != nil {
		return nil, nil, err
	}
	// consistency_to_anchor: from the checkpoint at b to the anchor's, null
	// when b is the anchor's position.
	if last != uint64(len(chain)-1) {
		prover, err := src.cllProver(ctx, anchor)
		if err != nil {
			return nil, nil, err
		}
		proof, err := prover.consistencyProof(chain[last].TreeSize, anchor.TreeSize)
		if err != nil {
			return nil, nil, err
		}
		encoded := hex.EncodeToString(proof)
		toAnchor = &encoded
	}
	return history, toAnchor, nil
}

type checkpointRangeWire struct {
	History             jsontext.Value `json:"history"`
	ConsistencyToAnchor jsontext.Value `json:"consistency_to_anchor"`
}

type historyCard2Wire struct {
	Anchor         jsontext.Value `json:"anchor"`
	Derivation     jsontext.Value `json:"derivation"`
	EvidenceStream jsontext.Value `json:"evidence_stream"`
	History        jsontext.Value `json:"history"`
	Subject        jsontext.Value `json:"subject"`
	Window         jsontext.Value `json:"window"`
}

type historyCard2EntryWire struct {
	Position                jsontext.Value `json:"position"`
	Checkpoint              jsontext.Value `json:"checkpoint"`
	Receipts                jsontext.Value `json:"receipts"`
	ConsistencyFromPrevious jsontext.Value `json:"consistency_from_previous"`
}

func decodeHistoryCard2Entry(item jsontext.Value) (historyCard2EntryWire, bool) {
	if !jsKeysExactly(item, "position", "checkpoint", "receipts", "consistency_from_previous") {
		return historyCard2EntryWire{}, false
	}
	var entry historyCard2EntryWire
	if err := jsonv2.Unmarshal(item, &entry); err != nil {
		return historyCard2EntryWire{}, false
	}
	return entry, true
}

// freshnessOfStatement binds the envelope's stated freshness to the anchor's
// signed checkpoint statement.
func freshnessOfStatement(e Envelope, statement []byte) error {
	cp, err := checkpointFromStatement(statement)
	if err != nil {
		return fmt.Errorf("%w: anchor_inclusion: the anchor: %v", ErrInvalid, err)
	}
	return checkFreshnessCommitted(e, cp)
}

// verifyCheckpointRange checks the artifact of a checkpoint_range subject
// (SubjectCheckpointRange, ER -05 §8.1.3): one entry per position from a to b
// in order, every checkpoint signed under the pinned key in one log, each
// proof extending the entry before it, the first entry without one. Then
// `consistency_to_anchor` binds the range to the envelope's anchor: null only
// when the last entry is the anchor, else a proof from it to the anchor's
// checkpoint carried as material. It returns the anchor's checkpoint statement.
func verifyCheckpointRange(req EvidenceRequest, e Envelope, checkpointKey string) ([]byte, error) {
	bad := func(why string) error {
		return fmt.Errorf("%w: anchor_inclusion: the checkpoint range %s", ErrInvalid, why)
	}
	if _, err := evidencerequest.DecodeJSON(e.Artifact); err != nil || !jsKeysExactly(e.Artifact, "history", "consistency_to_anchor") {
		return nil, bad("is not a map with the members history and consistency_to_anchor")
	}
	var card checkpointRangeWire
	if err := jsonv2.Unmarshal(e.Artifact, &card); err != nil {
		return nil, bad("is not a map with the members history and consistency_to_anchor")
	}
	var history []jsontext.Value
	if card.History.Kind() == '[' {
		_ = jsonv2.Unmarshal(card.History, &history)
	}
	first, last := req.Subject.Range[0], req.Subject.Range[1]
	if uint64(len(history)) != last-first+1 {
		return nil, bad("does not hold one entry per position")
	}
	var previous signedCheckpoint
	var raw []byte
	var listed []Checkpoint
	for i, item := range history {
		entry, ok := decodeHistoryCard2Entry(item)
		if !ok {
			return nil, bad(fmt.Sprintf("entry %d has members other than a position, checkpoint, receipts and consistency proof", i))
		}
		if entry.Position.Kind() != '0' {
			return nil, bad(fmt.Sprintf("entry %d is not at position %d", i, first+uint64(i)))
		}
		if position, ok := evidencerequest.UintValue(evidencerequest.JSONNumber(entry.Position)); !ok || position != first+uint64(i) {
			return nil, bad(fmt.Sprintf("entry %d is not at position %d", i, first+uint64(i)))
		}
		var receipts []jsontext.Value
		if entry.Receipts.Kind() != '[' || jsonv2.Unmarshal(entry.Receipts, &receipts) != nil {
			return nil, bad(fmt.Sprintf("entry %d's receipts are not a list", i))
		}
		// A receipt's check is the card checker's (evidencerequest), which
		// takes a whole card; this requester cannot judge one in a range, so
		// it fails closed rather than accept one unread.
		if len(receipts) > 0 {
			return nil, bad(fmt.Sprintf("entry %d lists receipts, which this requester cannot check in a range", i))
		}
		text, _ := jsString(entry.Checkpoint)
		if !lowerHex(text) {
			return nil, bad(fmt.Sprintf("entry %d's checkpoint is not hex", i))
		}
		raw, _ = hex.DecodeString(text)
		cp, err := readAnswerCheckpoint(raw, checkpointKey)
		if err != nil {
			return nil, fmt.Errorf("anchor_inclusion: entry %d: %w", i, err)
		}
		proof, isText := jsString(entry.ConsistencyFromPrevious)
		if (i == 0) != (entry.ConsistencyFromPrevious.Kind() == 'n') || (i > 0 && (!isText || !lowerHex(proof))) {
			return nil, bad(fmt.Sprintf("entry %d is not a checkpoint with its consistency proof", i))
		}
		if i > 0 {
			if cp.LogID != previous.LogID || !advances(previous.Checkpoint, cp.Checkpoint) {
				return nil, bad(fmt.Sprintf("entry %d does not extend the log", i))
			}
			octets, _ := hex.DecodeString(proof)
			if !equalSizeProofSpans(octets, previous.TreeSize, cp.TreeSize) {
				return nil, bad(fmt.Sprintf("entry %d's proof is not between the sizes of the two checkpoints", i))
			}
			if err := checkCLLConsistency(previous.commitment, cp.commitment, octets); err != nil {
				return nil, fmt.Errorf("anchor_inclusion: entry %d: %w", i, err)
			}
		}
		listed = append(listed, cp.Checkpoint)
		previous = cp
	}
	if repeatsSigned(listed) {
		return nil, bad("lists one signed checkpoint twice")
	}
	// consistency_to_anchor binds the answer to the coverage anchor: null
	// when the last entry is the anchor, else a proof to the anchor's
	// checkpoint, which the envelope carries as material.
	if card.ConsistencyToAnchor.Kind() == 'n' {
		if digestBytes(raw) != e.Anchor.Digest {
			return nil, bad("ends before its anchor and carries no consistency_to_anchor")
		}
		return raw, freshnessOfStatement(e, raw)
	}
	text, isText := jsString(card.ConsistencyToAnchor)
	if !isText || !lowerHex(text) {
		return nil, bad("has a consistency_to_anchor that is not hex")
	}
	var anchorStatement []byte
	for i, entry := range e.Verification {
		if entry.Kind == KindCLLCheckpoint {
			anchorStatement = e.VerificationContent[i]
		}
	}
	if anchorStatement == nil || digestBytes(anchorStatement) != e.Anchor.Digest {
		return nil, bad("carries no anchor checkpoint to check consistency_to_anchor against")
	}
	anchorCp, err := readAnswerCheckpoint(anchorStatement, checkpointKey)
	if err != nil {
		return nil, fmt.Errorf("anchor_inclusion: the anchor: %w", err)
	}
	if anchorCp.LogID != previous.LogID || !advances(previous.Checkpoint, anchorCp.Checkpoint) {
		return nil, bad("does not reach an anchor that extends it")
	}
	if repeatsSigned(append(listed, anchorCp.Checkpoint)) {
		return nil, bad("lists its anchor, which it does not end at")
	}
	octets, _ := hex.DecodeString(text)
	if !equalSizeProofSpans(octets, previous.TreeSize, anchorCp.TreeSize) {
		return nil, bad("has a consistency_to_anchor that is not between the sizes of the two checkpoints")
	}
	if err := checkCLLConsistency(previous.commitment, anchorCp.commitment, octets); err != nil {
		return nil, fmt.Errorf("anchor_inclusion: consistency_to_anchor: %w", err)
	}
	return anchorStatement, checkFreshnessCommitted(e, anchorCp.Checkpoint)
}

// findingNotSuccessor is check 4's finding for a repeated checkpoint, or an
// equal-size one that does not follow the entry before it.
const findingNotSuccessor = "checkpoint_not_successor"

// successionFinding is checkpoint_not_successor when an entry of checkpoints
// is a signed checkpoint listed earlier or does not advance past the one before
// it, looking no further than the first entry check 4 refuses for its
// signature, key or size. It is checkpoint_invalid for an entry this store
// cannot read, so no entry goes unlooked at, and "" when it finds neither. card
// has passed checks 1 to 3.
func successionFinding(checkpoints []string, key string) string {
	var previous *Checkpoint
	seen := signedSet{}
	for _, text := range checkpoints {
		raw, _ := hex.DecodeString(text)
		signed, err := evidencerequest.DecodeCLLCheckpoint(raw)
		if err != nil || hex.EncodeToString(signed.Key) != key || signed.VerifySignature() != nil {
			return ""
		}
		cp, err := checkpointFromStatement(raw)
		if err != nil {
			return evidencerequest.FindingCheckpointInvalid
		}
		if previous != nil && cp.TreeSize < previous.TreeSize {
			return ""
		}
		if previous != nil && !advances(*previous, cp) || seen.add(cp) {
			return findingNotSuccessor
		}
		previous = &cp
	}
	return ""
}

// CheckHistoryCard2 checks a history_card/2 artifact by the seven ordered
// checks of ER -05 §8.1.2 (evidencerequest.CheckHistoryCard2), after the
// members this profile's artifact has and nothing else. anchor is the digest
// the response resolved.
func CheckHistoryCard2(artifact []byte, anchor string) error {
	_, err := checkHistoryCard2(artifact, anchor, "")
	return err
}

// checkHistoryCard2 is CheckHistoryCard2 under checkpointKey, the key every
// checkpoint must be signed by; empty names the first checkpoint's, which the
// reader judges. It returns the last checkpoint's statement.
func checkHistoryCard2(artifact []byte, anchor, checkpointKey string) ([]byte, error) {
	bad := func(why string) error { return fmt.Errorf("%w: the history_card/2 %s", ErrInvalid, why) }
	decoded, err := evidencerequest.DecodeJSON(artifact)
	card, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return nil, bad("is not a JSON object")
	}
	if !jsKeysExactly(artifact, "anchor", "derivation", "evidence_stream", "history", "subject", "window") {
		return nil, bad("has members other than the card's")
	}
	var wire historyCard2Wire
	if err := jsonv2.Unmarshal(artifact, &wire); err != nil {
		return nil, bad("is not a JSON object")
	}
	derivation, _ := jsString(wire.Derivation)
	cardAnchor, _ := jsString(wire.Anchor)
	stream, _ := jsString(wire.EvidenceStream)
	var subject historyCardSubjectWire
	subjectOK := wire.Subject.Kind() == '{' && jsonv2.Unmarshal(wire.Subject, &subject) == nil &&
		((jsKeysExactly(wire.Subject, "checkpoints") && subject.Checkpoints.Kind() == 'n') ||
			(jsKeysExactly(wire.Subject, "full_history") && subject.FullHistory.Kind() == 'n'))
	if derivation != DerivationHistoryCard2 || cardAnchor != anchor || stream == "" || !subjectOK {
		return nil, bad("does not name its derivation, anchor, stream and subject")
	}
	// The profile's artifact carries these members of an entry and no other,
	// the disclosure scan's declared field set.
	var entries []jsontext.Value
	if wire.History.Kind() == '[' {
		_ = jsonv2.Unmarshal(wire.History, &entries)
	}
	checkpoints := make([]string, len(entries))
	for i, item := range entries {
		entry, ok := decodeHistoryCard2Entry(item)
		if !ok {
			return nil, bad(fmt.Sprintf("entry %d has members other than a position, checkpoint, receipts and consistency proof", i))
		}
		checkpoints[i], _ = jsString(entry.Checkpoint)
	}
	key := checkpointKey
	if key == "" && len(checkpoints) > 0 {
		if raw, err := hex.DecodeString(checkpoints[0]); err == nil {
			if cp, err := checkpointFromStatement(raw); err == nil {
				key = cp.KeyID
			}
		}
	}
	finding := evidencerequest.CheckHistoryCard2(card, anchor, []string{key})
	// Check 4 also refuses an entry that is not the successor of the ones
	// before it (agent-action-capsule d876d296749972f776cef42d2cc18812fd171521).
	// successionFinding checks entry by entry, so that finding comes before a
	// later entry's and before those of checks 5 to 7.
	switch finding {
	case "", evidencerequest.FindingCheckpointInvalid, evidencerequest.FindingCheckpointShrinks,
		evidencerequest.FindingProofInvalid, evidencerequest.FindingReceiptInvalid, evidencerequest.FindingAnchorMismatch:
		finding = cmp.Or(successionFinding(checkpoints, key), finding)
	}
	if finding != "" {
		return nil, bad("fails " + finding)
	}
	if len(checkpoints) == 0 {
		return nil, bad("has no history")
	}
	last, err := hex.DecodeString(checkpoints[len(checkpoints)-1])
	if err != nil {
		return nil, bad("has a checkpoint that is not hex")
	}
	return last, nil
}
