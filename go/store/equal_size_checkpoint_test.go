// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors this file, the Rust tests and the Python tests share.
// EB_WRITE_EQUAL_SIZE_VECTORS=1 writes them anew, the same bytes every time.
const (
	equalSizeVectorPath   = "../../rust/capsule-emit-store/tests/fixtures/equal-size-checkpoint.json"
	history2RepeatVectors = "testdata/history-card-2/repeat.json"
)

func TestWriteEqualSizeVectors(t *testing.T) {
	if os.Getenv("EB_WRITE_EQUAL_SIZE_VECTORS") != "1" {
		t.Skip("writes the vectors only with EB_WRITE_EQUAL_SIZE_VECTORS=1")
	}
	ctx := context.Background()
	seed := sha256.Sum256([]byte("evidencebook: equal-size checkpoint vectors"))
	signer, err := checkpoint.NewEd25519Signer(ed25519.NewKeyFromSeed(seed[:]))
	require.NoError(t, err)
	tree := func(name string, entries int) (ids []string, _ *mmr.Tree) {
		tree, err := mmr.NewWithLeafFormat(nil, logFormatNew)
		require.NoError(t, err)
		for i := range entries {
			id := sha256.Sum256([]byte(name + strconv.Itoa(i)))
			_, err := tree.Append(id[:])
			require.NoError(t, err)
			ids = append(ids, hex.EncodeToString(id[:]))
		}
		return ids, tree
	}
	ids, log := tree("record ", 6)
	_, other := tree("another record ", 6)
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	sign := func(tree *mmr.Tree, size uint64, prev *Checkpoint, second int) Checkpoint {
		peaks, err := tree.PeakHashesAt(size)
		require.NoError(t, err)
		payload := checkpoint.Payload{LogID: "eq-log", KeyID: signer.KeyID(), MMRSize: size, Root: hex.EncodeToString(mmr.RootFromPeaks(peaks)), Timestamp: start.Add(time.Duration(second) * time.Second)}
		var prevPeaks [][]byte
		var proof *mmr.ConsistencyProof
		if prev != nil {
			payload.PrevSize, payload.PrevRoot = prev.TreeSize, prev.Root
			prevPeaks, err = tree.PeakHashesAt(prev.TreeSize)
			require.NoError(t, err)
			if size > prev.TreeSize {
				step, err := tree.ConsistencyProof(prev.TreeSize, size)
				require.NoError(t, err)
				proof = &step
			}
		}
		body, err := payload.CanonicalJSON()
		require.NoError(t, err)
		statement, err := signer.SignCheckpoint(ctx, body, peaks, prevPeaks, proof)
		require.NoError(t, err)
		cp, err := checkpointFromStatement(statement)
		require.NoError(t, err)
		return cp
	}
	a := sign(log, 4, nil, 4)
	b1 := sign(log, 10, &a, 8)
	b2 := sign(log, 10, &b1, 7)
	later := []Checkpoint{sign(log, 10, &b2, 11), sign(log, 10, &b2, 13)}
	texts := func(cps ...Checkpoint) (out []string) {
		for _, cp := range cps {
			out = append(out, hex.EncodeToString(cp.Statement))
		}
		return out
	}
	fork := sign(other, 10, nil, 12)
	var stated []map[string]any
	var prev Checkpoint
	for _, cp := range []Checkpoint{a, b1, b2} {
		stated = append(stated, map[string]any{"mmr_size": cp.TreeSize, "root": cp.Root, "prev_size": prev.TreeSize, "prev_root": prev.Root, "timestamp": cp.IssuedAt.UTC().Format(time.RFC3339Nano)})
		prev = cp
	}
	writeJSONFile(t, equalSizeVectorPath, map[string]any{
		"description": "A log whose third checkpoint has the second's size and root (a producer with no new entries meeting its cadence). The third is issued before the second (a producer's clock stepped back) and is still listed. A builder never lists one signed checkpoint twice; later_equal holds two more checkpoints of the third's size and root to build such a list with. forked commits to other entries at that size; shrunk commits to a smaller body; both are refused after position 1. The log has the leaf and the checkpoint claims of CLL -04. Written by go/store/equal_size_checkpoint_test.go.",
		"log_id":      "eq-log", "log_public_key": signer.KeyID(), "record_ids": ids, "checkpoints": texts(a, b1, b2), "stated": stated,
		"later_equal": texts(later...), "forked": texts(sign(other, 10, &fork, 13))[0], "shrunk": texts(sign(log, 4, &a, 13))[0],
	})

	proofs, err := vectorLog(t, ids).cllProver(ctx, b2)
	require.NoError(t, err)
	listed := []Checkpoint{a, b1, b2, b1}
	history := make([]any, len(listed))
	for i, cp := range listed {
		var step any
		if i > 0 {
			proof, err := proofs.consistencyProof(listed[i-1].TreeSize, cp.TreeSize)
			require.NoError(t, err)
			step = hex.EncodeToString(proof)
		}
		history[i] = map[string]any{"position": i, "checkpoint": hex.EncodeToString(cp.Statement), "receipts": []any{}, "consistency_from_previous": step}
	}
	card, err := json.Marshal(map[string]any{"anchor": digestBytes(b1.Statement), "derivation": DerivationHistoryCard2, "evidence_stream": "eq-log",
		"history": history, "subject": map[string]any{"checkpoints": nil}, "window": 8})
	require.NoError(t, err)
	writeJSONFile(t, history2RepeatVectors, map[string]any{
		"description": "A history_card/2 listing B1, B2 (same root and size), then B1 again, each step linked by a valid consistency proof. A reader must refuse it (ER -05 section 8.1.2 check 4). card is the artifact's text, anchor the digest the response resolved (the last checkpoint's).",
		"anchor":      digestBytes(b1.Statement), "finding": "checkpoint_not_successor", "card": string(card),
	})
}

// The shared vector: a log whose third checkpoint has the second's size and
// root; later holds two more of that size and root.
func equalSizeVector(t *testing.T) (ids []string, stated, later []Checkpoint, forked, shrunk Checkpoint) {
	t.Helper()
	data, err := os.ReadFile(equalSizeVectorPath)
	require.NoError(t, err)
	var v struct {
		RecordIDs   []string `json:"record_ids"`
		Checkpoints []string `json:"checkpoints"`
		Later       []string `json:"later_equal"`
		Forked      string   `json:"forked"`
		Shrunk      string   `json:"shrunk"`
	}
	require.NoError(t, json.Unmarshal(data, &v))
	read := func(text string) Checkpoint {
		raw, err := hex.DecodeString(text)
		require.NoError(t, err)
		cp, err := checkpointFromStatement(raw)
		require.NoError(t, err)
		return cp
	}
	for _, text := range v.Checkpoints {
		stated = append(stated, read(text))
	}
	for _, text := range v.Later {
		later = append(later, read(text))
	}
	require.Len(t, stated, 3)
	require.Len(t, later, 2)
	require.Equal(t, stated[1].ID, stated[2].ID)
	return v.RecordIDs, stated, later, read(v.Forked), read(v.Shrunk)
}

// vectorLog is a log over the vector's records, checkpointed so it proves up
// to the vector's size.
func vectorLog(t *testing.T, ids []string) *CLLSubstrate {
	t.Helper()
	ctx := context.Background()
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	log, err := OpenCLL(filepath.Join(t.TempDir(), "log.jsonl"), "eq-log", key)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, log.Release()) })
	at := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	for _, id := range ids {
		_, err := log.Append(ctx, id, at)
		require.NoError(t, err)
	}
	_, err = log.Checkpoint(ctx, at)
	require.NoError(t, err)
	return log
}

func TestEqualSizeCheckpointVector(t *testing.T) {
	ctx := context.Background()
	ids, stated, later, forked, shrunk := equalSizeVector(t)
	log := vectorLog(t, ids)
	a, b1, b2 := stated[0], stated[1], stated[2]
	anchor := digestBytes(b2.Statement)

	assert.True(t, advances(a, b1))
	assert.True(t, advances(b1, b2), "no time order is required")
	for name, step := range map[string][2]Checkpoint{
		"repeated": {b2, b2}, "another root": {b1, forked}, "shrunk": {b1, shrunk},
		"another predecessor": {{TreeSize: b2.TreeSize, Root: a.Root}, b2},
	} {
		assert.False(t, advances(step[0], step[1]), name)
	}

	entries, err := historyEntries(ctx, log, stated, b2)
	require.NoError(t, err)
	sampled, err := historyEntries2(ctx, log, stated, b2, []uint64{0, 1, 2})
	require.NoError(t, err)
	envelope := func(card map[string]any, anchor string) Envelope {
		octets, err := json.Marshal(card)
		require.NoError(t, err)
		var e Envelope
		e.Artifact, e.Anchor.Digest = octets, anchor
		return e
	}
	full := envelope(map[string]any{"anchor": anchor, "derivation": DerivationHistoryCard, "evidence_stream": "s", "history": entries,
		"subject": map[string]any{"checkpoints": nil}}, anchor)
	require.NoError(t, historyCardForm(full.Artifact, anchor))
	require.NoError(t, historyCardChain(full))
	card2 := envelope(map[string]any{"anchor": anchor, "derivation": DerivationHistoryCard2, "evidence_stream": "s", "history": sampled,
		"subject": map[string]any{"checkpoints": nil}, "window": 8}, anchor)
	require.NoError(t, CheckHistoryCard2(card2.Artifact, anchor))

	card2Of := func(cps ...Checkpoint) error {
		proofs, err := log.cllProver(ctx, b2)
		require.NoError(t, err)
		entries := make([]any, len(cps))
		for i, cp := range cps {
			var consistency any
			if i > 0 {
				proof, err := proofs.consistencyProof(cps[i-1].TreeSize, cp.TreeSize)
				require.NoError(t, err)
				consistency = hex.EncodeToString(proof)
			}
			entries[i] = map[string]any{"position": i, "checkpoint": hex.EncodeToString(cp.Statement), "receipts": []any{}, "consistency_from_previous": consistency}
		}
		last := digestBytes(cps[len(cps)-1].Statement)
		card := envelope(map[string]any{"anchor": last, "derivation": DerivationHistoryCard2, "evidence_stream": "s", "history": entries,
			"subject": map[string]any{"checkpoints": nil}, "window": 8}, last)
		return CheckHistoryCard2(card.Artifact, last)
	}
	assert.ErrorContains(t, card2Of(a, b1, b1), "checkpoint_not_successor")
	assert.ErrorContains(t, card2Of(a, b1, b2, later[0], b2), "checkpoint_not_successor", "a repeat further on")
	assert.NoError(t, card2Of(a, b1, b2, later[0]))
	// A repeat is found before a later entry's signature.
	bad := later[1]
	bad.Statement = append(append([]byte{}, bad.Statement[:len(bad.Statement)-1]...), bad.Statement[len(bad.Statement)-1]^1)
	assert.ErrorContains(t, card2Of(a, b1, b2, later[0], b2, bad), "checkpoint_not_successor")

	proofs, err := log.cllProver(ctx, b2)
	require.NoError(t, err)
	same, err := proofs.consistencyProof(b1.TreeSize, b2.TreeSize)
	require.NoError(t, err)
	assert.True(t, equalSizeProofSpans(same, b1.TreeSize, b2.TreeSize))
	assert.False(t, equalSizeProofSpans(same, a.TreeSize, a.TreeSize))
	assert.False(t, equalSizeProofSpans([]byte{0xf6}, b1.TreeSize, b2.TreeSize))
	list := func(cps ...Checkpoint) Envelope {
		statements := make([]string, len(cps))
		for i, cp := range cps {
			statements[i] = hex.EncodeToString(cp.Statement)
		}
		return envelope(map[string]any{"checkpoints": statements}, digestBytes(cps[len(cps)-1].Statement))
	}
	// A list states no freshness here, so it passes every step and stops
	// there.
	_, err = verifyCheckpointChain(list(a, b1, b2), b2.KeyID)
	if err != nil {
		assert.ErrorContains(t, err, "fresh")
	}
	_, err = verifyCheckpointChain(list(a, b1, b1), b2.KeyID)
	assert.ErrorContains(t, err, "does not extend")
	// Every step of this chain advances; only b2 listed again is wrong.
	again := []Checkpoint{a, b1, b2, later[0], b2}
	for i := 1; i < len(again); i++ {
		require.True(t, advances(again[i-1], again[i]), "step %d", i)
	}
	_, err = verifyCheckpointChain(list(again...), b2.KeyID)
	assert.ErrorContains(t, err, "listed twice")
	_, err = verifyCheckpointChain(list(a, b1, forked), b2.KeyID)
	require.Error(t, err)

	// The same signed checkpoint in other octets, under another unprotected
	// header, is one checkpoint: the readers refuse that header.
	var tagged cbor.RawTag
	var parts []cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(b2.Statement, &tagged))
	require.NoError(t, cbor.Unmarshal(tagged.Content, &parts))
	parts[1], err = cbor.Marshal(map[int]int{99: 1})
	require.NoError(t, err)
	octets, err := cbor.Marshal(cbor.Tag{Number: tagged.Number, Content: parts})
	require.NoError(t, err)
	copied, err := checkpointFromStatement(octets)
	require.NoError(t, err)
	require.NotEqual(t, b2.Statement, copied.Statement)
	assert.True(t, repeatsSigned([]Checkpoint{b2, later[0], copied}))
	_, err = verifyCheckpointChain(list(a, b1, b2, later[0], copied), b2.KeyID)
	assert.ErrorContains(t, err, "unprotected header is not empty")
	assert.Error(t, card2Of(a, b1, b2, later[0], copied))

	// No builder lists one signed checkpoint twice, adjacent or not.
	for name, chain := range map[string][]Checkpoint{"adjacent": {a, b1, b1}, "further on": again, "shrunk": {a, b1, shrunk}} {
		_, err := historyEntries(ctx, log, chain, b2)
		assert.ErrorIs(t, err, ErrCorrupt, name)
		positions := make([]uint64, len(chain))
		for i := range positions {
			positions[i] = uint64(i)
		}
		_, err = historyEntries2(ctx, log, chain, b2, positions)
		assert.ErrorIs(t, err, ErrCorrupt, name)
	}
	_, err = historyEntries(ctx, log, []Checkpoint{a, b1, later[0], later[1]}, later[1])
	assert.NoError(t, err, "distinct statements over one state are all listed")

	// A range, its anchor travelling beside it.
	book := &Book{commitments: log}
	_, _, err = book.checkpointsRange(ctx, []Checkpoint{a, b1, b2, b1}, b1, 1, 2)
	assert.ErrorIs(t, err, ErrCorrupt, "the range lists its anchor")
	history, toAnchor, err := book.checkpointsRange(ctx, stated, b2, 0, 1)
	require.NoError(t, err)
	assert.NotNil(t, history)
	assert.NotNil(t, toAnchor)

	// The reader of a range ending before its anchor.
	chain := []Checkpoint{a, b1, b2, later[0], later[1]}
	rangeOf := func(anchor Checkpoint) error {
		listed, _, err := book.checkpointsRange(ctx, chain, later[1], 0, 3)
		require.NoError(t, err)
		prover, err := log.cllProver(ctx, later[1])
		require.NoError(t, err)
		proof, err := prover.consistencyProof(later[0].TreeSize, anchor.TreeSize)
		require.NoError(t, err)
		e := envelope(map[string]any{"history": listed, "consistency_to_anchor": hex.EncodeToString(proof)}, digestBytes(anchor.Statement))
		e.Verification = []VerificationEntry{{Kind: KindCLLCheckpoint, Digest: digestBytes(anchor.Statement)}}
		e.VerificationContent = [][]byte{anchor.Statement}
		_, err = verifyCheckpointRange(EvidenceRequest{Subject: Subject{Kind: SubjectCheckpointRange, Range: [2]uint64{0, 3}}}, e, b2.KeyID)
		return err
	}
	if err := rangeOf(later[1]); err != nil {
		assert.ErrorContains(t, err, "fresh")
	}
	assert.ErrorContains(t, rangeOf(b2), "lists its anchor")
}

// shelfStore closes its shelf on release, so the next open is not refused.
type shelfStore struct {
	*sqliteStore
	shelf *Shelf
}

func (s shelfStore) Release() error { return s.shelf.Release() }

// Both statements over one state are kept and listed, and a repeated one is
// not.
func TestStoresKeepEqualSizeStatements(t *testing.T) {
	ctx := context.Background()
	_, stated, _, _, _ := equalSizeVector(t)
	fixture := newShelfFixture(t)
	for name, open := range map[string]func(string) (Store, error){
		"file":    func(dir string) (Store, error) { return OpenFileStore(dir) },
		"indexed": func(dir string) (Store, error) { return OpenIndexedFileStore(dir) },
		"sqlite": func(dir string) (Store, error) {
			shelf, err := OpenSQLiteShelf(ctx, fixture.cfg)
			if err != nil {
				return nil, err
			}
			return shelfStore{&sqliteStore{db: shelf.db, bookID: "eq"}, shelf}, nil
		},
	} {
		dir := t.TempDir()
		for range 2 {
			// The second open rebuilds the derived index.
			if err := os.Remove(filepath.Join(dir, openIndexName)); err != nil {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			held, err := open(dir)
			require.NoError(t, err, name)
			for _, cp := range stated {
				require.NoError(t, held.PutCheckpoint(ctx, cp), name)
				require.NoError(t, held.PutCheckpoint(ctx, cp), name)
			}
			got, err := held.Checkpoints(ctx)
			require.NoError(t, err, name)
			require.Len(t, got, 3, name)
			assert.Equal(t, stated[2].Statement, got[2].Statement, name)
			assert.Equal(t, got[:2], checkpointsThrough(got, got[1]), name)
			assert.Equal(t, got, checkpointsThrough(got, got[2]), name)
			require.NoError(t, held.Release(), name)
		}
	}
}

// The shelf every implementation shares: the same rows from the same puts.
func TestSharedShelfEqualCheckpoints(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile("../../rust/capsule-emit-store/tests/fixtures/shelf-equal-checkpoints.json")
	require.NoError(t, err)
	var v struct {
		Puts []string `json:"puts"`
		Rows [][]any  `json:"rows"`
	}
	require.NoError(t, json.Unmarshal(data, &v))
	shelf := newShelfFixture(t).open(t)
	held := &sqliteStore{db: shelf.db, bookID: "shared"}
	for range 2 {
		for _, text := range v.Puts {
			raw, err := hex.DecodeString(text)
			require.NoError(t, err)
			cp, err := checkpointFromStatement(raw)
			require.NoError(t, err)
			require.NoError(t, held.PutCheckpoint(ctx, cp))
		}
	}
	rows, err := shelf.db.Query(`SELECT n, checkpoint_id, checkpoint FROM book_checkpoints WHERE book_id = 'shared' ORDER BY n`)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var got [][]any
	for rows.Next() {
		var n float64
		var id string
		var body []byte
		require.NoError(t, rows.Scan(&n, &id, &body))
		var cp Checkpoint
		require.NoError(t, json.Unmarshal(body, &cp))
		got = append(got, []any{n, id, hex.EncodeToString(cp.Statement)})
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, v.Rows, got)
}

// The shared card with one checkpoint listed again further on, and the order
// of its finding among the card's others.
func TestSharedHistoryCard2Repeat(t *testing.T) {
	data, err := os.ReadFile(history2RepeatVectors)
	require.NoError(t, err)
	var v struct {
		Anchor  string `json:"anchor"`
		Finding string `json:"finding"`
		Card    string `json:"card"`
	}
	require.NoError(t, json.Unmarshal(data, &v))
	assert.ErrorContains(t, CheckHistoryCard2([]byte(v.Card), v.Anchor), "fails "+v.Finding)

	// check makes card's members what change leaves and returns the finding.
	check := func(anchor string, change func(card map[string]any, history []any)) error {
		var card map[string]any
		require.NoError(t, json.Unmarshal([]byte(v.Card), &card))
		change(card, card["history"].([]any))
		octets, err := json.Marshal(card)
		require.NoError(t, err)
		return CheckHistoryCard2(octets, anchor)
	}
	last := func(history []any) map[string]any { return history[len(history)-1].(map[string]any) }
	// The repeat comes before what checks 5 to 7 find.
	assert.ErrorContains(t, check(v.Anchor, func(_ map[string]any, h []any) { last(h)["consistency_from_previous"] = "00" }), v.Finding, "proof")
	assert.ErrorContains(t, check(v.Anchor, func(_ map[string]any, h []any) { last(h)["receipts"] = []any{map[string]any{}} }), v.Finding, "receipt")
	other := "sha256:" + strings.Repeat("0", 64)
	assert.ErrorContains(t, check(other, func(c map[string]any, _ []any) { c["anchor"] = other }), v.Finding, "anchor")
	// An earlier check's finding stays.
	assert.ErrorContains(t, check(v.Anchor, func(c map[string]any, _ []any) { c["window"] = 0 }), "window_out_of_range")
	assert.ErrorContains(t, check(v.Anchor, func(_ map[string]any, h []any) { h[1].(map[string]any)["checkpoint"] = "00" }), "checkpoint_invalid")
}

// A statement the card checker takes and this store cannot read (its CWT sub is
// not the log id) refuses the card: it cannot be compared with the others.
func TestHistoryCard2RefusesACheckpointItCannotRead(t *testing.T) {
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	log, err := OpenCLL(filepath.Join(t.TempDir(), "log.jsonl"), "eq-log", private)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, log.Release()) })
	_, err = log.Append(ctx, strings.Repeat("ab", 32), time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	cp, err := log.Checkpoint(ctx, time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	var tagged cbor.RawTag
	var parts []cbor.RawMessage
	var protected, payload []byte
	require.NoError(t, cbor.Unmarshal(cp.Statement, &tagged))
	require.NoError(t, cbor.Unmarshal(tagged.Content, &parts))
	require.NoError(t, cbor.Unmarshal(parts[0], &protected))
	require.NoError(t, cbor.Unmarshal(parts[2], &payload))
	var header map[int]any
	require.NoError(t, cbor.Unmarshal(protected, &header))
	claims := header[15].(map[any]any)
	claims[uint64(2)] = "another-subject"
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	protected, err = mode.Marshal(header)
	require.NoError(t, err)
	signed, err := mode.Marshal([]any{"Signature1", protected, []byte{}, payload})
	require.NoError(t, err)
	statement, err := mode.Marshal(cbor.Tag{Number: coseSign1Tag, Content: []any{protected, map[int]any{}, payload, ed25519.Sign(private, signed)}})
	require.NoError(t, err)

	anchor := digestBytes(statement)
	card, err := json.Marshal(map[string]any{"anchor": anchor, "derivation": DerivationHistoryCard2, "evidence_stream": "s", "window": 8,
		"subject": map[string]any{"checkpoints": nil}, "history": []any{map[string]any{"position": 0, "checkpoint": hex.EncodeToString(statement),
			"receipts": []any{}, "consistency_from_previous": nil}}})
	require.NoError(t, err)
	_, err = checkpointFromStatement(statement)
	require.Error(t, err)
	_, err = checkHistoryCard2(card, anchor, hex.EncodeToString(public))
	assert.ErrorContains(t, err, "checkpoint_invalid")
}

// One set covers a long history: a repeat is found however far back it is.
func TestRepeatsSignedOverALongHistory(t *testing.T) {
	cps := make([]Checkpoint, 5000)
	for i := range cps {
		cps[i].Statement = []byte(strconv.Itoa(i))
	}
	assert.False(t, repeatsSigned(cps))
	assert.True(t, repeatsSigned(append(cps, cps[0])))
}

func TestSignedContentRejectsNonStrictCBOR(t *testing.T) {
	_, stated, _, _, _ := equalSizeVector(t)
	valid := stated[2].Statement
	got, ok := signedContent(valid)
	require.True(t, ok)
	require.NotEmpty(t, got)

	var tagged cbor.RawTag
	var parts []cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(valid, &tagged))
	require.NoError(t, cbor.Unmarshal(tagged.Content, &parts))
	require.Len(t, parts, 4)

	bstr := func(b []byte) []byte {
		require.Less(t, len(b), 24)
		return append([]byte{byte(0x40 | len(b))}, b...)
	}
	wrap := func(arrayHead byte, p0, p1, p2, p3 []byte, trailer ...byte) []byte {
		out := []byte{0xd2, arrayHead}
		out = append(out, p0...)
		out = append(out, p1...)
		out = append(out, p2...)
		out = append(out, p3...)
		out = append(out, trailer...)
		return out
	}

	dupUnprot := []byte{0xa2, 0x01, 0x01, 0x01, 0x02}
	dupProt := bstr([]byte{0xa2, 0x01, 0x27, 0x01, 0x27})
	dupPayload := bstr([]byte{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02})
	indefProt := bstr([]byte{0xbf, 0x01, 0x27, 0xff})
	indefPayload := bstr([]byte{0xbf, 0x61, 'a', 0x01, 0xff})

	// Positive regression test: a valid checkpoint carrying an opaque built-in
	// tag in its unprotected header (accepted by checkpoint.ParseRecord /
	// checkpoint.EntryStatement) keeps the same signedContent and is still
	// detected as a repeat by repeatsSigned.
	// {99: tag(0, "opaque")} -> a1 18 63 c0 66 "opaque".
	opaqueTagUnprot := append([]byte{0xa1, 0x18, 0x63, 0xc0, 0x66}, []byte("opaque")...)
	withOpaqueTag := wrap(0x84, parts[0], opaqueTagUnprot, parts[2], parts[3])
	parsedOpaque, err := checkpointFromStatement(withOpaqueTag)
	require.NoError(t, err)
	opaqueContent, ok := signedContent(withOpaqueTag)
	require.True(t, ok)
	assert.Equal(t, got, opaqueContent)
	assert.True(t, repeatsSigned([]Checkpoint{stated[2], parsedOpaque}))

	for name, stmt := range map[string][]byte{
		"duplicate key in unprotected header": wrap(0x84, parts[0], dupUnprot, parts[2], parts[3]),
		"duplicate key in protected header":   wrap(0x84, dupProt, parts[1], parts[2], parts[3]),
		"duplicate key in payload":            wrap(0x84, parts[0], parts[1], dupPayload, parts[3]),
		"indefinite-length outer array":       wrap(0x9f, parts[0], parts[1], parts[2], parts[3], 0xff),
		"indefinite-length unprotected map":   wrap(0x84, parts[0], []byte{0xbf, 0xff}, parts[2], parts[3]),
		"indefinite-length protected map":     wrap(0x84, indefProt, parts[1], parts[2], parts[3]),
		"indefinite-length payload map":       wrap(0x84, parts[0], parts[1], indefPayload, parts[3]),
		"null protected header map":           wrap(0x84, bstr([]byte{0xf6}), parts[1], parts[2], parts[3]),
		"null payload map":                    wrap(0x84, parts[0], parts[1], bstr([]byte{0xf6}), parts[3]),
		"null unprotected header":             wrap(0x84, parts[0], []byte{0xf6}, parts[2], parts[3]),
	} {
		t.Run(name, func(t *testing.T) {
			content, ok := signedContent(stmt)
			assert.False(t, ok)
			assert.Nil(t, content)
		})
	}
}

// unreadable is cp with a statement the strict decoder refuses.
func unreadable(cp Checkpoint) Checkpoint {
	cp.Statement = append(append([]byte(nil), cp.Statement...), 0x00)
	return cp
}

func TestStoresKeepAnUnreadableStatementUnderAHeldID(t *testing.T) {
	ctx := context.Background()
	_, stated, _, _, _ := equalSizeVector(t)
	fixture := newShelfFixture(t)
	bad := unreadable(stated[0])
	_, ok := signedContent(bad.Statement)
	require.False(t, ok)
	for name, open := range map[string]func(string) (Store, error){
		"file":    func(dir string) (Store, error) { return OpenFileStore(dir) },
		"indexed": func(dir string) (Store, error) { return OpenIndexedFileStore(dir) },
		"sqlite": func(string) (Store, error) {
			shelf, err := OpenSQLiteShelf(ctx, fixture.cfg)
			if err != nil {
				return nil, err
			}
			return shelfStore{&sqliteStore{db: shelf.db, bookID: "unreadable"}, shelf}, nil
		},
	} {
		held, err := open(t.TempDir())
		require.NoError(t, err, name)
		empty := stated[0]
		empty.Statement = nil
		for _, cp := range []Checkpoint{stated[0], bad, bad, stated[0], empty, empty} {
			require.NoError(t, held.PutCheckpoint(ctx, cp), name)
		}
		got, err := held.Checkpoints(ctx)
		require.NoError(t, err, name)
		require.Len(t, got, 3, name)
		assert.Equal(t, bad.Statement, got[1].Statement, name)
		assert.Empty(t, got[2].Statement, name)
		require.NoError(t, held.Release(), name)
	}
}
