// SPDX-License-Identifier: Apache-2.0

package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// G06: witnessing a tick a second time keeps the first stored receipt on
// cadence_ticks (COALESCE(receipt, ?)) while still recording both receipts in
// shelf_receipts, for both tree ticks and stamp ticks.
func TestWitnessedKeepsFirstReceiptOnRepeatedWitnessing(t *testing.T) {
	ctx := t.Context()
	t1 := tickTime.Add(2 * time.Minute).Truncate(time.Second)
	t2 := tickTime.Add(4 * time.Minute).Truncate(time.Second)

	t.Run("tree tick", func(t *testing.T) {
		shelf := newShelfFixture(t).open(t)
		c, _ := newCadence(t, shelf)
		a := mustOpenBook(t, shelf, "deal/a")
		mustAppend(t, a, observation("s", "1"))
		tick := mustTick(t, c, tickTime)

		r1 := receiptAt(t, tick.Checkpoint, testWitnessURL, t1)
		r2 := receiptAt(t, tick.Checkpoint, otherWitnessURL, t2)
		check1, err := c.Witnessed(ctx, tick.N, r1)
		require.NoError(t, err)
		require.Equal(t, WitnessVerified, check1.State)
		check2, err := c.Witnessed(ctx, tick.N, r2)
		require.NoError(t, err)
		require.Equal(t, WitnessVerified, check2.State)

		stored, err := c.Get(ctx, tick.N)
		require.NoError(t, err)
		require.NotNil(t, stored.Receipt)
		assert.Equal(t, r1, *stored.Receipt, "cadence_ticks.receipt must keep the first receipt")

		held, err := c.Receipts(ctx, tick.Checkpoint)
		require.NoError(t, err)
		assert.Len(t, held, 2)
	})

	t.Run("stamp tick", func(t *testing.T) {
		shelf := newShelfFixture(t).open(t)
		c, values := newStampCadence(t, shelf)
		a := mustOpenBook(t, shelf, "deal/a")
		mustAppend(t, a, observation("s", "1"))
		values.set("deal/a", `{"s":1}`)
		require.NoError(t, c.Migrate(ctx, tickTime))
		res, err := c.Stamp(ctx, tickTime.Add(10*time.Minute))
		require.NoError(t, err)
		require.True(t, res.Ticked)

		r1 := receiptAt(t, res.Tick.Checkpoint, testWitnessURL, t1)
		r2 := receiptAt(t, res.Tick.Checkpoint, otherWitnessURL, t2)
		check1, err := c.Witnessed(ctx, res.Tick.N, r1)
		require.NoError(t, err)
		require.Equal(t, WitnessVerified, check1.State)
		check2, err := c.Witnessed(ctx, res.Tick.N, r2)
		require.NoError(t, err)
		require.Equal(t, WitnessVerified, check2.State)

		stored, err := c.Get(ctx, res.Tick.N)
		require.NoError(t, err)
		require.NotNil(t, stored.Receipt)
		assert.Equal(t, r1, *stored.Receipt, "cadence_ticks.receipt must keep the first receipt")

		held, err := c.Receipts(ctx, res.Tick.Checkpoint)
		require.NoError(t, err)
		assert.Len(t, held, 2)
	})
}

// G08 (ImportLegacy): trailing slashes on TSURL are stripped before storing
// and verifying, and any missing receipt part (including a slash-only URL) is
// refused with the exact ErrInvalid reason before any state changes.
func TestImportLegacyReceiptURLNormalizationAndEmptyFields(t *testing.T) {
	ctx := t.Context()

	t.Run("trailing slashes stripped before storing", func(t *testing.T) {
		l := newLegacyFixture(t, "deal/a")
		r := *l.ticks[0].Receipt
		r.TSURL = testWitnessURL + "///"
		l.ticks[0].Receipt = &r

		require.NoError(t, l.c.ImportLegacy(ctx, LegacyCadence{Logs: l.logs(), Ticks: l.ticks}))

		stored, err := l.c.Get(ctx, 1)
		require.NoError(t, err)
		require.NotNil(t, stored.Receipt)
		assert.Equal(t, testWitnessURL, stored.Receipt.TSURL)

		held, err := l.c.Receipts(ctx, l.ticks[0].Checkpoint)
		require.NoError(t, err)
		require.Len(t, held, 1)
		assert.Equal(t, testWitnessURL, held[0].TSURL)
	})

	for _, tc := range []struct {
		name   string
		mutate func(*WitnessReceipt)
	}{
		{"empty ts_url", func(r *WitnessReceipt) { r.TSURL = "" }},
		{"slash-only ts_url", func(r *WitnessReceipt) { r.TSURL = "///" }},
		{"empty entry_hash", func(r *WitnessReceipt) { r.EntryHash = "" }},
		{"empty receipt", func(r *WitnessReceipt) { r.Receipt = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLegacyFixture(t, "deal/a")
			r := *l.ticks[0].Receipt
			tc.mutate(&r)
			l.ticks[0].Receipt = &r

			err := l.c.ImportLegacy(ctx, LegacyCadence{Logs: l.logs(), Ticks: l.ticks})
			require.ErrorIs(t, err, ErrInvalid)
			want := fmt.Sprintf("evidencerequest: invalid: witnessed legacy tick at entry %d needs its receipt, its entry hash and its witness's URL", l.ticks[0].EntrySeq)
			assert.Equal(t, want, err.Error())
			assert.Zero(t, countRows(t, l.shelf, `SELECT COUNT(*) FROM cadence_ticks`))
		})
	}
}

// G08 (VerifyWitnessReceiptTime): trailing slashes on TSURL are stripped
// before verification, and any missing part (including a slash-only URL)
// returns WitnessInvalid with its exact reason and no error.
func TestVerifyWitnessReceiptTimeTrailingSlashAndEmptyFields(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	dir := testWitnesses(t)
	tick := mustTick(t, c, tickTime)
	iat := tickTime.Add(5 * time.Minute).Truncate(time.Second)

	t.Run("trailing slashes stripped", func(t *testing.T) {
		r := receiptAt(t, tick.Checkpoint, testWitnessURL, iat)
		r.TSURL += "///"
		check, keyID, at, ok, err := VerifyWitnessReceiptTime(tick.Checkpoint, r, dir)
		require.NoError(t, err)
		assert.Equal(t, WitnessVerified, check.State)
		assert.NotEmpty(t, keyID)
		assert.True(t, ok)
		assert.True(t, at.Equal(iat))
	})

	wantCheck := WitnessCheck{
		State:  WitnessInvalid,
		Reason: "a receipt needs its receipt, its entry hash and its witness's URL",
	}
	for _, tc := range []struct {
		name   string
		mutate func(*WitnessReceipt)
	}{
		{"empty ts_url", func(r *WitnessReceipt) { r.TSURL = "" }},
		{"slash-only ts_url", func(r *WitnessReceipt) { r.TSURL = "///" }},
		{"empty entry_hash", func(r *WitnessReceipt) { r.EntryHash = "" }},
		{"empty receipt", func(r *WitnessReceipt) { r.Receipt = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := receiptAt(t, tick.Checkpoint, testWitnessURL, iat)
			tc.mutate(&r)
			check, keyID, at, ok, err := VerifyWitnessReceiptTime(tick.Checkpoint, r, dir)
			require.NoError(t, err)
			assert.Equal(t, wantCheck, check)
			assert.Empty(t, keyID)
			assert.True(t, at.IsZero())
			assert.False(t, ok)
		})
	}
}

// G07 (ImportLegacy): when a legacy log's unchanged checkpoint is already
// named at tick 1 and re-witnessed at tick 5 across a multi-tick gap (ticks 3
// and 4 without that log), ImportLegacy snapshots the old name before
// updating cadence_witnessed so stripSuperseded crosses the gap down to tick 1.
func TestImportLegacyCrossesMultiTickGapToOldName(t *testing.T) {
	ctx := t.Context()
	l := newLegacyFixture(t, "deal/a", "deal/b")
	resetPruneMarker(t, l.shelf)

	// Build 5 ticks from the fixture's 2 ticks: tick 1 witnessed (names deal/a
	// at tick 1), tick 2 carries deal/a, ticks 3 and 4 omit deal/a (a gap over
	// several ticks), and tick 5 carries deal/a again with the same checkpoint.
	t1 := l.ticks[0]
	t2 := l.ticks[1]
	makeGapTick := func(base CadenceTick, seq uint64, offset time.Duration) CadenceTick {
		cp := base
		cp.N = 0
		cp.EntrySeq = seq
		cp.At = base.At.Add(offset)
		cp.DueNext = base.DueNext.Add(offset)
		cp.Witnessed, cp.Receipt = false, nil
		cp.Leaves = TickLeaves{
			FillerIndex: base.Leaves.FillerIndex,
			FillerNonce: base.Leaves.FillerNonce,
			Deals:       map[string]TickLeaf{"deal/b": base.Leaves.Deals["deal/b"]},
		}
		return cp
	}
	t3 := makeGapTick(t2, t2.EntrySeq+1, 10*time.Minute)
	t4 := makeGapTick(t2, t2.EntrySeq+2, 20*time.Minute)
	t5 := t2
	t5.N = 0
	t5.EntrySeq = t2.EntrySeq + 3
	t5.At = t2.At.Add(30 * time.Minute)
	t5.DueNext = t2.DueNext.Add(30 * time.Minute)
	t5.Witnessed, t5.Receipt = false, nil

	ticks := []CadenceTick{t1, t2, t3, t4, t5}
	require.NoError(t, l.c.ImportLegacy(ctx, LegacyCadence{Logs: l.logs(), Ticks: ticks}))
	require.Equal(t, []uint64{1, 2, 5}, leafCopies(t, l.c, "deal/a"))

	// Now witness tick 5 and re-import: the walk must cross the gap at ticks 3
	// and 4 down to the old name (tick 1), stripping ticks 1 and 2.
	witnessLegacy(t, &ticks[4])
	require.NoError(t, l.c.ImportLegacy(ctx, LegacyCadence{Logs: l.logs(), Ticks: ticks}))
	assert.Equal(t, []uint64{5}, leafCopies(t, l.c, "deal/a"))
	assert.True(t, inEffect(t, l.shelf))
}

// G07 (Witnessed): for a tree tick carrying multiple ended deals, Witnessed
// deletes a deal from cadence_live inside the same per-deal pass as its
// cadence_witnessed upsert, before upserting the next deal. With a trigger
// aborting the first cadence_live delete and another aborting the second
// cadence_witnessed insert, the delete trigger fires first regardless of map
// iteration order.
func TestWitnessedWriteOrderPerDeal(t *testing.T) {
	ctx := t.Context()
	shelf := newShelfFixture(t).open(t)
	c, e := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	b := mustOpenBook(t, shelf, "deal/b")
	mustAppend(t, a, observation("s", "1"))
	mustAppend(t, b, observation("s", "2"))
	tick := mustTick(t, c, tickTime)
	e.logs["deal/a"] = true
	e.logs["deal/b"] = true

	_, err := shelf.db.ExecContext(ctx, `
		CREATE TRIGGER fail_live_delete BEFORE DELETE ON cadence_live
		BEGIN
			SELECT RAISE(ABORT, 'live_delete_trigger');
		END;
		CREATE TRIGGER fail_second_witnessed_insert BEFORE INSERT ON cadence_witnessed
		WHEN (SELECT COUNT(*) FROM cadence_witnessed) >= 1
		BEGIN
			SELECT RAISE(ABORT, 'second_witnessed_insert_trigger');
		END;
	`)
	require.NoError(t, err)

	r := receiptAt(t, tick.Checkpoint, testWitnessURL, tickTime.Add(2*time.Minute).Truncate(time.Second))
	_, err = c.Witnessed(ctx, tick.N, r)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "live_delete_trigger")
	assert.NotContains(t, err.Error(), "second_witnessed_insert_trigger")
}
