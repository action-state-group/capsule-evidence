// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// timedOutError is what a delivery that reached the witness and timed out
// stores (classifySubmitError).
const timedOutError = "witness returned HTTP 503: " + WitnessTimedOut

// storeRow replaces the stored row at its size with edit's result.
func storeRow(t *testing.T, store *memory.Store, size uint64, edit func(*cll.WitnessState)) cll.WitnessState {
	t.Helper()
	current, e := store.GetWitness(t.Context(), "service-test", size)
	require.NoError(t, e)
	next := current
	edit(&next)
	// A row stored by this build carries its marks in the field; the
	// fixtures spell them in LastError, whose text is then never read.
	if next.LastError != current.LastError {
		next.Marks = legacyMarks(next.LastError).toMarks()
	}
	require.NoError(t, store.CommitWitness(t.Context(), current.Attempts, next))
	return next
}

// timedOutRow stores the row at size 1 as timed out after one attempt, its
// next attempt an hour away, as a long backoff leaves it; at is the
// recorded time of its attempt, none when zero.
func timedOutRow(t *testing.T, store *memory.Store, at time.Time) cll.WitnessState {
	t.Helper()
	return storeRow(t, store, 1, func(w *cll.WitnessState) {
		w.Attempts, w.Permanent = 1, false
		w.LastError = timedOutError
		w.Marks = legacyMarks(w.LastError).toMarks()
		if !at.IsZero() {
			w.LastError = legacyTimedOutAt(w.LastError, at)
			w.Marks = legacyMarks(w.LastError).toMarks()
		}
		w.NextAttemptAt = time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	})
}

func TestRearmTimedOut(t *testing.T) {
	now := time.Date(2026, 12, 1, 11, 26, 30, 0, time.UTC)
	cases := map[string]struct {
		at  time.Time
		due bool
	}{
		"no recorded attempt time (an earlier build)": {time.Time{}, true},
		"tried a minute ago":                          {now.Add(-continuityRetryGap), true},
		"tried within the minute":                     {now.Add(-continuityRetryGap + time.Second), false},
		"tried just now":                              {now, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, store, _, _ := witnessReceiptFixture(t)
			defer func() { require.NoError(t, store.Close()) }()
			stored := timedOutRow(t, store, c.at)
			got, e := RearmTimedOut(t.Context(), store, stored, now)
			require.NoError(t, e)
			saved, e := store.GetWitness(t.Context(), "service-test", 1)
			require.NoError(t, e)
			assert.Equal(t, got, saved)
			assert.Equal(t, stored.Attempts, saved.Attempts, "re-arming records no attempt")
			assert.Equal(t, stored.LastError, saved.LastError)
			if c.due {
				assert.Equal(t, now, saved.NextAttemptAt)
			} else {
				assert.Equal(t, stored, saved, "left on its backoff")
			}
		})
	}
}

// Only a pending timed-out row is re-armed: an unreached witness, a refusal
// failed for good, a receipted row and a row already due are left alone.
func TestRearmTimedOutLeavesOtherRows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]func(*cll.WitnessState){
		"not reached": func(w *cll.WitnessState) {
			w.LastError = "witness returned HTTP 503: " + WitnessNotReached
			w.Marks = legacyMarks(w.LastError).toMarks()
		},
		"failed for good": func(w *cll.WitnessState) {
			w.Permanent = true
		},
		"receipted": func(w *cll.WitnessState) {
			w.Receipt = &cll.WitnessReceiptState{Bytes: []byte{1}}
		},
		"already due": func(w *cll.WitnessState) { w.NextAttemptAt = now.Add(-time.Minute) },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			_, store, _, _ := witnessReceiptFixture(t)
			defer func() { require.NoError(t, store.Close()) }()
			stored := timedOutRow(t, store, time.Time{})
			edit(&stored)
			got, e := RearmTimedOut(t.Context(), store, stored, now)
			require.NoError(t, e)
			assert.Equal(t, stored, got)
		})
	}
}

func TestRearmTimedOutLog(t *testing.T) {
	_, store, _, _ := witnessReceiptFixture(t)
	defer func() { require.NoError(t, store.Close()) }()
	timedOutRow(t, store, time.Time{})
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, RearmTimedOutLog(t.Context(), store, "other-service", now))
	saved, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.True(t, saved.NextAttemptAt.After(now), "another witness's rows are left alone")
	require.NoError(t, RearmTimedOutLog(t.Context(), store, "service-test", now))
	saved, e = store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, now, saved.NextAttemptAt)
}

// A timed-out attempt is stored with the time it is recorded; a re-arm,
// which records no attempt, keeps the stored time.
func TestCommitWitnessRecordsTimedOutAt(t *testing.T) {
	_, store, _, _ := witnessReceiptFixture(t)
	defer func() { require.NoError(t, store.Close()) }()
	clock := time.Date(2026, 12, 1, 11, 25, 49, 500, time.UTC)
	witnessClock = func() time.Time { return clock }
	t.Cleanup(func() { witnessClock = time.Now })
	view := selectedWitness{WitnessStateStore: store, id: "service-test", size: 1}
	current, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	next := current
	next.Attempts++
	next.LastError = timedOutError
	// The submitter's classification of the request is what marks the row.
	view, submitter := view.recording(failingSubmitter{classifySubmitError(context.DeadlineExceeded, true)})
	_, _ = submitter.Submit(t.Context(), current.Checkpoint)
	require.NoError(t, view.CommitWitness(t.Context(), current.Attempts, next))
	saved, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, timedOutError, saved.LastError, "the cause is stored as the runner gave it")
	require.NotNil(t, saved.Marks.TimedOutAt)
	assert.Equal(t, time.Date(2026, 12, 1, 11, 25, 50, 0, time.UTC), *saved.Marks.TimedOutAt)

	clock = clock.Add(time.Hour)
	rearmed := saved
	rearmed.NextAttemptAt = clock
	require.NoError(t, view.CommitWitness(t.Context(), saved.Attempts, rearmed))
	kept, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, saved.LastError, kept.LastError)
	assert.Equal(t, saved.Marks, kept.Marks, "a re-arm keeps the recorded time")
}

// cll checkpoint publish (DeliverWitness) is a delivery on request: a
// timed-out row on a long backoff is sent again at once. A tick
// (DeliverWitnessBy) leaves it on its backoff.
func TestDeliverWitnessRetriesATimedOutRow(t *testing.T) {
	for name, c := range map[string]struct {
		deliver  func(*testing.T, Profile, *memory.Store) (cll.WitnessState, error)
		attempts uint32
	}{
		"on request": {func(t *testing.T, p Profile, s *memory.Store) (cll.WitnessState, error) {
			return DeliverWitness(t.Context(), p, s, "service-test", 1)
		}, 2},
		"tick": {func(t *testing.T, p Profile, s *memory.Store) (cll.WitnessState, error) {
			return DeliverWitnessBy(t.Context(), p, s, "service-test", 1, time.Time{})
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			p, store, _, _ := witnessReceiptFixture(t)
			defer func() { require.NoError(t, store.Close()) }()
			// Not reached, so the attempt ends at once.
			p.Checkpoint.Endpoint = "https://127.0.0.1:1"
			stored := timedOutRow(t, store, time.Now().UTC().Add(-2*continuityRetryGap))
			state, e := c.deliver(t, p, store)
			require.NoError(t, e)
			assert.Equal(t, c.attempts, state.Attempts)
			if c.attempts == 1 {
				assert.Equal(t, stored, state)
			}
		})
	}
}

// A caller that keeps asking for a timed-out row reaches a slow witness at
// most once a minute, and a tick between its asks does not reach it at all.
func TestTimedOutRowRetriedAtMostOnceAMinute(t *testing.T) {
	shortBudgetFloor(t, 50*time.Millisecond)
	var requests atomic.Int32
	p, store, _, _ := witnessReceiptFixture(t)
	defer func() { require.NoError(t, store.Close()) }()
	p.Checkpoint.Endpoint = hangingWitness(t, func(http.ResponseWriter, *http.Request) bool {
		requests.Add(1)
		return false
	}).URL
	ask := func() cll.WitnessState {
		t.Helper()
		state, e := deliverWitness(t.Context(), p, store, "service-test", 1, time.Now().Add(300*time.Millisecond), true)
		require.NoError(t, e)
		return state
	}
	tick := func() {
		t.Helper()
		_, e := DeliverWitnessBy(t.Context(), p, store, "service-test", 1, time.Now().Add(300*time.Millisecond))
		require.NoError(t, e)
	}
	// longBackoff moves the row's next attempt an hour out, as a backoff
	// after many timeouts leaves it; earlier moves its recorded attempt
	// time back by d.
	longBackoff := func(earlier time.Duration) {
		storeRow(t, store, 1, func(w *cll.WitnessState) {
			at := marksOf(*w).timedOutAt
			require.False(t, at.IsZero())
			moved := at.Add(-earlier)
			w.Marks.TimedOutAt = &moved
			w.NextAttemptAt = time.Now().UTC().Add(time.Hour).Truncate(time.Second)
		})
	}

	state := ask()
	assert.Equal(t, int32(1), requests.Load())
	reason, _ := WitnessPendingReason(state, p.Checkpoint.Endpoint)
	require.Equal(t, "witness_timeout", reason)
	longBackoff(0)

	tick()
	assert.Equal(t, int32(1), requests.Load(), "a tick keeps the backoff")
	ask()
	assert.Equal(t, int32(1), requests.Load(), "not again within the minute")

	longBackoff(continuityRetryGap + 2*time.Second)
	tick()
	assert.Equal(t, int32(1), requests.Load(), "a tick keeps the backoff after the minute too")
	state = ask()
	assert.Equal(t, int32(2), requests.Load(), "asked again after the minute")
	assert.Equal(t, uint32(2), state.Attempts)
	longBackoff(0)
	ask()
	assert.Equal(t, int32(2), requests.Load(), "and not again within the next minute")
}

func TestWitnessTimedOutTextSaysARequestRetries(t *testing.T) {
	assert.Equal(t, "pending: the witness was reached but its answer did not come in time, so the witness or the network to it is slow; "+WitnessRetryText()+" Publishing the checkpoint on request (for example `capsulectl cll checkpoint publish`) tries it again without that wait, once a minute has passed since the last try.", WitnessTimedOutText())
}

// timeoutSubmitter records each checkpoint it is given and times out on
// each after reaching the witness, classified as the CLI's submitters do.
type timeoutSubmitter struct{ submitted [][]byte }

func (s *timeoutSubmitter) Submit(_ context.Context, b []byte) (witness.Receipt, error) {
	s.submitted = append(s.submitted, b)
	return witness.Receipt{}, classifySubmitError(context.DeadlineExceeded, true)
}

// A delivery on request re-arms the timed-out rows it would send, the
// selection and older rows, and no newer row. An older row that times out
// again holds the selection, which stays due with no attempt recorded, and
// a later ask does not postpone it.
func TestRearmTimedOutRowsUpToTheSelection(t *testing.T) {
	store, rows := checkpointRows(t, 3)
	later := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	for _, r := range rows {
		storeRow(t, store, r.CheckpointSize, func(w *cll.WitnessState) {
			w.Attempts, w.LastError, w.NextAttemptAt = 1, timedOutError, later
			w.Marks = legacyMarks(w.LastError).toMarks()
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, rearmTimedOutRows(t.Context(), store, "service-test", rows[1].CheckpointSize, now))
	submitter := &timeoutSubmitter{}
	got, e := deliverSelected(t.Context(), store, "service-test", rows[1].CheckpointSize, submitter, acceptAll{}, nil, now, time.Time{})
	require.NoError(t, e)
	assert.Equal(t, [][]byte{rows[0].Checkpoint}, submitter.submitted, "the oldest goes first and holds the rest")
	older, e := store.GetWitness(t.Context(), "service-test", rows[0].CheckpointSize)
	require.NoError(t, e)
	assert.Equal(t, uint32(2), older.Attempts)
	assert.False(t, marksOf(older).timedOutAt.IsZero(), "the attempt time is recorded")
	assert.Equal(t, uint32(1), got.Attempts, "the selection was not sent")
	assert.Equal(t, timedOutError, got.LastError)
	assert.Equal(t, now, got.NextAttemptAt)

	require.NoError(t, rearmTimedOutRows(t.Context(), store, "service-test", rows[1].CheckpointSize, now.Add(10*time.Second)))
	again, e := store.GetWitness(t.Context(), "service-test", rows[1].CheckpointSize)
	require.NoError(t, e)
	assert.Equal(t, now, again.NextAttemptAt, "a later ask does not postpone it")
	newer, e := store.GetWitness(t.Context(), "service-test", rows[2].CheckpointSize)
	require.NoError(t, e)
	assert.Equal(t, later, newer.NextAttemptAt, "a newer row is left alone")
}

// Once the witness is back, a delivery on request delivers a timed-out
// selection and the timed-out predecessor it chains on, oldest first, on a
// store that cannot list its rows (a plugin's), as DeliverWitness composes
// rearmTimedOutRows and deliverSelected.
func TestTimedOutRowsDeliveredOnRequestAfterRecovery(t *testing.T) {
	logStore, rows := checkpointRows(t, 2)
	store := rowsOnly{logStore}
	later := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	for _, r := range rows {
		storeRow(t, logStore, r.CheckpointSize, func(w *cll.WitnessState) {
			w.Attempts, w.NextAttemptAt = 1, later
			w.LastError = legacyTimedOutAt(timedOutError, time.Now().UTC().Add(-2*continuityRetryGap))
			w.Marks = legacyMarks(w.LastError).toMarks()
		})
	}
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, rearmTimedOutRows(t.Context(), store, "service-test", rows[1].CheckpointSize, now))
	submitter := &continuitySubmitter{t: t}
	got, e := deliverSelected(t.Context(), store, "service-test", rows[1].CheckpointSize, submitter, acceptAll{}, nil, now, time.Time{})
	require.NoError(t, e)
	assert.Equal(t, [][]byte{rows[0].Checkpoint, rows[1].Checkpoint}, submitter.accepted)
	for _, r := range rows {
		saved, e := store.GetWitness(t.Context(), "service-test", r.CheckpointSize)
		require.NoError(t, e)
		require.NotNil(t, saved.Receipt, "size %d", r.CheckpointSize)
		assert.Empty(t, saved.LastError, "no longer timed out")
		assert.False(t, timedOutPending(saved))
	}
	assert.NotNil(t, got.Receipt)
}

// The answered status and the effective finality are read from a stored row
// without parsing the pending text (capsule-cli#703). Finality is whether the
// row is ever sent again, not the stored Permanent flag: a legacy 403 and a
// first continuity refusal are stored as permanent and still retried.
func TestWitnessAnsweredStatusAndNotRetried(t *testing.T) {
	tip := fmt.Sprintf("; the witness last accepted mmr_size 7 root %s", strings.Repeat("ab", 32))
	refused := "witness returned HTTP 400: " + WitnessFailureBody(409)
	cases := []struct {
		name       string
		state      cll.WitnessState
		status     int
		notRetried bool
	}{
		{"not sent yet", cll.WitnessState{}, 0, false},
		{"not reached", cll.WitnessState{Attempts: 1, LastError: "witness returned HTTP 503: " + WitnessNotReached}, 0, false},
		{"timed out", cll.WitnessState{Attempts: 1, LastError: "witness returned HTTP 503: " + WitnessTimedOut}, 0, false},
		{"retryable answer wrapped in a 503", cll.WitnessState{Attempts: 1, LastError: "witness returned HTTP 503: " + WitnessFailureBody(429)}, 429, false},
		{"legacy pre-#335 text", cll.WitnessState{Attempts: 1, LastError: "the witness answered HTTP 500"}, 500, false},
		{"legacy 403 stored as permanent", cll.WitnessState{Attempts: 1, Permanent: true, LastError: "witness returned HTTP 400: the witness answered HTTP 403"}, 403, false},
		{"permanent without a status", cll.WitnessState{Attempts: 1, Permanent: true, LastError: "checkpoint delivery failed"}, 0, true},
		{"permanent 400", cll.WitnessState{Attempts: 1, Permanent: true, LastError: "witness returned HTTP 400: " + WitnessFailureBody(400)}, 400, true},
		{"first 409", cll.WitnessState{Attempts: 1, Permanent: true, LastError: refused + tip}, 409, false},
		{"409 re-armed, due again", cll.WitnessState{Attempts: 1, LastError: refused + tip + witnessRearmed}, 409, false},
		{"409 refused again, re-anchor due", cll.WitnessState{Attempts: 2, Permanent: true, LastError: refused + tip + witnessRearmed}, 409, false},
		{"409 refused again, no tip to re-anchor from", cll.WitnessState{Attempts: 2, Permanent: true, LastError: refused + witnessRearmed}, 409, true},
		{"409 sent again once its predecessor was taken", cll.WitnessState{Attempts: 2, LastError: refused + tip + witnessRearmed + witnessResent}, 409, false},
		{"409 not re-anchored", cll.WitnessState{Attempts: 3, Permanent: true, LastError: refused + tip + witnessRearmed + witnessNotReanchored + "a later checkpoint was delivered."}, 409, true},
		{"409 re-anchored", cll.WitnessState{Attempts: 3, Permanent: true, LastError: refused + tip + witnessRearmed + witnessReanchored}, 409, true},
		{"delivered", cll.WitnessState{Attempts: 1, Permanent: true, LastError: refused, Receipt: &cll.WitnessReceiptState{}}, 409, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.status, WitnessAnsweredStatus(c.state))
			assert.Equal(t, c.notRetried, WitnessNotRetried(c.state))
			if c.state.Receipt != nil {
				return
			}
			// For every row a delivery stores, the pending text says "not
			// delivered" exactly when the row is not retried.
			_, text := WitnessPendingReason(c.state, testWitness)
			assert.Equal(t, c.notRetried, strings.HasPrefix(text, WitnessNotDelivered), text)
		})
	}
}

// A status the recorded error does not carry as exactly three digits, or one
// outside 100-599, reads as none; the first recorded answer is the one read.
func TestWitnessAnsweredStatusNone(t *testing.T) {
	assert.Zero(t, WitnessAnsweredStatus(cll.WitnessState{LastError: "answered HTTP 42"}))
	assert.Zero(t, WitnessAnsweredStatus(cll.WitnessState{LastError: "the witness answered HTTP 000"}))
	assert.Zero(t, WitnessAnsweredStatus(cll.WitnessState{LastError: "the witness answered HTTP 4090"}))
	assert.Equal(t, 409, WitnessAnsweredStatus(cll.WitnessState{LastError: WitnessFailureBody(409) + "; then answered HTTP 500"}), "the first recorded answer")
}

// legacyRearmed, legacyTimedOutAt are the rows an earlier build stored: the
// marks in the free text of LastError.
func legacyRearmed(lastError string) string { return lastError + witnessRearmed }

func legacyTimedOutAt(lastError string, at time.Time) string {
	lastError = witnessTimedOutMark.ReplaceAllString(lastError, "")
	return lastError + "; timed out at " + at.UTC().Format(time.RFC3339)
}

// recordedRunner is a delivery runner wired as deliverSelected wires it: the
// submitter's classification becomes the marks of a failed attempt.
func recordedRunner(view selectedWitness, submitter witness.Submitter, verifier witness.Verifier) (*witness.DeliveryRunner, error) {
	view, recorded := view.recording(submitter)
	return witness.NewDeliveryRunner(witness.DefaultDeliveryConfig(), view, map[string]witness.Submitter{"service-test": recorded}, map[string]witness.Verifier{"service-test": verifier})
}

// failingSubmitter fails every request with its error.
type failingSubmitter struct{ err error }

func (f failingSubmitter) Submit(context.Context, []byte) (witness.Receipt, error) {
	return witness.Receipt{}, f.err
}

// hostileCauses are verification errors a receipt decoder could produce that
// quote the words every mark is read from: a receipt can make its own error
// say anything it names, a duplicate-key error naming the key included.
var hostileCauses = map[string]string{
	"not reached":     "cbor: duplicate map key " + WitnessNotReached,
	"timed out":       "cbor: duplicate map key " + WitnessTimedOut,
	"answered 403":    "cbor: duplicate map key checkpoint submission failed (answered HTTP 403); response details suppressed",
	"answered 409":    "cbor: duplicate map key answered HTTP 409" + "; the witness last accepted mmr_size 1 root " + strings.Repeat("ab", 32),
	"re-armed":        "cbor: duplicate map key answered HTTP 409" + witnessRearmed,
	"re-anchored":     "cbor: duplicate map key answered HTTP 409" + witnessRearmed + witnessReanchored,
	"not re-anchored": "cbor: duplicate map key answered HTTP 409" + witnessRearmed + witnessNotReanchored + "x.",
	"resent":          "cbor: duplicate map key" + witnessResent,
	"timed out at":    "cbor: duplicate map key" + WitnessTimedOut + "; timed out at 2026-12-01T11:25:50Z",
}

type okSubmitter struct{}

func (okSubmitter) Submit(context.Context, []byte) (witness.Receipt, error) {
	return witness.Receipt{}, nil
}

type rejectingVerifier struct{ text string }

func (v rejectingVerifier) Verify([]byte, witness.Receipt) error { return errors.New(v.text) }

// A receipt whose verification error quotes a mark's words leaves the row
// without that mark: it is a failed delivery with that cause, not a network
// failure, a retry, or a re-anchored row, and `cll checkpoint publish` (its
// outcome) fails with it.
func TestAReceiptErrorQuotingAMarkIsNotAMark(t *testing.T) {
	for name, cause := range hostileCauses {
		t.Run(name, func(t *testing.T) {
			store, rows := checkpointRows(t, 1)
			got, e := deliverSelected(t.Context(), store, "service-test", rows[0].CheckpointSize, okSubmitter{}, rejectingVerifier{cause}, nil, time.Now().UTC(), time.Time{})
			require.NoError(t, e)
			assert.Equal(t, cause, got.LastError, "the cause is kept as it came")
			assert.True(t, got.Permanent)
			assert.Equal(t, rowMarks{}, marksOf(got), "no mark comes from the cause's text")
			assert.Zero(t, WitnessAnsweredStatus(got))
			assert.False(t, rearmable(got))
			assert.False(t, reanchored(got))
			assert.False(t, reanchorDue(got))
			assert.False(t, timedOutPending(got))
			assert.True(t, failedForGood(got))
			reason, _ := WitnessPendingReason(got, testWitness)
			assert.Equal(t, "witness_error", reason)
			failure, _ := WitnessFailure("hr", testWitness, got)
			assert.Equal(t, "witness_error", failure)
			err := deliveryOutcome("detail", got)
			require.Error(t, err)
			assert.ErrorIs(t, err, errDeliveryFailed, "publish does not end without a receipt")
		})
	}
}

// A 4096-byte cause is stored whole beside the marks it later gets: the
// re-arm, resent and re-anchor marks, and the refusal's own status and tip,
// never replace or cut it.
func TestAMarkNeverEditsTheCause(t *testing.T) {
	cause := strings.Repeat("c", cll.MaxReasonBytes)
	store, rows := checkpointRows(t, 1)
	storeRow(t, store, rows[0].CheckpointSize, func(w *cll.WitnessState) { w.Attempts, w.Permanent, w.LastError = 1, true, cause })
	row := storeRow(t, store, rows[0].CheckpointSize, func(w *cll.WitnessState) {
		w.Marks = rowMarks{status: "409", rearmed: true, hasTip: true, tipSize: 3, tipRoot: strings.Repeat("ab", 32)}.toMarks()
	})
	// A retry that fails verification keeps the re-arm mark and the cause.
	view := selectedWitness{WitnessStateStore: store, id: "service-test", size: row.CheckpointSize}
	runner, e := recordedRunner(view, okSubmitter{}, rejectingVerifier{cause})
	require.NoError(t, e)
	due := row
	due.Permanent, due.NextAttemptAt = false, time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	require.NoError(t, store.CommitWitness(t.Context(), row.Attempts, due))
	_, e = runner.RunOnce(t.Context(), time.Now().UTC(), 1)
	require.NoError(t, e)
	saved, e := store.GetWitness(t.Context(), "service-test", row.CheckpointSize)
	require.NoError(t, e)
	assert.Equal(t, cause, saved.LastError)
	assert.Len(t, saved.LastError, cll.MaxReasonBytes)
	assert.True(t, marksOf(saved).rearmed, "the re-arm mark survives the new attempt")

	// Marks added to a long cause leave it as it is.
	marked := withMarks(saved, func(m *rowMarks) {
		m.resent, m.notReanchored, m.notReanchoredReason = true, true, "the witness refused the re-anchor (HTTP 422)"
	})
	assert.Equal(t, cause, marked.LastError)
	m := marksOf(marked)
	assert.True(t, m.rearmed && m.resent && m.notReanchored)
}

// Rows an earlier build stored keep their marks in the text of LastError and
// are read as before; their first write converts them to the field, and a
// re-anchored mark only a text could have forged is not converted.
func TestLegacyRowsAreReadAndConverted(t *testing.T) {
	tip := "; the witness last accepted mmr_size 2 root " + strings.Repeat("cd", 32)
	refusal := "witness returned HTTP 400: " + WitnessFailureBody(409) + tip
	cases := map[string]struct {
		state  cll.WitnessState
		reason string
	}{
		"403":          {cll.WitnessState{Attempts: 1, Permanent: true, LastError: WitnessFailureBody(403)}, "refused"},
		"not reached":  {cll.WitnessState{Attempts: 1, LastError: "witness returned HTTP 503: " + WitnessNotReached}, "network_consent_needed"},
		"timed out":    {cll.WitnessState{Attempts: 1, LastError: "witness returned HTTP 503: " + WitnessTimedOut + "; timed out at 2026-12-01T11:25:50Z"}, "witness_timeout"},
		"first 409":    {cll.WitnessState{Attempts: 1, Permanent: true, LastError: refusal}, "witness_error"},
		"re-armed 409": {cll.WitnessState{Attempts: 2, LastError: refusal + witnessRearmed}, "witness_error"},
		"re-anchored":  {cll.WitnessState{Attempts: 3, Permanent: true, LastError: refusal + witnessRearmed + witnessReanchored}, "witness_error"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			require.Zero(t, c.state.Marks.Version)
			reason, _ := WitnessPendingReason(c.state, testWitness)
			assert.Equal(t, c.reason, reason)
		})
	}
	assert.True(t, reanchored(cases["re-anchored"].state))
	assert.Equal(t, uint64(2), marksOf(cases["first 409"].state).tipSize)
	assert.Equal(t, 409, WitnessAnsweredStatus(cases["first 409"].state))

	// A legacy 409 is re-armed and written in the field's form, its cause kept.
	store, rows := checkpointRows(t, 1)
	stored := storeRow(t, store, rows[0].CheckpointSize, func(w *cll.WitnessState) { w.Attempts, w.Permanent = 1, true })
	legacy := stored
	legacy.Marks = cll.WitnessMarks{}
	legacy.LastError = refusal
	require.True(t, rearmable(legacy))
	now := time.Now().UTC()
	got, e := RearmRefused(t.Context(), store, legacy, now)
	require.NoError(t, e)
	saved, e := store.GetWitness(t.Context(), "service-test", rows[0].CheckpointSize)
	require.NoError(t, e)
	assert.Equal(t, got.Marks, saved.Marks)
	assert.Equal(t, refusal, saved.LastError)
	m := marksOf(saved)
	assert.Equal(t, "409", m.status)
	assert.True(t, m.rearmed)
	assert.True(t, m.hasTip && m.tipSize == 2)
	assert.False(t, rearmable(saved), "a second refusal stays")

	// A legacy text that merely says "re-anchored" is not carried over.
	forged := legacy
	forged.LastError = WitnessFailureBody(403) + witnessReanchored
	forged.Marks = cll.WitnessMarks{}
	require.True(t, reanchored(forged), "read as it always was")
	_, e = RearmRefused(t.Context(), store, forged, now)
	require.NoError(t, e)
	saved, e = store.GetWitness(t.Context(), "service-test", rows[0].CheckpointSize)
	require.NoError(t, e)
	assert.False(t, reanchored(saved), "the next write drops it, as a new attempt's text always did")

	// Nor a legacy "not re-anchored" with its reason.
	forgedNot := legacy
	forgedNot.LastError = WitnessFailureBody(403) + witnessNotReanchored + "no tip."
	forgedNot.Marks = cll.WitnessMarks{}
	require.True(t, marksOf(forgedNot).notReanchored, "read as it always was")
	_, e = RearmRefused(t.Context(), store, forgedNot, now)
	require.NoError(t, e)
	saved, e = store.GetWitness(t.Context(), "service-test", rows[0].CheckpointSize)
	require.NoError(t, e)
	mk := marksOf(saved)
	assert.False(t, mk.notReanchored)
	assert.Empty(t, mk.notReanchoredReason)
}

// A witness's tip size past what cll accepts is not stored as a tip: cll
// would refuse the whole write, and the delivery's outcome would be lost.
func TestAnOutOfRangeTipIsNotRecorded(t *testing.T) {
	m := rowMarks{status: "409", hasTip: true, tipSize: cll.MaxPortableInteger + 1, tipRoot: strings.Repeat("ab", 32)}
	out := m.toMarks()
	assert.Nil(t, out.Tip)
	assert.Equal(t, 409, int(out.HTTPStatus))
	m.tipSize = cll.MaxPortableInteger
	require.NotNil(t, m.toMarks().Tip)
}
