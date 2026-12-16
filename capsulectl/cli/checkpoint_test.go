package cli

import (
	"context"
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
		if !at.IsZero() {
			w.LastError = withTimedOutAt(w.LastError, at)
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
		"not reached": func(w *cll.WitnessState) { w.LastError = "witness returned HTTP 503: " + WitnessNotReached },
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

// The recorded time replaces an older one and keeps the other marks.
func TestWithTimedOutAt(t *testing.T) {
	first := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	second := first.Add(time.Hour)
	marked := withTimedOutAt(withRearmed(timedOutError), first)
	again := withTimedOutAt(marked, second)
	assert.Equal(t, 1, strings.Count(again, witnessTimedOutAt))
	assert.Contains(t, again, witnessRearmed)
	assert.Contains(t, again, witnessTimedOutAt+"2026-12-01T12:00:00Z")
	reason, _ := WitnessPendingReason(cll.WitnessState{Attempts: 1, LastError: again}, testWitness)
	assert.Equal(t, "witness_timeout", reason)

	long := withTimedOutAt(withMark(withRearmed(timedOutError), witnessResent)+strings.Repeat("x", cll.MaxReasonBytes), first)
	assert.Equal(t, WitnessTimedOut+witnessRearmed+witnessResent+witnessTimedOutAt+"2026-12-01T11:00:00Z", long, "keeps the timeout and its retry history")
	assert.Empty(t, answeredStatus(cll.WitnessState{LastError: long}))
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
	require.NoError(t, view.CommitWitness(t.Context(), current.Attempts, next))
	saved, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, timedOutError+witnessTimedOutAt+"2026-12-01T11:25:50Z", saved.LastError)

	clock = clock.Add(time.Hour)
	rearmed := saved
	rearmed.NextAttemptAt = clock
	require.NoError(t, view.CommitWitness(t.Context(), saved.Attempts, rearmed))
	kept, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, saved.LastError, kept.LastError)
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
			m := witnessTimedOutMark.FindStringSubmatch(w.LastError)
			require.NotNil(t, m)
			at, e := time.Parse(time.RFC3339, m[1])
			require.NoError(t, e)
			w.LastError = withTimedOutAt(w.LastError, at.Add(-earlier))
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
	assert.Contains(t, older.LastError, witnessTimedOutAt)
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
			w.LastError = withTimedOutAt(timedOutError, time.Now().UTC().Add(-2*continuityRetryGap))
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
