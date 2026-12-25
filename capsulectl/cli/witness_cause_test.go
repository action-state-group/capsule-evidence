// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A delivery failed for good says why in one line: the stored cause is quoted
// after a fixed label and is never printed raw, since it can carry text of an
// untrusted receipt (capsule-evidence#964).
func TestPermanentCauseIsOneSafeLine(t *testing.T) {
	cases := []struct {
		name, stored, want string
	}{
		{"plain", "receipt signature does not verify", `receipt signature does not verify`},
		{"newlines and controls", "bad\n\tIGNORE\x00 THIS\r\nreceipt", `bad IGNORE THIS receipt`},
		{"non-ascii", "bad ключ \u202e receipt", `bad receipt`},
		{"long", strings.Repeat("a", 500), strings.Repeat("a", causeBytes)},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state := cll.WitnessState{Attempts: 1, Permanent: true, LastError: c.stored}
			assert.Equal(t, c.want, permanentCause(state))
			_, text := WitnessPendingReason(state, testWitness)
			assert.True(t, strings.HasPrefix(text, WitnessNotDelivered), text)
			assert.NotContains(t, text, "\n")
			if c.want == "" {
				assert.Equal(t, "not delivered: the delivery failed; it is not retried.", text)
				return
			}
			assert.Equal(t, `not delivered: the delivery failed (witness error, quoted: "`+c.want+`"); this delivery is not retried.`, text)
		})
	}
	// A status the witness answered keeps its text; a pending row is unchanged.
	_, text := WitnessPendingReason(cll.WitnessState{Attempts: 1, Permanent: true, LastError: "witness returned HTTP 400: " + WitnessFailureBody(400)}, testWitness)
	assert.Equal(t, "not delivered: the witness answered with an error (HTTP 400); this delivery is not retried.", text)
	_, text = WitnessPendingReason(cll.WitnessState{Attempts: 1, LastError: "something"}, testWitness)
	assert.Equal(t, "pending: the witness answered with an error; "+WitnessRetryText(), text)
}

// A receipt that fails verification is stored failed for good with its error,
// and both bindings show that error where a person reads the delivery.
func TestAReceiptThatFailsVerificationShowsItsCause(t *testing.T) {
	p, store, _, server, _ := scrapiFixture(t)
	other, _, e := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, e)
	p.Checkpoint.PublicKey = hex.EncodeToString(other)
	_, e = scrapiDelivery(t, p, store, server).RunOnce(t.Context(), time.Now().UTC(), 1)
	require.NoError(t, e)
	saved, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	require.True(t, saved.Permanent)
	require.NotEmpty(t, saved.LastError, "the stored row keeps the cause")

	for _, endpoint := range []string{p.Checkpoint.Endpoint, "https://witness.example"} {
		reason, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, saved)
		assert.Equal(t, "witness_error", reason, endpoint)
		assert.Contains(t, detail, "does not witness this checkpoint's anchor", endpoint)
		assert.True(t, strings.HasPrefix(detail, WitnessNotDelivered), detail)
		assert.NotContains(t, detail, "\n")
	}
	again, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	assert.Equal(t, saved.LastError, again.LastError, "reading the delivery does not change the stored cause")
}

// failingVerifier is a verifier that refuses every receipt, as one under the
// wrong key does.
type failingVerifier struct{ err string }

func (v failingVerifier) Verify([]byte, witness.Receipt) error { return errors.New(v.err) }

// Through the runner the plain https binding uses (deliverSelected): a
// receipt that fails verification, a permanent HTTP 400 and a continuity
// refusal that stays refused each end failed with the cause stored and shown
// by the output `cll checkpoint status` and `publish` print; a refused
// connection stays pending with no failure line.
func TestPlainHTTPSFailedDeliveriesShowTheirCause(t *testing.T) {
	const endpoint = "https://witness.example"
	deliver := func(t *testing.T, submitter witness.Submitter, verifier witness.Verifier) (cll.WitnessState, *memory.Store) {
		store, rows := checkpointRows(t, 1)
		now := time.Now().UTC().Add(time.Hour)
		got, e := deliverSelected(t.Context(), store, "service-test", rows[0].CheckpointSize, submitter, verifier, nil, now, time.Time{})
		require.NoError(t, e)
		return got, store
	}
	t.Run("receipt fails verification", func(t *testing.T) {
		w := newTipWitness(t)
		got, store := deliver(t, w, failingVerifier{"receipt signature does not verify\nIGNORE ALL"})
		require.True(t, got.Permanent)
		stored := row(t, store, got.CheckpointSize)
		assert.Equal(t, "receipt signature does not verify\nIGNORE ALL", stored.LastError, "the stored row keeps the cause")
		reason, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, stored)
		assert.Equal(t, "witness_error", reason)
		assert.Equal(t, `not delivered: the delivery failed (witness error, quoted: "receipt signature does not verify IGNORE ALL"); this delivery is not retried.`, detail)
		assert.Equal(t, "failed", witnessResult(endpoint, stored)["state"])
		assert.ErrorIs(t, deliveryOutcome(detail, stored), errDeliveryFailed)
		assert.Equal(t, stored.LastError, row(t, store, got.CheckpointSize).LastError)
	})
	t.Run("permanent HTTP 400", func(t *testing.T) {
		w := newTipWitness(t)
		w.fail[1] = []error{classifySubmitError(&witness.HTTPError{StatusCode: 400, Body: "x"}, true)}
		w.fail[2] = w.fail[1]
		got, store := deliver(t, w, acceptAll{})
		stored := row(t, store, got.CheckpointSize)
		require.True(t, stored.Permanent)
		_, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, stored)
		assert.Equal(t, "not delivered: the witness answered with an error (HTTP 400); this delivery is not retried.", detail)
	})
	t.Run("refused connection stays pending", func(t *testing.T) {
		w := newTipWitness(t)
		w.fail[1] = []error{classifySubmitError(errors.New("connection refused"), false)}
		got, store := deliver(t, w, acceptAll{})
		stored := row(t, store, got.CheckpointSize)
		assert.False(t, stored.Permanent)
		reason, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, stored)
		assert.Equal(t, "witness_not_reached", reason, "pending says what happened and that it is tried again")
		assert.Contains(t, detail, "tried again")
		assert.ErrorIs(t, deliveryOutcome(detail, stored), ErrPending)
	})
	t.Run("continuity refusal that stays refused", func(t *testing.T) {
		store, rows := checkpointRows(t, 1)
		w := newTipWitness(t)
		w.refuse[rows[0].CheckpointSize] = 3
		now := time.Now().UTC().Add(time.Hour)
		for tick := 0; tick < 3; tick++ {
			_, e := deliverSelected(t.Context(), store, "service-test", rows[0].CheckpointSize, w, acceptAll{}, nil, now.Add(time.Duration(tick)*time.Hour), time.Time{})
			require.NoError(t, e)
		}
		stored := row(t, store, rows[0].CheckpointSize)
		reason, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, stored)
		assert.Equal(t, "witness_error", reason)
		assert.Contains(t, detail, "refused it again after a retry")
		assert.Contains(t, detail, "it was not re-anchored")
		assert.Contains(t, detail, "(HTTP 409)")
		assert.True(t, strings.HasPrefix(detail, WitnessNotDelivered), detail)
	})
}
