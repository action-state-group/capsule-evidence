package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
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
		{"non-ascii", "bad ключ ‮ receipt", `bad receipt`},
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
