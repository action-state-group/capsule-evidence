// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	failureSecretBody = "body-secret-7f3a"
	failureSecretPath = "/tenant-secret-91c2"
)

// failingSCRAPI delivers the fixture's checkpoint to a SCRAPI witness at a
// path of its own that answers every request with status and a body that
// holds a secret; status 0 closes the server first, so the connection is
// refused. It returns the profile, the delivered row and the number of
// requests the witness saw.
func failingSCRAPI(t *testing.T, status int) (Profile, cll.WitnessState, *atomic.Int32, func() cll.WitnessState) {
	t.Helper()
	p, store, _, fixtureServer, _ := scrapiFixture(t)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(failureSecretBody))
	}))
	t.Cleanup(server.Close)
	p.Checkpoint.Endpoint = "scrapi+" + server.URL + failureSecretPath
	if status == 0 {
		server.Close()
	}
	deliver := func() cll.WitnessState {
		_, e := scrapiDelivery(t, p, store, server).RunOnce(t.Context(), time.Now().UTC().Add(time.Hour), 1)
		require.NoError(t, e)
		state, e := store.GetWitness(t.Context(), "service-test", 1)
		require.NoError(t, e)
		return state
	}
	_ = fixtureServer
	return p, deliver(), &requests, deliver
}

// A SCRAPI witness that fails says which witness, what class of failure and
// what to do, in the stored state, in `publish` and in `status` alike, and
// names no secret: not the response body, not the endpoint's path.
func TestSCRAPIFailureNamesTheCause(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		reason    string
		contains  []string
		exit      int
		finalWord string
	}{
		{"404 is a wrong endpoint", http.StatusNotFound, "witness_not_found", []string{"HTTP 404", "probably not a SCRAPI Transparency Service", "plain https://", "not sent again"}, 1, ""},
		{"other 4xx is a refused request", http.StatusUnauthorized, "witness_refused", []string{"HTTP 401", "token and public key", "not sent again"}, 1, ""},
		{"5xx is a down service", http.StatusServiceUnavailable, "witness_unavailable", []string{"HTTP 503", "is failing, so try again later", "later capsulectl run"}, 4, ""},
		{"a refused connection is not reached", 0, "witness_not_reached", []string{"could not be reached", "service is running", "later capsulectl run"}, 4, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, state, requests, _ := failingSCRAPI(t, c.status)
			host, e := url.Parse(witnessHTTPS(p.Checkpoint.Endpoint))
			require.NoError(t, e)

			reason, detail := WitnessFailure("hr", p.Checkpoint.Endpoint, state)
			assert.Equal(t, c.reason, reason)
			assert.Contains(t, detail, "the witness at https://"+host.Host+" ")
			for _, want := range c.contains {
				assert.Contains(t, detail, want)
			}

			result := witnessResult(p.Checkpoint.Endpoint, state)

			err := deliveryOutcome(detail, state)
			require.Error(t, err)
			assert.Equal(t, c.exit, ExitCode(err))
			var stdout, stderr bytes.Buffer
			assert.Equal(t, c.exit, exitTo(&stdout, &stderr, nil, err, "capsulectl"))
			assert.Contains(t, stderr.String(), detail)
			if c.exit == 4 {
				assert.ErrorIs(t, err, ErrPending)
			} else {
				assert.ErrorIs(t, err, errDeliveryFailed)
			}

			// Nothing the witness said or the holder kept private is shown.
			shown, e := json.Marshal(result)
			require.NoError(t, e)
			for _, out := range []string{string(shown), stdout.String(), stderr.String()} {
				assert.NotContains(t, out, failureSecretBody)
				assert.NotContains(t, out, failureSecretPath)
			}
			_ = requests
		})
	}
}

// A delivery failed for good sends nothing on a retry, and says so again.
func TestSCRAPIFailedForGoodSendsNothingOnRetry(t *testing.T) {
	p, state, requests, deliver := failingSCRAPI(t, http.StatusNotFound)
	require.True(t, failedForGood(state))
	sent := requests.Load()
	require.NotZero(t, sent)
	again := deliver()
	assert.Equal(t, sent, requests.Load(), "a failed row is not sent again")
	assert.Equal(t, state.Attempts, again.Attempts)
	reason, _ := WitnessFailure("hr", p.Checkpoint.Endpoint, again)
	assert.Equal(t, "witness_not_found", reason)
}

// A pending row names its cause, and the witness's timeout and a delivery
// that was never sent keep their own words or none; a delivery with a receipt
// shows no failure.
func TestWitnessFailureOtherStates(t *testing.T) {
	endpoint := "scrapi+https://witness.example"
	timedOut := cll.WitnessState{Attempts: 1, LastError: WitnessTimedOut}
	reason, detail := WitnessFailure("hr", endpoint, timedOut)
	assert.Equal(t, "witness_timeout", reason)
	assert.Contains(t, detail, "https://witness.example")
	assert.Contains(t, detail, "did not answer in time")

	reason, _ = WitnessFailure("hr", endpoint, cll.WitnessState{})
	assert.Empty(t, reason, "never sent")
	reason, detail = WitnessFailure("hr", endpoint, cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(403)})
	assert.Equal(t, "refused", reason, "a 403 keeps WitnessPendingReason's words")
	assert.Contains(t, detail, "HTTP 403")
	reason, detail = WitnessFailure("hr", endpoint, cll.WitnessState{Attempts: 1, Permanent: true, LastError: WitnessFailureBody(409)})
	assert.Equal(t, "witness_error", reason, "a continuity refusal keeps its own words")
	assert.Contains(t, detail, "HTTP 409")
	reason, detail = WitnessFailure("hr", endpoint, cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(429)})
	assert.Equal(t, "witness_retry", reason, "a retried 4xx is not called a wrong profile")
	assert.Contains(t, detail, "HTTP 429")
	assert.NotContains(t, detail, "token")
	reason, _ = WitnessFailure("hr", endpoint, cll.WitnessState{Attempts: 1, Receipt: &cll.WitnessReceiptState{}})
	assert.Empty(t, reason, "delivered")

	// The plain https binding names a delivery failed for good, and says why;
	// a pending one keeps its unchanged output (no reason).
	failed := cll.WitnessState{Attempts: 1, Permanent: true, LastError: WitnessFailureBody(404)}
	reason, detail = WitnessFailure("hr", "https://witness.example", failed)
	assert.Equal(t, "witness_error", reason)
	assert.Equal(t, "not delivered: the witness answered with an error (HTTP 404); this delivery is not retried.", detail)
	outcome := deliveryOutcome(detail, failed)
	assert.ErrorIs(t, outcome, errDeliveryFailed)
	assert.Contains(t, SafeError(outcome), detail)
	assert.ErrorIs(t, deliveryOutcome("", failed), errDeliveryFailed)
}

// A plain https delivery that is still pending says what its last attempt
// got and that it is tried again, with no response body, for each class a
// failed attempt is recorded as.
func TestPlainHTTPSPendingFailureClasses(t *testing.T) {
	const endpoint = "https://witness.example/tenant-secret"
	for _, tc := range []struct {
		name     string
		state    cll.WitnessState
		reason   string
		contains []string
	}{
		{"not reached", cll.WitnessState{Attempts: 1, LastError: WitnessNotReached}, "witness_not_reached",
			[]string{"https://witness.example", "could not be reached or sent no usable answer", "not a valid witness response", "tried again"}},
		{"timed out", cll.WitnessState{Attempts: 1, LastError: WitnessTimedOut}, "witness_timeout",
			[]string{"reached but its answer did not come in time", "tried again"}},
		{"refused 403", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(403)}, "refused",
			[]string{"HTTP 403", "tried again"}},
		{"server error 503", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(503)}, "witness_error",
			[]string{"HTTP 503", "tried again"}},
		{"continuity refusal 409", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(409)}, "witness_error",
			[]string{"HTTP 409"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, detail := WitnessFailure("hr", endpoint, tc.state)
			assert.Equal(t, tc.reason, reason)
			for _, want := range tc.contains {
				assert.Contains(t, detail, want)
			}
			assert.NotContains(t, detail, "tenant-secret", "the endpoint's path is never named")
			assert.NotContains(t, detail, "answered HTTP", "the stored body text is not echoed")
			assert.NotContains(t, detail, "suppressed")
			assert.ErrorIs(t, deliveryOutcome(detail, tc.state), ErrPending)
			assert.Contains(t, SafeError(deliveryOutcome(detail, tc.state)), detail)
		})
	}
	// An endpoint with no host (the port alone passes the profile check) never
	// has its path echoed by the grant sentence.
	for _, state := range []cll.WitnessState{{Attempts: 1, LastError: WitnessFailureBody(403)}, {Attempts: 1, LastError: WitnessNotReached}} {
		_, detail := WitnessFailure("hr", "https://:443/tenant-secret", state)
		assert.NotContains(t, detail, "tenant-secret")
		_, detail = WitnessPendingReason(state, "https://:443/tenant-secret")
		assert.NotContains(t, detail, "tenant-secret")
	}
	// Failed for good keeps its own words (#964).
	_, detail := WitnessFailure("hr", endpoint, cll.WitnessState{Attempts: 1, Permanent: true, LastError: WitnessFailureBody(400)})
	assert.Contains(t, detail, "not delivered: ")
	// Never sent: nothing to say.
	reason, _ := WitnessFailure("hr", endpoint, cll.WitnessState{})
	assert.Empty(t, reason)
}

// A delivery to an unreachable SCRAPI witness, driven through the commands a
// person types: publish ends pending and says why, status prints the same
// reason and words, and a checkpoint size with no delivery row for the
// profile's witness is told so instead of the generic failure.
func checkpointCommandFixture(t *testing.T, endpoint string) (run func(args ...string) (string, error), dir, witKey string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir = t.TempDir()
	run = func(args ...string) (string, error) {
		t.Helper()
		return invoke(t, "", append([]string{"--profile", "hr"}, args...)...)
	}
	publicOf := func(name string) string {
		out, e := invoke(t, "", "key", "generate", "-o", dir+"/"+name+".seed")
		require.NoError(t, e)
		var key struct {
			Public string `json:"public_key"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &key))
		return key.Public
	}
	sign, cp, wit := publicOf("sign"), publicOf("cp"), publicOf("wit")
	_, e := invoke(t, "", "profile", "create", "--name", "hr", "--type", "sqlite", "--sqlite-path", dir+"/hr.db",
		"--signing-key-file", dir+"/sign.seed", "--log-id", "hr-log", "--operator", "me", "--namespace", "hr",
		"--checkpoint-endpoint", endpoint, "--checkpoint-public-key", wit, "--checkpoint-token", "token-secret")
	require.NoError(t, e)
	_, e = invoke(t, "", "profile", "update", "--profile", "hr", "--trusted-key", sign)
	require.NoError(t, e)
	_, e = run("store", "init")
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(dir+"/req.json", requestFixture(t), 0o600))
	_, e = run("publish", "--request", dir+"/req.json")
	require.NoError(t, e)
	_, e = invoke(t, "", "profile", "update", "--profile", "hr", "--checkpoint-signing-key-file", dir+"/cp.seed", "--checkpoint-trusted-key", cp)
	require.NoError(t, e)
	_, e = run("cll", "checkpoint", "create")
	require.NoError(t, e)
	return run, dir, wit
}

func TestCheckpointCommandsNameTheWitnessFailure(t *testing.T) {
	run, _, _ := checkpointCommandFixture(t, "scrapi+https://127.0.0.1:1/tenant-secret")
	out, publishErr := run("cll", "checkpoint", "publish", "--checkpoint", "1")
	require.ErrorIs(t, publishErr, ErrPending)
	assert.Contains(t, out, `"reason":"witness_not_reached"`)
	printed := decodeResult(t, out)
	assert.NotEmpty(t, printed["detail"], "a reason comes with its detail")
	assert.Equal(t, "hr-log", printed["log_id"])
	assert.Equal(t, "pending", printed["state"])
	assert.Contains(t, SafeError(publishErr), "the witness at https://127.0.0.1:1 could not be reached")
	status, e := run("cll", "checkpoint", "status", "--checkpoint", "1")
	require.NoError(t, e)
	assert.Equal(t, out, status, "status says what publish said")
	for _, shown := range []string{out, status, SafeError(publishErr)} {
		assert.NotContains(t, shown, "token-secret")
		assert.NotContains(t, shown, "tenant-secret")
	}

	_, e = run("cll", "checkpoint", "status", "--checkpoint", "99")
	require.Error(t, e)
	assert.Contains(t, SafeError(e), "has no delivery to the witness the profile names")
}

// The same commands on the plain https binding, the public witness the docs
// name: an unreachable witness says so and that it is tried again, and a
// checkpoint cut for another endpoint says it has no delivery to the
// witness the profile names instead of the generic failure.
func TestCheckpointCommandsNameThePlainHTTPSFailure(t *testing.T) {
	run, _, wit := checkpointCommandFixture(t, "https://127.0.0.1:1")
	out, publishErr := run("cll", "checkpoint", "publish", "--checkpoint", "1")
	require.ErrorIs(t, publishErr, ErrPending)
	assert.Contains(t, out, `"reason":"witness_not_reached"`)
	assert.Contains(t, SafeError(publishErr), "the witness at https://127.0.0.1:1 could not be reached")
	assert.Contains(t, SafeError(publishErr), "tried again")
	status, e := run("cll", "checkpoint", "status", "--checkpoint", "1")
	require.NoError(t, e)
	assert.Equal(t, out, status, "status says what publish said")
	for _, shown := range []string{out, status, SafeError(publishErr)} {
		assert.NotContains(t, shown, "operation failed")
		assert.NotContains(t, shown, "token-secret")
	}

	// The endpoint changed after the checkpoint was cut: its delivery belongs
	// to the old endpoint.
	_, e = invoke(t, "", "profile", "update", "--profile", "hr", "--checkpoint-endpoint", "https://witness-other.invalid", "--checkpoint-public-key", wit)
	require.NoError(t, e)
	for _, verb := range []string{"publish", "status"} {
		_, e = run("cll", "checkpoint", verb, "--checkpoint", "1")
		require.Error(t, e, verb)
		assert.ErrorIs(t, e, errNoDelivery, verb)
		assert.Contains(t, SafeError(e), "has no delivery to the witness the profile names", verb)
		assert.NotContains(t, SafeError(e), "operation failed", verb)
	}
}

// A delivery that succeeds shows no failure fields.
func TestSCRAPISuccessShowsNoFailure(t *testing.T) {
	p, store, _, server, _ := scrapiFixture(t)
	_, e := scrapiDelivery(t, p, store, server).RunOnce(t.Context(), time.Now().UTC(), 1)
	require.NoError(t, e)
	state, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	result := witnessResult(p.Checkpoint.Endpoint, state)
	assert.Equal(t, "verified", result.State)
	reason, _ := WitnessFailure("hr", p.Checkpoint.Endpoint, state)
	assert.Empty(t, reason)
	assert.NoError(t, deliveryOutcome("", state))
}

// A checkpoint the runner has not sent because an older one of the same
// witness is failing and retried says that one's cause, and a checkpoint
// without a delivery row is told so.
func TestWitnessFailureForAHeldBackCheckpoint(t *testing.T) {
	store, rows := checkpointRows(t, 2)
	endpoint := "scrapi+https://witness.example"
	w := newTipWitness(t)
	w.fail[rows[0].CheckpointSize] = []error{&witness.HTTPError{StatusCode: 503, Body: WitnessFailureBody(503)}}
	got, e := deliverSelected(t.Context(), store, "service-test", rows[1].CheckpointSize, w, acceptAll{}, nil, time.Now().UTC().Add(time.Hour), time.Time{})
	require.NoError(t, e)
	require.Zero(t, got.Attempts, "the newer row waits")

	reason, detail := witnessFailureFor(t.Context(), store, "hr", endpoint, got)
	assert.Equal(t, "witness_unavailable", reason)
	assert.Contains(t, detail, fmt.Sprintf("waits for checkpoint %d", rows[0].CheckpointSize))
	assert.Contains(t, detail, "HTTP 503")
	reason, detail = witnessFailureFor(t.Context(), store, "hr", "https://witness.example", got)
	assert.Equal(t, "witness_error", reason, "a plain https checkpoint names its failing predecessor too")
	assert.Contains(t, detail, fmt.Sprintf("waits for checkpoint %d", rows[0].CheckpointSize))
	assert.Contains(t, detail, "HTTP 503")
}

// A registration the witness accepted and then answered 404 for at the poll
// is failed for good and named as such, and one still running when polling
// stopped says it is unfinished, not an error.
func TestSCRAPIPollFailures(t *testing.T) {
	p, store, _, _, _ := scrapiFixture(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Location", "/operations/1")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	p.Checkpoint.Endpoint = "scrapi+" + server.URL
	_, e := scrapiDelivery(t, p, store, server).RunOnce(t.Context(), time.Now().UTC().Add(time.Hour), 1)
	require.NoError(t, e)
	state, e := store.GetWitness(t.Context(), "service-test", 1)
	require.NoError(t, e)
	reason, detail := WitnessFailure("hr", p.Checkpoint.Endpoint, state)
	assert.Equal(t, "witness_not_found", reason)
	assert.Contains(t, detail, "polling for its receipt")

	reason, detail = WitnessFailure("hr", "scrapi+https://witness.example", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(http.StatusNotFound)})
	assert.Equal(t, "witness_not_found", reason, "a 404 still being retried keeps the endpoint hint")
	assert.Contains(t, detail, "check the checkpoint endpoint")

	reason, detail = WitnessFailure("hr", "scrapi+https://witness.example", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(http.StatusAccepted)})
	assert.Contains(t, detail, "Try again later.")
	assert.Equal(t, "witness_unfinished", reason)
	assert.Contains(t, detail, "did not complete the registration")
	assert.NotContains(t, detail, "error")
	reason, _ = WitnessFailure("hr", "scrapi+https://witness.example", cll.WitnessState{Attempts: 1, LastError: WitnessFailureBody(http.StatusNoContent)})
	assert.Equal(t, "witness_unfinished", reason)
}
