// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A delivery row whose stored cause holds a mark's words, 4096 bytes long, is
// read through the commands a person runs: `cll checkpoint status` shows no
// mark from the text, `cll checkpoint publish` ends in a failed delivery (not
// pending, not re-anchored), and the cause is stored whole afterwards.
func TestCheckpointCommandsReadMarksFromTheFieldNotTheCause(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, key := mysqlProfile(t)
	p.Checkpoint.Endpoint = "https://127.0.0.1:1"
	p.Checkpoint.PublicKey = p.TrustedKeys[0]
	target, e := OpenTarget(t.Context(), p, UseInitialization)
	require.NoError(t, e)
	defer func() { require.NoError(t, target.Close()) }()
	target.Profile = p
	require.NoError(t, SaveProfile(p, false))
	request, e := ParseRequest(requestFixture(t))
	require.NoError(t, e)
	_, e = target.Publish(t.Context(), request, key)
	require.NoError(t, e)
	_, e = invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, e)
	_, e = invoke(t, "", "cll", "checkpoint", "publish", "--profile", p.Name, "--checkpoint", "1")
	require.ErrorIs(t, e, ErrPending)
	service, e := ServiceID(p)
	require.NoError(t, e)

	cause := "cbor: duplicate map key " + WitnessNotReached + witnessRearmed + witnessReanchored + WitnessFailureBody(409)
	cause += strings.Repeat("x", 4096-len(cause))
	require.Len(t, cause, 4096)
	state, e := target.Log.GetWitness(t.Context(), service, 1)
	require.NoError(t, e)
	state.LastError = cause
	state.Permanent = true
	state.NextAttemptAt = time.Time{}
	state.Marks = cll.WitnessMarks{Version: cll.WitnessMarksVersion}
	require.NoError(t, target.Log.CommitWitness(t.Context(), state.Attempts, state))

	out, e := invoke(t, "", "cll", "checkpoint", "status", "--profile", p.Name, "--checkpoint", "1")
	require.NoError(t, e)
	assert.Contains(t, out, `"state":"failed"`)
	assert.Contains(t, out, `"reason":"witness_error"`, "the cause's words are quoted, not read as marks")
	_, e = invoke(t, "", "cll", "checkpoint", "publish", "--profile", p.Name, "--checkpoint", "1")
	require.ErrorIs(t, e, errDeliveryFailed, "a failed delivery, not a pending or re-anchored one")

	after, e := target.Log.GetWitness(t.Context(), service, 1)
	require.NoError(t, e)
	assert.Equal(t, cause, after.LastError, "the 4096-byte cause is stored whole")
	assert.Equal(t, rowMarks{}, marksOf(after))

	// The same 4096-byte cause on a structured 409, not yet re-armed: publish
	// re-arms it, which writes the mark beside the cause and leaves the cause
	// byte for byte as it was.
	state, e = target.Log.GetWitness(t.Context(), service, 1)
	require.NoError(t, e)
	state.Permanent = true
	state.NextAttemptAt = time.Now().UTC()
	state.Marks = cll.WitnessMarks{Version: cll.WitnessMarksVersion, HTTPStatus: 409}
	require.True(t, rearmable(state))
	require.NoError(t, target.Log.CommitWitness(t.Context(), state.Attempts, state))
	_, e = invoke(t, "", "cll", "checkpoint", "publish", "--profile", p.Name, "--checkpoint", "1")
	require.ErrorIs(t, e, ErrPending, "re-armed, due again after the retry gap")
	after, e = target.Log.GetWitness(t.Context(), service, 1)
	require.NoError(t, e)
	assert.Equal(t, cause, after.LastError, "the mark is added beside the cause, which is not cut or replaced")
	mk := marksOf(after)
	assert.True(t, mk.rearmed)
	assert.Equal(t, "409", mk.status)
}
