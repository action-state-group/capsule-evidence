// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadOnlyRefusedBeforeFlagsOnWriteCommands pins the read-only refusal and
// step order (Selected -> ReadOnly before flag validation, delegation, or open)
// across publish, record action, and record answer (Pair 4).
func TestReadOnlyRefusedBeforeFlagsOnWriteCommands(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type = "jsonl"
	p.Log = LogCLL
	p.Connection.Database = filepath.Join(t.TempDir(), "unopened-store")
	p.ReadOnly = true
	require.NoError(t, SaveProfile(p, false))

	for _, args := range [][]string{
		{"publish"},
		{"record", "action"},
		{"record", "answer"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, err := invoke(t, "", append(args, "--profile", p.Name)...)
			require.ErrorIs(t, err, ErrReadOnlyCLL)
			assert.Equal(t, 1, ExitCode(err))
			assert.NotEmpty(t, SafeError(err))
		})
	}
	assert.NoDirExists(t, p.Connection.Database, "read-only refusal happens before opening target")
}

// TestPublisherKeyRefusedBeforeOpenTarget pins untrusted own-signing-key refusal
// before OpenTarget across publish, record action, and record answer (Pairs 2 & 3).
func TestPublisherKeyRefusedBeforeOpenTarget(t *testing.T) {
	t.Run("publish", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := profileFixture(t)
		p.Type = "jsonl"
		p.Log = LogCLL
		p.Connection.Database = filepath.Join(t.TempDir(), "unopened-store")
		p.TrustedKeys = nil
		require.NoError(t, SaveProfile(p, false))

		reqPath := filepath.Join(t.TempDir(), "req.json")
		require.NoError(t, os.WriteFile(reqPath, requestFixture(t), 0o600))

		_, err := invoke(t, "", "publish", "--profile", p.Name, "--request", reqPath)
		require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
		assert.Equal(t, 2, ExitCode(err))
		assert.Contains(t, SafeError(err), "trusted_keys")
		assert.Equal(t, "own_key_untrusted", errorCause(err))
		assert.NoDirExists(t, p.Connection.Database)
	})

	t.Run("record action", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := profileFixture(t)
		p.Type = "jsonl"
		p.Log = LogCLL
		p.Connection.Database = filepath.Join(t.TempDir(), "unopened-store")
		p.TrustedKeys = nil
		require.NoError(t, SaveProfile(p, false))

		_, err := invoke(t, "", "record", "action", "--profile", p.Name, "--operator", "op", "--name", "send", "--", "true")
		require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
		assert.Equal(t, 2, ExitCode(err))
		assert.Contains(t, SafeError(err), "trusted_keys")
		assert.Equal(t, "own_key_untrusted", errorCause(err))
		assert.NoDirExists(t, p.Connection.Database)
	})

	t.Run("record answer", func(t *testing.T) {
		rig := newCheckRig(t, nil)
		ask := `cat >/dev/null; echo '{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"x"}],"plugin":{"name":"sh","version":"1"}}'` + "\n"
		bin := rig.plugin(t, "checker", ask)
		pinBytes, err := json.Marshal(map[string]any{"command": []string{bin}, "protocol": CheckProtocol, "approver_keys": []string{rig.approverPub}})
		require.NoError(t, err)
		pinPath := filepath.Join(t.TempDir(), "pin.json")
		require.NoError(t, os.WriteFile(pinPath, pinBytes, 0o600))
		_, err = invoke(t, "", "profile", "update", "--profile", "agent", "--rules-checker", pinPath)
		require.NoError(t, err)

		out, err := invoke(t, "", "record", "action", "--profile", "agent", "--name", "send", "--", "true")
		require.ErrorIs(t, err, ErrPaused, out)
		var res struct {
			AnswerCapsuleID string `json:"answer_capsule_id"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &res))
		require.NotEmpty(t, res.AnswerCapsuleID)

		checkFile := filepath.Join(t.TempDir(), "check.json")
		_, err = invoke(t, "", "get", "--profile", "agent", "--capsule-id", res.AnswerCapsuleID, "--raw", "--output", checkFile)
		require.NoError(t, err)

		// Human profile trusts the agent's key (so --check verifies), but NOT its own signing key.
		agentProf, err := LoadProfile("agent")
		require.NoError(t, err)
		human, _ := profileFixture(t)
		human.Name = "untrusted-human"
		human.Type = "jsonl"
		human.Log = LogCLL
		human.Connection.Database = filepath.Join(t.TempDir(), "unopened-human")
		human.TrustedKeys = agentProf.TrustedKeys
		require.NoError(t, SaveProfile(human, false))

		approvalOut := filepath.Join(t.TempDir(), "approval.json")
		_, err = invoke(t, "", "record", "answer", "--profile", human.Name, "--operator", "op", "--check", checkFile, "--allow", "--reason", "ok", "--out", approvalOut)
		require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
		assert.Equal(t, 2, ExitCode(err))
		assert.Contains(t, SafeError(err), "trusted_keys")
		assert.Equal(t, "own_key_untrusted", errorCause(err))
		assert.NoFileExists(t, approvalOut)
		assert.NoDirExists(t, human.Connection.Database)
	})
}

// TestCheckpointStatusAndPublishDelegateBeforeFlags pins delegation before flag
// validation for cll checkpoint status/publish (beside create and append, Pairs 6 & 7).
func TestCheckpointStatusAndPublishDelegateBeforeFlags(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := pluginRoot(t)
	p, _ := profileFixture(t)
	p.Type = "jsonl"
	p.Log = "book"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))

	for _, args := range [][]string{
		{"cll", "checkpoint", "status"},
		{"cll", "checkpoint", "publish"},
	} {
		t.Run("missing plugin "+strings.Join(args, " "), func(t *testing.T) {
			_, err := invoke(t, "", append(args, "--profile", p.Name)...)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "needs the capsulectl-book plugin, which is not installed")
			assert.Equal(t, 2, ExitCode(err))
		})
	}
	assert.NoDirExists(t, p.Connection.Database)

	writeLauncher(t, root, "capsulectl-book", firstPartyLauncher("book"), 0o755)
	for _, args := range [][]string{
		{"cll", "checkpoint", "create"},
		{"cll", "checkpoint", "status"},
		{"cll", "checkpoint", "publish"},
		{"cll", "append"},
	} {
		t.Run("forwarded "+strings.Join(args, " "), func(t *testing.T) {
			out, err := invoke(t, "", append(args, "--profile", p.Name)...)
			require.NoError(t, err, out)
			assert.Contains(t, out, "ran capsulectl-book: "+strings.Join(args, " "))
		})
	}
}

type witnessErrStore struct{ err error }

func (w witnessErrStore) PendingWitnesses(context.Context, time.Time, int) ([]cll.WitnessState, error) {
	return nil, w.err
}
func (w witnessErrStore) PendingWitnessesFor(context.Context, string, time.Time, int) ([]cll.WitnessState, error) {
	return nil, w.err
}
func (w witnessErrStore) GetWitness(context.Context, string, uint64) (cll.WitnessState, error) {
	return cll.WitnessState{}, w.err
}
func (w witnessErrStore) CommitWitness(context.Context, uint32, cll.WitnessState) error {
	return w.err
}

type closeTrackingBackend struct {
	bodyErr  error
	closeErr error
	releases int
}

func (b *closeTrackingBackend) Init(context.Context, Profile) error { return nil }
func (b *closeTrackingBackend) Open(context.Context, Profile, ArtifactStore) (OwnedLog, error) {
	return b, nil
}
func (b *closeTrackingBackend) List(context.Context, Profile, uint64, uint64, int, bool) (any, uint64, error) {
	return nil, 0, nil
}
func (b *closeTrackingBackend) WitnessStore(Profile) cll.WitnessStateStore {
	return witnessErrStore{err: b.bodyErr}
}

func (b *closeTrackingBackend) Publish(context.Context, Request, ed25519.PrivateKey) (Publication, error) {
	if b.bodyErr != nil {
		return Publication{}, b.bodyErr
	}
	return Publication{CapsuleID: strings.Repeat("1", 64), Sequence: 1, State: "committed"}, nil
}
func (b *closeTrackingBackend) Append(context.Context, artifact.Record) (uint64, string, error) {
	if b.bodyErr != nil {
		return 0, "", b.bodyErr
	}
	return 1, "", nil
}
func (b *closeTrackingBackend) Checkpoint(context.Context, string) (map[string]any, error) {
	if b.bodyErr != nil {
		return nil, b.bodyErr
	}
	return map[string]any{"checkpoint": 1}, nil
}
func (b *closeTrackingBackend) Bundle(context.Context, LogBundleRequest) ([]byte, error) {
	return nil, errors.New("unused")
}
func (b *closeTrackingBackend) Release() error {
	b.releases++
	return b.closeErr
}

// requireJoinedInOrder asserts that err is a multi-error whose first branch is
// primary and whose second branch is secondary (so swapping errors.Join's
// arguments fails the test).
func requireJoinedInOrder(t *testing.T, err, primary, secondary error) {
	t.Helper()
	require.ErrorIs(t, err, primary)
	require.ErrorIs(t, err, secondary)
	joined, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok, "expected joined error, got %T: %v", err, err)
	errs := joined.Unwrap()
	require.Len(t, errs, 2)
	assert.ErrorIs(t, errs[0], primary)
	assert.NotErrorIs(t, errs[0], secondary)
	assert.ErrorIs(t, errs[1], secondary)
	assert.NotErrorIs(t, errs[1], primary)
	firstIdx := strings.Index(err.Error(), primary.Error())
	secondIdx := strings.Index(err.Error(), secondary.Error())
	require.GreaterOrEqual(t, firstIdx, 0)
	require.Greater(t, secondIdx, firstIdx, "primary error must precede close error in %q", err.Error())
}

// TestTargetCloseErrorReturnedAndJoined pins that command handlers using
// withTarget on owned logs close the opened target and return its Close error
// on success or join it after the body error on failure (publish, cll append,
// cll checkpoint create, cll checkpoint publish, and record action).
func TestTargetCloseErrorReturnedAndJoined(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, key := profileFixture(t)
	pubHex := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	p.Type = "jsonl"
	p.Log = "closecheck"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	p.Checkpoint.Signing = p.Signing
	p.Checkpoint.TrustedKeys = []string{pubHex}
	p.Checkpoint.Endpoint = "https://witness.example"
	p.Checkpoint.PublicKey = pubHex
	require.NoError(t, os.MkdirAll(p.Connection.Database, 0o700))
	require.NoError(t, SaveProfile(p, false))
	RegisterLogBackend("closecheck", &closeTrackingBackend{})
	t.Cleanup(func() { RegisterLogBackend("closecheck", nil) })
	_, initErr := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, initErr)

	// Built-in --log store profile for record action (which refuses plugin logs).
	storeProf := p
	storeProf.Name = "closecheck-store"
	storeProf.Log = LogStore
	storeProf.Checkpoint.Endpoint = ""
	storeProf.Checkpoint.PublicKey = ""
	storeProf.Connection.Database = filepath.Join(t.TempDir(), "store-action")
	require.NoError(t, os.MkdirAll(storeProf.Connection.Database, 0o700))
	require.NoError(t, SaveProfile(storeProf, false))

	reqPath := filepath.Join(t.TempDir(), "req.json")
	require.NoError(t, os.WriteFile(reqPath, requestFixture(t), 0o600))

	sealedPath := filepath.Join(t.TempDir(), "sealed.json")
	_, err := invoke(t, "", "seal", "--profile", p.Name, "--request", reqPath, "--output", sealedPath)
	require.NoError(t, err)

	bodyErr := errors.New("body failed")
	closeErr := errors.New("close failed")

	cmds := []struct {
		name        string
		backend     string
		restore     LogBackend
		args        []string
		skipSuccess bool
	}{
		{"publish", "closecheck", nil, []string{"publish", "--profile", p.Name, "--request", reqPath}, false},
		{"cll append", "closecheck", nil, []string{"cll", "append", "--profile", p.Name, "--capsule", sealedPath}, false},
		{"cll checkpoint create", "closecheck", nil, []string{"cll", "checkpoint", "create", "--profile", p.Name}, false},
		{"cll checkpoint publish", "closecheck", nil, []string{"cll", "checkpoint", "publish", "--profile", p.Name, "--checkpoint", "1"}, true},
		{"record action", LogStore, storeBackend{}, []string{"record", "action", "--profile", storeProf.Name, "--operator", "op", "--name", "send", "--", "true"}, false},
	}

	for _, tc := range cmds {
		if !tc.skipSuccess {
			t.Run(tc.name+" close error on success", func(t *testing.T) {
				b := &closeTrackingBackend{closeErr: closeErr}
				RegisterLogBackend(tc.backend, b)
				t.Cleanup(func() { RegisterLogBackend(tc.backend, tc.restore) })

				out, err := invoke(t, "", tc.args...)
				assert.Equal(t, 1, b.releases)
				assert.NotEmpty(t, out)
				require.ErrorIs(t, err, closeErr)
				assert.NotErrorIs(t, err, os.ErrNotExist)
			})
		}
		t.Run(tc.name+" close error joined on body failure", func(t *testing.T) {
			b := &closeTrackingBackend{bodyErr: bodyErr, closeErr: closeErr}
			RegisterLogBackend(tc.backend, b)
			t.Cleanup(func() { RegisterLogBackend(tc.backend, tc.restore) })

			_, err := invoke(t, "", tc.args...)
			assert.Equal(t, 1, b.releases)
			requireJoinedInOrder(t, err, bodyErr, closeErr)
		})
	}
}
