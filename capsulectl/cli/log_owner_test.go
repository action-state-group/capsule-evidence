// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The plugin that keeps a profile's log is declared by the profile, not
// guessed from a plugin name (capsule-cli#428).
func TestLogOwner(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    Profile
		want string
	}{
		{"jsonl with a log_id and no log has no declared owner", Profile{Type: "jsonl", LogID: "l"}, ""},
		{"jsonl declared cll", Profile{Type: "jsonl", LogID: "l", Log: LogCLL}, ""},
		{"jsonl naming another plugin", Profile{Type: "jsonl", LogID: "l", Log: "ledger"}, "ledger"},
		{"jsonl with no log_id", Profile{Type: "jsonl"}, ""},
		{"sqlite", Profile{Type: "sqlite", LogID: "l"}, ""},
		{"sqlite namespace with no log", Profile{Type: "sqlite", Namespace: "ns"}, ""},
		{"sqlite namespace naming a plugin", Profile{Type: "sqlite", Namespace: "ns", Log: "ledger"}, "ledger"},
		{"sqlite namespace declared cll", Profile{Type: "sqlite", Namespace: "ns", Log: LogCLL}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.p.LogOwner())
			assert.Equal(t, tc.want != "" && tc.p.Type == "jsonl", tc.p.HasPluginLog())
			assert.Equal(t, tc.want != "" && tc.p.Type == "sqlite", tc.p.HasOwnedStore())
			assert.Equal(t, tc.p.Type == "jsonl" && tc.p.LogID != "" && tc.p.Log == "", tc.p.OwnerUndeclared())
		})
	}
}

func TestLogOwnerIsValidated(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base := func() Profile {
		p, _ := profileFixture(t)
		p.Type = "jsonl"
		p.Connection.Database = filepath.Join(t.TempDir(), "store")
		return p
	}
	for _, log := range []string{"ledger", "other", LogCLL} {
		p := base()
		p.Log = log
		require.NoError(t, p.validate(), log)
	}
	for _, log := range []string{"bundle", "Bad_Name", "has space", "verify"} {
		p := base()
		p.Log = log
		err := p.validate()
		require.ErrorIs(t, err, ErrInput, log)
		assert.Contains(t, SafeError(err), "log must be cll")
	}
	p := base()
	p.Type, p.Namespace, p.Log = "sqlite", "ns", "ledger"
	require.NoError(t, p.validate(), "a sqlite store with a namespace can be a plugin's")
	assert.True(t, p.HasOwnedStore())
	assert.False(t, p.HasPluginLog(), "the core reads it itself")
	p.Namespace, p.LogID = "", "l"
	err := p.validate()
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "can name a plugin as its log owner")
	p = base()
	p.LogID, p.Namespace, p.Log = "", "ns", "ledger"
	require.ErrorIs(t, p.validate(), ErrInput, "a jsonl profile needs a log_id")
}

// A profile naming a plugin other than book forwards its log commands to that
// plugin, and says which one is missing when it is not installed.
func TestAnyPluginCanKeepALog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := pluginRoot(t)
	p, _ := profileFixture(t)
	p.Type, p.Log = "jsonl", "ledger"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))

	_, err := invoke(t, "", "cll", "list", "--profile", p.Name)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "needs the capsulectl-ledger plugin, which is not installed")

	writeLauncher(t, root, "capsulectl-ledger", firstPartyLauncher("ledger"), 0o755)
	out, err := invoke(t, "", "cll", "list", "--profile", p.Name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-ledger: cll list")
}

// A process that serves a plugin's logs runs the command itself.
func TestARegisteredBackendServesItsOwnersProfiles(t *testing.T) {
	p := Profile{Type: "jsonl", LogID: "l", Log: "ledger"}
	assert.Nil(t, backendFor(p))
	RegisterLogBackend("ledger", nil)
	t.Cleanup(func() { delete(logBackends, "ledger") })
	assert.Nil(t, backendFor(p), "a nil backend serves nothing")
	RegisterLogBackend("ledger", fakeBackend{})
	assert.NotNil(t, backendFor(p))
	assert.Nil(t, backendFor(Profile{Type: "jsonl", LogID: "l", Log: "other"}), "another plugin's profile is not served")
	assert.Nil(t, backendFor(Profile{Type: "jsonl", LogID: "l", Log: LogCLL}), "the core's own log has no backend")
	done, err := delegateLog(nil, p, nil)
	require.NoError(t, err)
	assert.False(t, done, "a served profile runs here")
}

type fakeBackend struct{ LogBackend }

// A jsonl profile with a log_id that says nothing about its log is not guessed
// to be anyone's; one that names its owner, or says cll, is.
func TestOwnerUndeclaredIsNotGuessed(t *testing.T) {
	assert.True(t, Profile{Type: "jsonl", LogID: "l"}.OwnerUndeclared())
	assert.False(t, Profile{Type: "jsonl", LogID: "l", Log: LogCLL}.OwnerUndeclared())
	assert.False(t, Profile{Type: "jsonl", LogID: "l", Log: "ledger"}.OwnerUndeclared())
	assert.False(t, Profile{Type: "jsonl"}.OwnerUndeclared())
	assert.False(t, Profile{Type: "sqlite", Namespace: "ns"}.OwnerUndeclared())
	assert.True(t, Profile{Type: "jsonl", LogID: "l", Log: "ledger"}.OperatorMissing())
	assert.False(t, Profile{Type: "jsonl", LogID: "l", Log: LogCLL}.OperatorMissing())
}

// In the owner's own process, a missing backend is an error and never another
// launch of the owner.
func TestOwnerProcessWithoutBackendDoesNotForwardToItself(t *testing.T) {
	previous := runningPlugin
	runningPlugin = "ledger"
	t.Cleanup(func() { runningPlugin = previous })
	pluginRoot(t) // no launcher: a forward would say "not installed"
	done, err := delegateLog(nil, Profile{Name: "p", Type: "jsonl", LogID: "l", Log: "ledger"}, nil)
	assert.True(t, done)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "registers no backend")
	assert.NotContains(t, SafeError(err), "not installed")
}

// A profile keeps its log owner: the saved owner cannot be swapped by update,
// and the fix line for a profile saved without one is accepted.
func TestLogOwnerCannotBeSwappedByUpdate(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type, p.Log, p.Operator = "jsonl", "ledger", "op"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	for _, log := range []string{"other", LogCLL} {
		_, err := invoke(t, "", "profile", "update", "--profile", p.Name, "--log", log)
		require.ErrorIs(t, err, ErrInput, log)
		assert.Contains(t, SafeError(err), "stays with the owner it was made with (log: ledger)")
	}
	_, err := invoke(t, "", "profile", "update", "--profile", p.Name, "--log", "ledger")
	require.NoError(t, err, "restating the owner is accepted")

	legacy := p
	legacy.Name, legacy.Log = "legacy", ""
	require.NoError(t, SaveProfile(legacy, false))
	_, err = invoke(t, "", "profile", "show", legacy.Name)
	require.NoError(t, err, "a profile saved without an owner still loads, so it can be fixed")
	_, err = invoke(t, "", "cll", "list", "--profile", legacy.Name)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "has no declared log owner: capsulectl profile update --profile legacy --log")
	_, err = invoke(t, "", "profile", "update", "--profile", legacy.Name, "--log", "ledger")
	require.NoError(t, err, "the fix line for a profile saved without an owner")
	fixed, err := LoadProfile(legacy.Name)
	require.NoError(t, err)
	assert.Equal(t, "ledger", fixed.Log)
}

// A plugin that keeps a log in its own files is not retired with --move-data:
// the core holds only its own journal's lock.
func TestRetireMoveDataRefusesAnotherPluginsLog(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type, p.Log = "jsonl", "ledger"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.MkdirAll(p.Connection.Database, 0o700))
	require.NoError(t, SaveProfile(p, false))
	_, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", filepath.Join(t.TempDir(), "x"))
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--move-data is not supported")
	assert.Contains(t, profileNames(t), p.Name)
	assert.DirExists(t, p.Connection.Database)
}

// countersign request builds a bundle from the core's own log; on a profile
// whose log a plugin keeps it says so and names the way out.
func TestCountersignRequestOnAPluginKeptProfileNamesTheWayOut(t *testing.T) {
	pluginRoot(t)
	p := ownedProfile(t, "jsonl", "ledger")
	_, err := invoke(t, "", "countersign", "request", "--profile", p.Name, "--service", "https://countersign.example/v1", "--window", "2026-Q3", "--root", strings.Repeat("ab", 32))
	require.ErrorIs(t, err, ErrPluginLogProfile)
	assert.Contains(t, SafeError(err), "pass --bundle")
}

// A profile with no declared owner has its data kept in place and its cadence
// refused with the fix, not told the core keeps its log.
func TestUndeclaredOwnerIsNotMovedOrTakenForTheCores(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type, p.Log = "jsonl", ""
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.MkdirAll(p.Connection.Database, 0o700))
	require.NoError(t, SaveProfile(p, false))
	_, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", filepath.Join(t.TempDir(), "x"))
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "has no declared log owner")
	assert.DirExists(t, p.Connection.Database)
	assert.Contains(t, profileNames(t), p.Name)

	_, err = invoke(t, "", "cll", "checkpoint", "cadence", "--profile", p.Name)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "has no declared log owner: capsulectl profile update --profile "+p.Name)

	// A sqlite store only the older marker covers is no more the core's.
	q := sqliteStoreProfile(t)
	execSQL(t, q, `CREATE TABLE deal_shelf (id INTEGER PRIMARY KEY)`)
	_, err = invoke(t, "", "cll", "checkpoint", "cadence", "--profile", q.Name)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "has no declared log owner")
}

// The install check finds the skill named like the plugin, or capsulectl-<plugin>.
func TestSkillsNamedLikeThePlugin(t *testing.T) {
	dir := t.TempDir()
	for name, skill := range map[string]string{"a": "ledger", "b": "capsulectl-ledger", "c": "other"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte("---\nname: "+skill+"\n---\n"), 0o644))
	}
	found, err := skillsNamed(dir, "ledger", "capsulectl-ledger")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"a/SKILL.md", "b/SKILL.md"}, found)
	found, err = skillsNamed(dir, "ledger")
	require.NoError(t, err)
	assert.Equal(t, []string{"a/SKILL.md"}, found)
}

func TestNewRefusalsOfOwnerlessAndCoreKeptProfiles(t *testing.T) {
	pluginRoot(t)
	// A cadence on a profile the core keeps says it has none.
	core := ownedProfile(t, "jsonl", LogCLL)
	_, err := invoke(t, "", "cll", "checkpoint", "cadence", "--profile", core.Name)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "kept by the core: it has no checkpoint cadence")

	// profile create names its owner, or is refused.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, err = invoke(t, "", "profile", "create", "--name", "nolog", "--type", "jsonl",
		"--jsonl-path", filepath.Join(t.TempDir(), "store"), "--namespace", "demo", "--log-id", "l", "--operator", "op")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "--log is required for a jsonl profile with a log_id")

	// A sqlite store only the older marker covers is declared once, by the user.
	q := sqliteStoreProfile(t)
	execSQL(t, q, `CREATE TABLE deal_shelf (id INTEGER PRIMARY KEY)`)
	_, err = invoke(t, "", "profile", "update", "--profile", q.Name, "--log", "ledger")
	require.NoError(t, err, "the owner of a store the older marker covers is named once")
	declared, err := LoadProfile(q.Name)
	require.NoError(t, err)
	assert.Equal(t, "ledger", declared.LogOwner())
	_, err = invoke(t, "", "profile", "update", "--profile", q.Name, "--log", "other")
	require.ErrorIs(t, err, ErrInput, "and then it stays")

	// A store a plugin owns is not bundled by the core; inside that plugin the
	// message points at its own flags.
	_, err = invoke(t, "", "bundle", "--profile", q.Name, "--root", strings.Repeat("ab", 32))
	require.Error(t, err)
	previous := runningPlugin
	runningPlugin = "ledger"
	t.Cleanup(func() { runningPlugin = previous })
	_, err = invoke(t, "", "bundle", "--profile", q.Name, "--root", strings.Repeat("ab", 32))
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "owned by this plugin")
}

type ownerBackend struct {
	LogBackend
	owned string
}

func (b ownerBackend) OwnsLogID(_ Profile, logID string) bool { return logID == b.owned }

// mintCheckpoint returns a checkpoint of logID signed by the fixture's
// checkpoint key.
func mintCheckpoint(t *testing.T, key ed25519.PrivateKey, logID string) []byte {
	t.Helper()
	backend := memory.New()
	defer func() { require.NoError(t, backend.Close()) }()
	_, e := backend.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, 32), AppendedAt: time.Now().UTC()})
	require.NoError(t, e)
	signer, e := checkpoint.NewEd25519Signer(key)
	require.NoError(t, e)
	cfg := checkpoint.DefaultRunnerConfig(logID)
	cfg.Cadence.CadenceEntries = 1
	runner, e := checkpoint.NewRunner(cfg, backend, signer)
	require.NoError(t, e)
	_, e = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, e)
	state, e := backend.LoadCLL(t.Context())
	require.NoError(t, e)
	require.NotNil(t, state.Checkpoint)
	return state.Checkpoint.Bytes
}

// A backend that declares extra log ids gets their checkpoints accepted with
// every other check unchanged; without the declaration the rule is today's.
func TestVerifyCheckpointAcceptsABackendsDeclaredLogID(t *testing.T) {
	p, key := profileFixture(t)
	p.Type, p.Log = "jsonl", "ledger"
	const child = "test-log/2026-11"
	raw := mintCheckpoint(t, key, child)
	t.Cleanup(func() { delete(logBackends, "ledger") })

	_, e := VerifyCheckpoint(p, raw)
	require.ErrorIs(t, e, ErrConflict, "no backend in this process")
	RegisterLogBackend("ledger", fakeBackend{})
	_, e = VerifyCheckpoint(p, raw)
	require.ErrorIs(t, e, ErrConflict, "a backend without OwnsLogID keeps today's rule")
	assert.Contains(t, e.Error(), `neither the profile's log_id "test-log" nor a log under it`)

	RegisterLogBackend("ledger", ownerBackend{owned: child})
	r, e := VerifyCheckpoint(p, raw)
	require.NoError(t, e)
	assert.Equal(t, child, r.LogID)

	RegisterLogBackend("ledger", ownerBackend{owned: "test-log/2026-12"})
	_, e = VerifyCheckpoint(p, raw)
	require.ErrorIs(t, e, ErrConflict, "an undeclared log id is refused")

	foreign := mintCheckpoint(t, key, "other-profile-log")
	RegisterLogBackend("ledger", ownerBackend{owned: "other-profile-log"})
	_, e = VerifyCheckpoint(p, foreign)
	require.ErrorIs(t, e, ErrConflict, "a declared id outside <log_id>/ is refused")

	for _, id := range []string{"test-log/", "test-log2/x"} {
		RegisterLogBackend("ledger", ownerBackend{owned: id})
		_, e = VerifyCheckpoint(p, mintCheckpoint(t, key, id))
		require.ErrorIs(t, e, ErrConflict, "%q is not <log_id>/<suffix>", id)
	}

	RegisterLogBackend("ledger", ownerBackend{owned: child})
	p.Checkpoint.TrustedKeys = []string{strings.Repeat("00", 32)}
	_, e = VerifyCheckpoint(p, raw)
	require.Error(t, e, "a declared log still needs a trusted signer")
	assert.NotErrorIs(t, e, ErrConflict)

	p, _ = profileFixture(t)
	_, e = VerifyCheckpoint(p, raw)
	require.ErrorIs(t, e, ErrConflict, "the core's own profile has no declared logs")
}

// `cll verify` asks the plugin that owns the profile about a checkpoint of a
// log under its log_id, such as a window; the profile's own log verifies
// without the plugin (capsule-cli#709).
func TestCllVerifySendsAWindowCheckpointToTheOwner(t *testing.T) {
	for _, kind := range []string{"jsonl", "sqlite"} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			root := pluginRoot(t)
			p, key := profileFixture(t)
			p.Type, p.Log = kind, "ledger"
			if kind == "sqlite" {
				p.Namespace = "ns"
			}
			p.Connection.Database = filepath.Join(t.TempDir(), "store")
			require.NoError(t, SaveProfile(p, false))
			proof := func(logID string) string {
				raw, err := json.Marshal(Proof{Checkpoint: mintCheckpoint(t, key, logID)})
				require.NoError(t, err)
				path := filepath.Join(t.TempDir(), "proof.json")
				require.NoError(t, os.WriteFile(path, raw, 0o600))
				return path
			}
			window, own := proof(p.LogID+"/2026-12"), proof(p.LogID)

			out, err := invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", own)
			require.ErrorIs(t, err, ErrPartial, out)

			_, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", window)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "needs the capsulectl-ledger plugin, which is not installed")

			// "<log_id>/" names no log under it, so no plugin is asked.
			_, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", proof(p.LogID+"/"))
			require.ErrorIs(t, err, ErrConflict)

			writeLauncher(t, root, "capsulectl-ledger", firstPartyLauncher("ledger"), 0o755)
			out, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", window)
			require.NoError(t, err, out)
			assert.Contains(t, out, "ran capsulectl-ledger: cll verify")
			// The plugin gets a copy of the bytes already read, removed after.
			assert.NotContains(t, out, "--proof="+window)
			_, copied, found := strings.Cut(out, "--proof=")
			require.True(t, found, out)
			assert.NoFileExists(t, strings.Fields(copied)[0])
			// It holds the proof's own bytes while the plugin runs.
			writeLauncher(t, root, "capsulectl-ledger", firstPartyLauncher("ledger")+"for a in \"$@\"; do case \"$a\" in --proof=*) cat \"${a#--proof=}\";; esac; done\n", 0o755)
			out, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", window)
			require.NoError(t, err, out)
			sent, err := os.ReadFile(window)
			require.NoError(t, err)
			assert.Contains(t, out, string(sent))

			// In the owner's process without a backend it does not start itself.
			previous := runningPlugin
			runningPlugin = "ledger"
			t.Cleanup(func() { runningPlugin = previous })
			_, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", window)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), "registers no backend")

			// A backend that does not declare the window: the conflict says why.
			RegisterLogBackend("ledger", ownerBackend{owned: p.LogID + "/2026-11"})
			t.Cleanup(func() { delete(logBackends, "ledger") })
			_, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", window)
			require.ErrorIs(t, err, ErrConflict)
			assert.Contains(t, SafeError(err), "nor a log under it")
		})
	}
}

// Only cll verify's window case reaches the owner of a sqlite store: the core
// still reads it and refuses to write it itself.
func TestAnOwnedSqliteStoreIsStillTheCoresToRead(t *testing.T) {
	pluginRoot(t) // no launcher: a forward would say "not installed"
	done, err := delegateLog(nil, Profile{Name: "p", Type: "sqlite", Namespace: "ns", LogID: "l", Log: "ledger"}, nil)
	require.NoError(t, err)
	assert.False(t, done)
}
