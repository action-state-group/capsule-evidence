// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// initBackend records which store init entry point the core called.
type initBackend struct {
	LogBackend
	inits *[]string
}

func (b initBackend) Init(context.Context, Profile) error {
	*b.inits = append(*b.inits, "init")
	return nil
}

// keyedBackend also takes a record key.
type keyedBackend struct{ initBackend }

func (b keyedBackend) InitWithRecordKey(_ context.Context, _ Profile, key string) error {
	*b.inits = append(*b.inits, "key:"+key)
	return nil
}

func registerInitBackend(t *testing.T, keyed bool) *[]string {
	t.Helper()
	calls := &[]string{}
	var b LogBackend = initBackend{inits: calls}
	if keyed {
		b = keyedBackend{initBackend{inits: calls}}
	}
	RegisterLogBackend("ledger", b)
	t.Cleanup(func() { delete(logBackends, "ledger") })
	return calls
}

// A backend that takes a record key gets the one named; without the flag it
// gets Init, as before.
func TestStoreInitHandsTheRecordKeyToTheBackend(t *testing.T) {
	p := ownedProfile(t, "jsonl", "ledger")
	for _, key := range []string{"ml-dsa-65", "ed25519"} {
		calls := registerInitBackend(t, true)
		out, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key", key)
		require.NoError(t, err, out)
		assert.Equal(t, []string{"key:" + key}, *calls)
	}
	calls := registerInitBackend(t, true)
	out, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err, out)
	assert.Equal(t, []string{"init"}, *calls, "no flag: Init, nothing passed")
}

// A bad value is refused before anything is delegated or created.
func TestStoreInitRefusesAnUnknownOrEmptyRecordKey(t *testing.T) {
	p := ownedProfile(t, "jsonl", "ledger")
	calls := registerInitBackend(t, true)
	for _, key := range []string{"rsa", "ML-DSA-65", ""} {
		_, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key="+key)
		require.ErrorIs(t, err, ErrInput, "%q", key)
		assert.Contains(t, SafeError(err), "--record-key must be one of ml-dsa-65, ed25519")
	}
	assert.Empty(t, *calls)
	assert.NoDirExists(t, p.Connection.Database)
}

// A plugin whose backend does not take the flag fails the command before the
// store directory exists: never a store with a key the caller did not ask for.
func TestStoreInitRefusesRecordKeyForABackendThatDoesNotTakeIt(t *testing.T) {
	p := ownedProfile(t, "jsonl", "ledger")
	calls := registerInitBackend(t, false)
	_, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key", "ml-dsa-65")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "capsulectl-ledger plugin does not take --record-key: update it, or leave the flag out to use the plugin's default key")
	assert.Empty(t, *calls)
	assert.NoDirExists(t, p.Connection.Database)
}

// The record key belongs to a plugin's book: a profile whose log the core
// keeps refuses it.
func TestStoreInitRefusesRecordKeyOnACoreKeptLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type, p.Log = "jsonl", LogCLL
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key", "ed25519")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "works only on a jsonl profile whose log a plugin keeps")
	assert.NoDirExists(t, p.Connection.Database)
}

// A profile with no log at all (artifact store only) gets the same refusal.
func TestStoreInitRefusesRecordKeyOnAProfileWithNoLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type, p.LogID, p.Log = "jsonl", "", ""
	p.Namespace = "artifacts"
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key", "ed25519")
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "works only on a jsonl profile whose log a plugin keeps")
	assert.NoDirExists(t, p.Connection.Database)
}

// Run from the core, the flag reaches the plugin on its command line.
func TestStoreInitForwardsTheRecordKeyToThePlugin(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-ledger", firstPartyLauncher("ledger"), 0o755)
	p := ownedProfile(t, "jsonl", "ledger")
	out, err := invoke(t, "", "store", "init", "--profile", p.Name, "--record-key", "ed25519")
	require.NoError(t, err, out)
	assert.Contains(t, out, "ran capsulectl-ledger: store init --profile="+p.Name+" --record-key=ed25519")
}
