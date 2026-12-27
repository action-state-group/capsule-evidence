// SPDX-License-Identifier: Apache-2.0

//go:build unix

package store

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func counterpartyTestConfig(t *testing.T) CounterpartyConfig {
	return func(c Counterparty, keys CounterpartyKeys) (ShelfConfig, error) {
		signer, err := NewEd25519Signer(keys.Record)
		if err != nil {
			return ShelfConfig{}, err
		}
		identity, err := keys.MLDSA65Identity()
		if err != nil {
			return ShelfConfig{}, err
		}
		originals, err := OpenOriginalsFileWithOptions(t.Context(), filepath.Join(c.Dir, "originals.jsonl"), "profile",
			[]ed25519.PublicKey{signer.PublicKey()}, artifact.TrustMLDSA(identity.PublicKey()))
		if err != nil {
			return ShelfConfig{}, err
		}
		return ShelfConfig{Originals: originals, Developer: "test"}, nil
	}
}

func TestCounterpartySetKeepsStoresApart(t *testing.T) {
	ctx := t.Context()
	root := make([]byte, CounterpartyRootSize)
	root[0] = 1
	dir := filepath.Join(t.TempDir(), "set")
	set, err := OpenCounterpartySet(dir, root)
	require.NoError(t, err)
	a, err := set.Add(ctx, "Alder Print Co.")
	require.NoError(t, err)
	b, err := set.Add(ctx, "Kestrel Print")
	require.NoError(t, err)
	_, err = set.Add(ctx, "Alder Print Co.")
	assert.ErrorIs(t, err, ErrInvalid)

	// The same record written to both stores: neither sealed Capsule or
	// envelope holds any value of the other store's, under either algorithm.
	for _, mldsaRecords := range []bool{false, true} {
		set.RecordMLDSA65 = mldsaRecords
		sealed := map[string]StoredRecord{}
		values := map[string][]string{}
		identities := map[string]emit.SigningIdentity{}
		for _, c := range []Counterparty{a, b} {
			store, err := set.Shelf(ctx, c.Label, counterpartyTestConfig(t))
			require.NoError(t, err)
			keys := store.Keys
			book, err := store.Open(ctx, fmt.Sprintf("deal-%t/%s", mldsaRecords, keys.LogID))
			require.NoError(t, err)
			rec, err := book.Append(ctx, observation("a", "same"))
			require.NoError(t, err)
			sealed[c.Label], err = book.Sealed(ctx, rec.RecordID)
			require.NoError(t, err)
			require.NoError(t, store.Release())
			signer, err := NewEd25519Signer(keys.Record)
			require.NoError(t, err)
			identities[c.Label], err = emit.NewEd25519SigningIdentity(keys.Record)
			if mldsaRecords {
				identities[c.Label], err = keys.MLDSA65Identity()
			}
			require.NoError(t, err)
			values[c.Label] = []string{keys.Operator, keys.LogID, KeyID(signer), hex.EncodeToString(keys.Checkpoint.Public().(ed25519.PublicKey))}
		}
		for own, other := range map[string]string{a.Label: b.Label, b.Label: a.Label} {
			var capsule struct {
				ID string `json:"capsule_id"`
			}
			require.NoError(t, json.Unmarshal(sealed[own].Capsule, &capsule))
			// Each envelope verifies, and names its own store's key.
			result, err := emit.VerifyEnvelopeWithKeys(capsule.ID, sealed[own].Envelope, identities[own].PublicKey())
			assert.NoError(t, err)
			assert.Equal(t, identities[own].PublicKey(), result.PublicKey)
			assert.Contains(t, string(sealed[own].Envelope), string(identities[own].KeyID()))
			assert.Contains(t, string(sealed[own].Capsule), values[own][0], "its own operator is in the record")
			held := string(sealed[own].Capsule) + string(sealed[own].Header) + string(sealed[own].Envelope)
			for _, id := range []emit.SigningIdentity{identities[other]} {
				assert.NotContains(t, held, string(id.PublicKey()))
				assert.NotContains(t, held, string(id.KeyID()))
			}
			for i, v := range values[other] {
				raw, err := hex.DecodeString(v)
				require.NoError(t, err)
				assert.NotContains(t, held, v, "value %d", i)
				assert.NotContains(t, held, string(raw), "value %d, as bytes", i)
			}
		}
	}
	set.RecordMLDSA65 = false

	assert.FileExists(t, a.ShelfPath(), "the path is the file the store was written to")

	// A store is locked while open.
	held, err := set.Shelf(ctx, a.Label, counterpartyTestConfig(t))
	require.NoError(t, err)
	short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	_, err = set.Shelf(short, a.Label, counterpartyTestConfig(t))
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, held.Release())

	// A set opened again with the same secret reads them and derives the same.
	again, err := OpenCounterpartySet(dir, root)
	require.NoError(t, err)
	found, err := again.Find("Kestrel Print")
	require.NoError(t, err)
	assert.Equal(t, b, found)
	var labels []string
	require.NoError(t, again.Each(ctx, counterpartyTestConfig(t), func(store *CounterpartyStore) error {
		labels = append(labels, store.Counterparty.Label)
		logs, err := store.Books(ctx)
		require.NoError(t, err)
		assert.Len(t, logs, 2)
		for _, log := range logs {
			assert.Contains(t, log, store.Keys.LogID)
		}
		return nil
	}))
	assert.ElementsMatch(t, []string{a.Label, b.Label}, labels)

	// One store that fails does not stop the others.
	ran := 0
	broken := errors.New("broken")
	err = again.Each(ctx, counterpartyTestConfig(t), func(*CounterpartyStore) error {
		ran++
		return broken
	})
	assert.Equal(t, 2, ran)
	assert.ErrorIs(t, err, broken)
}

func TestCounterpartySetRefusals(t *testing.T) {
	ctx := t.Context()
	root := make([]byte, CounterpartyRootSize)
	_, err := OpenCounterpartySet("", root)
	assert.ErrorIs(t, err, ErrInvalid)
	_, err = OpenCounterpartySet(t.TempDir(), root[1:])
	assert.ErrorIs(t, err, ErrInvalid)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = OpenCounterpartySet(file, root)
	assert.Error(t, err)

	_, err = OpenCounterpartySet(filepath.Join(t.TempDir(), "a", "b", "set")+"/", root)
	require.NoError(t, err)
	set, err := OpenCounterpartySet(t.TempDir(), root)
	require.NoError(t, err)
	for _, label := range []string{"", " a", "a "} {
		_, err = set.Add(ctx, label)
		assert.ErrorIs(t, err, ErrInvalid, "%q", label)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	_, err = set.Find("a")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	c, err := set.Add(ctx, "a")
	require.NoError(t, err)
	assert.ErrorIs(t, set.Each(done, counterpartyTestConfig(t), nil), context.Canceled)

	// What the set fills cannot be given, so no store shares it.
	identity, _, err := emit.GenerateSigningIdentity()
	require.NoError(t, err)
	for name, give := range map[string]func(*ShelfConfig){
		"path":      func(c *ShelfConfig) { c.Path = "x" },
		"operator":  func(c *ShelfConfig) { c.Operator = "x" },
		"signer":    func(c *ShelfConfig) { s, _ := NewEd25519Signer(seededKey(1)); c.Signer = s },
		"key":       func(c *ShelfConfig) { c.CheckpointKey = seededKey(1) },
		"identity":  func(c *ShelfConfig) { c.RecordIdentity = &identity },
		"lock path": func(c *ShelfConfig) { c.LockPath = "x" },
		"held lock": func(c *ShelfConfig) { c.HeldLock = heldStoreLock{} },
	} {
		_, err := set.Shelf(ctx, "a", func(c Counterparty, k CounterpartyKeys) (ShelfConfig, error) {
			cfg, err := counterpartyTestConfig(t)(c, k)
			give(&cfg)
			return cfg, err
		})
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
	shared := make([]byte, ed25519.PrivateKeySize)
	store, err := set.Shelf(ctx, "a", func(c Counterparty, k CounterpartyKeys) (ShelfConfig, error) {
		cfg, err := counterpartyTestConfig(t)(c, k)
		copy(k.Record, shared)
		copy(k.Checkpoint, shared)
		copy(c.Index, shared)
		return cfg, err
	})
	require.NoError(t, err)
	assert.NotEqual(t, shared, []byte(store.Keys.Record))
	assert.NotEqual(t, shared, []byte(store.Keys.Checkpoint))
	derived, err := DeriveCounterpartyKeys(root, c.Index) // c is what Add returned
	require.NoError(t, err)
	assert.Equal(t, derived.Operator, store.Keys.Operator, "the index is the store's own")
	// Nor does writing over the keys an open store hands back.
	copy(store.Keys.Checkpoint, shared)
	assert.NotEqual(t, shared, []byte(store.Shelf.cfg.CheckpointKey))
	require.NoError(t, store.Release())
	refused := errors.New("no config")
	_, err = set.Shelf(ctx, "a", func(Counterparty, CounterpartyKeys) (ShelfConfig, error) { return ShelfConfig{}, refused })
	assert.ErrorIs(t, err, refused)
	_, err = set.Shelf(ctx, "unknown", counterpartyTestConfig(t))
	assert.ErrorIs(t, err, fs.ErrNotExist)

	// Another directory is left alone. A store without its label is reported,
	// the others still run, and nothing is added while it cannot be told.
	require.NoError(t, os.Mkdir(filepath.Join(set.dir, "notes"), 0o700))
	listed, err := set.List()
	require.NoError(t, err)
	assert.Len(t, listed, 1)
	_, err = set.Add(ctx, "b")
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(c.Dir, counterpartyLabelFile)))
	listed, err = set.List()
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Len(t, listed, 1)
	ran := 0
	err = set.Each(ctx, counterpartyTestConfig(t), func(*CounterpartyStore) error { ran++; return nil })
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Equal(t, 1, ran)
	found, err := set.Find("b")
	require.NoError(t, err)
	assert.Equal(t, "b", found.Label)
	_, err = set.Find("a")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = set.Add(ctx, "a")
	assert.Error(t, err)
}
