// SPDX-License-Identifier: Apache-2.0

//go:build unix

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func counterpartyTestConfig(t *testing.T) CounterpartyConfig {
	return func(c Counterparty, keys CounterpartyKeys) (ShelfConfig, error) {
		signer, err := NewEd25519Signer(keys.Record)
		if err != nil {
			return ShelfConfig{}, err
		}
		originals, err := OpenOriginalsFile(t.Context(), filepath.Join(c.Dir, "originals.jsonl"), "profile", signer.PublicKey())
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

	// The same record written to both stores shares no identifying value.
	seen := map[string][]string{}
	for _, c := range []Counterparty{a, b} {
		shelf, keys, err := set.Shelf(ctx, c, counterpartyTestConfig(t))
		require.NoError(t, err)
		book, err := shelf.Open(ctx, "deal/"+keys.LogID)
		require.NoError(t, err)
		_, err = book.Append(ctx, observation("a", "same"))
		require.NoError(t, err)
		require.NoError(t, shelf.Release())
		seen[c.Label] = []string{keys.Operator, keys.LogID, hex.EncodeToString(keys.Checkpoint.Seed()), hex.EncodeToString(keys.Record.Seed())}
	}
	for i := range seen[a.Label] {
		assert.NotEqual(t, seen[a.Label][i], seen[b.Label][i])
	}

	// A set opened again with the same secret reads them and derives the same.
	again, err := OpenCounterpartySet(dir, root)
	require.NoError(t, err)
	found, err := again.Find("Kestrel Print")
	require.NoError(t, err)
	assert.Equal(t, b, found)
	var labels []string
	require.NoError(t, again.Each(ctx, counterpartyTestConfig(t), func(shelf *Shelf, c Counterparty, keys CounterpartyKeys) error {
		labels = append(labels, c.Label)
		assert.Equal(t, seen[c.Label][1], keys.LogID)
		logs, err := shelf.Books(ctx)
		require.NoError(t, err)
		assert.Equal(t, []string{"deal/" + keys.LogID}, logs)
		return nil
	}))
	assert.ElementsMatch(t, []string{a.Label, b.Label}, labels)

	// One store that fails does not stop the others.
	ran := 0
	broken := errors.New("broken")
	err = again.Each(ctx, counterpartyTestConfig(t), func(*Shelf, Counterparty, CounterpartyKeys) error {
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
	for name, give := range map[string]func(*ShelfConfig){
		"path":     func(c *ShelfConfig) { c.Path = "x" },
		"operator": func(c *ShelfConfig) { c.Operator = "x" },
		"signer":   func(c *ShelfConfig) { s, _ := NewEd25519Signer(seededKey(1)); c.Signer = s },
		"key":      func(c *ShelfConfig) { c.CheckpointKey = seededKey(1) },
	} {
		_, _, err := set.Shelf(ctx, c, func(c Counterparty, k CounterpartyKeys) (ShelfConfig, error) {
			cfg, err := counterpartyTestConfig(t)(c, k)
			give(&cfg)
			return cfg, err
		})
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
	refused := errors.New("no config")
	_, _, err = set.Shelf(ctx, c, func(Counterparty, CounterpartyKeys) (ShelfConfig, error) { return ShelfConfig{}, refused })
	assert.ErrorIs(t, err, refused)
	_, _, err = set.Shelf(ctx, Counterparty{}, counterpartyTestConfig(t))
	assert.ErrorIs(t, err, ErrInvalid)

	// Another directory is left alone; a store without its label is an error.
	require.NoError(t, os.Mkdir(filepath.Join(set.dir, "notes"), 0o700))
	listed, err := set.List()
	require.NoError(t, err)
	assert.Len(t, listed, 1)
	require.NoError(t, os.Remove(filepath.Join(c.Dir, counterpartyLabelFile)))
	_, err = set.List()
	assert.ErrorIs(t, err, fs.ErrNotExist)
}
