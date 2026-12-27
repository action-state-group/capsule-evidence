// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The files of one counterparty's directory, and the set's own lock.
const (
	counterpartyLabelFile = "counterparty"
	counterpartyShelfFile = "shelf.db"
	counterpartySetLock   = ".lock"
)

// CounterpartySet is one holder's stores, one for each counterparty: the
// directory that holds them and the secret their keys are derived from
// ([DeriveCounterpartyKeys]). Under its directory, each store has a directory
// named by its index in hex.
type CounterpartySet struct {
	dir  string
	root []byte
}

// Counterparty is one store of a set. Label is the name the holder gave the
// counterparty; it stays on the holder's machine and is in no record.
type Counterparty struct {
	Index []byte
	Label string
	// Dir holds the store's files. A host keeps the store's artifacts there
	// too, so no two stores share one.
	Dir string
}

// CounterpartyConfig returns what a store of the set is opened with, apart
// from what the set fills: Path, Operator, Signer and CheckpointKey, which
// must be left unset. A RecordIdentity, when set, comes from
// keys.RecordMLDSASeed: an identity shared between stores would tie them
// together.
type CounterpartyConfig func(c Counterparty, keys CounterpartyKeys) (ShelfConfig, error)

// OpenCounterpartySet opens the set in dir, creating dir when absent. root is
// the holder's secret for the set ([CounterpartyRootSize] bytes); the set
// keeps its own copy and writes it nowhere.
func OpenCounterpartySet(dir string, root []byte) (*CounterpartySet, error) {
	if dir == "" || len(root) != CounterpartyRootSize {
		return nil, fmt.Errorf("%w: a counterparty set needs a directory and a root of %d bytes", ErrInvalid, CounterpartyRootSize)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &CounterpartySet{dir: dir, root: append([]byte(nil), root...)}, nil
}

// Add makes the store of a counterparty the set does not have yet, under a
// new random index. A label the set already has is refused: one counterparty
// has one store.
func (s *CounterpartySet) Add(ctx context.Context, label string) (c Counterparty, err error) {
	if label == "" || label != strings.TrimSpace(label) {
		return Counterparty{}, fmt.Errorf("%w: a counterparty needs a label with no space around it", ErrInvalid)
	}
	unlock, err := lockWriter(ctx, filepath.Join(s.dir, counterpartySetLock))
	if err != nil {
		return Counterparty{}, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	have, err := s.List()
	if err != nil {
		return Counterparty{}, err
	}
	for _, other := range have {
		if other.Label == label {
			return Counterparty{}, fmt.Errorf("%w: the set already has a store for %q", ErrInvalid, label)
		}
	}
	index := make([]byte, CounterpartyIndexSize)
	if _, err := rand.Read(index); err != nil {
		return Counterparty{}, err
	}
	// Written aside and renamed, so a store is listed only with its label.
	tmp, err := os.MkdirTemp(s.dir, ".new-")
	if err != nil {
		return Counterparty{}, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	if err := os.WriteFile(filepath.Join(tmp, counterpartyLabelFile), []byte(label), 0o600); err != nil {
		return Counterparty{}, err
	}
	dir := filepath.Join(s.dir, hex.EncodeToString(index))
	if err := os.Rename(tmp, dir); err != nil {
		return Counterparty{}, err
	}
	return Counterparty{Index: index, Label: label, Dir: dir}, nil
}

// List returns the set's stores, in the order of their indexes. What in the
// directory is not a store's directory is left alone; a store's directory
// whose label cannot be read is an error.
func (s *CounterpartySet) List() ([]Counterparty, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Counterparty
	for _, e := range entries {
		index, err := hex.DecodeString(e.Name())
		if err != nil || len(index) != CounterpartyIndexSize || !e.IsDir() || e.Name() != strings.ToLower(e.Name()) {
			continue
		}
		dir := filepath.Join(s.dir, e.Name())
		label, err := os.ReadFile(filepath.Join(dir, counterpartyLabelFile))
		if err != nil {
			return nil, fmt.Errorf("counterparty store %s: %w", e.Name(), err)
		}
		out = append(out, Counterparty{Index: index, Label: string(label), Dir: dir})
	}
	return out, nil
}

// Find returns the store of the counterparty labelled label, or an error
// matching fs.ErrNotExist.
func (s *CounterpartySet) Find(label string) (Counterparty, error) {
	have, err := s.List()
	if err != nil {
		return Counterparty{}, err
	}
	for _, c := range have {
		if c.Label == label {
			return c, nil
		}
	}
	return Counterparty{}, fmt.Errorf("no counterparty store for %q: %w", label, fs.ErrNotExist)
}

// Shelf opens c's store under its own keys, and returns them too: the host
// names its logs, the cadence log among them, from keys.LogID. The caller
// releases the shelf.
func (s *CounterpartySet) Shelf(ctx context.Context, c Counterparty, config CounterpartyConfig) (*Shelf, CounterpartyKeys, error) {
	var none CounterpartyKeys
	keys, err := DeriveCounterpartyKeys(s.root, c.Index)
	if err != nil {
		return nil, none, err
	}
	cfg, err := config(c, keys)
	if err != nil {
		return nil, none, err
	}
	if cfg.Path != "" || cfg.Operator != "" || cfg.Signer != nil || len(cfg.CheckpointKey) != 0 {
		return nil, none, fmt.Errorf("%w: a counterparty store's path, operator, signer and checkpoint key are the set's", ErrInvalid)
	}
	signer, err := NewEd25519Signer(keys.Record)
	if err != nil {
		return nil, none, err
	}
	cfg.Path = filepath.Join(s.dir, hex.EncodeToString(c.Index), counterpartyShelfFile)
	cfg.Operator, cfg.Signer, cfg.CheckpointKey = keys.Operator, signer, keys.Checkpoint
	shelf, err := OpenSQLiteShelf(ctx, cfg)
	if err != nil {
		return nil, none, err
	}
	return shelf, keys, nil
}

// Each opens every store of the set in turn, calls f on it and releases it:
// how a host runs each store's cadence. A store that fails does not stop the
// others; the errors are joined, each naming its counterparty.
func (s *CounterpartySet) Each(ctx context.Context, config CounterpartyConfig, f func(*Shelf, Counterparty, CounterpartyKeys) error) error {
	have, err := s.List()
	if err != nil {
		return err
	}
	var failed []error
	for _, c := range have {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		shelf, keys, err := s.Shelf(ctx, c, config)
		if err == nil {
			err = errors.Join(f(shelf, c, keys), shelf.Release())
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("counterparty %q: %w", c.Label, err))
		}
	}
	return errors.Join(failed...)
}
