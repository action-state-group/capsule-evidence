// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	emit "github.com/action-state-group/capsule-evidence/go"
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
	// RecordMLDSA65 signs every store's records with ML-DSA-65, under the
	// store's own [CounterpartyKeys.RecordMLDSASeed]. Set it before the
	// first Shelf, and keep it the same for the set.
	RecordMLDSA65 bool
}

// ShelfPath is the store's SQLite file, which [CounterpartySet.Shelf] opens:
// a host that keeps tables of its own in it opens it too.
func (c Counterparty) ShelfPath() string { return filepath.Join(c.Dir, counterpartyShelfFile) }

// CounterpartyStore is an open store of a set: its shelf, under its keys.
// Release it, and not the shelf, when done.
type CounterpartyStore struct {
	*Shelf
	Counterparty Counterparty
	Keys         CounterpartyKeys
	unlock       func() error
}

// MLDSA65Identity is the record identity of a store that signs its records
// with ML-DSA-65: what [CounterpartySet] seals them with, and what the
// store's originals must be told to trust (artifact.TrustMLDSA).
func (k CounterpartyKeys) MLDSA65Identity() (emit.SigningIdentity, error) {
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.RecordMLDSASeed[:])
	if err != nil {
		return emit.SigningIdentity{}, err
	}
	return emit.NewMLDSA65SigningIdentity(private)
}

// Release releases the shelf and then the store's writer lock.
func (s *CounterpartyStore) Release() error {
	return errors.Join(s.Shelf.Release(), s.unlock())
}

// heldStoreLock is the writer lock [CounterpartySet.Shelf] already holds.
type heldStoreLock struct{}

func (heldStoreLock) Held() error { return nil }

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
// from what the set fills: Path, Operator, Signer, CheckpointKey,
// RecordIdentity and the writer lock, which must be left unset, so none is
// shared between stores. It is called with the store's writer lock held, so
// it may open the files under c.Dir.
type CounterpartyConfig func(c Counterparty, keys CounterpartyKeys) (ShelfConfig, error)

// OpenCounterpartySet opens the set in dir, creating dir when absent. root is
// the holder's secret for the set ([CounterpartyRootSize] bytes); the set
// keeps its own copy and writes it nowhere.
func OpenCounterpartySet(dir string, root []byte) (*CounterpartySet, error) {
	if dir == "" || len(root) != CounterpartyRootSize {
		return nil, fmt.Errorf("%w: a counterparty set needs a directory and a root of %d bytes", ErrInvalid, CounterpartyRootSize)
	}
	dir = filepath.Clean(dir)
	// The directory under which everything MkdirAll makes is new.
	there := filepath.Dir(dir)
	for {
		if _, err := os.Stat(there); err == nil || there == filepath.Dir(there) {
			break
		}
		there = filepath.Dir(there)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Each new entry is synced in its parent, so the set is still there
	// after a power cut.
	for at := filepath.Dir(dir); ; at = filepath.Dir(at) {
		if err := syncDir(at); err != nil {
			return nil, err
		}
		if at == there || at == filepath.Dir(at) {
			break
		}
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
	if err := writeSynced(filepath.Join(tmp, counterpartyLabelFile), []byte(label)); err != nil {
		return Counterparty{}, err
	}
	if err := syncDir(tmp); err != nil {
		return Counterparty{}, err
	}
	dir := filepath.Join(s.dir, hex.EncodeToString(index))
	if err := os.Rename(tmp, dir); err != nil {
		return Counterparty{}, err
	}
	if err := syncDir(s.dir); err != nil {
		return Counterparty{}, err
	}
	return Counterparty{Index: index, Label: label, Dir: dir}, nil
}

// List returns the set's stores, in the order of their indexes. What in the
// directory is not a store's directory is left alone. A store whose label
// cannot be read is left out and reported in the error, beside the others.
func (s *CounterpartySet) List() ([]Counterparty, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Counterparty
	var unread []error
	for _, e := range entries {
		index, err := hex.DecodeString(e.Name())
		if err != nil || len(index) != CounterpartyIndexSize || !e.IsDir() || e.Name() != strings.ToLower(e.Name()) {
			continue
		}
		dir := filepath.Join(s.dir, e.Name())
		label, err := os.ReadFile(filepath.Join(dir, counterpartyLabelFile))
		if err != nil {
			unread = append(unread, fmt.Errorf("counterparty store %s: %w", e.Name(), err))
			continue
		}
		out = append(out, Counterparty{Index: index, Label: string(label), Dir: dir})
	}
	return out, errors.Join(unread...)
}

func writeSynced(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func syncDir(dir string) (err error) {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	return d.Sync()
}

// Find returns the store of the counterparty labelled label, or an error
// matching fs.ErrNotExist.
func (s *CounterpartySet) Find(label string) (Counterparty, error) {
	have, err := s.List()
	for _, c := range have {
		if c.Label == label {
			return c, nil
		}
	}
	// A store that could not be read may be the one asked for.
	if err != nil {
		return Counterparty{}, err
	}
	return Counterparty{}, fmt.Errorf("no counterparty store for %q: %w", label, fs.ErrNotExist)
}

// Shelf opens the store of the counterparty labelled label under its own
// keys, taking its writer lock first. The host names the store's logs, the
// cadence log among them, from Keys.LogID, and releases the store.
func (s *CounterpartySet) Shelf(ctx context.Context, label string, config CounterpartyConfig) (*CounterpartyStore, error) {
	c, err := s.Find(label)
	if err != nil {
		return nil, err
	}
	return s.open(ctx, c, config)
}

// open opens c, one of List's.
func (s *CounterpartySet) open(ctx context.Context, c Counterparty, config CounterpartyConfig) (store *CounterpartyStore, err error) {
	keys, err := DeriveCounterpartyKeys(s.root, c.Index)
	if err != nil {
		return nil, err
	}
	path := c.ShelfPath()
	unlock, err := lockWriter(ctx, path+".lock")
	if err != nil {
		return nil, err
	}
	defer func() {
		if store == nil {
			err = errors.Join(err, unlock())
		}
	}()
	// The callback gets keys of its own: what it writes to them changes
	// nothing the store is opened with.
	theirs, err := DeriveCounterpartyKeys(s.root, c.Index)
	if err != nil {
		return nil, err
	}
	// And of the index, the one other slice it is handed.
	copied := c
	copied.Index = append([]byte(nil), c.Index...)
	cfg, err := config(copied, theirs)
	if err != nil {
		return nil, err
	}
	if cfg.Path != "" || cfg.Operator != "" || cfg.Signer != nil || len(cfg.CheckpointKey) != 0 ||
		cfg.RecordIdentity != nil || cfg.LockPath != "" || cfg.HeldLock != nil {
		return nil, fmt.Errorf("%w: a counterparty store's path, operator, keys, record identity and lock are the set's", ErrInvalid)
	}
	signer, err := NewEd25519Signer(keys.Record)
	if err != nil {
		return nil, err
	}
	if s.RecordMLDSA65 {
		identity, err := keys.MLDSA65Identity()
		if err != nil {
			return nil, err
		}
		cfg.RecordIdentity = &identity
	}
	cfg.Path, cfg.HeldLock = path, heldStoreLock{}
	cfg.Operator, cfg.Signer, cfg.CheckpointKey = keys.Operator, signer, keys.Checkpoint
	shelf, err := OpenSQLiteShelf(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// The caller's keys are copies too: the shelf keeps signing with its own.
	given, err := DeriveCounterpartyKeys(s.root, c.Index)
	if err != nil {
		return nil, errors.Join(err, shelf.Release())
	}
	return &CounterpartyStore{Shelf: shelf, Counterparty: c, Keys: given, unlock: unlock}, nil
}

// Each opens every store of the set in turn, calls f on it and releases it:
// how a host runs each store's cadence. A store that fails, or whose label
// cannot be read, does not stop the others; the errors are joined.
func (s *CounterpartySet) Each(ctx context.Context, config CounterpartyConfig, f func(*CounterpartyStore) error) error {
	have, listErr := s.List()
	failed := []error{listErr}
	for _, c := range have {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		store, err := s.open(ctx, c, config)
		if err == nil {
			err = errors.Join(f(store), store.Release())
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("counterparty %q: %w", c.Label, err))
		}
	}
	return errors.Join(failed...)
}
