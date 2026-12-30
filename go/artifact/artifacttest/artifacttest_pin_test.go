// SPDX-License-Identifier: Apache-2.0

package artifacttest

import (
	"context"
	"crypto/ed25519"
	"slices"
	"sync"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubIndexStore is an in-memory artifact.IndexStore used to pin
// artifacttest.go's three IndexStore assertion paths without creating a
// package import cycle.
type stubIndexStore struct {
	mu      sync.Mutex
	ns      string
	records map[string]artifact.Record
	order   []string
	paths   []string
	indexed bool
}

func (s *stubIndexStore) Init(context.Context) error { return nil }
func (s *stubIndexStore) Namespace() string          { return s.ns }
func (s *stubIndexStore) Put(_ context.Context, r artifact.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = map[string]artifact.Record{}
	}
	if _, ok := s.records[r.CapsuleID]; !ok {
		s.records[r.CapsuleID] = r
		s.order = append(s.order, r.CapsuleID)
	}
	return nil
}
func (s *stubIndexStore) Get(_ context.Context, id string) (artifact.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	if !ok {
		return artifact.Record{}, artifact.ErrNotFound
	}
	return r, nil
}
func (s *stubIndexStore) Purge(context.Context, string) error { return nil }
func (s *stubIndexStore) InitIndex(_ context.Context, paths []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(paths) == 0 {
		return artifact.ErrInvalid
	}
	p := slices.Clone(paths)
	slices.Sort(p)
	if s.indexed {
		if !slices.Equal(s.paths, p) {
			return artifact.ErrConflict
		}
		return nil
	}
	s.paths, s.indexed = p, true
	return nil
}
func (s *stubIndexStore) Reindex(_ context.Context, paths []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(paths) == 0 {
		return artifact.ErrInvalid
	}
	p := slices.Clone(paths)
	slices.Sort(p)
	s.paths, s.indexed = p, true
	return nil
}
func (s *stubIndexStore) Find(_ context.Context, _ artifact.Query) (artifact.Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return artifact.Page{IDs: slices.Clone(s.order)}, nil
}

// TestArtifactTestPinIndexStorePaths exercises all three IndexStore sites in
// artifacttest.go (lines 332, 562, 573) on untouched main.
func TestArtifactTestPinIndexStorePaths(t *testing.T) {
	v, err := Load()
	require.NoError(t, err)
	h := Harness[*stubIndexStore]{
		NewBacking: func(*testing.T) *stubIndexStore { return &stubIndexStore{ns: "conformance"} },
		Open: func(_ *testing.T, b *stubIndexStore, ns string, _ []ed25519.PublicKey) (artifact.Store, error) {
			b.ns = ns
			return b, nil
		},
		SharedBacking: true,
	}
	assert.True(t, indexes(t, h))
	// Exercises artifacttest.go:332 (openIndex).
	runConcurrentIndexInit(t, h, v)
	// Exercises artifacttest.go:562 (init_index / reindex) and 573 (find).
	runCase(t, h, v, Case{
		Name:   "pin_index_steps",
		Stores: map[string]StoreSpec{"main": {Namespace: "conformance", Trusted: []string{"trusted"}}},
		Steps: []Step{
			{Op: "put", Record: "index.a", Expect: "ok"},
			{Op: "init_index", Paths: []string{"operator"}, Expect: "ok"},
			{Op: "init_index", Paths: []string{"developer"}, Expect: "conflict"},
			{Op: "reindex", Paths: []string{"operator"}, Expect: "ok"},
			{Op: "find", Where: map[string]string{"operator": "op-a"}, Found: []string{"index.a"}, Expect: "ok"},
		},
	})
}
