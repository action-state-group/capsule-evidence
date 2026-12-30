// SPDX-License-Identifier: Apache-2.0

// Package artifacttest runs the shared, language-neutral artifact store
// conformance suite (test-vectors/artifact-store, specified by
// docs/artifact-store.md) against any artifact.Store, built in or user-supplied.
//
//	func TestConformance(t *testing.T) {
//		artifacttest.Run(t, artifacttest.Harness[string]{
//			NewBacking: func(t *testing.T) string { return filepath.Join(t.TempDir(), "a.jsonl") },
//			Open: func(t *testing.T, path, ns string, keys []ed25519.PublicKey) (artifact.Store, error) {
//				return jsonl.New(path, ns, keys)
//			},
//			Capabilities: artifacttest.Capabilities{Durable: true},
//		})
//	}
package artifacttest

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// vectorsJSON is a byte-identical copy of test-vectors/artifact-store/vectors.json;
// the package tests fail if the two drift.
//
//go:embed vectors.json
var vectorsJSON []byte

// Capabilities declares the optional behaviors a backend supports. Cases that
// require an undeclared capability are skipped.
type Capabilities struct {
	// Durable: a store reopened over the same backing sees earlier writes.
	Durable bool
	// SharedBacking: stores with different namespaces can share one backing.
	SharedBacking bool
	// DurableIndex: a store reopened over the same backing keeps the index
	// paths declared earlier (the SQL backends). The "index" capability is
	// detected: the store implements artifact.IndexStore.
	DurableIndex bool
}

// Harness adapts one backend to the suite. B is the backend's storage handle
// (a file path, a *sql.DB, ...).
type Harness[B any] struct {
	// NewBacking returns fresh, empty storage for one case.
	NewBacking func(t *testing.T) B
	// Open constructs a store over backing without calling Init. It returns the
	// constructor's error so the suite can check configuration validation.
	Open func(t *testing.T, backing B, namespace string, trusted []ed25519.PublicKey) (artifact.Store, error)
	// OpenWithOptions is Open for a backend that implements record classes: it
	// passes opts to the constructor. It is used only when a vector sets
	// options; without it the constructor vectors and cases that need record
	// classes are skipped.
	OpenWithOptions func(t *testing.T, backing B, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (artifact.Store, error)
	Capabilities
}

// Vectors is the decoded conformance file. See test-vectors/artifact-store/README.md.
type Vectors struct {
	Format    string                     `json:"format"`
	Contract  string                     `json:"contract"`
	Keys      map[string]string          `json:"keys"`
	Records   map[string]artifact.Record `json:"records"`
	Checksums []ChecksumVector           `json:"checksums"`
	Lines     []LineVector               `json:"lines"`
	IndexRows []IndexRowVector           `json:"index_rows"`
	Open      []OpenVector               `json:"open"`
	Cases     []Case                     `json:"cases"`
}

// ChecksumVector pins Record.StorageChecksum for a named record.
type ChecksumVector struct {
	Record          string `json:"record"`
	StorageChecksum string `json:"storage_checksum"`
}

// LineVector pins the exact JSONL line for a named record.
type LineVector struct {
	Record string `json:"record"`
	Line   string `json:"line"`
}

// IndexRowVector pins what the index extension stores for a named record
// under declared Paths, so SQL index rows written by one language are found by
// the others: the stored declaration, the record's time (UTC microseconds in
// decimal, empty without one) and each entry's path and value key.
type IndexRowVector struct {
	Record  string             `json:"record"`
	Paths   []string           `json:"paths"`
	Stored  string             `json:"stored"`
	TS      string             `json:"ts"`
	Entries []IndexEntryVector `json:"entries"`
}

// IndexEntryVector is one index row: a path and the SHA-256 of its value.
type IndexEntryVector struct {
	Path        string `json:"path"`
	ValueSHA256 string `json:"value_sha256"`
}

// OpenVector checks constructor validation. Trusted holds raw hex keys.
type OpenVector struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace"`
	Trusted   []string `json:"trusted"`
	Expect    string   `json:"expect"`
	Options
}

// Options are the construction options a vector or store spec sets.
type Options struct {
	Admit          []string `json:"admit,omitzero"`
	AnySigner      bool     `json:"any_signer,omitzero"`
	MaxRecordBytes *int64   `json:"max_record_bytes,omitzero"`
}

func (o Options) set() bool { return o.Admit != nil || o.AnySigner || o.MaxRecordBytes != nil }

func (o Options) options() []artifact.Option {
	var opts []artifact.Option
	if o.Admit != nil {
		classes := make([]artifact.Class, 0, len(o.Admit))
		for _, name := range o.Admit {
			classes = append(classes, artifact.Class(name))
		}
		opts = append(opts, artifact.Admit(classes...))
	}
	if o.AnySigner {
		opts = append(opts, artifact.AnySigner())
	}
	if o.MaxRecordBytes != nil {
		opts = append(opts, artifact.MaxRecordBytes(int(*o.MaxRecordBytes)))
	}
	return opts
}

func (h Harness[B]) open(t *testing.T, backing B, namespace string, trusted []ed25519.PublicKey, o Options) (artifact.Store, error) {
	if o.set() {
		return h.OpenWithOptions(t, backing, namespace, trusted, o.options()...)
	}
	return h.Open(t, backing, namespace, trusted)
}

// StoreSpec names one store a case opens over the case's backing.
type StoreSpec struct {
	Namespace string   `json:"namespace"`
	Trusted   []string `json:"trusted"`
	Options
}

// Case is one operation sequence over fresh backing.
type Case struct {
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Requires    []string             `json:"requires,omitempty"`
	Stores      map[string]StoreSpec `json:"stores"`
	Steps       []Step               `json:"steps"`
}

// Step is one operation and its expected outcome: "ok" or an error code.
type Step struct {
	Op      string   `json:"op"`
	Store   string   `json:"store,omitempty"`
	Record  string   `json:"record,omitempty"`
	ID      *string  `json:"id,omitzero"`
	Trusted []string `json:"trusted,omitempty"`
	// Admit and MaxRecordBytes, on a reopen step, replace the store's options.
	Admit          []string `json:"admit,omitzero"`
	MaxRecordBytes *int64   `json:"max_record_bytes,omitzero"`
	Expect         string   `json:"expect"`
	Result         string   `json:"result,omitempty"`
	// Index extension steps: init_index and reindex take Paths; find takes
	// Where, Since, After (a literal cursor), Limit and Continue (use the
	// previous find's Next), and expects Found (record names, in order unless
	// Unordered) and More (a non-empty Next).
	Paths     []string          `json:"paths,omitzero"`
	Where     map[string]string `json:"where,omitempty"`
	Since     string            `json:"since,omitempty"`
	After     string            `json:"after,omitempty"`
	Limit     int               `json:"limit,omitzero"`
	Continue  bool              `json:"continue,omitzero"`
	Found     []string          `json:"found,omitempty"`
	More      bool              `json:"more,omitzero"`
	Unordered bool              `json:"unordered,omitzero"`
}

// Load decodes the embedded conformance vectors.
func Load() (Vectors, error) {
	var v Vectors
	if err := jsonv2.Unmarshal(vectorsJSON, &v); err != nil {
		return Vectors{}, err
	}
	return v, nil
}

// Codes maps each contract error code to its Go sentinel.
var Codes = map[string]error{
	"invalid":          artifact.ErrInvalid,
	"conflict":         artifact.ErrConflict,
	"not_found":        artifact.ErrNotFound,
	"purged":           artifact.ErrPurged,
	"digest_mismatch":  artifact.ErrDigestMismatch,
	"untrusted_signer": artifact.ErrUntrustedSigner,
	"corrupt":          artifact.ErrCorrupt,
	"unsupported":      artifact.ErrUnsupported,
}

// Run executes every constructor vector and case against the harness.
func Run[B any](t *testing.T, h Harness[B]) {
	t.Helper()
	v, err := Load()
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	for _, o := range v.Open {
		t.Run("open/"+o.Name, func(t *testing.T) {
			if o.set() && h.OpenWithOptions == nil {
				t.Skip("backend lacks capability record_classes")
			}
			keys := make([]ed25519.PublicKey, 0, len(o.Trusted))
			for _, k := range o.Trusted {
				raw, err := hex.DecodeString(k)
				if err != nil {
					t.Fatalf("vector key %q: %v", k, err)
				}
				keys = append(keys, raw)
			}
			store, err := h.open(t, h.NewBacking(t), o.Namespace, keys, o.Options)
			checkOutcome(t, "open", o.Expect, err)
			if err == nil && store.Namespace() != o.Namespace {
				t.Fatalf("Namespace() = %q, want %q", store.Namespace(), o.Namespace)
			}
		})
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			for _, r := range c.Requires {
				if (r == "durable" && !h.Durable) || (r == "shared_backing" && !h.SharedBacking) ||
					(r == "durable_index" && !h.DurableIndex) || (r == "index" && !indexes(t, h)) || (r == "record_classes" && h.OpenWithOptions == nil) {
					t.Skipf("backend lacks capability %s", r)
				}
			}
			runCase(t, h, v, c)
		})
	}
	t.Run("concurrent_purge", func(t *testing.T) { runConcurrentPurge(t, h, v) })
	if indexes(t, h) {
		t.Run("concurrent_init_index", func(t *testing.T) { runConcurrentIndexInit(t, h, v) })
	}
}

func runConcurrentPurge[B any](t *testing.T, h Harness[B], v Vectors) {
	t.Helper()
	backing := h.NewBacking(t)
	keys := namedKeys(t, v, []string{"trusted"})
	open := func() artifact.Store {
		s, err := h.Open(t, backing, "conformance", keys)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		if err := s.Init(t.Context()); err != nil {
			t.Fatalf("init store: %v", err)
		}
		return s
	}
	primary := open()
	rec := v.Records["basic"]
	if err := primary.Put(t.Context(), rec); err != nil {
		t.Fatalf("put basic: %v", err)
	}
	const callers = 4
	stores := make([]artifact.Store, callers)
	for i := range stores {
		if h.SharedBacking {
			stores[i] = open()
		} else {
			stores[i] = primary
		}
	}
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for _, st := range stores {
		wg.Add(1)
		go func(st artifact.Store) {
			defer wg.Done()
			<-start
			errs <- st.Purge(t.Context(), rec.CapsuleID)
		}(st)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent purge failed: %v", err)
		}
	}
	got, err := primary.Get(t.Context(), rec.CapsuleID)
	if err != nil {
		t.Fatalf("get after concurrent purge: %v", err)
	}
	for _, a := range got.Artifacts {
		if a.State != artifact.Purged {
			t.Fatalf("artifact %s state = %q, want %q", a.Name, a.State, artifact.Purged)
		}
	}
}

func runConcurrentIndexInit[B any](t *testing.T, h Harness[B], v Vectors) {
	t.Helper()
	keys := namedKeys(t, v, []string{"trusted"})
	openIndex := func(t *testing.T, backing B) artifact.IndexStore {
		t.Helper()
		s, err := h.Open(t, backing, "conformance", keys)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		if err := s.Init(t.Context()); err != nil {
			t.Fatalf("init store: %v", err)
		}
		return asIndexStore(t, s)
	}

	t.Run("same_paths", func(t *testing.T) {
		backing := h.NewBacking(t)
		primary := openIndex(t, backing)
		rec := v.Records["index.a"]
		if err := primary.Put(t.Context(), rec); err != nil {
			t.Fatalf("put index.a: %v", err)
		}
		const callers = 6
		stores := make([]artifact.IndexStore, callers)
		for i := range stores {
			if h.SharedBacking {
				stores[i] = openIndex(t, backing)
			} else {
				stores[i] = primary
			}
		}
		start := make(chan struct{})
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		for _, st := range stores {
			wg.Add(1)
			go func(st artifact.IndexStore) {
				defer wg.Done()
				<-start
				errs <- st.InitIndex(t.Context(), []string{"operator"})
			}(st)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent InitIndex (same paths) failed: %v", err)
			}
		}
		page, err := primary.Find(t.Context(), artifact.Query{Where: map[string]string{"operator": "op-a"}})
		if err != nil {
			t.Fatalf("find after concurrent InitIndex: %v", err)
		}
		if !slices.Equal(page.IDs, []string{rec.CapsuleID}) {
			t.Fatalf("found %v, want [%s]", page.IDs, rec.CapsuleID)
		}
	})

	t.Run("different_paths", func(t *testing.T) {
		backing := h.NewBacking(t)
		primary := openIndex(t, backing)
		other := primary
		if h.SharedBacking {
			other = openIndex(t, backing)
		}
		rec := v.Records["index.a"]
		if err := primary.Put(t.Context(), rec); err != nil {
			t.Fatalf("put index.a: %v", err)
		}
		type result struct {
			path string
			err  error
		}
		start := make(chan struct{})
		out := make(chan result, 2)
		var wg sync.WaitGroup
		for _, tc := range []struct {
			st   artifact.IndexStore
			path string
		}{{primary, "operator"}, {other, "developer"}} {
			wg.Add(1)
			go func(st artifact.IndexStore, path string) {
				defer wg.Done()
				<-start
				out <- result{path: path, err: st.InitIndex(t.Context(), []string{path})}
			}(tc.st, tc.path)
		}
		close(start)
		wg.Wait()
		close(out)
		var winner string
		var conflicts int
		for r := range out {
			switch {
			case r.err == nil:
				if winner != "" {
					t.Fatalf("both different-path InitIndex calls succeeded (%s and %s)", winner, r.path)
				}
				winner = r.path
			case errors.Is(r.err, artifact.ErrConflict):
				conflicts++
			default:
				t.Fatalf("concurrent InitIndex (%s) returned unexpected error: %v", r.path, r.err)
			}
		}
		if winner == "" || conflicts != 1 {
			t.Fatalf("want 1 winner and 1 ErrConflict, got winner=%q conflicts=%d", winner, conflicts)
		}
	})

	t.Run("concurrent_reindex", func(t *testing.T) {
		backing := h.NewBacking(t)
		primary := openIndex(t, backing)
		rec := v.Records["index.a"]
		if err := primary.Put(t.Context(), rec); err != nil {
			t.Fatalf("put index.a: %v", err)
		}
		const callers = 4
		stores := make([]artifact.IndexStore, callers)
		for i := range stores {
			if h.SharedBacking {
				stores[i] = openIndex(t, backing)
			} else {
				stores[i] = primary
			}
		}
		start := make(chan struct{})
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		for _, st := range stores {
			wg.Add(1)
			go func(st artifact.IndexStore) {
				defer wg.Done()
				<-start
				errs <- st.Reindex(t.Context(), []string{"operator"})
			}(st)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent Reindex failed: %v", err)
			}
		}
		page, err := primary.Find(t.Context(), artifact.Query{Where: map[string]string{"operator": "op-a"}})
		if err != nil {
			t.Fatalf("find after concurrent Reindex: %v", err)
		}
		if !slices.Equal(page.IDs, []string{rec.CapsuleID}) {
			t.Fatalf("found %v, want [%s]", page.IDs, rec.CapsuleID)
		}
	})
}

// asIndexStore narrows s to artifact.IndexStore or fails the test cleanly.
func asIndexStore(t *testing.T, s artifact.Store) artifact.IndexStore {
	t.Helper()
	is, ok := s.(artifact.IndexStore)
	if !ok {
		t.Fatalf("store %T does not implement artifact.IndexStore", s)
	}
	return is
}

// indexes reports whether the backend's stores implement artifact.IndexStore.
func indexes[B any](t *testing.T, h Harness[B]) bool {
	store, err := h.Open(t, h.NewBacking(t), "probe", namedKeys(t, mustLoad(t), []string{"trusted"}))
	if err != nil {
		t.Fatalf("open probe store: %v", err)
	}
	_, ok := store.(artifact.IndexStore)
	return ok
}

func mustLoad(t *testing.T) Vectors {
	v, err := Load()
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	return v
}

func runCase[B any](t *testing.T, h Harness[B], v Vectors, c Case) {
	backing := h.NewBacking(t)
	stores := map[string]artifact.Store{}
	next := ""
	open := func(name string, trusted []string, override Options) {
		spec := c.Stores[name]
		options := spec.Options
		if override.Admit != nil {
			options.Admit = override.Admit
		}
		if override.MaxRecordBytes != nil {
			options.MaxRecordBytes = override.MaxRecordBytes
		}
		store, err := h.open(t, backing, spec.Namespace, namedKeys(t, v, trusted), options)
		if err != nil {
			t.Fatalf("open store %s: %v", name, err)
		}
		for range 2 { // Init is idempotent.
			if err := store.Init(t.Context()); err != nil {
				t.Fatalf("init store %s: %v", name, err)
			}
		}
		if store.Namespace() != spec.Namespace {
			t.Fatalf("Namespace() = %q, want %q", store.Namespace(), spec.Namespace)
		}
		stores[name] = store
	}
	names := make([]string, 0, len(c.Stores))
	for name := range c.Stores {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		open(name, c.Stores[name].Trusted, Options{})
	}
	for i, s := range c.Steps {
		name := s.Store
		if name == "" {
			name = "main"
		}
		id := ""
		if s.ID != nil {
			id = *s.ID
		}
		label := fmt.Sprintf("step %d (%s %s%s)", i, s.Op, s.Record, id)
		store := stores[name]
		switch s.Op {
		case "put":
			record, ok := v.Records[s.Record]
			if !ok {
				t.Fatalf("%s: unknown record %q", label, s.Record)
			}
			checkOutcome(t, label, s.Expect, store.Put(t.Context(), record))
		case "get":
			got, err := store.Get(t.Context(), id)
			checkOutcome(t, label, s.Expect, err)
			if err == nil {
				want, ok := v.Records[s.Result]
				if !ok {
					t.Fatalf("%s: unknown result %q", label, s.Result)
				}
				if diff := Diff(want, got); diff != "" {
					t.Fatalf("%s: returned record differs from %s: %s", label, s.Result, diff)
				}
			}
		case "purge":
			checkOutcome(t, label, s.Expect, store.Purge(t.Context(), id))
		case "init_index", "reindex":
			is := asIndexStore(t, store)
			run := is.InitIndex
			if s.Op == "reindex" {
				run = is.Reindex
			}
			checkOutcome(t, label, s.Expect, run(t.Context(), s.Paths))
		case "find":
			q := artifact.Query{Where: s.Where, Since: s.Since, After: s.After, Limit: s.Limit}
			if s.Continue {
				q.After = next
			}
			page, err := asIndexStore(t, store).Find(t.Context(), q)
			checkOutcome(t, label, s.Expect, err)
			if err == nil {
				checkFound(t, label, v, s, page)
				next = page.Next
			}
		case "reopen":
			trusted := s.Trusted
			if trusted == nil {
				trusted = c.Stores[name].Trusted
			}
			open(name, trusted, Options{Admit: s.Admit, MaxRecordBytes: s.MaxRecordBytes})
		default:
			t.Fatalf("%s: unknown op", label)
		}
	}
}

func checkFound(t *testing.T, label string, v Vectors, s Step, page artifact.Page) {
	t.Helper()
	want := make([]string, 0, len(s.Found))
	for _, name := range s.Found {
		record, ok := v.Records[name]
		if !ok {
			t.Fatalf("%s: unknown record %q", label, name)
		}
		want = append(want, record.CapsuleID)
	}
	got := slices.Clone(page.IDs)
	if s.Unordered {
		slices.Sort(want)
		slices.Sort(got)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: found %v, want %v (%v)", label, got, want, s.Found)
	}
	if (page.Next != "") != s.More {
		t.Fatalf("%s: next %q, want more=%t", label, page.Next, s.More)
	}
}

func namedKeys(t *testing.T, v Vectors, names []string) []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, len(names))
	for _, name := range names {
		raw, err := hex.DecodeString(v.Keys[name])
		if err != nil || len(raw) != ed25519.PublicKeySize {
			t.Fatalf("vector key %q is not a 32-byte hex key", name)
		}
		keys = append(keys, raw)
	}
	return keys
}

func checkOutcome(t *testing.T, label, expect string, err error) {
	t.Helper()
	if expect == "ok" {
		if err != nil {
			t.Fatalf("%s: want ok, got %v", label, err)
		}
		return
	}
	sentinel, known := Codes[expect]
	if !known {
		t.Fatalf("%s: unknown expected code %q", label, expect)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("%s: want %s, got %v", label, expect, err)
	}
}

// Diff compares two records as the contract defines equality: artifact order is
// ignored, and absent content differs from zero-length content. It returns ""
// when they are equal.
func Diff(want, got artifact.Record) string {
	if want.Class != got.Class && (!want.Class.IsZero() || !got.Class.IsZero()) {
		return fmt.Sprintf("class %q != %q", got.Class, want.Class)
	}
	if want.CapsuleID != got.CapsuleID {
		return fmt.Sprintf("capsule_id %q != %q", got.CapsuleID, want.CapsuleID)
	}
	if !bytes.Equal(want.Capsule, got.Capsule) {
		return "capsule bytes differ"
	}
	if !bytes.Equal(want.ProducerEnvelope, got.ProducerEnvelope) {
		return "producer_envelope bytes differ"
	}
	if len(want.Artifacts) != len(got.Artifacts) {
		return fmt.Sprintf("%d artifacts, want %d", len(got.Artifacts), len(want.Artifacts))
	}
	byName := map[string]artifact.Artifact{}
	for _, a := range got.Artifacts {
		byName[a.Name] = a
	}
	for _, w := range want.Artifacts {
		g, ok := byName[w.Name]
		switch {
		case !ok:
			return "missing artifact " + w.Name
		case g.Binding != w.Binding:
			return fmt.Sprintf("%s binding %q, want %q", w.Name, g.Binding, w.Binding)
		case g.State != w.State:
			return fmt.Sprintf("%s state %q, want %q", w.Name, g.State, w.State)
		case g.ContentSHA256 != w.ContentSHA256:
			return fmt.Sprintf("%s content_sha256 %q, want %q", w.Name, g.ContentSHA256, w.ContentSHA256)
		case (g.Content == nil) != (w.Content == nil):
			return fmt.Sprintf("%s content presence %t, want %t", w.Name, g.Content != nil, w.Content != nil)
		case !bytes.Equal(g.Content, w.Content):
			return w.Name + " content differs"
		}
	}
	return ""
}
