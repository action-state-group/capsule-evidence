// SPDX-License-Identifier: Apache-2.0

package store_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/store"
)

func benchKey(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func benchOpenNode(tb testing.TB, ctx context.Context, dir, id string, seed byte, sqlite bool) node {
	tb.Helper()
	recordKey, checkpointKey := benchKey(seed), benchKey(seed+100)
	records, err := store.OpenFileStore(filepath.Join(dir, "records"))
	if err != nil {
		tb.Fatal(err)
	}
	var substrate store.Substrate
	if sqlite {
		substrate, err = store.OpenCLLSQLite(filepath.Join(dir, "cll.db"), id+"-log", checkpointKey)
	} else {
		substrate, err = store.OpenCLL(filepath.Join(dir, "cll.jsonl"), id+"-log", checkpointKey)
	}
	if err != nil {
		tb.Fatal(err)
	}
	signer, err := store.NewEd25519Signer(recordKey)
	if err != nil {
		tb.Fatal(err)
	}
	originals, err := store.OpenOriginalsFile(ctx, filepath.Join(dir, "originals.jsonl"), id, signer.PublicKey())
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	book, err := store.Open(ctx, store.Config{
		BookID:    id,
		Operator:  id + "-operator",
		Store:     records,
		Substrate: substrate,
		Originals: originals,
		Signer:    signer,
		Now: func() time.Time {
			now = now.Add(time.Second)
			return now
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return node{
		book: book,
		keys: store.ResponderKeys{
			Signer:     store.KeyID(signer),
			Checkpoint: hex.EncodeToString(checkpointKey.Public().(ed25519.PublicKey)),
		},
	}
}

func benchEntry(i int) store.Entry {
	return store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    fmt.Sprintf("order-%d", i%50),
		Payloads:      [][]byte{[]byte(fmt.Sprintf(`{"amount_minor":%d,"currency":"EUR","order":"order-%06d","status":"approved"}`, 100+i, i))},
	}
}

func prepareBundleBook(b *testing.B, ctx context.Context, size int) (node, store.BundleRequest) {
	b.Helper()
	n := benchOpenNode(b, ctx, b.TempDir(), "alice", 1, false)
	ids := make([]string, 0, size)
	for i := range size {
		r, err := n.book.Append(ctx, benchEntry(i))
		if err != nil {
			b.Fatal(err)
		}
		ids = append(ids, r.RecordID)
	}
	at, err := n.book.Checkpoint(ctx)
	if err != nil {
		b.Fatal(err)
	}
	return n, store.BundleRequest{
		Root:                        ids[len(ids)-1],
		Include:                     ids,
		At:                          &at,
		DisclosureRecordedElsewhere: true,
	}
}

func BenchmarkBookAppend(b *testing.B) {
	for _, sqlite := range []bool{false, true} {
		name := "cll=jsonl"
		if sqlite {
			name = "cll=sqlite"
		}
		b.Run(name, func(b *testing.B) {
			ctx := context.Background()
			n := benchOpenNode(b, ctx, b.TempDir(), "alice", 1, sqlite)
			defer func() {
				if err := n.book.Release(); err != nil {
					b.Fatal(err)
				}
			}()
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if _, err := n.book.Append(ctx, benchEntry(i)); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}

func BenchmarkOpen(b *testing.B) {
	for _, size := range []int{100, 1000} {
		b.Run(fmt.Sprintf("records=%d", size), func(b *testing.B) {
			ctx := context.Background()
			dir := b.TempDir()
			n := benchOpenNode(b, ctx, dir, "alice", 1, false)
			for i := range size {
				if _, err := n.book.Append(ctx, benchEntry(i)); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := n.book.Checkpoint(ctx); err != nil {
				b.Fatal(err)
			}
			if err := n.book.Release(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				m := benchOpenNode(b, ctx, dir, "alice", 1, false)
				if err := m.book.Release(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkBookBundle(b *testing.B) {
	for _, size := range []int{100, 1000} {
		b.Run(fmt.Sprintf("records=%d", size), func(b *testing.B) {
			ctx := context.Background()
			n, req := prepareBundleBook(b, ctx, size)
			defer func() {
				if err := n.book.Release(); err != nil {
					b.Fatal(err)
				}
			}()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := n.book.Bundle(ctx, req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerifyBundle(b *testing.B) {
	for _, size := range []int{100, 1000} {
		b.Run(fmt.Sprintf("records=%d", size), func(b *testing.B) {
			ctx := context.Background()
			n, req := prepareBundleBook(b, ctx, size)
			made, err := n.book.Bundle(ctx, req)
			if err != nil {
				b.Fatal(err)
			}
			if err := n.book.Release(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(made.JSON)))
			for b.Loop() {
				if _, err := store.VerifyBundle(made.JSON); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Each iteration asks, answers and verifies over a fresh copy of the same two
// books: all three append records, so reusing the books would make a
// book=10 run measure a book that grows with b.N.
func BenchmarkAskAnswerVerify(b *testing.B) {
	raw := requestCaseByID("pos-derivation-history-card").RequestJSON
	for _, size := range []int{10, 1000} {
		b.Run(fmt.Sprintf("book=%d", size), func(b *testing.B) {
			ctx := context.Background()
			template := b.TempDir()
			alice := benchOpenNode(b, ctx, filepath.Join(template, "alice"), "alice", 1, false)
			bob := benchOpenNode(b, ctx, filepath.Join(template, "bob"), "bob", 2, false)
			for i := range size {
				if _, err := alice.book.Append(ctx, benchEntry(i)); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := alice.book.Checkpoint(ctx); err != nil {
				b.Fatal(err)
			}
			for _, n := range []node{alice, bob} {
				if err := n.book.Release(); err != nil {
					b.Fatal(err)
				}
			}
			policy := store.DefaultSharePolicy()
			one := uint64(1)
			work := filepath.Join(b.TempDir(), "books")
			var tAsk, tAnswer, tVerify time.Duration
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				if err := os.RemoveAll(work); err != nil {
					b.Fatal(err)
				}
				if err := os.CopyFS(work, os.DirFS(template)); err != nil {
					b.Fatal(err)
				}
				alice := benchOpenNode(b, ctx, filepath.Join(work, "alice"), "alice", 1, false)
				bob := benchOpenNode(b, ctx, filepath.Join(work, "bob"), "bob", 2, false)
				b.StartTimer()

				t0 := time.Now()
				parsed := evidencerequest.ParseRequest(store.Message{Octets: []byte(raw), MediaType: store.MediaTypeJSON})
				if parsed.Reason != "" {
					b.Fatal(parsed.Reason)
				}
				req := parsed.Request
				req.Coverage = store.Coverage{MinFreshness: &store.Freshness{Size: &one}}
				req.Nonce = fmt.Sprintf("%032x", 1)
				sent, err := bob.book.Request(ctx, req, "alice")
				if err != nil {
					b.Fatal(err)
				}
				t1 := time.Now()
				reply, _, err := alice.book.Respond(ctx, sent.Message(), store.RespondOptions{Policy: policy})
				if err != nil {
					b.Fatal(err)
				}
				if reply.Envelope == nil {
					b.Fatalf("iteration %d: expected artifact reply, got refusal %+v", i, reply.Refusal)
				}
				t2 := time.Now()
				received, err := bob.book.RecordResponse(ctx, sent.RecordID, reply.Message, alice.keys)
				if err != nil {
					b.Fatal(err)
				}
				t3 := time.Now()

				b.StopTimer()
				var outcome store.ResponseStatement
				if err := json.Unmarshal(received.Header.Statement, &outcome); err != nil {
					b.Fatal(err)
				}
				if outcome.Outcome != store.OutcomeArtifact {
					b.Fatalf("iteration %d: expected outcome %q, got %q (%s)", i, store.OutcomeArtifact, outcome.Outcome, outcome.Failure)
				}
				for _, n := range []node{alice, bob} {
					if err := n.book.Release(); err != nil {
						b.Fatal(err)
					}
				}
				tAsk += t1.Sub(t0)
				tAnswer += t2.Sub(t1)
				tVerify += t3.Sub(t2)
				i++
				b.StartTimer()
			}
			b.ReportMetric(float64(tAsk)/float64(time.Microsecond)/float64(i), "ask-us/op")
			b.ReportMetric(float64(tAnswer)/float64(time.Microsecond)/float64(i), "answer-us/op")
			b.ReportMetric(float64(tVerify)/float64(time.Microsecond)/float64(i), "verify-us/op")
		})
	}
}
