// SPDX-License-Identifier: Apache-2.0

package emit_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func benchEd25519Key(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func benchPayload(linesCount int) map[string]any {
	lines := make([]any, 0, linesCount)
	for i := range linesCount {
		lines = append(lines, map[string]any{
			"sku":  fmt.Sprintf("sku-%05d", i),
			"qty":  i + 1,
			"note": strings.Repeat("ok ", 8),
		})
	}
	return map[string]any{
		"channel":      "C123",
		"text":         "hello",
		"order":        "order-000017",
		"currency":     "EUR",
		"amount_minor": 1234,
		"lines":        lines,
	}
}

func benchSealInput(identity emit.SigningIdentity, payload map[string]any) emit.SealInput {
	return emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "bench/1",
			ActionType: emit.ActionTypeDecide,
			Operator:   "bench-org",
			Developer:  "bench-agent@v1",
			Timestamp:  time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			Disposition: &emit.Disposition{
				Decision:     emit.DecisionAccept,
				Approver:     emit.ApproverPolicy,
				VerdictClass: emit.VerdictExecuted,
			},
		},
		Payload:     payload,
		AgentOutput: map[string]any{"message_id": "M456"},
		Model:       &emit.Model{Provider: "example", ModelID: "example-1"},
		Runtime:     "bench-runtime",
		Identity:    identity,
	}
}

func BenchmarkDigestJSON(b *testing.B) {
	for _, n := range []int{0, 20, 400} {
		p := benchPayload(n)
		raw, err := json.Marshal(p)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("bytes=%d", len(raw)), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				if _, err := emit.DigestJSON(p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSeal(b *testing.B) {
	identity, err := emit.NewEd25519SigningIdentity(benchEd25519Key(1))
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{0, 20} {
		in := benchSealInput(identity, benchPayload(n))
		b.Run(fmt.Sprintf("lines=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := emit.Seal(in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerifyCapsule(b *testing.B) {
	identity, err := emit.NewEd25519SigningIdentity(benchEd25519Key(1))
	if err != nil {
		b.Fatal(err)
	}
	res, err := emit.Seal(benchSealInput(identity, benchPayload(0)))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(res.Payload)))
	for b.Loop() {
		if _, err := emit.VerifyCapsule(res.Payload); err != nil {
			b.Fatal(err)
		}
	}
}

// An Ed25519 envelope carries its key, so only the ML-DSA case resolves a
// supplied one.
func BenchmarkVerifyEnvelopeWithKeys(b *testing.B) {
	ed := benchEd25519Key(1)
	edIdentity, err := emit.NewEd25519SigningIdentity(ed)
	if err != nil {
		b.Fatal(err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), benchEd25519Key(1).Seed())
	if err != nil {
		b.Fatal(err)
	}
	pqIdentity, err := emit.NewMLDSA65SigningIdentity(pq)
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		identity emit.SigningIdentity
	}{{"alg=ed25519", edIdentity}, {"alg=ml-dsa-65", pqIdentity}} {
		res, err := emit.Seal(benchSealInput(c.identity, benchPayload(0)))
		if err != nil {
			b.Fatal(err)
		}
		pub := c.identity.PublicKey()
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := emit.VerifyEnvelopeWithKeys(res.CapsuleID, res.Envelope, pub); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
