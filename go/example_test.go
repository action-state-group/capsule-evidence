// SPDX-License-Identifier: Apache-2.0

package emit_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func ExampleSeal() {
	// Fixed key for reproducible example output only; never use a constant seed for real signing.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	id, err := emit.NewEd25519SigningIdentity(key)
	if err != nil {
		log.Fatal(err)
	}
	res, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "send/1",
			ActionType: emit.ActionTypeDecide,
			Operator:   "example-org",
			Developer:  "example-agent@1.0.0",
			Timestamp:  time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC),
			Disposition: &emit.Disposition{
				Decision:     emit.DecisionAccept,
				Approver:     emit.ApproverPolicy,
				VerdictClass: emit.VerdictExecuted,
			},
		},
		Payload:     map[string]any{"channel": "C123", "text": "hello"},
		AgentOutput: map[string]any{"message_id": "M456"},
		Model:       &emit.Model{Provider: "example", ModelID: "example-1"},
		Runtime:     "example-runtime",
		Identity:    id,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("capsule id prefix:", res.CapsuleID[:16])
	fmt.Println("envelope present:", len(res.Envelope) > 0)
	// Output:
	// capsule id prefix: 6f865b0d2a8656e3
	// envelope present: true
}

func ExampleVerifyCapsule() {
	// Fixed key for reproducible example output only; never use a constant seed for real signing.
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		log.Fatal(err)
	}
	id, err := emit.NewMLDSA65SigningIdentity(key)
	if err != nil {
		log.Fatal(err)
	}
	res, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: "verify/1", ActionType: emit.ActionTypeFYI,
			Operator: "example-org", Developer: "example-agent@1.0.0",
			Timestamp: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC),
		},
		Payload:  map[string]any{"order": "order-17", "amount_minor": 1250},
		Identity: id,
	})
	if err != nil {
		log.Fatal(err)
	}
	c1, err := emit.VerifyCapsule(res.Payload)
	if err != nil {
		log.Fatal(err)
	}
	// Passing a key only resolves a signature; authorize env.PublicKey against a trusted key.
	trustedKey := id.PublicKey() // obtained from a trusted source in real code
	env, err := emit.VerifyEnvelopeWithKeys(*c1.CapsuleID, res.Envelope, trustedKey)
	if err != nil {
		log.Fatal(err)
	}
	if !bytes.Equal(env.PublicKey, trustedKey) {
		log.Fatal("unexpected signer")
	}
	fmt.Println("class 1 ok:", c1.OK, "envelope ok:", env.OK)
	// Output:
	// class 1 ok: true envelope ok: true
}

func ExampleDigestJSON() {
	digest, err := emit.DigestJSON(map[string]any{
		"amount_minor": 1250,
		"currency":     "EUR",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("digest len:", len(digest))
	fmt.Println("digest prefix:", digest[:16])
	// Output:
	// digest len: 64
	// digest prefix: 544eb24d7ae6870b
}

func ExampleCanonicalizeForDigest() {
	dec := json.NewDecoder(strings.NewReader(`{"temperature":0.5,"count":1}`))
	dec.UseNumber()
	var args any
	if err := dec.Decode(&args); err != nil {
		log.Fatal(err)
	}
	canonical, err := emit.CanonicalizeForDigest(args)
	if err != nil {
		log.Fatal(err)
	}
	digest, err := emit.DigestJSON(canonical)
	if err != nil {
		log.Fatal(err)
	}
	m := canonical.(map[string]any)
	fmt.Printf("temperature: %#v (%T), count: %v (%T)\n", m["temperature"], m["temperature"], m["count"], m["count"])
	fmt.Println("digest prefix:", digest[:16])
	// Output:
	// temperature: "0.5" (string), count: 1 (json.Number)
	// digest prefix: 4a234c99b0d1cff5
}

func ExampleBuildComposition() {
	base := emit.Input{
		ActionType: emit.ActionTypeFYI,
		Operator:   "example-org",
		Developer:  "example-agent@1.0.0",
		Timestamp:  time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC),
	}
	whoIn, canIn, didIn, compIn := base, base, base, base
	whoIn.ActionID, canIn.ActionID, didIn.ActionID, compIn.ActionID = "who/1", "can/1", "did/1", "comp/1"
	who, err := emit.Build(whoIn)
	if err != nil {
		log.Fatal(err)
	}
	can, err := emit.Build(canIn)
	if err != nil {
		log.Fatal(err)
	}
	did, err := emit.Build(didIn)
	if err != nil {
		log.Fatal(err)
	}
	composed, err := emit.BuildComposition(compIn, emit.Did(did), emit.Who(who), emit.Can(can))
	if err != nil {
		log.Fatal(err)
	}
	c1, err := emit.VerifyCapsule(composed.JSON)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("class 1 ok:", c1.OK)
	fmt.Println("composed id prefix:", composed.CapsuleID[:16])
	// Output:
	// class 1 ok: true
	// composed id prefix: 5b1820c88f35458d
}

func ExampleReceived() {
	foreign := []byte("HTTP/1.1 200 OK\r\nX-Receipt: ack-42\r\n")
	built, err := emit.Received(emit.Input{
		ActionID:   "received/1",
		ActionType: emit.ActionTypeFYI,
		Operator:   "example-org",
		Developer:  "example-agent@1.0.0",
		Timestamp:  time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC),
	}, foreign, "provider-ack")
	if err != nil {
		log.Fatal(err)
	}
	c1, err := emit.VerifyCapsule(built.JSON)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("class 1 ok:", c1.OK)
	fmt.Println("capsule id prefix:", built.CapsuleID[:16])
	// Output:
	// class 1 ok: true
	// capsule id prefix: 6e2d70f967929b7b
}
