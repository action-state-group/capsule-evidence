// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"bytes"
	"crypto/ed25519"
	"regexp"
	"strings"
	"testing"
)

func TestSealSaltedPair(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := NewEd25519SigningIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(salt bool) Result {
		t.Helper()
		result, err := Seal(SealInput{Capsule: validInput(), Payload: "yes", AgentOutput: "no", Identity: identity,
			SaltInput: salt, SaltOutput: salt})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first, second, plain := seal(true), seal(true), seal(false)
	pair := first.AgentInputPair
	if pair == nil || first.AgentOutputPair == nil {
		t.Fatal("a salted seal returned no pair")
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(pair.Salt) {
		t.Fatalf("salt %q", pair.Salt)
	}
	if pair.Salt == second.AgentInputPair.Salt || pair.Salt == first.AgentOutputPair.Salt {
		t.Fatal("a salt was used twice")
	}
	digest, err := DigestJSON(pair)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"agent_input_digest":"` + digest + `"`,
		`"agent_input_commitment":"salted-pair/1"`, `"agent_output_commitment":"salted-pair/1"`} {
		if !bytes.Contains(first.Payload, []byte(want)) {
			t.Fatalf("capsule lacks %s: %s", want, first.Payload)
		}
	}
	if bytes.Contains(first.Payload, []byte(pair.Salt)) {
		t.Fatal("the salt is in the capsule")
	}
	if first.CapsuleID == second.CapsuleID {
		t.Fatal("one short input gave one digest")
	}
	if plain.AgentInputPair != nil || bytes.Contains(plain.Payload, []byte("_commitment")) {
		t.Fatalf("an unsalted seal carries a mark: %s", plain.Payload)
	}
}

func TestSealSaltedPairRefusals(t *testing.T) {
	for name, input := range map[string]SealInput{
		"no payload": {Capsule: validInput(), SaltInput: true},
		"no output":  {Capsule: validInput(), Payload: "yes", SaltOutput: true},
	} {
		if _, err := Seal(input); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	for name, compute := range map[string]ComputeAttestation{
		"unknown mark":        {AgentInputDigest: strings.Repeat("a", 64), AgentInputCommitment: "salted-pair/2"},
		"mark without digest": {Runtime: "r", AgentOutputCommitment: CommitmentSaltedPair},
	} {
		input := validInput()
		input.Compute = &compute
		if _, err := Build(input); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}
