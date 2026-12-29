// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json/jsontext"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func TestAMarkedAgentInputDigestCommitsNoHeader(t *testing.T) {
	header := []byte(`{"a":1}`)
	for compute, commits := range map[string]bool{
		`{}`: true,
		`{"AGENT_INPUT_COMMITMENT":"salted-pair/1"}`: true,
		`{"agent_input_commitment":"salted-pair/1"}`: false,
		`{"agent_input_commitment":"salted-pair/2"}`: false,
		`{"agent_input_commitment":null}`:            false,
		`{"agent_input_commitment":7}`:               false,
	} {
		decoded, err := decodeJSON([]byte(`{"model_attestation":{"compute_attestation":` + compute + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		err = checkCapsuleBinding(digestBytes(header), decoded.(map[string]any), header)
		if (err == nil) != commits {
			t.Errorf("%s: %v", compute, err)
		}
	}
}

// A caller's record may salt its agent_input and still carry its header
// inline: the header reads as before.
func TestAnInlineHeaderBesideASaltedInputIsVerified(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "book-a", 1).open(t)
	record, err := book.AppendCapsule(ctx, publishedEntry(), nil, func(_ Header, headerJSON []byte) (emit.Result, error) {
		identity, err := emit.NewEd25519SigningIdentity(seededKey(1))
		if err != nil {
			return emit.Result{}, err
		}
		input := emit.Input{
			ActionID: "own-action", ActionType: emit.ActionTypeFYI, Operator: "caller", Developer: "caller",
			Timestamp:  time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC),
			Extensions: []emit.Extension{{Name: RecordHeaderMember, Value: headerJSON}},
		}
		return emit.Seal(emit.SealInput{Capsule: input, Payload: jsontext.Value(`{"order":17}`), SaltInput: true, Identity: identity})
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyBundle(bundle.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range verified.Records {
		if peer.RecordID == record.RecordID && peer.HeaderVerified {
			return
		}
	}
	t.Fatalf("the inline header of %s is not verified", record.RecordID)
}

func TestADisclosureUnderAMarkedInputIsNotAHeader(t *testing.T) {
	for data, want := range map[string]bool{
		`{}`: false,
		`{"model_attestation":{"compute_attestation":{"agent_input_digest":"ab"}}}`:                              false,
		`{"model_attestation":{"compute_attestation":{"agent_input_commitment":"salted-pair/1"}}}`:               true,
		`{"model_attestation":{"compute_attestation":{"agent_input_commitment":"a mark from a later release"}}}`: true,
	} {
		decoded, err := decodeJSON([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if got := marksAgentInput(jsonNode{value: decoded}); got != want {
			t.Errorf("%s: %v", data, got)
		}
	}
}
