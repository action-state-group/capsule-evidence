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
	for _, mark := range []string{"", "salted-pair/1", "salted-pair/2"} {
		compute := map[string]any{}
		if mark != "" {
			compute["agent_input_commitment"] = mark
		}
		fields := map[string]any{"model_attestation": map[string]any{"compute_attestation": compute}}
		err := checkCapsuleBinding(digestBytes(header), fields, header)
		if (err == nil) != (mark == "") {
			t.Errorf("mark %q: %v", mark, err)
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
