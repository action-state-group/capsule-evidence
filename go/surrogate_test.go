// SPDX-License-Identifier: Apache-2.0

package emit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	"github.com/action-state-group/capsule-evidence/go/artifact/memory"
)

// A lone surrogate escape must be refused, not read as U+FFFD: otherwise two
// different inputs seal to the same bytes (capsule-evidence#989).
var loneSurrogates = []string{`"\ud800"`, `"\ud801"`, `"\udc00"`, `"a\ud800b"`, `{"\ud800":1}`, `["\ud800\ud800"]`}

func buildWithExtension(value string) error {
	_, err := emit.Build(emit.Input{
		ActionID:   "operation-123.attempt-1",
		ActionType: emit.ActionTypeFYI,
		Operator:   "example-operator",
		Developer:  "example-developer",
		Timestamp:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Extensions: []emit.Extension{{Name: "example_note", Value: json.RawMessage(value)}},
	})
	return err
}

func TestBuildRefusesLoneSurrogates(t *testing.T) {
	for _, value := range loneSurrogates {
		if err := buildWithExtension(value); err == nil || !strings.Contains(err.Error(), "surrogate") {
			t.Errorf("Build with extension %s: err = %v, want a surrogate refusal", value, err)
		}
	}
}

// sealedWithEscape seals a capsule holding U+FFFD and rewrites that member to
// the lone surrogate escape: the same decoded value, so the same capsule ID.
// This is what a reader that replaces the surrogate accepted.
func sealedWithEscape(t *testing.T) (emit.Result, ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := emit.NewEd25519SigningIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := emit.Seal(emit.SealInput{Capsule: emit.Input{
		ActionID: "operation-123.attempt-1", ActionType: emit.ActionTypeFYI,
		Operator: "example-operator", Developer: "example-developer",
		Timestamp:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Extensions: []emit.Extension{{Name: "example_note", Value: json.RawMessage(`"�"`)}},
	}, Identity: identity})
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Replace(sealed.Payload, []byte("�"), []byte(`\ud800`), 1)
	if bytes.Equal(payload, sealed.Payload) {
		t.Fatalf("no U+FFFD to rewrite in %s", sealed.Payload)
	}
	sealed.Payload = payload
	if result, err := emit.VerifyCapsule(payload); err != nil || !result.OK {
		t.Fatalf("reading must be unchanged: %v", err)
	}
	return sealed, public
}

func wantSurrogate(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("%s: err = %v, want a surrogate refusal", what, err)
	}
}

func TestSealingPathsRefuseALoneSurrogate(t *testing.T) {
	sealed, public := sealedWithEscape(t)
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := emit.NewEd25519SigningIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	_, err = emit.Sign(emit.BuiltPayload{CapsuleID: sealed.CapsuleID, JSON: sealed.Payload}, identity)
	wantSurrogate(t, "Sign", err)
	_, err = emit.BuildComposition(emit.Input{
		ActionID: "composition", ActionType: emit.ActionTypeFYI,
		Operator: "example-operator", Developer: "example-developer",
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}, emit.Did(sealed))
	wantSurrogate(t, "BuildComposition", err)
	store, err := memory.New("example", []ed25519.PublicKey{public})
	if err != nil {
		t.Fatal(err)
	}
	wantSurrogate(t, "Put", store.Put(context.Background(), artifact.Record{
		CapsuleID: sealed.CapsuleID, Capsule: sealed.Payload, ProducerEnvelope: sealed.Envelope,
	}))
}

// A store written before the refusal may hold such a record: it still opens
// and reads. Its index leaves the record out, as it did before (#1185).
func TestStoreHoldingALoneSurrogateStillReads(t *testing.T) {
	sealed, public := sealedWithEscape(t)
	line, err := json.Marshal(artifact.Record{
		CapsuleID: sealed.CapsuleID, Capsule: sealed.Payload,
		ProducerEnvelope: sealed.Envelope, Artifacts: []artifact.Artifact{},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.jsonl")
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := jsonl.New(path, "example", []ed25519.PublicKey{public})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.Get(context.Background(), sealed.CapsuleID); err != nil {
		t.Errorf("Get: %v", err)
	}
}

func TestPairsAndEscapedBackslashesStillPass(t *testing.T) {
	for _, value := range []string{`"\ud83d\ude00"`, `"\\ud800"`, `"�"`, `"\ufffd"`, `"é"`} {
		if err := buildWithExtension(value); err != nil {
			t.Errorf("Build with extension %s: %v", value, err)
		}
	}
}
