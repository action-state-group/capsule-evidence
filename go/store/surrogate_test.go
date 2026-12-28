// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// escapeReplacement rewrites U+FFFD to a lone surrogate escape: the same value
// to a reader that replaces the surrogate, so the same capsule ID.
func escapeReplacement(t *testing.T, capsule []byte) []byte {
	t.Helper()
	escaped := bytes.ReplaceAll(capsule, []byte("�"), []byte(`\ud800`))
	if bytes.Equal(escaped, capsule) {
		t.Fatalf("no U+FFFD to rewrite in %s", capsule)
	}
	return escaped
}

// surrogateSealer is ownSealer with U+FFFD in the capsule's developer member,
// passed through rewrite before the book sees it.
func surrogateSealer(t *testing.T, rewrite func([]byte) []byte) CapsuleSealer {
	t.Helper()
	return func(header Header, headerJSON []byte) (emit.Result, error) {
		identity, err := emit.NewEd25519SigningIdentity(seededKey(1))
		if err != nil {
			return emit.Result{}, err
		}
		sealed, err := emit.Seal(emit.SealInput{Capsule: emit.Input{
			ActionID: "own-action", ActionType: emit.ActionTypeFYI, Operator: "caller", Developer: "caller�",
			Timestamp:  time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC),
			Extensions: []emit.Extension{{Name: RecordHeaderMember, Value: headerJSON}},
		}, Identity: identity})
		sealed.Payload = rewrite(sealed.Payload)
		return sealed, err
	}
}

// oldRecords is a store written before sealing refused a lone surrogate.
type oldRecords struct {
	Store
	t *testing.T
}

func (s oldRecords) Records(ctx context.Context) ([]StoredRecord, error) {
	records, err := s.Store.Records(ctx)
	for i := range records {
		records[i].Capsule = escapeReplacement(s.t, records[i].Capsule)
	}
	return records, err
}

func (s oldRecords) GetRecord(ctx context.Context, id string) (StoredRecord, error) {
	record, err := s.Store.GetRecord(ctx, id)
	if err == nil {
		record.Capsule = escapeReplacement(s.t, record.Capsule)
	}
	return record, err
}

func TestAppendCapsuleRefusesALoneSurrogate(t *testing.T) {
	book := newFixture(t, "surrogate-refused", 1).open(t)
	_, err := book.AppendCapsule(context.Background(), Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "s"}, nil,
		surrogateSealer(t, func(capsule []byte) []byte { return escapeReplacement(t, capsule) }))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "surrogate") {
		t.Fatalf("err = %v, want ErrInvalid naming the surrogate", err)
	}
}

func TestBookHoldingALoneSurrogateStillOpens(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "surrogate-old", 1)
	book := f.open(t)
	record, err := book.AppendCapsule(ctx, Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "s"}, nil,
		surrogateSealer(t, func(capsule []byte) []byte { return capsule }))
	if err != nil {
		t.Fatal(err)
	}
	if err := book.Release(); err != nil {
		t.Fatal(err)
	}
	config := f.config(t)
	config.Store = oldRecords{Store: config.Store, t: t}
	reopened, err := Open(ctx, config)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = reopened.Release() }()
	read, err := reopened.Sealed(ctx, record.RecordID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Contains(read.Capsule, []byte(`\ud800`)) {
		t.Fatalf("the read did not return the old record: %s", read.Capsule)
	}
}

// capsule-evidence#1185: two texts that differ only in a lone surrogate are
// never decoded to one value.
func TestStoreDecodersRefuseALoneSurrogate(t *testing.T) {
	lone := []byte(`{"a":"\ud800"}`)
	if _, err := decodeStrictJSON(lone); err == nil || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("decodeStrictJSON: err = %v", err)
	}
	if _, err := canonicalStrictJSON(lone); err == nil || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("canonicalStrictJSON: err = %v", err)
	}
	opening := []byte(`{"value":"\ud800","nonce":"00"}`)
	_, err := openingFrom(artifact.Artifact{Name: openingPrefix + "a", Content: opening}, "")
	if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("openingFrom: err = %v", err)
	}
	// The preimage a header is read out of.
	if _, err := boundHeader(lone, nil); err == nil || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("boundHeader: err = %v", err)
	}
	// A paired surrogate escape is one character and still reads.
	value, err := decodeStrictJSON([]byte(`{"a":"\ud83d\ude00"}`))
	if err != nil {
		t.Fatalf("paired surrogate: %v", err)
	}
	if got := value.(map[string]any)["a"]; got != "\U0001F600" {
		t.Errorf("paired surrogate = %q", got)
	}
}

func TestVerifyBundleRefusesALoneSurrogate(t *testing.T) {
	_, err := verifyBundle([]byte(`{"a":"\ud800"}`), nil)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "surrogate") {
		t.Errorf("err = %v, want ErrInvalid naming the surrogate", err)
	}
}
