// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// earlierFormBooks are the releases testdata/earlier-form holds a book of, and
// whether its checkpoints are in the draft -01 claims form.
var earlierFormBooks = map[string]bool{"v0.8.0": true, "v0.11.0": true, "v0.14.0": false, "v0.15.0": false}

// openEarlierBook opens a copy of the book release wrote, with the keys of
// testdata/earlier-form/make/main.go.
func openEarlierBook(t *testing.T, release string) (*Book, *CLLSubstrate, string) {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "earlier-form", release))); err != nil {
		t.Fatal(err)
	}
	records, err := OpenFileStore(filepath.Join(dir, "records"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := OpenCLL(filepath.Join(dir, "cll.jsonl"), "earlier-form-log", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	originals, err := OpenOriginalsFile(ctx, filepath.Join(dir, "artifacts.jsonl"), "orders", signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	book, err := Open(ctx, Config{
		BookID: "orders", Operator: "example-operator", Store: records, Substrate: log, Originals: originals, Signer: signer,
	})
	if err != nil {
		t.Fatalf("open the book %s wrote: %v", release, err)
	}
	return book, log, dir
}

// earlierStatement is the newest checkpoint statement in release's book, whose
// form is the one the fixture claims.
func earlierStatement(t *testing.T, release string) []byte {
	t.Helper()
	_, log, _ := openEarlierBook(t, release)
	state, err := log.log.LoadCLL(context.Background())
	if err != nil || state.Checkpoint == nil {
		t.Fatalf("no checkpoint in the book: %v", err)
	}
	record, err := checkpoint.ParseRecord(state.Checkpoint.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if record.EarlierForm() != earlierFormBooks[release] {
		t.Fatalf("earlier form %v, want %v", record.EarlierForm(), earlierFormBooks[release])
	}
	return state.Checkpoint.Bytes
}

// A book an older release wrote opens, its bundle verifies, and it takes new
// records, whichever form its checkpoints are in.
func TestABookOfAnOlderReleaseIsReadAndAppendedTo(t *testing.T) {
	for release := range earlierFormBooks {
		t.Run(release, func(t *testing.T) {
			ctx := context.Background()
			book, log, dir := openEarlierBook(t, release)
			before, err := log.Latest(ctx)
			if err != nil {
				t.Fatalf("the newest checkpoint: %v", err)
			}
			old, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
			if err != nil {
				t.Fatal(err)
			}
			verified, err := VerifyBundle(old)
			if err != nil {
				t.Fatalf("the bundle %s wrote: %v", release, err)
			}
			if err := verified.FullyVerified(); err != nil || !bytes.Equal(verified.AnchorStatement, before.Statement) {
				t.Fatalf("the bundle %s wrote: %v", release, err)
			}
			record, err := book.Append(ctx, Entry{
				RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "order-17", Payloads: [][]byte{[]byte(`{"status":"shipped"}`)},
			})
			if err != nil {
				t.Fatalf("append: %v", err)
			}
			bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
			if err != nil {
				t.Fatalf("bundle: %v", err)
			}
			verified, err = VerifyBundle(bundle.JSON)
			if err != nil {
				t.Fatalf("the new bundle: %v", err)
			}
			if err := verified.FullyVerified(); err != nil {
				t.Fatalf("the new bundle: %v", err)
			}
			after, err := log.Latest(ctx)
			if err != nil || after.TreeSize <= before.TreeSize {
				t.Fatalf("the newest checkpoint after the append: size %d after %d: %v", after.TreeSize, before.TreeSize, err)
			}
			proof, err := log.ProveConsistency(ctx, before, after)
			if err != nil {
				t.Fatalf("prove the log grew from %s's checkpoint: %v", release, err)
			}
			if err := verifyCLLConsistency(before, after, proof); err != nil {
				t.Fatalf("the log grew from %s's checkpoint: %v", release, err)
			}
		})
	}
}

// The earlier form is accepted, not a check that fails: the statement with any
// one byte changed is refused, under its own key and under a trusted signer.
func TestAChangedEarlierFormCheckpointIsRefused(t *testing.T) {
	statement := earlierStatement(t, "v0.8.0")
	trust := func(seed byte) checkpoint.TrustedSigner {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public().(ed25519.PublicKey)
		trusted, err := checkpoint.RawTrustedKey(key)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := checkpoint.NewTrustedSigner("earlier-form-log", trusted, checkpoint.ProfileDefault)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	signer, other := trust(2), trust(3)
	for name, trusted := range map[string][]checkpoint.TrustedSigner{"its own key": nil, "a trusted signer": {signer}} {
		if _, err := checkpointFromStatementWith(statement, trusted); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range statement {
			changed := bytes.Clone(statement)
			changed[i] ^= 1
			if _, err := checkpointFromStatementWith(changed, trusted); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("%s: byte %d changed: %v", name, i, err)
			}
			if _, err := parseSignedCheckpoint(changed); err == nil {
				t.Fatalf("parseSignedCheckpoint: byte %d changed and accepted", i)
			}
		}
	}
	for name, trusted := range map[string][]checkpoint.TrustedSigner{"no trusted signer": {}, "another key": {other}} {
		if _, err := checkpointFromStatementWith(statement, trusted); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A witness receipt over an older checkpoint is checked as over a new one, and
// the checkpoint's signed fields are all there for that check.
func TestAReceiptOverAnOlderCheckpoint(t *testing.T) {
	_, rows := testWitness()
	directory := aacwitness.DirectoryFromValue([]any{map[string]any{
		"name": rows[0].Name, "endpoint": rows[0].Endpoint, "key_ids": stringsAsAny(rows[0].KeyIDs), "binding": "cll",
	}})
	for release := range earlierFormBooks {
		t.Run(release, func(t *testing.T) {
			statement := earlierStatement(t, release)
			signed, err := parseSignedCheckpoint(statement)
			if err != nil {
				t.Fatal(err)
			}
			record, err := checkpoint.ParseRecord(statement)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := time.Parse(time.RFC3339Nano, signed.Timestamp)
			if err != nil || !issued.Equal(record.Timestamp) || !bytes.Contains(statement, []byte(signed.Timestamp)) {
				t.Fatalf("issued_at %q, signed %v: %v", signed.Timestamp, record.Timestamp, err)
			}
			want := aacwitness.SignedCheckpoint{
				LogID: "earlier-form-log", MMRSize: record.MMRSize, Root: record.Root, Timestamp: signed.Timestamp,
				KeyID:    hex.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)).Public().(ed25519.PublicKey)),
				PrevSize: record.PrevSize, PrevRoot: record.PrevRoot,
			}
			if signed != want || signed.MMRSize == 0 || signed.Root == "" || signed.PrevSize == 0 || signed.PrevRoot == "" {
				t.Fatalf("signed fields %+v, want %+v", signed, want)
			}
			receipt := receiptFor(t, statement, testWitnessURL)
			if check, err := checkWitnessReceipt(statement, receipt, directory); err != nil || check.State != WitnessVerified {
				t.Fatalf("a genuine receipt: %+v %v", check, err)
			}
			receipt.Receipt = bytes.Clone(receipt.Receipt)
			receipt.Receipt[len(receipt.Receipt)-1] ^= 1
			if check, err := checkWitnessReceipt(statement, receipt, directory); err != nil || check.State != WitnessInvalid {
				t.Fatalf("a changed receipt: %+v %v", check, err)
			}
			otherLog := receiptFor(t, earlierStatement(t, map[bool]string{true: "v0.14.0", false: "v0.8.0"}[release != "v0.14.0"]), testWitnessURL)
			if check, err := checkWitnessReceipt(statement, otherLog, directory); err != nil || check.State != WitnessInvalid {
				t.Fatalf("another checkpoint's receipt: %+v %v", check, err)
			}
		})
	}
}

// The time a receipt is checked over is the signed issued_at, not an unknown
// claim whose name differs from it in case and sorts before it.
func TestAnOlderCheckpointsTimeIsItsOwnClaim(t *testing.T) {
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(earlierStatement(t, "v0.8.0")); err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := cbor.Unmarshal(message.Payload, &claims); err != nil {
		t.Fatal(err)
	}
	claims["ISSUED_AT"] = "2020-01-01T00:00:00Z"
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	if message.Payload, err = mode.Marshal(claims); err != nil {
		t.Fatal(err)
	}
	key, err := cose.NewSigner(cose.AlgorithmEdDSA, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	message.Signature = nil
	if err := message.Sign(nil, nil, key); err != nil {
		t.Fatal(err)
	}
	statement, err := message.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := parseSignedCheckpoint(statement)
	if err != nil || signed.Timestamp != claims["issued_at"] {
		t.Fatalf("issued_at %q, want %v: %v", signed.Timestamp, claims["issued_at"], err)
	}
}

// Content in the unprotected header, which no signature covers, is refused in
// the earlier form as in the current one.
func TestAnUnprotectedHeaderOnAnOlderCheckpointIsRefused(t *testing.T) {
	statement := earlierStatement(t, "v0.8.0")
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil {
		t.Fatal(err)
	}
	message.Headers.RawUnprotected, message.Headers.Unprotected = nil, cose.UnprotectedHeader{int64(99): int64(1)}
	changed, err := message.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseSignedCheckpoint(changed); err == nil || !strings.Contains(err.Error(), "unprotected header") {
		t.Fatalf("a header added: %v", err)
	}
}
