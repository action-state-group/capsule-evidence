// SPDX-License-Identifier: Apache-2.0

// Command make writes one small book into the folder named by its argument,
// with the capsule-evidence/go release its go.mod requires. See README.md.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log"
	"os"
	"path/filepath"

	evidencebook "github.com/action-state-group/capsule-evidence/go/store"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	ctx, dir := context.Background(), os.Args[1]
	must(os.MkdirAll(dir, 0o755))
	store, err := evidencebook.OpenFileStore(filepath.Join(dir, "records"))
	must(err)
	// Test keys, written here on purpose: they sign nothing else.
	substrate, err := evidencebook.OpenCLL(filepath.Join(dir, "cll.jsonl"), "earlier-form-log", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)))
	must(err)
	signer, err := evidencebook.NewEd25519Signer(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)))
	must(err)
	originals, err := evidencebook.OpenOriginalsFile(ctx, filepath.Join(dir, "artifacts.jsonl"), "orders", signer.PublicKey())
	must(err)
	book, err := evidencebook.Open(ctx, evidencebook.Config{
		BookID: "orders", Operator: "example-operator", Store: store, Substrate: substrate, Originals: originals, Signer: signer,
	})
	must(err)
	// Two bundles, so the log holds a first checkpoint and one that extends it.
	for _, payload := range []string{`{"status":"requested"}`, `{"status":"approved"}`} {
		record, err := book.Append(ctx, evidencebook.Entry{
			RecordType: "observation", EpistemicType: evidencebook.ObservedEvent, SubjectRef: "order-17", Payloads: [][]byte{[]byte(payload)},
		})
		must(err)
		bundle, err := book.Bundle(ctx, evidencebook.BundleRequest{Root: record.RecordID})
		must(err)
		must(os.WriteFile(filepath.Join(dir, "bundle.json"), bundle.JSON, 0o600))
	}
}
