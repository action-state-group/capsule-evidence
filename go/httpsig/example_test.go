// SPDX-License-Identifier: Apache-2.0

package httpsig_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/action-state-group/capsule-evidence/go/httpsig"
)

func ExampleSign() {
	// Fixed key for reproducible example output only; never use a constant seed for real signing.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	created := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"subject":{"kind":"full_history"}}`)
	target := "https://book.example/evidence"
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		log.Fatal(err)
	}
	httpsig.Sign(req, body, key, created)
	// Verify checks neither time window (Created/Expires), replay, nor signer
	// authorization; callers enforce those separately.
	sig, err := httpsig.Verify(req.Method, target, req.Header, body)
	if err != nil {
		log.Fatal(err)
	}
	wantKeyID := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	fmt.Println("keyid matches:", sig.KeyID == wantKeyID)
	fmt.Println("created:", sig.Created.UTC().Format(time.RFC3339))
	// Output:
	// keyid matches: true
	// created: 2026-10-27T12:00:00Z
}
