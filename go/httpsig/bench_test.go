// SPDX-License-Identifier: Apache-2.0

package httpsig_test

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/httpsig"
)

func benchKey(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func benchRequest(tb testing.TB, body []byte) *http.Request {
	tb.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://example.test/evidence", strings.NewReader(string(body)))
	if err != nil {
		tb.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

func BenchmarkSign(b *testing.B) {
	priv := benchKey(9)
	body := []byte(`{"profile":"x","subject":{"kind":"full_history"},"nonce":"abc"}`)
	created := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	req := benchRequest(b, body)
	b.ReportAllocs()
	for b.Loop() {
		httpsig.Sign(req, body, priv, created)
	}
}

func BenchmarkVerify(b *testing.B) {
	priv := benchKey(9)
	body := []byte(`{"profile":"x","subject":{"kind":"full_history"},"nonce":"abc"}`)
	created := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	req := benchRequest(b, body)
	httpsig.Sign(req, body, priv, created)
	targetURI := httpsig.TargetURI(req.URL)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := httpsig.Verify(req.Method, targetURI, req.Header, body); err != nil {
			b.Fatal(err)
		}
	}
}
