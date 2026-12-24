// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func FuzzSFDictionary(f *testing.F) {
	f.Add(`sig1=("@method" "@target-uri" "content-digest");created=1618884473;keyid="ab";alg="ed25519"`)
	f.Add(`sig1=:dGVzdA==:, a=?1, b=1.5;x=y`)
	f.Add(`a=1, b="hello \"world\"", c=tok;p=?0;q=42`)
	f.Add(`a=1, a=2`)
	f.Add(`sig1=("@method";req "@target-uri");created=1700000000;expires=1700000300;alg="ed25519"`)

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<16 {
			return
		}
		members, err := ParseDictionary(s)
		if err != nil {
			return
		}
		seen := make(map[string]bool, len(members))
		for _, m := range members {
			if seen[m.Key] {
				t.Fatalf("ParseDictionary returned duplicate key %q", m.Key)
			}
			seen[m.Key] = true
			if !m.IsList {
				continue
			}
			ser, err := SerializeInnerList(m.Inner, m.Params)
			if err != nil {
				t.Fatalf("SerializeInnerList failed on parsed member %q: %v", m.Key, err)
			}
			reparsed, err := ParseDictionary(m.Key + "=" + ser)
			if err != nil {
				t.Fatalf("re-parse serialized inner list %q=%q failed: %v", m.Key, ser, err)
			}
			if len(reparsed) != 1 || !reflect.DeepEqual(m, reparsed[0]) {
				t.Fatalf("inner list round-trip mismatch:\n got: %#v\nwant: %#v", reparsed, m)
			}
		}
	})
}

func FuzzHTTPSigVerify(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	body := []byte(`{"profile":"evidence-interop/0","subject":{"full_history":null}}`)
	req, err := http.NewRequest(http.MethodPost, "https://example.test/e", strings.NewReader(string(body)))
	if err != nil {
		f.Fatal(err)
	}
	Sign(req, body, priv, time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC))
	f.Add(req.Header.Get("Signature-Input"), req.Header.Get("Signature"), req.Header.Get("Content-Digest"), body)
	f.Add(`sig1=("@method" "@target-uri" "content-digest");created=1;keyid="00";alg="ed25519"`, `sig1=:AAAA:`, `sha-256=:AAAA:`, []byte("{}"))

	f.Fuzz(func(t *testing.T, input, sig, digest string, payload []byte) {
		if len(input)+len(sig)+len(digest)+len(payload) > 1<<16 {
			return
		}
		h := http.Header{}
		h.Set("Signature-Input", input)
		h.Set("Signature", sig)
		h.Set("Content-Digest", digest)

		got, err := Verify(http.MethodPost, "https://example.test/e", h, payload)
		if err != nil {
			if !errors.Is(err, ErrNotVerified) {
				t.Fatalf("Verify error %v does not wrap ErrNotVerified", err)
			}
			if got != (Signature{}) {
				t.Fatalf("Verify returned non-zero Signature %+v on error %v", got, err)
			}
			return
		}
		if len(got.KeyID) != 64 {
			t.Fatalf("verified KeyID length %d != 64", len(got.KeyID))
		}
		if _, err := hex.DecodeString(got.KeyID); err != nil || got.KeyID != strings.ToLower(got.KeyID) {
			t.Fatalf("verified KeyID %q is not lowercase hex", got.KeyID)
		}
		tampered := append([]byte(nil), payload...)
		if len(tampered) == 0 {
			tampered = []byte{0}
		} else {
			tampered[0] ^= 0xff
		}
		if _, err := Verify(http.MethodPost, "https://example.test/e", h, tampered); !errors.Is(err, ErrNotVerified) {
			t.Fatalf("tampered body verified or wrong error: %v", err)
		}
		if _, err := Verify(http.MethodPut, "https://example.test/e", h, payload); !errors.Is(err, ErrNotVerified) {
			t.Fatalf("tampered method verified or wrong error: %v", err)
		}
	})
}
