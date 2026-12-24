// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf8"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

func seedFiles(f *testing.F, paths ...string) {
	f.Helper()
	for _, pattern := range paths {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, path := range matches {
			data, err := os.ReadFile(path)
			if err == nil && len(data) > 0 {
				f.Add(data)
			}
		}
	}
}

func FuzzDecodePayload(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[true,null,"x"],"c":{"d":-0}}`))
	f.Add([]byte(`{"a":1.5e3,"a":2}`))
	seedFiles(f,
		"testdata/capsule-emit/producer-envelope-valid-capsule.json",
		"testdata/capsule-emit/slot-composition-valid-capsule.json",
		"testdata/capsule-emit/format4-interop/valid/*/capsule.*",
		"testdata/capsule-emit/format4-interop-v05/valid/*/capsule.*",
		"testdata/produce-cross-check/input.json",
		"testdata/provenance-mode-vectors/*/input.json",
		"../test-vectors/producer-envelope/*/capsule.json",
		"../test-vectors/slot-composition/*/*.json",
	)
	if aacRepo := os.Getenv("AAC_REPO"); aacRepo != "" {
		seedFiles(f, filepath.Join(aacRepo, "vectors", "capsule", "*", "input.json"))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<17 {
			return
		}
		decoded, decErr := DecodePayload(data)
		if decErr == nil {
			if !utf8.Valid(data) {
				t.Fatalf("DecodePayload accepted invalid UTF-8")
			}
			if decoded == nil {
				t.Fatalf("DecodePayload returned nil map with nil error")
			}
		}

		res, verifyErr := VerifyCapsule(data)
		if verifyErr != nil {
			if res.OK {
				t.Fatalf("VerifyCapsule returned error %v with OK=true", verifyErr)
			}
			return
		}
		if !res.OK {
			t.Fatalf("VerifyCapsule returned nil error with OK=false")
		}
		if decErr != nil {
			t.Fatalf("VerifyCapsule succeeded but DecodePayload failed: %v", decErr)
		}
		wantID, err := canonical.ComputeCapsuleID(decoded)
		if err != nil {
			t.Fatalf("recompute Capsule ID on verified capsule: %v", err)
		}
		gotID, _ := decoded["capsule_id"].(string)
		if gotID != wantID {
			t.Fatalf("verified capsule_id %q != recomputed %q", gotID, wantID)
		}
		jcs, err := canonical.JCS(decoded)
		if err != nil {
			t.Fatalf("canonical.JCS on verified capsule: %v", err)
		}
		res2, err := VerifyCapsule(jcs)
		if err != nil || !res2.OK {
			t.Fatalf("VerifyCapsule not idempotent over JCS: res=%+v err=%v", res2, err)
		}
	})
}

func FuzzDecodeStrictJSON(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[true,false,null,"x"],"c":{"d":-0}}`))
	f.Add([]byte(`{"a":1.5,"b":9007199254740993}`))
	f.Add([]byte(`{"dup":1,"dup":2}`))
	f.Add([]byte(`{"a":1} trailing`))
	f.Add([]byte{0xff, 0xfe})
	seedFiles(f,
		"testdata/capsule-emit/producer-envelope-valid-capsule.json",
		"testdata/produce-cross-check/input.json",
	)
	if raw, err := os.ReadFile("../test-vectors/number-canonicalization/vectors.json"); err == nil {
		var corpus struct {
			Cases []struct {
				InputJSON string `json:"input_json"`
			} `json:"cases"`
		}
		if json.Unmarshal(raw, &corpus) == nil {
			for _, c := range corpus.Cases {
				if c.InputJSON != "" {
					f.Add([]byte(c.InputJSON))
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<17 {
			return
		}
		decoded, decErr := decodeStrictJSON(data)
		if decErr == nil {
			if !utf8.Valid(data) {
				t.Fatalf("decodeStrictJSON accepted invalid UTF-8")
			}
			if d1, err := DigestJSON(decoded); err == nil {
				if !hexDigestPattern.MatchString(d1) {
					t.Fatalf("DigestJSON returned non-hex64 digest %q", d1)
				}
				jcs, err := canonical.JCS(decoded)
				if err != nil {
					t.Fatalf("canonical.JCS failed after DigestJSON succeeded: %v", err)
				}
				d2, err := DigestJSON(json.RawMessage(jcs))
				if err != nil {
					t.Fatalf("DigestJSON(JCS) failed: %v", err)
				}
				if d1 != d2 {
					t.Fatalf("DigestJSON not idempotent over JCS: %q != %q", d1, d2)
				}
			}
			if canon, err := CanonicalizeForDigest(decoded); err == nil {
				again, err := CanonicalizeForDigest(canon)
				if err != nil {
					t.Fatalf("CanonicalizeForDigest not idempotent: %v", err)
				}
				if !reflect.DeepEqual(canon, again) {
					t.Fatalf("CanonicalizeForDigest not idempotent: %#v then %#v", canon, again)
				}
			}
		}
		if dRaw, err := DigestJSON(json.RawMessage(data)); err == nil {
			if !hexDigestPattern.MatchString(dRaw) {
				t.Fatalf("DigestJSON(RawMessage) returned non-hex64 digest %q", dRaw)
			}
			dAgain, err := DigestJSON(json.RawMessage(data))
			if err != nil || dAgain != dRaw {
				t.Fatalf("DigestJSON(RawMessage) not deterministic: %q vs %q (err=%v)", dRaw, dAgain, err)
			}
		}
	})
}
