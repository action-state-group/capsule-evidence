// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes tests for the COSE readers of read.go (capsule-evidence#1566).
// Each case changes one thing in a real checkpoint or receipt header, so most
// signatures no longer verify: what is pinned is the reason the public-file
// restrictions give. testdata/fixedbytes/read.json is what go/v0.20.0 gave.
// FIXEDBYTES_OUT writes a run's output to another file.
package proofs

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

type fixedCOSE struct {
	protected map[any]any
	rest      []any // unprotected header, payload, signature
}

func fixedSplit(t *testing.T, octets []byte) fixedCOSE {
	t.Helper()
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(octets, &tag))
	parts, ok := tag.Content.([]any)
	require.True(t, ok)
	pb, ok := parts[0].([]byte)
	require.True(t, ok)
	var protected map[any]any
	require.NoError(t, cbor.Unmarshal(pb, &protected))
	return fixedCOSE{protected: protected, rest: parts[1:]}
}

func fixedEncode(t *testing.T, v any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	out, err := mode.Marshal(v)
	require.NoError(t, err)
	return out
}

// fixedSign1 is c as a tagged COSE_Sign1, after change.
func fixedSign1(t *testing.T, c fixedCOSE, change func(parts []any)) []byte {
	t.Helper()
	parts := append([]any{fixedEncode(t, c.protected)}, c.rest...)
	if change != nil {
		change(parts)
	}
	return fixedEncode(t, cbor.Tag{Number: 18, Content: parts})
}

func TestFixedBytesReaders(t *testing.T) {
	raw, err := os.ReadFile("testdata/aac/proofs/deal-7f3a1c.proofs.json")
	require.NoError(t, err)
	var file struct {
		Stamps []struct {
			Checkpoint string   `json:"checkpoint"`
			Receipts   []string `json:"receipts"`
		} `json:"stamps"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	checkpoint, err := base64.RawURLEncoding.DecodeString(file.Stamps[0].Checkpoint)
	require.NoError(t, err)
	receipt, err := base64.RawURLEncoding.DecodeString(file.Stamps[0].Receipts[0])
	require.NoError(t, err)

	got := map[string]string{}
	// edited is a real message with its protected header or payload changed.
	edited := func(octets []byte, change func(header, claims, payload map[any]any)) []byte {
		c := fixedSplit(t, octets)
		claims, _ := c.protected[labelCWT].(map[any]any)
		var payload map[any]any
		if body, ok := c.rest[1].([]byte); ok {
			require.NoError(t, cbor.Unmarshal(body, &payload))
		}
		change(c.protected, claims, payload)
		if payload != nil {
			c.rest[1] = fixedEncode(t, payload)
		}
		return fixedSign1(t, c, nil)
	}

	checkpoints := map[string]func(header, claims, payload map[any]any){
		"unchanged":               func(_, _, _ map[any]any) {},
		"header-extra-label":      func(h, _, _ map[any]any) { h[uint64(99)] = 1 },
		"header-no-kid":           func(h, _, _ map[any]any) { delete(h, labelKid) },
		"alg-other":               func(h, _, _ map[any]any) { h[labelAlg] = -7 },
		"kid-short":               func(h, _, _ map[any]any) { h[labelKid] = []byte{1} },
		"kid-text":                func(h, _, _ map[any]any) { h[labelKid] = "kid" },
		"cwt-not-a-map":           func(h, _, _ map[any]any) { h[labelCWT] = "claims" },
		"cwt-extra-claim":         func(_, c, _ map[any]any) { c[uint64(99)] = 1 },
		"cwt-no-sub":              func(_, c, _ map[any]any) { delete(c, cwtSub) },
		"iss-not-text":            func(_, c, _ map[any]any) { c[cwtIss] = 1 },
		"sub-not-text":            func(_, c, _ map[any]any) { c[cwtSub] = 1 },
		"iss-not-origin":          func(_, c, _ map[any]any) { c[cwtIss] = "http://shop.example" },
		"sub-not-log-name":        func(_, c, _ map[any]any) { c[cwtSub] = "Not A Log" },
		"payload-extra-claim":     func(_, _, p map[any]any) { p["note"] = "x" },
		"payload-non-text-key":    func(_, _, p map[any]any) { p[uint64(7)] = "x" },
		"payload-no-issued-at":    func(_, _, p map[any]any) { delete(p, "issued_at") },
		"payload-bad-issued-at":   func(_, _, p map[any]any) { p["issued_at"] = "yesterday" },
		"payload-cadence-zero":    func(_, _, p map[any]any) { p["cadence"] = 0 },
		"payload-cadence-text":    func(_, _, p map[any]any) { p["cadence"] = "daily" },
		"payload-cadence-present": func(_, _, p map[any]any) { p["cadence"] = 60 },
	}
	for name, change := range checkpoints {
		cp, why := checkpointPublicFailure(edited(checkpoint, change))
		got["checkpoint/"+name] = why
		if cp != nil {
			got["checkpoint/"+name] = "accepted " + cp.IssuedAt
		}
	}

	receipts := map[string]func(header, claims, payload map[any]any){
		"unchanged":      func(_, _, _ map[any]any) {},
		"extra-label":    func(h, _, _ map[any]any) { h[uint64(99)] = 1 },
		"kid-short":      func(h, _, _ map[any]any) { h[labelKid] = []byte{1} },
		"kid-text":       func(h, _, _ map[any]any) { h[labelKid] = "kid" },
		"kid-absent":     func(h, _, _ map[any]any) { delete(h, labelKid) },
		"kid-null":       func(h, _, _ map[any]any) { h[labelKid] = nil },
		"cwt-null":       func(h, _, _ map[any]any) { h[labelCWT] = nil },
		"cwt-absent":     func(h, _, _ map[any]any) { delete(h, labelCWT) },
		"cwt-not-a-map":  func(h, _, _ map[any]any) { h[labelCWT] = "claims" },
		"cwt-extra":      func(h, _, _ map[any]any) { h[labelCWT] = map[any]any{cwtIat: 1, cwtSub: "x"} },
		"cwt-no-iat":     func(h, _, _ map[any]any) { h[labelCWT] = map[any]any{cwtSub: "x"} },
		"iat-text":       func(h, _, _ map[any]any) { h[labelCWT] = map[any]any{cwtIat: "now"} },
		"iat-negative":   func(h, _, _ map[any]any) { h[labelCWT] = map[any]any{cwtIat: -1} },
		"iat-past-int64": func(h, _, _ map[any]any) { h[labelCWT] = map[any]any{cwtIat: uint64(1) << 63} },
	}
	for name, change := range receipts {
		got["receipt/"+name] = receiptPublicFailure(edited(receipt, change))
	}

	whole := fixedSplit(t, checkpoint)
	part := func(i int, v any) []byte {
		return fixedSign1(t, whole, func(parts []any) { parts[i] = v })
	}
	broken := map[string][]byte{
		"too-long":                 make([]byte, maxCOSEBytes+1),
		"not-cbor":                 []byte("not-cbor"),
		"other-tag":                fixedEncode(t, cbor.Tag{Number: 17, Content: []any{}}),
		"three-parts":              fixedEncode(t, cbor.Tag{Number: 18, Content: []any{1, 2, 3}}),
		"content-not-an-array":     fixedEncode(t, cbor.Tag{Number: 18, Content: "x"}),
		"protected-not-bytes":      part(0, "x"),
		"protected-not-a-map":      part(0, fixedEncode(t, "x")),
		"protected-empty-bytes":    part(0, []byte{}),
		"unprotected-not-a-map":    part(1, "x"),
		"payload-not-bytes":        part(2, 7),
		"payload-not-a-map":        part(2, fixedEncode(t, "x")),
		"payload-null":             part(2, nil),
		"signature-not-a-bytes":    part(3, "x"),
		"payload-and-header-as-is": fixedSign1(t, whole, nil),
	}
	for name, octets := range broken {
		protected, payload, err := coseProtected(octets)
		got["cose/"+name] = fmt.Sprintf("protected=%d payload=%d", len(protected), len(payload))
		if err != nil {
			got["cose/"+name] = err.Error()
		}
		_, got["cose-as-checkpoint/"+name] = checkpointPublicFailure(octets)
		got["cose-as-receipt/"+name] = receiptPublicFailure(octets)
	}

	for _, origin := range []string{
		"https://shop.example", "https://shop.example:8443", "https://shop.example.", "https://Shop.Example",
		"", "http://shop.example", "https://", "https://shop", "https://shop.example/", "https://shop.example?q",
		"https://shop.example#f", "https://u@shop.example", "https://shop.example:0", "https://shop.example:65536",
		"https://shop.example:x", "https://127.1", "https://[::1]", "https://shop%2eexample", "https://shöp.example",
		"https://shop .example", "https://shop\\.example", "https://-shop.example", "https://shop..example",
	} {
		got["origin/"+strings.ReplaceAll(origin, " ", "␠")] = fmt.Sprint(isHTTPSOrigin(origin))
	}

	out, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)
	out = append(out, '\n')
	const fixture = "testdata/fixedbytes/read.json"
	if to := os.Getenv("FIXEDBYTES_OUT"); to != "" {
		require.NoError(t, os.WriteFile(to, out, 0o600))
		return
	}
	want, err := os.ReadFile(fixture)
	require.NoError(t, err)
	require.Equal(t, string(want), string(out))
}
