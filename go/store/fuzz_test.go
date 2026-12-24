// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/fxamacker/cbor/v2"
)

func FuzzVerifyBundle(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"records":[],"disclosures":{},"checkpoint":{}}`))
	patterns := []string{
		"testdata/derived-report/bundle.json",
		"testdata/legacy-citation-purpose/bundle.json",
		"testdata/mldsa_default_bundle.json",
		"testdata/subject/*.json",
	}
	if aacRepo := os.Getenv("AAC_REPO"); aacRepo != "" {
		patterns = append(patterns, filepath.Join(aacRepo, "vectors", "bundle", "bundles", "*.json"))
	}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, p := range matches {
			if data, err := os.ReadFile(p); err == nil && len(data) > 0 && len(data) <= 1<<17 {
				f.Add(data)
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<17 {
			return
		}
		vb, err := VerifyBundle(data)
		if err != nil {
			return
		}
		if vb.Digest != "" && !hex64.MatchString(vb.Digest) {
			t.Fatalf("verified Digest %q is not 64 lowercase hex", vb.Digest)
		}
		for i, rec := range vb.Records {
			if !hex64.MatchString(rec.RecordID) {
				t.Fatalf("record %d has non-hex64 RecordID %q", i, rec.RecordID)
			}
		}
		vb2, err := VerifyBundle(data)
		if err != nil {
			t.Fatalf("VerifyBundle not deterministic: second call failed: %v", err)
		}
		if vb2.Digest != vb.Digest || vb2.LogID != vb.LogID || vb2.AnchorKeyID != vb.AnchorKeyID || len(vb2.Records) != len(vb.Records) {
			t.Fatalf("VerifyBundle not deterministic: %+v vs %+v", vb, vb2)
		}
	})
}

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte(`{}`), false)
	f.Add([]byte{0xa0}, true)
	if raw, err := os.ReadFile("testdata/evidence-request/request.json"); err == nil {
		var corpus struct {
			Cases []struct {
				RequestJSON    string `json:"request_json"`
				RequestCBORHex string `json:"request_cbor_hex"`
			} `json:"cases"`
		}
		if json.Unmarshal(raw, &corpus) == nil {
			for _, c := range corpus.Cases {
				if c.RequestJSON != "" {
					f.Add([]byte(c.RequestJSON), false)
				}
				if c.RequestCBORHex != "" {
					if b, err := hex.DecodeString(c.RequestCBORHex); err == nil {
						f.Add(b, true)
					}
				}
			}
		}
	}
	if raw, err := os.ReadFile("testdata/record_payload/replies.json"); err == nil {
		var entries []struct {
			Request string `json:"request"`
		}
		if json.Unmarshal(raw, &entries) == nil {
			for _, e := range entries {
				if e.Request != "" {
					f.Add([]byte(e.Request), false)
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, octets []byte, useCBOR bool) {
		if len(octets) > 1<<16 {
			return
		}
		mt := MediaTypeJSON
		if useCBOR {
			mt = MediaTypeCBOR
		}
		check := readRequest(Message{Octets: octets, MediaType: mt})
		if check.reason != "" {
			if !slices.Contains(RefusalReasons, check.reason) {
				t.Fatalf("readRequest returned unregistered refusal reason %q", check.reason)
			}
			return
		}
		if !check.request.Subject.Valid() {
			t.Fatalf("readRequest accepted invalid subject %+v", check.request.Subject)
		}
		if !slices.Contains(answeredProfiles, check.request.Profile) {
			t.Fatalf("readRequest accepted unanswered profile %q", check.request.Profile)
		}
		enc, err := EncodeRequest(check.request, mt)
		if err != nil {
			t.Fatalf("EncodeRequest failed on accepted request: %v", err)
		}
		check2 := readRequest(Message{Octets: enc, MediaType: mt})
		if check2.reason != "" {
			t.Fatalf("re-encoded accepted request rejected with %q (%s)", check2.reason, check2.why)
		}
		if !reflect.DeepEqual(check.request, check2.request) {
			t.Fatalf("request round-trip mismatch:\n got: %#v\nwant: %#v", check2.request, check.request)
		}
	})
}

func FuzzParseReply(f *testing.F) {
	f.Add([]byte(`{}`), false)
	f.Add([]byte{0xa0}, true)
	if raw, err := os.ReadFile("testdata/evidence-request/refusal.json"); err == nil {
		var corpus struct {
			Cases []struct {
				Refusal        json.RawMessage `json:"refusal"`
				RefusalCBORHex string          `json:"refusal_cbor_hex"`
			} `json:"cases"`
		}
		if json.Unmarshal(raw, &corpus) == nil {
			for _, c := range corpus.Cases {
				if len(c.Refusal) > 0 {
					f.Add([]byte(c.Refusal), false)
				}
				if c.RefusalCBORHex != "" {
					if b, err := hex.DecodeString(c.RefusalCBORHex); err == nil {
						f.Add(b, true)
					}
				}
			}
		}
	}
	for _, path := range []string{
		"testdata/evidence-request/refusal-imported.json",
		"testdata/refusal-interop/refusal.json",
	} {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			f.Add(raw, false)
		}
	}
	if raw, err := os.ReadFile("testdata/record_payload/replies.json"); err == nil {
		var entries []struct {
			Reply string `json:"reply"`
		}
		if json.Unmarshal(raw, &entries) == nil {
			for _, e := range entries {
				if e.Reply != "" {
					f.Add([]byte(e.Reply), false)
				}
			}
		}
	}
	for _, p := range []string{
		"testdata/live16-ask/checkpoints.json",
		"testdata/live16-ask/exchange.json",
		"testdata/live16-ask/history_card.json",
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc struct {
			Reply json.RawMessage `json:"reply"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Reply) > 0 {
			f.Add([]byte(doc.Reply), false)
		}
	}

	anchor := strings.Repeat("a", 64)
	f.Fuzz(func(t *testing.T, octets []byte, useCBOR bool) {
		if len(octets) > 1<<18 {
			return
		}
		mt := MediaTypeJSON
		if useCBOR {
			mt = MediaTypeCBOR
		}
		msg := Message{Octets: octets, MediaType: mt}
		_ = checkReplyOctets(msg)
		_, _ = carriedReceipts(msg, anchor)

		rep, err := ParseReply(msg)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("ParseReply error %v does not wrap ErrInvalid", err)
			}
			return
		}
		if (rep.Envelope != nil) == (rep.Refusal != nil) {
			t.Fatalf("ParseReply returned envelope=%v refusal=%v (must be XOR)", rep.Envelope != nil, rep.Refusal != nil)
		}
		if rep.Envelope != nil {
			if !rep.Envelope.Subject.Valid() {
				t.Fatalf("ParseReply accepted envelope with invalid subject %+v", rep.Envelope.Subject)
			}
			if _, err := rep.Envelope.SigningBody(); err != nil {
				t.Fatalf("accepted envelope SigningBody failed: %v", err)
			}
		}
		if rep.Refusal != nil {
			if _, err := rep.Refusal.SigningBody(); err != nil {
				t.Fatalf("accepted refusal SigningBody failed: %v", err)
			}
		}
	})
}

func FuzzAttachCardReceipt(f *testing.F) {
	raw, err := os.ReadFile("testdata/card-registration/vectors.json")
	if err != nil {
		f.Fatal(err)
	}
	var vecs cardRegistrationVectors
	if err := json.Unmarshal(raw, &vecs); err != nil {
		f.Fatal(err)
	}
	var baseCase cardRegistrationCase
	found := false
	for _, c := range vecs.Cases {
		if c.Name == "pass-eddsa-time" {
			baseCase = c
			found = true
			break
		}
	}
	if !found {
		f.Fatal("pass-eddsa-time vector not found")
	}
	var policyName string
	var policy aacwitness.AnchorWitnessPolicy
	if json.Unmarshal(baseCase.Policy, &policyName) == nil {
		policy = vecs.Policies[policyName]
	} else if err := json.Unmarshal(baseCase.Policy, &policy); err != nil {
		f.Fatal(err)
	}
	card, err := hex.DecodeString(baseCase.Card)
	if err != nil {
		f.Fatal(err)
	}
	holder := baseCase.Holder
	anchor := baseCase.Anchor

	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40}, []byte{0xd2, 0x84, 0x40, 0xa0, 0xf6, 0x40})
	for _, c := range vecs.Cases {
		for _, sHex := range c.Statements {
			stmt, err := hex.DecodeString(sHex)
			if err != nil || len(stmt) == 0 {
				continue
			}
			var tagged cbor.RawTag
			if cbor.Unmarshal(stmt, &tagged) != nil || tagged.Number != coseSign1Tag {
				f.Add(stmt, []byte{})
				continue
			}
			var parsed coseSign1
			if cbor.Unmarshal(tagged.Content, &parsed) != nil {
				f.Add(stmt, []byte{})
				continue
			}
			receipts := parsed.Unprotected[coseLabelReceipts]
			parsed.Unprotected = map[int64][][]byte{}
			bare, err := encodeCardStatement(parsed)
			if err != nil {
				continue
			}
			if len(receipts) == 0 {
				f.Add(bare, []byte{})
			}
			for _, r := range receipts {
				f.Add(bare, r)
				f.Add(stmt, r)
			}
		}
	}
	if hexBytes, err := os.ReadFile("testdata/card-registration/built-pass-eddsa-time.hex"); err == nil {
		if stmt, err := hex.DecodeString(strings.TrimSpace(string(hexBytes))); err == nil {
			f.Add(stmt, []byte{})
		}
	}

	env := Envelope{Responder: holder, Anchor: Anchor{Digest: anchor}}
	f.Fuzz(func(t *testing.T, statement, receipt []byte) {
		if len(statement) > cardStatementMaxLen+1024 || len(receipt) > cardStatementMaxLen+1024 {
			return
		}
		out, err := AttachCardReceipt(card, holder, anchor, statement, receipt, policy)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("AttachCardReceipt error %v does not wrap ErrInvalid", err)
			}
			return
		}
		if len(out) > cardStatementMaxLen {
			t.Fatalf("AttachCardReceipt output %d exceeds max %d", len(out), cardStatementMaxLen)
		}
		if rep := aacwitness.CheckCardStatement(card, holder, anchor, out, policy); rep.Status != aacwitness.AnchorPass {
			t.Fatalf("AttachCardReceipt output failed CheckCardStatement: %+v", rep)
		}
		if rep := CheckCardRegistered(card, env, [][]byte{out}, policy); rep.Status != aacwitness.AnchorPass {
			t.Fatalf("AttachCardReceipt output failed CheckCardRegistered: %+v", rep)
		}
		if _, err := AttachCardReceipt(card, holder, anchor, statement, receipt, aacwitness.AnchorWitnessPolicy{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("AttachCardReceipt with empty policy succeeded or wrong error: %v", err)
		}
	})
}
