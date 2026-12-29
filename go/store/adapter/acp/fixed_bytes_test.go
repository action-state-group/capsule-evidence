// SPDX-License-Identifier: Apache-2.0

package acp_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/acp"
)

// Fixed-bytes characterization tests for package acp.
//
// Inputs and expected outputs under testdata/fixed/ are generated separately
// in a checkout of the pinned release tag (go/v0.19.0) by:
//
//	mkdir -p /tmp/acp-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/acp-v0190
//	cd /tmp/acp-v0190/go && go run ./store/adapter/acp/testdata/genfixed -out <repo>/go/store/adapter/acp/testdata/fixed
//
// These tests only read those files and never rewrite them.

type fixedPolicyInput struct {
	Now      string              `json:"now,omitempty"`
	Pins     map[string]string   `json:"pins,omitempty"`
	Keys     map[string][]string `json:"keys,omitempty"`
	KeySets  map[string]string   `json:"key_sets,omitempty"`
	Recorded map[string]string   `json:"recorded,omitempty"`
}

type fixedCheckInput struct {
	Name    string           `json:"name"`
	RawText string           `json:"raw_text,omitempty"`
	RawHex  string           `json:"raw_hex,omitempty"`
	Policy  fixedPolicyInput `json:"policy"`
}

type fixedPropertyRow struct {
	Property     string            `json:"property"`
	Status       adapter.Status    `json:"status"`
	Method       string            `json:"method"`
	Detail       string            `json:"detail"`
	DetailFields map[string]string `json:"detail_fields,omitempty"`
	WireJSON     string            `json:"wire_json"`
}

type fixedCheckExpected struct {
	Name string             `json:"name"`
	Rows []fixedPropertyRow `json:"rows"`
}

type fixedMetadataExpected struct {
	Name         string               `json:"name"`
	NativeObject adapter.NativeObject `json:"native_object"`
}

func fixedToTrustPolicy(t *testing.T, in fixedPolicyInput) adapter.TrustPolicy {
	t.Helper()
	var tp adapter.TrustPolicy
	if in.Now != "" {
		tm, err := time.Parse(time.RFC3339, in.Now)
		if err != nil {
			t.Fatalf("parse policy now %q: %v", in.Now, err)
		}
		tp.Now = tm
	}
	if len(in.Pins) > 0 {
		tp.Pins = in.Pins
	}
	if len(in.Keys) > 0 {
		tp.Keys = in.Keys
	}
	if len(in.KeySets) > 0 {
		tp.KeySets = make(map[string]json.RawMessage, len(in.KeySets))
		for k, v := range in.KeySets {
			tp.KeySets[k] = json.RawMessage(v)
		}
	}
	if len(in.Recorded) > 0 {
		tp.Recorded = make(map[string]json.RawMessage, len(in.Recorded))
		for k, v := range in.Recorded {
			tp.Recorded[k] = json.RawMessage(v)
		}
	}
	return tp
}

func fixedInputBytes(t *testing.T, in fixedCheckInput) []byte {
	t.Helper()
	if in.RawHex != "" {
		b, err := hex.DecodeString(in.RawHex)
		if err != nil {
			t.Fatalf("decode raw_hex for %s: %v", in.Name, err)
		}
		return b
	}
	return []byte(in.RawText)
}

func fixedSnapshotRows(t *testing.T, rs []adapter.PropertyResult) []fixedPropertyRow {
	t.Helper()
	out := make([]fixedPropertyRow, len(rs))
	for i, r := range rs {
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal PropertyResult[%d]: %v", i, err)
		}
		out[i] = fixedPropertyRow{
			Property:     r.Property,
			Status:       r.Status,
			Method:       r.Method,
			Detail:       r.Detail,
			DetailFields: r.DetailFields,
			WireJSON:     string(wire),
		}
	}
	return out
}

func fixedMarshalCanonical(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatalf("marshal canonical JSON: %v", err)
	}
	return buf.Bytes()
}

func readFixedFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "fixed", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read testdata/fixed/%s: %v", rel, err)
	}
	return b
}

func TestFixedBytesACPMetadata(t *testing.T) {
	ad := acp.Adapter{}
	got := fixedMarshalCanonical(t, fixedMetadataExpected{
		Name:         ad.Name(),
		NativeObject: ad.NativeObject(),
	})
	want := readFixedFile(t, "expected/metadata.json")
	if !bytes.Equal(got, want) {
		t.Fatalf("metadata bytes differ from testdata/fixed/expected/metadata.json\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestFixedBytesACPCheck(t *testing.T) {
	groups := []string{
		"checkout-session",
		"checkout-session-with-order",
		"delegate-payment",
		"order-event",
		"mcp-jsonrpc",
		"http-message",
		"settlement-leg",
	}
	ad := acp.Adapter{}

	for _, group := range groups {
		t.Run(group, func(t *testing.T) {
			var inputs []fixedCheckInput
			if err := json.Unmarshal(readFixedFile(t, "inputs/"+group+".json"), &inputs); err != nil {
				t.Fatalf("unmarshal inputs/%s.json: %v", group, err)
			}
			wantBytes := readFixedFile(t, "expected/"+group+".json")
			var wantCases []fixedCheckExpected
			if err := json.Unmarshal(wantBytes, &wantCases); err != nil {
				t.Fatalf("unmarshal expected/%s.json: %v", group, err)
			}
			if len(inputs) != len(wantCases) {
				t.Fatalf("case count mismatch in %s: %d inputs vs %d expected", group, len(inputs), len(wantCases))
			}

			gotCases := make([]fixedCheckExpected, len(inputs))
			for i, tc := range inputs {
				gotCases[i] = fixedCheckExpected{
					Name: tc.Name,
					Rows: fixedSnapshotRows(t, ad.Check(fixedInputBytes(t, tc), fixedToTrustPolicy(t, tc.Policy))),
				}
				t.Run(tc.Name, func(t *testing.T) {
					gotOne := fixedMarshalCanonical(t, gotCases[i])
					wantOne := fixedMarshalCanonical(t, wantCases[i])
					if !bytes.Equal(gotOne, wantOne) {
						t.Fatalf("case %s/%s differs from stored expected bytes\ngot:\n%s\nwant:\n%s", group, tc.Name, gotOne, wantOne)
					}
				})
			}

			gotBytes := fixedMarshalCanonical(t, gotCases)
			if !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("full expected/%s.json bytes differ from stored expected file", group)
			}
		})
	}
}
