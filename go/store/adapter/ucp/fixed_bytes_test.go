// SPDX-License-Identifier: Apache-2.0

package ucp_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/ucp"
)

// Fixed-bytes characterization tests for package ucp.
//
// Inputs and expected outputs under testdata/fixed/ are generated separately
// in a checkout of the pinned release tag (go/v0.19.0) by:
//
//	mkdir -p /tmp/ucp-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ucp-v0190
//	cd /tmp/ucp-v0190/go && go run ./store/adapter/ucp/testdata/genfixed -out <repo>/go/store/adapter/ucp/testdata/fixed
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

type fixedJudgement struct {
	Verdict    ucp.Verdict        `json:"verdict"`
	Covers     string             `json:"covers"`
	CheckedAt  string             `json:"checked_at,omitempty"`
	ExpiresAt  string             `json:"expires_at,omitempty"`
	Expiry     string             `json:"expiry,omitempty"`
	Reasons    []string           `json:"reasons"`
	Properties []fixedPropertyRow `json:"properties"`
	WireJSON   string             `json:"wire_json"`
}

type fixedJudgeExpected struct {
	Name      string         `json:"name"`
	Judgement fixedJudgement `json:"judgement"`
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

func fixedSnapshotJudgement(t *testing.T, j ucp.Judgement) fixedJudgement {
	t.Helper()
	wire, err := json.Marshal(j)
	if err != nil {
		t.Fatalf("marshal Judgement: %v", err)
	}
	checkedAt := ""
	if !j.CheckedAt.IsZero() {
		checkedAt = j.CheckedAt.Format(time.RFC3339Nano)
	}
	return fixedJudgement{
		Verdict:    j.Verdict,
		Covers:     j.Covers,
		CheckedAt:  checkedAt,
		ExpiresAt:  j.ExpiresAt,
		Expiry:     j.Expiry,
		Reasons:    j.Reasons,
		Properties: fixedSnapshotRows(t, j.Properties),
		WireJSON:   string(wire),
	}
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

func TestFixedBytesUCPMetadata(t *testing.T) {
	ad := ucp.Adapter{}
	got := fixedMarshalCanonical(t, fixedMetadataExpected{
		Name:         ad.Name(),
		NativeObject: ad.NativeObject(),
	})
	want := readFixedFile(t, "expected/metadata.json")
	if !bytes.Equal(got, want) {
		t.Fatalf("metadata bytes differ from testdata/fixed/expected/metadata.json\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestFixedBytesUCPCheck(t *testing.T) {
	groups := []string{"checkout", "order-body", "webhook", "response", "evidence-link"}
	ad := ucp.Adapter{}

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

func TestFixedBytesUCPJudge(t *testing.T) {
	var inputs []fixedCheckInput
	if err := json.Unmarshal(readFixedFile(t, "inputs/judge.json"), &inputs); err != nil {
		t.Fatalf("unmarshal inputs/judge.json: %v", err)
	}
	wantBytes := readFixedFile(t, "expected/judge.json")
	var wantCases []fixedJudgeExpected
	if err := json.Unmarshal(wantBytes, &wantCases); err != nil {
		t.Fatalf("unmarshal expected/judge.json: %v", err)
	}
	if len(inputs) != len(wantCases) {
		t.Fatalf("case count mismatch in judge: %d inputs vs %d expected", len(inputs), len(wantCases))
	}

	gotCases := make([]fixedJudgeExpected, len(inputs))
	for i, tc := range inputs {
		gotCases[i] = fixedJudgeExpected{
			Name:      tc.Name,
			Judgement: fixedSnapshotJudgement(t, ucp.Judge(fixedInputBytes(t, tc), fixedToTrustPolicy(t, tc.Policy))),
		}
		t.Run(tc.Name, func(t *testing.T) {
			gotOne := fixedMarshalCanonical(t, gotCases[i])
			wantOne := fixedMarshalCanonical(t, wantCases[i])
			if !bytes.Equal(gotOne, wantOne) {
				t.Fatalf("case judge/%s differs from stored expected bytes\ngot:\n%s\nwant:\n%s", tc.Name, gotOne, wantOne)
			}
		})
	}

	gotBytes := fixedMarshalCanonical(t, gotCases)
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("full expected/judge.json bytes differ from stored expected file")
	}
}
