// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/artifact/internal/index.
// Read-only: compares exact outputs against testdata/fixedbytes/index.json.
// Expected bytes come strictly from tag go/v0.19.0 (f8e65cd4fd121cf7c3b2c1b417537cefc3517363):
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
package index_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
	"github.com/stretchr/testify/require"
)

type fixedBoolRow struct {
	Input string `json:"input"`
	Got   bool   `json:"got"`
}

type fixedStrRow struct {
	Input string `json:"input"`
	Got   string `json:"got"`
}

type fixedPathsRow struct {
	Name    string   `json:"name"`
	Paths   []string `json:"paths,omitempty"`
	Encoded string   `json:"encoded,omitempty"`
	Err     string   `json:"err,omitempty"`
}

type fixedDecodePathsRow struct {
	Name  string   `json:"name"`
	Paths []string `json:"paths,omitempty"`
	Err   string   `json:"err,omitempty"`
}

type fixedTSRow struct {
	Input  string `json:"input"`
	Micros int64  `json:"micros"`
	OK     bool   `json:"ok"`
}

type fixedExtractRow struct {
	Name    string        `json:"name"`
	Entries []index.Entry `json:"entries,omitempty"`
	TS      int64         `json:"ts,omitempty"`
	HasTS   bool          `json:"has_ts"`
	Err     string        `json:"err,omitempty"`
}

type fixedCheckRow struct {
	Name        string `json:"name"`
	CheckedJSON string `json:"checked_json,omitempty"`
	Err         string `json:"err,omitempty"`
}

type fixedMemStepRow struct {
	Name     string   `json:"name"`
	Declared []string `json:"declared,omitempty"`
	HasDecl  bool     `json:"has_decl,omitempty"`
	Fresh    bool     `json:"fresh,omitempty"`
	PageJSON string   `json:"page_json,omitempty"`
	Err      string   `json:"err,omitempty"`
}

type fixedIndexSuite struct {
	IsHexID        []fixedBoolRow        `json:"is_hex_id"`
	Cursor         []fixedStrRow         `json:"cursor"`
	ValueKey       []fixedStrRow         `json:"value_key"`
	NormalizePaths []fixedPathsRow       `json:"normalize_paths"`
	DecodePaths    []fixedDecodePathsRow `json:"decode_paths"`
	ParseTimestamp []fixedTSRow          `json:"parse_timestamp"`
	Extract        []fixedExtractRow     `json:"extract"`
	Check          []fixedCheckRow       `json:"check"`
	Memory         []fixedMemStepRow     `json:"memory"`
}

// fixedNormalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed
// modal verb ("json: unable to " vs "json: cannot ", picked once per process
// via map iteration in encoding/json/v2/errors.go).
func fixedNormalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

func TestFixedBytesArtifactIndex(t *testing.T) {
	var s fixedIndexSuite

	for _, id := range []string{
		strings.Repeat("a", 64),
		strings.Repeat("0", 63),
		strings.Repeat("0", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"",
	} {
		s.IsHexID = append(s.IsHexID, fixedBoolRow{Input: id, Got: index.IsHexID(id)})
	}

	for _, pos := range []int64{1, 42, 9223372036854775807} {
		s.Cursor = append(s.Cursor, fixedStrRow{Input: fmt.Sprintf("%d", pos), Got: index.Cursor(pos)})
	}

	for _, v := range []string{"", "buyer", "caf\u00e9-\U0001f600"} {
		s.ValueKey = append(s.ValueKey, fixedStrRow{Input: v, Got: index.ValueKey(v)})
	}

	tooManyPaths := make([]string, artifact.MaxIndexPaths+1)
	for i := range tooManyPaths {
		tooManyPaths[i] = fmt.Sprintf("p%02d", i)
	}
	for _, tc := range []struct {
		name  string
		paths []string
	}{
		{"valid-sorted-deduped", []string{"z.y", "a", "m.n.o"}},
		{"valid-empty", nil},
		{"refuse-too-many", tooManyPaths},
		{"refuse-duplicate", []string{"a", "b", "a"}},
		{"refuse-empty-segment", []string{"a..b"}},
		{"refuse-nine-segments", []string{"a.b.c.d.e.f.g.h.i"}},
		{"refuse-over-255-chars", []string{strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 20)}},
		{"refuse-bad-char", []string{"a/b"}},
	} {
		got, err := index.NormalizePaths(tc.paths)
		row := fixedPathsRow{Name: tc.name}
		if err != nil {
			row.Err = err.Error()
		} else {
			row.Paths = got
			row.Encoded = index.EncodePaths(got)
		}
		s.NormalizePaths = append(s.NormalizePaths, row)
	}

	for _, tc := range []struct{ name, stored string }{
		{"valid-two", `["a","b.c"]`},
		{"valid-empty", `[]`},
		{"refuse-null", `null`},
		{"refuse-object", `{}`},
		{"refuse-mistyped-number-elem", `[1]`},
		{"refuse-duplicate-in-stored", `["a","a"]`},
		{"refuse-invalid-json", `[`},
	} {
		got, err := index.DecodePaths(tc.stored)
		row := fixedDecodePathsRow{Name: tc.name, Paths: got}
		if err != nil {
			row.Err = fixedNormalizeJSONv2Err(err.Error())
		}
		s.DecodePaths = append(s.DecodePaths, row)
	}

	for _, ts := range []string{
		"2026-10-01T12:00:00Z",
		"2026-10-01T12:00:00.123Z",
		"2026-10-01T12:00:00.123456Z",
		"2026-10-01T12:00:00.123456789Z",
		"2026-10-01T14:00:00+02:00",
		"2026-10-01T06:30:00-05:30",
		"2028-02-29T23:59:59Z",
		"2026-02-29T00:00:00Z",
		"2026-10-01t12:00:00z",
		"2026-10-01T12:00:00.1234567890Z",
		"2026-10-01T12:00:00.Z",
		"2026-13-01T12:00:00Z",
		"2026-10-01T24:00:00Z",
		"2026-10-01T12:00:00+25:00",
		"",
	} {
		us, ok := index.ParseTimestamp(ts)
		s.ParseTimestamp = append(s.ParseTimestamp, fixedTSRow{Input: ts, Micros: us, OK: ok})
	}

	extractPaths := []string{"action_id", "meta.tags", "meta.owner"}
	for _, tc := range []struct {
		name  string
		raw   []byte
		class artifact.Class
	}{
		{"valid-string-nested-and-array-dedup", []byte(`{"timestamp":"2026-10-01T12:00:00Z","action_id":"act-1","meta":{"owner":"alice","tags":["a","b","a",123,null,"c"]},"extra":"ignored"}`), ""},
		{"valid-single-element-array", []byte(`{"timestamp":"2026-10-01T12:00:00Z","meta":{"tags":["only"]}}`), ""},
		{"entry-class-opaque-non-utf8", []byte{0xff, 0xfe}, artifact.ClassEntry},
		{"missing-paths-and-ts", []byte(`{}`), ""},
		{"mistyped-timestamp-number", []byte(`{"timestamp":123,"action_id":456,"meta":"not-object"}`), ""},
		{"null-timestamp-and-meta", []byte(`{"timestamp":null,"action_id":null,"meta":null}`), ""},
		{"case-variant-keys", []byte(`{"Timestamp":"2026-10-01T12:00:00Z","Action_ID":"act-1","Meta":{"Owner":"alice"}}`), ""},
		{"refuse-invalid-utf8", []byte{'"', 0xff, '"'}, ""},
		{"refuse-invalid-json", []byte(`{`), ""},
	} {
		ex, err := index.Extract(tc.raw, extractPaths, tc.class)
		row := fixedExtractRow{Name: tc.name, Entries: ex.Entries, TS: ex.TS, HasTS: ex.HasTS}
		if err != nil {
			row.Err = err.Error()
		}
		s.Extract = append(s.Extract, row)
	}

	declared := []string{"action_id", "meta.owner"}
	for _, tc := range []struct {
		name string
		q    artifact.Query
	}{
		{"valid-defaults", artifact.Query{}},
		{"valid-full", artifact.Query{Where: map[string]string{"meta.owner": "alice", "action_id": "a1"}, Since: "2026-10-01T00:00:00Z", After: "5", Limit: 10}},
		{"refuse-negative-limit", artifact.Query{Limit: -1}},
		{"refuse-over-max-limit", artifact.Query{Limit: artifact.MaxFindLimit + 1}},
		{"refuse-undeclared-path", artifact.Query{Where: map[string]string{"other": "x"}}},
		{"refuse-bad-since", artifact.Query{Since: "not-a-time"}},
		{"refuse-after-zero", artifact.Query{After: "0"}},
		{"refuse-after-leading-zero", artifact.Query{After: "01"}},
		{"refuse-after-non-numeric", artifact.Query{After: "abc"}},
	} {
		chk, err := index.Check(tc.q, declared)
		row := fixedCheckRow{Name: tc.name}
		if err != nil {
			row.Err = err.Error()
		} else {
			raw, merr := json.Marshal(chk)
			require.NoError(t, merr)
			row.CheckedJSON = string(raw)
		}
		s.Check = append(s.Check, row)
	}

	var mem index.Memory
	id1 := strings.Repeat("1", 64)
	id2 := strings.Repeat("2", 64)
	id3 := strings.Repeat("3", 64)
	c1 := []byte(`{"timestamp":"2026-10-01T10:00:00Z","action_id":"a1","meta":{"owner":"alice"}}`)
	c2 := []byte(`{"timestamp":"2026-10-02T10:00:00Z","action_id":"a2","meta":{"owner":"alice"}}`)
	c3 := []byte(`{"timestamp":"2026-10-03T10:00:00Z","action_id":"a3","meta":{"owner":"bob"}}`)

	for _, step := range []struct {
		name string
		fn   func() fixedMemStepRow
	}{
		{"find-before-declare", func() fixedMemStepRow {
			_, err := mem.Find(artifact.Query{})
			return fixedMemStepRow{Err: err.Error()}
		}},
		{"declare-fresh", func() fixedMemStepRow {
			fresh, err := mem.Declare([]string{"meta.owner", "action_id"})
			decl, has := mem.Declared()
			r := fixedMemStepRow{Fresh: fresh, Declared: decl, HasDecl: has}
			if err != nil {
				r.Err = err.Error()
			}
			return r
		}},
		{"declare-idempotent", func() fixedMemStepRow {
			fresh, err := mem.Declare([]string{"action_id", "meta.owner"})
			r := fixedMemStepRow{Fresh: fresh}
			if err != nil {
				r.Err = err.Error()
			}
			return r
		}},
		{"declare-conflict", func() fixedMemStepRow {
			_, err := mem.Declare([]string{"action_id"})
			return fixedMemStepRow{Err: err.Error()}
		}},
		{"add-and-find-page-1", func() fixedMemStepRow {
			for _, item := range []struct {
				id  string
				raw []byte
			}{{id1, c1}, {id1, c1}, {id2, c2}, {id3, c3}} {
				if err := mem.Add(item.id, item.raw, ""); err != nil {
					return fixedMemStepRow{Err: err.Error()}
				}
			}
			page, err := mem.Find(artifact.Query{Where: map[string]string{"meta.owner": "alice"}, Limit: 1})
			if err != nil {
				return fixedMemStepRow{Err: err.Error()}
			}
			raw, err := json.Marshal(page)
			require.NoError(t, err)
			return fixedMemStepRow{PageJSON: string(raw)}
		}},
		{"find-page-2-with-cursor-and-since", func() fixedMemStepRow {
			page, err := mem.Find(artifact.Query{Where: map[string]string{"meta.owner": "alice"}, Since: "2026-10-02T00:00:00Z", After: "1", Limit: 10})
			if err != nil {
				return fixedMemStepRow{Err: err.Error()}
			}
			raw, err := json.Marshal(page)
			require.NoError(t, err)
			return fixedMemStepRow{PageJSON: string(raw)}
		}},
		{"find-all-after-end", func() fixedMemStepRow {
			page, err := mem.Find(artifact.Query{After: "99"})
			if err != nil {
				return fixedMemStepRow{Err: err.Error()}
			}
			raw, err := json.Marshal(page)
			require.NoError(t, err)
			return fixedMemStepRow{PageJSON: string(raw)}
		}},
		{"reset-empties-index", func() fixedMemStepRow {
			mem.Reset([]string{"action_id"})
			page, err := mem.Find(artifact.Query{})
			if err != nil {
				return fixedMemStepRow{Err: err.Error()}
			}
			raw, err := json.Marshal(page)
			require.NoError(t, err)
			decl, has := mem.Declared()
			return fixedMemStepRow{Declared: decl, HasDecl: has, PageJSON: string(raw)}
		}},
	} {
		row := step.fn()
		row.Name = step.name
		s.Memory = append(s.Memory, row)
	}

	got, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "index.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	if !bytes.Equal(want, got) {
		t.Fatalf("artifact/internal/index fixed bytes differ from %s", wantPath)
	}
}
