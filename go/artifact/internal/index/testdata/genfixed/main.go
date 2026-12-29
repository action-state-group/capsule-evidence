// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/artifact/internal/index fixed-bytes tests.
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./artifact/internal/index/testdata/genfixed <out-dir>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/index"
)

type boolRow struct {
	Input string `json:"input"`
	Got   bool   `json:"got"`
}

type strRow struct {
	Input string `json:"input"`
	Got   string `json:"got"`
}

type pathsRow struct {
	Name    string   `json:"name"`
	Paths   []string `json:"paths,omitempty"`
	Encoded string   `json:"encoded,omitempty"`
	Err     string   `json:"err,omitempty"`
}

type decodePathsRow struct {
	Name  string   `json:"name"`
	Paths []string `json:"paths,omitempty"`
	Err   string   `json:"err,omitempty"`
}

type tsRow struct {
	Input  string `json:"input"`
	Micros int64  `json:"micros"`
	OK     bool   `json:"ok"`
}

type extractRow struct {
	Name    string        `json:"name"`
	Entries []index.Entry `json:"entries,omitempty"`
	TS      int64         `json:"ts,omitempty"`
	HasTS   bool          `json:"has_ts"`
	Err     string        `json:"err,omitempty"`
}

type checkRow struct {
	Name        string `json:"name"`
	CheckedJSON string `json:"checked_json,omitempty"`
	Err         string `json:"err,omitempty"`
}

type memStepRow struct {
	Name     string   `json:"name"`
	Declared []string `json:"declared,omitempty"`
	HasDecl  bool     `json:"has_decl,omitempty"`
	Fresh    bool     `json:"fresh,omitempty"`
	PageJSON string   `json:"page_json,omitempty"`
	Err      string   `json:"err,omitempty"`
}

type indexSuite struct {
	IsHexID        []boolRow        `json:"is_hex_id"`
	Cursor         []strRow         `json:"cursor"`
	ValueKey       []strRow         `json:"value_key"`
	NormalizePaths []pathsRow       `json:"normalize_paths"`
	DecodePaths    []decodePathsRow `json:"decode_paths"`
	ParseTimestamp []tsRow          `json:"parse_timestamp"`
	Extract        []extractRow     `json:"extract"`
	Check          []checkRow       `json:"check"`
	Memory         []memStepRow     `json:"memory"`
}

// normalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed modal
// verb ("json: unable to " vs "json: cannot ", picked once per process via
// map iteration in encoding/json/v2/errors.go).
func normalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

func computeSuite() (indexSuite, error) {
	var s indexSuite

	for _, id := range []string{
		strings.Repeat("a", 64),
		strings.Repeat("0", 63),
		strings.Repeat("0", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"",
	} {
		s.IsHexID = append(s.IsHexID, boolRow{Input: id, Got: index.IsHexID(id)})
	}

	for _, pos := range []int64{1, 42, 9223372036854775807} {
		s.Cursor = append(s.Cursor, strRow{Input: fmt.Sprintf("%d", pos), Got: index.Cursor(pos)})
	}

	for _, v := range []string{"", "buyer", "caf\u00e9-\U0001f600"} {
		s.ValueKey = append(s.ValueKey, strRow{Input: v, Got: index.ValueKey(v)})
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
		row := pathsRow{Name: tc.name}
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
		row := decodePathsRow{Name: tc.name, Paths: got}
		if err != nil {
			row.Err = normalizeJSONv2Err(err.Error())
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
		s.ParseTimestamp = append(s.ParseTimestamp, tsRow{Input: ts, Micros: us, OK: ok})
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
		row := extractRow{Name: tc.name, Entries: ex.Entries, TS: ex.TS, HasTS: ex.HasTS}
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
		row := checkRow{Name: tc.name}
		if err != nil {
			row.Err = err.Error()
		} else {
			raw, merr := json.Marshal(chk)
			if merr != nil {
				return s, merr
			}
			row.CheckedJSON = string(raw)
		}
		s.Check = append(s.Check, row)
	}

	var mem index.Memory
	runMem := func(name string, fn func() (memStepRow, error)) error {
		row, err := fn()
		if err != nil {
			return err
		}
		row.Name = name
		s.Memory = append(s.Memory, row)
		return nil
	}
	id1 := strings.Repeat("1", 64)
	id2 := strings.Repeat("2", 64)
	id3 := strings.Repeat("3", 64)
	c1 := []byte(`{"timestamp":"2026-10-01T10:00:00Z","action_id":"a1","meta":{"owner":"alice"}}`)
	c2 := []byte(`{"timestamp":"2026-10-02T10:00:00Z","action_id":"a2","meta":{"owner":"alice"}}`)
	c3 := []byte(`{"timestamp":"2026-10-03T10:00:00Z","action_id":"a3","meta":{"owner":"bob"}}`)

	for _, step := range []struct {
		name string
		fn   func() (memStepRow, error)
	}{
		{"find-before-declare", func() (memStepRow, error) {
			_, err := mem.Find(artifact.Query{})
			return memStepRow{Err: err.Error()}, nil
		}},
		{"declare-fresh", func() (memStepRow, error) {
			fresh, err := mem.Declare([]string{"meta.owner", "action_id"})
			decl, has := mem.Declared()
			r := memStepRow{Fresh: fresh, Declared: decl, HasDecl: has}
			if err != nil {
				r.Err = err.Error()
			}
			return r, nil
		}},
		{"declare-idempotent", func() (memStepRow, error) {
			fresh, err := mem.Declare([]string{"action_id", "meta.owner"})
			r := memStepRow{Fresh: fresh}
			if err != nil {
				r.Err = err.Error()
			}
			return r, nil
		}},
		{"declare-conflict", func() (memStepRow, error) {
			_, err := mem.Declare([]string{"action_id"})
			return memStepRow{Err: err.Error()}, nil
		}},
		{"add-and-find-page-1", func() (memStepRow, error) {
			for _, item := range []struct {
				id  string
				raw []byte
			}{{id1, c1}, {id1, c1}, {id2, c2}, {id3, c3}} {
				if err := mem.Add(item.id, item.raw, ""); err != nil {
					return memStepRow{Err: err.Error()}, nil
				}
			}
			page, err := mem.Find(artifact.Query{Where: map[string]string{"meta.owner": "alice"}, Limit: 1})
			if err != nil {
				return memStepRow{Err: err.Error()}, nil
			}
			raw, err := json.Marshal(page)
			return memStepRow{PageJSON: string(raw)}, err
		}},
		{"find-page-2-with-cursor-and-since", func() (memStepRow, error) {
			page, err := mem.Find(artifact.Query{Where: map[string]string{"meta.owner": "alice"}, Since: "2026-10-02T00:00:00Z", After: "1", Limit: 10})
			if err != nil {
				return memStepRow{Err: err.Error()}, nil
			}
			raw, err := json.Marshal(page)
			return memStepRow{PageJSON: string(raw)}, err
		}},
		{"find-all-after-end", func() (memStepRow, error) {
			page, err := mem.Find(artifact.Query{After: "99"})
			if err != nil {
				return memStepRow{Err: err.Error()}, nil
			}
			raw, err := json.Marshal(page)
			return memStepRow{PageJSON: string(raw)}, err
		}},
		{"reset-empties-index", func() (memStepRow, error) {
			mem.Reset([]string{"action_id"})
			page, err := mem.Find(artifact.Query{})
			if err != nil {
				return memStepRow{Err: err.Error()}, nil
			}
			raw, err := json.Marshal(page)
			decl, has := mem.Declared()
			return memStepRow{Declared: decl, HasDecl: has, PageJSON: string(raw)}, err
		}},
	} {
		if err := runMem(step.name, step.fn); err != nil {
			return s, err
		}
	}

	return s, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <out-dir>\n", os.Args[0])
		os.Exit(2)
	}
	outDir := os.Args[1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", outDir, err)
		os.Exit(1)
	}
	suite, err := computeSuite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "compute suite: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	outFile := filepath.Join(outDir, "index.json")
	if err := os.WriteFile(outFile, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outFile, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", outFile, len(raw))
}
