// SPDX-License-Identifier: Apache-2.0

package index

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oracleTimestampPattern preserves the previous regex-based ParseTimestamp as a
// differential oracle for tests and fuzzing.
var oracleTimestampPattern = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`)

func oracleParseTimestamp(s string) (int64, bool) {
	m := oracleTimestampPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	year, month, day, hour, minute, second := n(1), n(2), n(3), n(4), n(5), n(6)
	if month < 1 || month > 12 || day < 1 || day > time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day() || hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	micros := 0
	if m[7] != "" {
		digits := (m[7][1:] + "00000")[:6]
		micros, _ = strconv.Atoi(digits)
	}
	offset := 0
	if m[8] != "Z" {
		oh, _ := strconv.Atoi(m[8][1:3])
		om, _ := strconv.Atoi(m[8][4:6])
		if oh > 23 || om > 59 {
			return 0, false
		}
		offset = oh*60 + om
		if m[8][0] == '-' {
			offset = -offset
		}
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, micros*1000, time.UTC)
	return t.UnixMicro() - int64(offset)*60_000_000, true
}

func TestParseTimestamp(t *testing.T) {
	for input, want := range map[string]int64{
		"1970-01-01T00:00:00Z":             0,
		"1970-01-01T00:00:00.000001Z":      1,
		"1970-01-01T00:00:00.0000019Z":     1,
		"1970-01-01T01:00:00+01:00":        0,
		"1969-12-31T23:00:00-01:00":        0,
		"2024-02-29T00:00:00Z":             1709164800_000000,
		"0000-01-01T00:00:00Z":             -62167219200_000000,
		"9999-12-31T23:59:59.999999+00:00": 253402300799_999999,
	} {
		got, ok := ParseTimestamp(input)
		require.True(t, ok, input)
		assert.Equal(t, want, got, input)
	}
	for _, input := range []string{"", "2023-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z",
		"2026-01-00T00:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:00+00:60", "2026-01-01T00:00:00"} {
		_, ok := ParseTimestamp(input)
		assert.False(t, ok, input)
	}
}

func TestExtract(t *testing.T) {
	got, err := Extract([]byte(`{"a":{"b":"x","c":["y",1,"y","z"],"d":{"e":1}},"timestamp":"bad"}`),
		[]string{"a.b", "a.c", "a.d", "a.b.x", "missing"}, "")
	require.NoError(t, err)
	assert.False(t, got.HasTS)
	assert.Equal(t, []Entry{{"a.b", "x"}, {"a.c", "y"}, {"a.c", "z"}}, got.Entries)

	got, err = Extract([]byte(`["not an object"]`), []string{"a"}, "")
	require.NoError(t, err)
	assert.Empty(t, got.Entries)

	_, err = Extract([]byte(`{`), nil, "")
	assert.ErrorIs(t, err, artifact.ErrCorrupt)
}

func TestPathsRoundTrip(t *testing.T) {
	paths, err := NormalizePaths([]string{"b", "a.c"})
	require.NoError(t, err)
	assert.Equal(t, `["a.c","b"]`, EncodePaths(paths))
	decoded, err := DecodePaths(EncodePaths(paths))
	require.NoError(t, err)
	assert.Equal(t, paths, decoded)
	none, err := NormalizePaths(nil)
	require.NoError(t, err)
	assert.Equal(t, `[]`, EncodePaths(none))

	for _, stored := range []string{`{`, `null`, `["a","a"]`, `[" "]`} {
		_, err := DecodePaths(stored)
		assert.ErrorIs(t, err, artifact.ErrCorrupt, stored)
	}
}

func TestMemoryBeforeDeclaration(t *testing.T) {
	var m Memory
	require.NoError(t, m.Add("id", []byte(`{`), ""), "Add ignores records before a declaration")
	_, ok := m.Declared()
	assert.False(t, ok)
	_, err := m.Declare([]string{"a", "a"})
	assert.ErrorIs(t, err, artifact.ErrInvalid)
	fresh, err := m.Declare([]string{"a"})
	require.NoError(t, err)
	assert.True(t, fresh)
	assert.ErrorIs(t, m.Add("id", []byte(`{`), ""), artifact.ErrCorrupt)
	paths, ok := m.Declared()
	assert.True(t, ok)
	assert.Equal(t, []string{"a"}, paths)
}

func TestValueKey(t *testing.T) {
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ValueKey(""))
}

func TestParseTimestampDifferential(t *testing.T) {
	cases := []string{
		"",
		"0000-01-01T00:00:00Z",
		"0000-02-29T00:00:00Z",
		"0000-02-30T00:00:00Z",
		"1900-02-28T23:59:59Z",
		"1900-02-29T00:00:00Z",
		"2000-02-29T12:34:56Z",
		"2023-02-29T00:00:00Z",
		"2024-02-29T00:00:00Z",
		"2026-04-30T00:00:00Z",
		"2026-04-31T00:00:00Z",
		"2026-01-31T23:59:59Z",
		"2026-01-32T00:00:00Z",
		"2026-00-01T00:00:00Z",
		"2026-13-01T00:00:00Z",
		"2026-01-00T00:00:00Z",
		"2026-01-01T23:59:59Z",
		"2026-01-01T24:00:00Z",
		"2026-01-01T00:60:00Z",
		"2026-01-01T00:00:60Z",
		"2026-01-01T00:00:00.Z",
		"2026-01-01T00:00:00.",
		"2026-01-01T00:00:00.1Z",
		"2026-01-01T00:00:00.123456Z",
		"2026-01-01T00:00:00.0000019Z",
		"2026-01-01T00:00:00.999999999Z",
		"2026-01-01T00:00:00.1234567890Z",
		"2026-01-01T00:00:00.12345678aZ",
		"2026-01-01T00:00:00.123",
		"2026-01-01T00:00:00.123\u0660Z",
		"2026-01-01T00:00:00-00:00",
		"2026-01-01T00:00:00+00:00",
		"2026-01-01T00:00:00+23:59",
		"2026-01-01T00:00:00-23:59",
		"2026-01-01T00:00:00+24:00",
		"2026-01-01T00:00:00-24:00",
		"2026-01-01T00:00:00+00:60",
		"2026-01-01T00:00:00+01:0",
		"2026-01-01T00:00:00+01:00Z",
		"2026-01-01T00:00:00Z ",
		"2026-01-01T00:00:00Z\n",
		" 2026-01-01T00:00:00Z",
		"2026-01-01t00:00:00Z",
		"2026-01-01T00:00:00z",
		"2026-01-01 00:00:00Z",
		"202\u0666-01-01T00:00:00Z",
		"9999-12-31T23:59:59.999999+00:00",
		"9999-12-31T23:59:59.999999999-23:59",
		"0000-01-01T00:00:00.000000000+23:59",
	}
	for _, s := range cases {
		wantV, wantOK := oracleParseTimestamp(s)
		gotV, gotOK := ParseTimestamp(s)
		assert.Equal(t, wantOK, gotOK, "ok mismatch for %q", s)
		assert.Equal(t, wantV, gotV, "value mismatch for %q", s)
	}
}

func FuzzParseTimestampDiff(f *testing.F) {
	for _, seed := range []string{
		"",
		"1970-01-01T00:00:00Z",
		"0000-02-29T00:00:00Z",
		"1900-02-29T00:00:00Z",
		"2000-02-29T00:00:00.123456789+23:59",
		"2024-02-29T01:02:03.4-00:00",
		"9999-12-31T23:59:59.999999-05:30",
		"2026-01-01T00:00:00.Z",
		"2026-01-01T00:00:00.1234567890Z",
		"2026-01-01t00:00:00z",
		"2026-01-01T00:00:00Z\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		wantV, wantOK := oracleParseTimestamp(s)
		gotV, gotOK := ParseTimestamp(s)
		if wantOK != gotOK || wantV != gotV {
			t.Fatalf("ParseTimestamp(%q) = (%d, %v), oracle = (%d, %v)", s, gotV, gotOK, wantV, wantOK)
		}
	})
}

func TestExtractEdgeCases(t *testing.T) {
	raw := []byte(`{
		"": "empty-root",
		"a": {
			"": {"b": "empty-mid", "": "empty-mid-leaf"},
			"empty_arr": [],
			"one_str": ["solo"],
			"one_num": [42],
			"only_nums": [1, 2, true],
			"dup_arr": ["dup", "dup", "uniq", 7, "uniq"]
		},
		"empty_mid": {"": "trailing-dot"}
	}`)
	got, err := Extract(raw, []string{
		"",
		"a.",
		"a..b",
		"a..",
		"empty_mid.",
		"a.empty_arr",
		"a.one_str",
		"a.one_num",
		"a.only_nums",
		"a.dup_arr",
	}, "")
	require.NoError(t, err)
	assert.Equal(t, []Entry{
		{"", "empty-root"},
		{"a..b", "empty-mid"},
		{"a..", "empty-mid-leaf"},
		{"empty_mid.", "trailing-dot"},
		{"a.one_str", "solo"},
		{"a.dup_arr", "dup"},
		{"a.dup_arr", "uniq"},
	}, got.Entries)
}

func TestMemoryFindEdgeCases(t *testing.T) {
	var m Memory
	_, err := m.Find(artifact.Query{})
	require.ErrorIs(t, err, artifact.ErrInvalid)

	fresh, err := m.Declare([]string{"tag"})
	require.NoError(t, err)
	require.True(t, fresh)

	// Empty store.
	page, err := m.Find(artifact.Query{})
	require.NoError(t, err)
	assert.Empty(t, page.IDs)
	assert.Empty(t, page.Next)

	// After == math.MaxInt64 must not overflow.
	page, err = m.Find(artifact.Query{After: strconv.FormatInt(math.MaxInt64, 10)})
	require.NoError(t, err)
	assert.Empty(t, page.IDs)
	assert.Empty(t, page.Next)

	// Populate 5 records: 1,3,5 match tag=even/odd; 2,4 have later timestamps.
	recs := []struct {
		id  string
		raw string
	}{
		{"id1", `{"tag":"a","timestamp":"2026-01-01T00:00:01Z"}`},
		{"id2", `{"tag":"b","timestamp":"2026-01-01T00:00:02Z"}`},
		{"id3", `{"tag":"a","timestamp":"2026-01-01T00:00:03Z"}`},
		{"id4", `{"tag":"b"}`},
		{"id5", `{"tag":"a","timestamp":"2026-01-01T00:00:05Z"}`},
	}
	for _, r := range recs {
		require.NoError(t, m.Add(r.id, []byte(r.raw), ""))
	}

	// Exact limit boundary with empty Where.
	page, err = m.Find(artifact.Query{Limit: 5})
	require.NoError(t, err)
	assert.Equal(t, []string{"id1", "id2", "id3", "id4", "id5"}, page.IDs)
	assert.Empty(t, page.Next)

	// Pagination with empty Where.
	var seen []string
	cursor := ""
	for {
		p, err := m.Find(artifact.Query{Limit: 2, After: cursor})
		require.NoError(t, err)
		seen = append(seen, p.IDs...)
		if p.Next == "" {
			break
		}
		cursor = p.Next
	}
	assert.Equal(t, []string{"id1", "id2", "id3", "id4", "id5"}, seen)

	// Pagination with non-empty Where.
	seen = nil
	cursor = ""
	for {
		p, err := m.Find(artifact.Query{Where: map[string]string{"tag": "a"}, Limit: 2, After: cursor})
		require.NoError(t, err)
		seen = append(seen, p.IDs...)
		if p.Next == "" {
			break
		}
		cursor = p.Next
	}
	assert.Equal(t, []string{"id1", "id3", "id5"}, seen)

	// HasSince with empty Where (skips id4 with missing timestamp).
	p, err := m.Find(artifact.Query{Since: "2026-01-01T00:00:02Z", Limit: 2})
	require.NoError(t, err)
	assert.Equal(t, []string{"id2", "id3"}, p.IDs)
	assert.Equal(t, "3", p.Next)
	p, err = m.Find(artifact.Query{Since: "2026-01-01T00:00:02Z", Limit: 2, After: p.Next})
	require.NoError(t, err)
	assert.Equal(t, []string{"id5"}, p.IDs)
	assert.Empty(t, p.Next)

	// HasSince with non-empty Where.
	p, err = m.Find(artifact.Query{Where: map[string]string{"tag": "a"}, Since: "2026-01-01T00:00:03Z", Limit: 1})
	require.NoError(t, err)
	assert.Equal(t, []string{"id3"}, p.IDs)
	assert.Equal(t, "3", p.Next)
	p, err = m.Find(artifact.Query{Where: map[string]string{"tag": "a"}, Since: "2026-01-01T00:00:03Z", Limit: 1, After: p.Next})
	require.NoError(t, err)
	assert.Equal(t, []string{"id5"}, p.IDs)
	assert.Empty(t, p.Next)
}

func BenchmarkParseTimestamp(b *testing.B) {
	inputs := []string{
		"2026-09-08T01:02:03Z",
		"2026-09-08T01:02:03.123456789+05:30",
		"2024-02-29T23:59:59.5-07:00",
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, ok := ParseTimestamp(inputs[i%len(inputs)]); !ok {
			b.Fatal("unexpected parse failure")
		}
	}
}

func BenchmarkMemoryFind(b *testing.B) {
	var m Memory
	if _, err := m.Declare([]string{"tag"}); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 10_000; i++ {
		raw := fmt.Sprintf(`{"tag":"t%d","timestamp":"2026-09-08T01:02:03Z"}`, i%100)
		if err := m.Add(fmt.Sprintf("id-%d", i), []byte(raw), ""); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("empty_where_limit10", func(b *testing.B) {
		b.ReportAllocs()
		q := artifact.Query{Limit: 10}
		for b.Loop() {
			p, err := m.Find(q)
			if err != nil || len(p.IDs) != 10 {
				b.Fatalf("unexpected result: len=%d err=%v", len(p.IDs), err)
			}
		}
	})
	b.Run("where_tag_limit10", func(b *testing.B) {
		b.ReportAllocs()
		q := artifact.Query{Where: map[string]string{"tag": "t7"}, Limit: 10}
		for b.Loop() {
			p, err := m.Find(q)
			if err != nil || len(p.IDs) != 10 {
				b.Fatalf("unexpected result: len=%d err=%v", len(p.IDs), err)
			}
		}
	})
}
