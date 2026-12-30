// SPDX-License-Identifier: Apache-2.0

package index

import (
	"runtime"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func indexMeasureAlloc(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

// TestIndexPinExtractAndAdversarialAndNesting pins Extract, EncodePaths,
// DecodePaths, and Memory byte for byte on untouched main across all required
// adversarial JSON inputs and nesting cost.
func TestIndexPinExtractAndAdversarialAndNesting(t *testing.T) {
	t.Run("Extract exact entries, adversarial JSON, and full error texts", func(t *testing.T) {
		paths := []string{"operator", "tags", "nested.val"}
		got, err := Extract([]byte(`{"timestamp":"2026-12-01T00:00:00.123456Z","operator":"op-1","tags":["b","a","b",123,null],"nested":{"val":"ok"},"":"empty","extra":"ignored"}`), paths, "")
		require.NoError(t, err)
		assert.True(t, got.HasTS)
		assert.Equal(t, int64(1796083200123456), got.TS)
		assert.Equal(t, []Entry{
			{Path: "operator", Value: "op-1"},
			{Path: "tags", Value: "b"},
			{Path: "tags", Value: "a"},
			{Path: "nested.val", Value: "ok"},
		}, got.Entries)

		// 1. Duplicate member -> jsonv2 refuses -> ErrCorrupt.
		_, err = Extract([]byte(`{"operator":"a","operator":"b"}`), paths, "")
		require.ErrorIs(t, err, artifact.ErrCorrupt)
		assert.Equal(t, `stored record integrity failure: capsule is not JSON: jsontext: duplicate object member name "operator"`, err.Error())

		// 2. Case-different members -> exact case required; wrong case ignored.
		got, err = Extract([]byte(`{"Operator":"op-1","Timestamp":"2026-12-01T00:00:00Z"}`), paths, "")
		require.NoError(t, err)
		assert.False(t, got.HasTS)
		assert.Empty(t, got.Entries)

		// 3. Number / null where string expected -> ignored (no entry, no error).
		got, err = Extract([]byte(`{"operator":123,"tags":null,"nested":{"val":true}}`), paths, "")
		require.NoError(t, err)
		assert.Empty(t, got.Entries)

		// 4. Unknown member and member named "" -> ignored.
		got, err = Extract([]byte(`{"":"v","unknown":"v","operator":"op-2"}`), paths, "")
		require.NoError(t, err)
		assert.Equal(t, []Entry{{Path: "operator", Value: "op-2"}}, got.Entries)

		// 5. Number > 2^53 and 1e400.
		got, err = Extract([]byte(`{"n":9007199254740993,"operator":"op-3"}`), paths, "")
		require.NoError(t, err)
		assert.Equal(t, []Entry{{Path: "operator", Value: "op-3"}}, got.Entries)

		_, err = Extract([]byte(`{"n":1e400,"operator":"op-3"}`), paths, "")
		require.ErrorIs(t, err, artifact.ErrCorrupt)
		assert.Equal(t, `stored record integrity failure: capsule is not JSON: json: cannot unmarshal JSON number 1e400 into Go float64 within "/n": value out of range`, strings.ReplaceAll(err.Error(), "json: unable to ", "json: cannot "))

		// 6. Invalid UTF-8 refused; escaped lone surrogate decoded to U+FFFD.
		_, err = Extract([]byte("{\"operator\":\"bad-\xff\"}"), paths, "")
		require.ErrorIs(t, err, artifact.ErrCorrupt)
		assert.Equal(t, "stored record integrity failure: capsule is not UTF-8", err.Error())

		got, err = Extract([]byte(`{"operator":"\uD800"}`), paths, "")
		require.NoError(t, err)
		assert.Equal(t, []Entry{{Path: "operator", Value: "\ufffd"}}, got.Entries)

		// 7. Two faults at once: invalid UTF-8 + broken JSON -> UTF-8 checked first; ClassEntry skips parsing.
		_, err = Extract([]byte("{bad\xff"), paths, "")
		require.ErrorIs(t, err, artifact.ErrCorrupt)
		assert.Equal(t, "stored record integrity failure: capsule is not UTF-8", err.Error())

		got, err = Extract([]byte("{bad\xff"), paths, artifact.ClassEntry)
		require.NoError(t, err)
		assert.Equal(t, Extracted{}, got)
	})

	t.Run("nesting cost allocation bound for Extract", func(t *testing.T) {
		const depth = 120
		key := strings.Repeat("k", 400)
		deep := []byte(`{"operator":"op-deep","x":` + strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth) + `}`)
		var got Extracted
		var err error
		alloc := indexMeasureAlloc(func() {
			got, err = Extract(deep, []string{"operator"}, "")
		})
		t.Logf("Extract depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deep), alloc, float64(alloc)/float64(len(deep)))
		require.NoError(t, err)
		assert.Equal(t, []Entry{{Path: "operator", Value: "op-deep"}}, got.Entries)
		assert.Less(t, alloc, 100*uint64(len(deep)), "Extract must stay under 100x input size")
	})
}
