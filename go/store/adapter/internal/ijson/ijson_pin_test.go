// SPDX-License-Identifier: Apache-2.0

package ijson

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ijsonMeasureAlloc(fn func()) uint64 {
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

// TestIJSONPinParseAndJCSAdversarialAndNesting pins Parse and JCS byte for byte
// on untouched main across all required adversarial JSON classes plus
// allocation-bounded nesting cost.
func TestIJSONPinParseAndJCSAdversarialAndNesting(t *testing.T) {
	t.Run("exact JCS output, UTF-16 key order, numbers, empty key, case distinction", func(t *testing.T) {
		raw := []byte("{\"z\":1.0,\"a\":-0,\"A\":1e21,\"\":1e-7,\"\uFF00\":true,\"\U0001F600\":null,\"ctrl\":\"a\\u0001\\n\\t\\\\\\\"\",\"arr\":[false,\"s\"]}")
		val, err := Parse(raw)
		require.NoError(t, err)
		jcs, err := JCS(val)
		require.NoError(t, err)
		// UTF-16 order: "" < "A" < "a" < "arr" < "ctrl" < "z" < U+1F600 (0xD83D 0xDE00) < U+FF00 (0xFF00).
		assert.Equal(t,
			"{\"\":1e-7,\"A\":1e+21,\"a\":0,\"arr\":[false,\"s\"],\"ctrl\":\"a\\u0001\\n\\t\\\\\\\"\",\"z\":1,\"\U0001F600\":null,\"\uFF00\":true}",
			string(jcs))
	})

	t.Run("adversarial JSON inputs and full error texts", func(t *testing.T) {
		// 1. Duplicate member (top-level and nested).
		_, err := Parse([]byte(`{"a":1,"a":2}`))
		require.Error(t, err)
		assert.Equal(t, `duplicate member "a"`, err.Error())

		_, err = Parse([]byte(`{"outer":{"":1,"":2}}`))
		require.Error(t, err)
		assert.Equal(t, `duplicate member ""`, err.Error())

		// 2. Case-different members: both kept distinctly, sorted by UTF-16.
		val, err := Parse([]byte(`{"a":1,"A":2}`))
		require.NoError(t, err)
		jcs, err := JCS(val)
		require.NoError(t, err)
		assert.Equal(t, `{"A":2,"a":1}`, string(jcs))

		// 3. Number and null preserved distinctly.
		val, err = Parse([]byte(`{"n":123,"z":null}`))
		require.NoError(t, err)
		m := val.(map[string]any)
		assert.Equal(t, json.Number("123"), m["n"])
		assert.Nil(t, m["z"])

		// 4. Unknown member & member named "".
		val, err = Parse([]byte(`{"":1,"unknown":"v"}`))
		require.NoError(t, err)
		jcs, err = JCS(val)
		require.NoError(t, err)
		assert.Equal(t, `{"":1,"unknown":"v"}`, string(jcs))

		// 5. Number > 2^53 and float64 overflow (1e400).
		val, err = Parse([]byte(`{"big":9007199254740993}`))
		require.NoError(t, err)
		assert.Equal(t, json.Number("9007199254740993"), val.(map[string]any)["big"])
		jcs, err = JCS(val)
		require.NoError(t, err)
		assert.Equal(t, `{"big":9007199254740992}`, string(jcs))

		val, err = Parse([]byte(`{"huge":1e400}`))
		require.NoError(t, err)
		assert.Equal(t, json.Number("1e400"), val.(map[string]any)["huge"])
		_, err = JCS(val)
		require.Error(t, err)
		assert.Equal(t, "number 1e400 is not representable as an IEEE 754 double", err.Error())

		// 6. Invalid UTF-8 and lone surrogates.
		_, err = Parse([]byte("{\"a\":\"bad-\xff\"}"))
		require.Error(t, err)
		assert.Equal(t, "not valid UTF-8", err.Error())

		_, err = Parse([]byte(`"\uD800"`))
		require.Error(t, err)
		assert.Equal(t, "lone high surrogate escape at offset 1", err.Error())

		_, err = Parse([]byte(`"\uDC00"`))
		require.Error(t, err)
		assert.Equal(t, "lone low surrogate escape at offset 1", err.Error())

		// 7. Two faults at once: exact precedence (UTF-8 -> surrogate -> duplicate -> trailing).
		_, err = Parse([]byte("{\"a\":1,\"a\":2,\"b\":\"\xff\"} trailing"))
		require.Error(t, err)
		assert.Equal(t, "not valid UTF-8", err.Error())

		_, err = Parse([]byte(`{"a":"\uD800","a":2} trailing`))
		require.Error(t, err)
		assert.Equal(t, "lone high surrogate escape at offset 6", err.Error())

		_, err = Parse([]byte(`{"a":1,"a":2} trailing`))
		require.Error(t, err)
		assert.Equal(t, `duplicate member "a"`, err.Error())

		_, err = Parse([]byte(`{"a":1} trailing`))
		require.Error(t, err)
		assert.Equal(t, "trailing data after the JSON value", err.Error())
	})

	t.Run("nesting cost allocation bounds for Parse and JCS", func(t *testing.T) {
		const depth = 4000
		deepObj := []byte(strings.Repeat(`{"k0123456789abcdef":`, depth) + `"leaf"` + strings.Repeat(`}`, depth))
		var parsed any
		var parseErr error
		allocParse := ijsonMeasureAlloc(func() { parsed, parseErr = Parse(deepObj) })
		t.Logf("Parse(obj) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepObj), allocParse, float64(allocParse)/float64(len(deepObj)))
		require.NoError(t, parseErr)
		assert.Less(t, allocParse, 100*uint64(len(deepObj)), "Parse(obj) must stay under 100x input size")

		var jcsOut []byte
		var jcsErr error
		allocJCS := ijsonMeasureAlloc(func() { jcsOut, jcsErr = JCS(parsed) })
		t.Logf("JCS(obj) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepObj), allocJCS, float64(allocJCS)/float64(len(deepObj)))
		require.NoError(t, jcsErr)
		assert.Equal(t, deepObj, jcsOut)
		assert.Less(t, allocJCS, 100*uint64(len(deepObj)), "JCS(obj) must stay under 100x input size")

		deepArr := []byte(strings.Repeat(`["k0123456789abcdef",`, depth) + `1` + strings.Repeat(`]`, depth))
		allocArr := ijsonMeasureAlloc(func() { parsed, parseErr = Parse(deepArr) })
		t.Logf("Parse(arr) depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepArr), allocArr, float64(allocArr)/float64(len(deepArr)))
		require.NoError(t, parseErr)
		assert.Less(t, allocArr, 100*uint64(len(deepArr)), "Parse(arr) must stay under 100x input size")
	})
}
