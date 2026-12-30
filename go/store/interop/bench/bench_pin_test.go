// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func benchMeasureAlloc(fn func()) uint64 {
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

// TestBenchPinDecodeEnvelopesAndDisclose pins decodeEnvelopes and prepare("disclose")
// exact verdicts, digests, full error texts, adversarial inputs, and nesting cost
// on untouched main.
func TestBenchPinDecodeEnvelopesAndDisclose(t *testing.T) {
	// Missing capsule/disclosures members -> exact error text.
	_, err := decodeEnvelopes([][]byte{[]byte(`{"capsule":{}}`)})
	require.Error(t, err)
	assert.Equal(t, "a line of envelopes.jsonl is not a Disclosure Envelope", err.Error())

	// Case-different member names -> exact case required.
	_, err = decodeEnvelopes([][]byte{[]byte(`{"Capsule":{},"Disclosures":{}}`)})
	require.Error(t, err)
	assert.Equal(t, "a line of envelopes.jsonl is not a Disclosure Envelope", err.Error())

	// Duplicate member -> refused by verify.DecodeCapsuleJSON.
	_, err = decodeEnvelopes([][]byte{[]byte(`{"capsule":{},"capsule":{},"disclosures":{}}`)})
	require.Error(t, err)
	assert.Equal(t, "an object holds one member name more than once", err.Error())

	// Number / null where map expected -> refused.
	for _, raw := range []string{`{"capsule":123,"disclosures":{}}`, `{"capsule":null,"disclosures":{}}`} {
		_, err = decodeEnvelopes([][]byte{[]byte(raw)})
		require.Error(t, err)
		assert.Equal(t, "a line of envelopes.jsonl is not a Disclosure Envelope", err.Error())
	}

	// Number > 2^53 and 1e400.
	gotBig, err := decodeEnvelopes([][]byte{[]byte(`{"capsule":{"big":9007199254740993,"huge":1e400},"disclosures":{}}`)})
	require.NoError(t, err)
	require.Len(t, gotBig, 1)

	// Invalid UTF-8 and two faults at once (duplicate + invalid UTF-8) -> exact full error text.
	_, err = decodeEnvelopes([][]byte{[]byte("{\"capsule\":{},\"disclosures\":{\"x\":\"\xff\"}}")})
	require.Error(t, err)
	assert.Equal(t, "JSON text is not valid UTF-8", err.Error())

	_, err = decodeEnvelopes([][]byte{[]byte("{\"capsule\":{},\"capsule\":{},\"disclosures\":{\"x\":\"\xff\"}}")})
	require.Error(t, err)
	assert.Equal(t, "JSON text is not valid UTF-8", err.Error())

	// Valid envelope pair with unknown & "" members -> decoded cleanly.
	got, err := decodeEnvelopes([][]byte{[]byte(`{"capsule":{"a":1,"":2},"disclosures":{"b":"x"},"extra":true,"":0}`)})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "x", got[0][1]["b"])

	// prepare("disclose") directly pins lines 287-289 and its exact digest answer.
	dir := t.TempDir()
	require.NoError(t, makeBook(t.Context(), dir, 5))
	op, known, err := prepare(dir, "disclose")
	require.NoError(t, err)
	require.True(t, known)
	answers, err := op.answers()
	require.NoError(t, err)
	require.Len(t, answers, 5-timeMarkers)
	for _, ans := range answers {
		assert.Len(t, ans, 64)
	}
	// Pin deterministic answer on fixed envelope input.
	fixedDir := t.TempDir()
	envLine, err := os.ReadFile(filepath.Join(dir, "envelopes.jsonl"))
	require.NoError(t, err)
	firstLine := strings.SplitN(string(envLine), "\n", 2)[0]
	require.NoError(t, os.WriteFile(filepath.Join(fixedDir, "envelopes.jsonl"), []byte(firstLine+"\n"), 0o600))
	opFixed, known, err := prepare(fixedDir, "disclose")
	require.NoError(t, err)
	require.True(t, known)
	fixedAnswers, err := opFixed.answers()
	require.NoError(t, err)
	assert.Equal(t, answers[:1], fixedAnswers)

	// Nesting-cost allocation bound for decodeEnvelopes.
	const depth = 120
	key := strings.Repeat("k", 400)
	deep := []byte(`{"capsule":{"x":` + strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth) + `},"disclosures":{}}`)
	alloc := benchMeasureAlloc(func() {
		_, _ = decodeEnvelopes([][]byte{deep})
	})
	t.Logf("decodeEnvelopes depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deep), alloc, float64(alloc)/float64(len(deep)))
	assert.Less(t, alloc, 100*uint64(len(deep)), "decodeEnvelopes must stay under 100x input size")
}
