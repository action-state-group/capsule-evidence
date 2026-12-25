// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func newTestSealer(t *testing.T, options BlockOptions) (*Sealer, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sealer, err := NewSealer("acme", "agent@v1", key, options)
	require.NoError(t, err)
	return sealer, key
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(line, &out))
	return out
}

func TestSealRecordShapeAndVerification(t *testing.T) {
	sealer, key := newTestSealer(t, BlockOptions{})
	for _, statusError := range []bool{false, true} {
		facts := baseFacts()
		facts.Attributes = map[string]any{"http.request.method": "POST"}
		facts.StatusError = statusError
		line, err := sealer.Seal(facts)
		require.NoError(t, err)
		id, err := VerifyRecord(line, key.Public().(ed25519.PublicKey))
		require.NoError(t, err)

		record := decode(t, line)
		assert.Equal(t, id, record["capsule_id"])
		assert.Equal(t, "collector", record["provenance"])
		assert.Equal(t, "fyi", record["action_type"])
		assert.NotContains(t, record, "effect", "a telemetry tap claims no effect")
		assert.True(t, strings.HasPrefix(record["action_id"].(string), Digest("op")+"/"), "span name only as a digest")
		compute := record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)
		assert.Equal(t, Runtime, compute["runtime"])
		assert.Contains(t, compute, "agent_output_digest")
		assert.Equal(t, Digest("00f067aa0ba902b7"), compute[BlockKey].(map[string]any)["span_id"])
		assert.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)), record["key_id"])
	}
}

func TestSealStatusCommittedInOutputDigest(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{})
	facts := baseFacts()
	ok, err := sealer.Seal(facts)
	require.NoError(t, err)
	facts.StatusError = true
	failed, err := sealer.Seal(facts)
	require.NoError(t, err)
	digest := func(line []byte) any {
		return decode(t, line)["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)["agent_output_digest"]
	}
	assert.NotEqual(t, digest(ok), digest(failed))
}

func TestSealObservationAndInvalid(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{})
	facts := baseFacts()
	facts.Attributes = map[string]any{"http.request.method": "GET"}
	line, err := sealer.Seal(facts)
	require.NoError(t, err)
	assert.Nil(t, line)

	facts = baseFacts()
	facts.SpanID = "0000000000000000"
	_, err = sealer.Seal(facts)
	var invalid *invalidSpanError
	require.ErrorAs(t, err, &invalid)
}

func TestSealRejectsInvalidUTF8AndPreservesValidHTMLChars(t *testing.T) {
	sealer, key := newTestSealer(t, BlockOptions{})
	at, err := time.Parse(time.RFC3339Nano, fixtureTimestamp)
	require.NoError(t, err)
	sealer.now = func() time.Time { return at }

	for _, tc := range []struct {
		name   string
		mutate func(*SpanFacts)
	}{
		{
			name: "service.name",
			mutate: func(f *SpanFacts) {
				f.Resource = map[string]any{"service.name": "svc-\xff"}
			},
		},
		{
			name: "gen_ai.request.model",
			mutate: func(f *SpanFacts) {
				f.Attributes = map[string]any{"gen_ai.request.model": "model-\xff"}
			},
		},
		{
			name: "gen_ai.request.stop_sequences",
			mutate: func(f *SpanFacts) {
				f.Attributes = map[string]any{"gen_ai.request.stop_sequences": []any{"stop", "bad-\xff"}}
			},
		},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			line, err := sealer.Seal(facts)
			require.Error(t, err)
			assert.Nil(t, line)
		})
	}

	t.Run("valid UTF-8 with HTML chars keeps wire bytes", func(t *testing.T) {
		facts := baseFacts()
		facts.Resource = map[string]any{"service.name": "a<b>c&d"}
		facts.Attributes = map[string]any{
			"gen_ai.request.model":          "m<1>&2",
			"gen_ai.request.stop_sequences": []any{"<end>", "a&b"},
		}
		line, err := sealer.Seal(facts)
		require.NoError(t, err)
		_, err = VerifyRecord(line, key.Public().(ed25519.PublicKey))
		require.NoError(t, err)

		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(line, &raw))
		assert.Equal(t,
			`{"compute_attestation":{"agent_input_digest":"02d2cb437142fa17e033a4523305f2e1d2fa05dd454ede320b83dbc6ee02d6eb","agent_output_digest":"3d23d39a30bb7323f8ccfd64c52cf286138fba4f83e78f7edcf66703b7c23aaa","org.agentactioncapsule.otel":{"resource":{"service.name":"a\u003cb\u003ec\u0026d"},"semconv":{"gen_ai.request.model":"m\u003c1\u003e\u00262","gen_ai.request.stop_sequences":["\u003cend\u003e","a\u0026b"],"source":"open-telemetry/semantic-conventions-genai@8c1b98a"},"span_id":"`+Digest("00f067aa0ba902b7")+`","trace_id":"`+Digest("4bf92f3577b34da6a3ce929d0e0e4736")+`"},"runtime":"otel-collector"}}`,
			string(raw["model_attestation"]),
		)
	})
}

func TestSealClearTraceContextAndUnnamedSpan(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{ClearTraceContext: true})
	facts := baseFacts()
	facts.Name = ""
	line, err := sealer.Seal(facts)
	require.NoError(t, err)
	record := decode(t, line)
	assert.True(t, strings.HasPrefix(record["action_id"].(string), "unknown/"))
	block := record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)[BlockKey].(map[string]any)
	assert.Equal(t, "00f067aa0ba902b7", block["span_id"])
	assert.NotContains(t, block, "span_name", "an empty name is not carried")
}

func TestVerifyRecordRejectsTampering(t *testing.T) {
	sealer, key := newTestSealer(t, BlockOptions{})
	line, err := sealer.Seal(baseFacts())
	require.NoError(t, err)
	trusted := key.Public().(ed25519.PublicKey)

	other, otherKey := newTestSealer(t, BlockOptions{})
	otherLine, err := other.Seal(baseFacts())
	require.NoError(t, err)
	_, err = VerifyRecord(otherLine, trusted)
	require.ErrorContains(t, err, "not signed by the trusted key")

	record := decode(t, line)
	record["key_id"] = hex.EncodeToString(otherKey.Public().(ed25519.PublicKey))
	changed, _ := json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.ErrorContains(t, err, "key_id is not the key")

	record = decode(t, line)
	record["signature"] = decode(t, otherLine)["signature"]
	changed, _ = json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.Error(t, err, "an envelope over another capsule_id")

	record = decode(t, line)
	record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)[BlockKey].(map[string]any)["span_id"] = Digest("x")
	changed, _ = json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.Error(t, err, "a changed block breaks capsule_id")
}

// buildRecordWithTrailingMembers seals a capsule carrying upperExtra as
// top-level members, then encodes the record with lowercase capsule_id,
// signature, and key_id placed before upperExtra so case-insensitive
// last-key-wins decoders overwrite the lowercase fields.
func buildRecordWithTrailingMembers(t *testing.T, key ed25519.PrivateKey, lowerOverrides, upperExtra map[string]string) ([]byte, string, string, string) {
	t.Helper()
	sealer, err := NewSealer("acme", "agent@v1", key, BlockOptions{})
	require.NoError(t, err)
	line, err := sealer.Seal(baseFacts())
	require.NoError(t, err)
	capsule := decode(t, line)
	delete(capsule, "signature")
	delete(capsule, "key_id")
	for k, v := range upperExtra {
		capsule[k] = v
	}
	stale, err := json.Marshal(capsule)
	require.NoError(t, err)
	class1, _ := emit.VerifyCapsule(stale)
	require.NotNil(t, class1.CapsuleID)
	id := *class1.CapsuleID
	capsule["capsule_id"] = id
	payload, err := json.Marshal(capsule)
	require.NoError(t, err)
	identity, err := emit.NewEd25519SigningIdentity(key)
	require.NoError(t, err)
	env, err := emit.Sign(emit.BuiltPayload{CapsuleID: id, JSON: payload}, identity)
	require.NoError(t, err)
	sig := hex.EncodeToString(env)
	keyID := hex.EncodeToString(key.Public().(ed25519.PublicKey))

	// Serialize without capsule_id or upperExtra, then append lowercase fields
	// first and uppercase fields last.
	delete(capsule, "capsule_id")
	for k := range upperExtra {
		delete(capsule, k)
	}
	base, err := json.Marshal(capsule)
	require.NoError(t, err)
	lower := map[string]string{"capsule_id": id, "signature": sig, "key_id": keyID}
	for k, v := range lowerOverrides {
		lower[k] = v
	}
	var out bytes.Buffer
	out.Write(bytes.TrimSuffix(base, []byte("}")))
	for _, k := range []string{"capsule_id", "signature", "key_id"} {
		vb, _ := json.Marshal(lower[k])
		out.WriteString(`,"` + k + `":`)
		out.Write(vb)
	}
	for _, k := range sortedKeys(upperExtra) {
		vb, _ := json.Marshal(upperExtra[k])
		out.WriteString(`,"` + k + `":`)
		out.Write(vb)
	}
	out.WriteByte('}')
	return out.Bytes(), id, sig, keyID
}

func TestVerifyRecordExactCaseAndNoDuplicateKeys(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	trusted := key.Public().(ed25519.PublicKey)
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherKeyID := hex.EncodeToString(otherKey.Public().(ed25519.PublicKey))
	realKeyID := hex.EncodeToString(trusted)

	t.Run("rejects bogus key_id shadowed by uppercase KEY_ID", func(t *testing.T) {
		line, _, _, _ := buildRecordWithTrailingMembers(t, key,
			map[string]string{"key_id": otherKeyID},
			map[string]string{"KEY_ID": realKeyID},
		)
		_, err := VerifyRecord(line, trusted)
		require.ErrorContains(t, err, "key_id is not the key")
		_, err = VerifyRecord(line, nil)
		require.ErrorContains(t, err, "key_id is not the key")
	})

	t.Run("rejects bogus signature shadowed by uppercase SIGNATURE", func(t *testing.T) {
		// Uncommitted SIGNATURE also breaks capsule_id in emit.VerifyCapsule;
		// keep as an end-to-end check alongside the KEY_ID shadowing case.
		sealer, err := NewSealer("acme", "agent@v1", key, BlockOptions{})
		require.NoError(t, err)
		line, err := sealer.Seal(baseFacts())
		require.NoError(t, err)
		rec := decode(t, line)
		realSig := rec["signature"].(string)
		rec["signature"] = "00"
		base, err := json.Marshal(rec)
		require.NoError(t, err)
		mutated := append(bytes.TrimSuffix(base, []byte("}")), []byte(`,"SIGNATURE":"`+realSig+`"}`)...)
		_, err = VerifyRecord(mutated, trusted)
		require.Error(t, err)
	})

	t.Run("accepts valid record with trailing uppercase extension members", func(t *testing.T) {
		line, id, _, _ := buildRecordWithTrailingMembers(t, key, nil, map[string]string{
			"CAPSULE_ID": "extension-capsule-id",
			"SIGNATURE":  "not-hex",
			"KEY_ID":     "not-hex",
		})
		got, err := VerifyRecord(line, trusted)
		require.NoError(t, err)
		assert.Equal(t, id, got)
	})

	t.Run("preserves escaped lone surrogate in legacy record", func(t *testing.T) {
		// Seal with U+FFFD, then rewrite the UTF-8 replacement character to an
		// escaped lone surrogate (\ud800): readers that replace lone surrogates
		// with U+FFFD compute the exact same capsule_id and signature.
		sealer, err := NewSealer("acme", "agent@v1�", key, BlockOptions{})
		require.NoError(t, err)
		sealed, err := sealer.Seal(baseFacts())
		require.NoError(t, err)
		id, err := VerifyRecord(sealed, trusted)
		require.NoError(t, err)
		legacy := bytes.ReplaceAll(sealed, []byte("�"), []byte(`\ud800`))
		require.NotEqual(t, sealed, legacy)
		got, err := VerifyRecord(legacy, trusted)
		require.NoError(t, err)
		assert.Equal(t, id, got)
	})

	t.Run("rejects duplicate lowercase key_id and signature", func(t *testing.T) {
		sealer, err := NewSealer("acme", "agent@v1", key, BlockOptions{})
		require.NoError(t, err)
		line, err := sealer.Seal(baseFacts())
		require.NoError(t, err)
		rec := decode(t, line)
		realSig := rec["signature"].(string)
		for _, dup := range []struct {
			name   string
			suffix string
		}{
			{"duplicate key_id bogus last", `,"key_id":"` + otherKeyID + `"}`},
			{"duplicate key_id real last", `,"key_id":"` + realKeyID + `"}`},
			{"duplicate signature bogus last", `,"signature":"00"}`},
			{"duplicate signature real last", `,"signature":"` + realSig + `"}`},
		} {
			t.Run(dup.name, func(t *testing.T) {
				mutated := append(bytes.TrimSuffix(line, []byte("}")), []byte(dup.suffix)...)
				_, err := VerifyRecord(mutated, trusted)
				require.Error(t, err)
			})
		}
	})
}

// goCollectorFixture is the record the Python agentgateway join test joins
// (python/tests/test_agentgateway_join.py, GO_COLLECTOR_RECORD). This test
// seals the same input and fails when the sealer's record shape no longer
// matches it, so the fixture cannot go stale (capsule-evidence#588). After a
// deliberate change to the record, regenerate it from go/otelcollector with
//
//	go test ./capsuleexporter -run TestGoCollectorFixture -update
//
// and rerun the Python join tests. The file is outside this module, so Go's
// test cache does not see it change: examples/otel-collector/run.sh reruns
// this test with -count=1.
var goCollectorFixture = filepath.Join("..", "..", "..", "python", "tests", "fixtures", "go_collector_record.json")

// The fixture's input: span "POST /orders" with trace T1 and span GW_REQ of
// the Python test, sampled, an HTTP POST (an Effect), default options,
// operator "o", developer "d", the Ed25519 key from a seed of 32 zero bytes,
// and the sealer's clock pinned to fixtureTimestamp.
const (
	fixtureSpanName  = "POST /orders"
	fixtureTimestamp = "2026-12-05T20:09:32.054769Z"
)

// fixtureVolatile names the members that differ on every seal, all derived
// from the UUID Seal draws for action_id: they are checked for form on both
// records, not for equality. Every other member, at every depth, must be
// present in both and equal.
func fixtureVolatile() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		// The span name digest is stable; the suffix is a random UUID in the
		// form the Python join strips (agentgateway_join._UUID_SUFFIX).
		"action_id": regexp.MustCompile(`^` + Digest(fixtureSpanName) +
			`/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
		// SHA-256 over the Capsule, which includes action_id.
		"capsule_id": regexp.MustCompile(`^[0-9a-f]{64}$`),
		// The Producer Envelope over capsule_id, lowercase hex.
		"signature": regexp.MustCompile(`^(?:[0-9a-f]{2})+$`),
	}
}

func sealFixtureRecord(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sealer, err := NewSealer("o", "d", key, BlockOptions{})
	require.NoError(t, err)
	at, err := time.Parse(time.RFC3339Nano, fixtureTimestamp)
	require.NoError(t, err)
	sealer.now = func() time.Time { return at }
	line, err := sealer.Seal(SpanFacts{
		Name:       fixtureSpanName,
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:     "00f067aa0ba902b7",
		Flags:      1,
		Attributes: map[string]any{"http.request.method": "POST"},
		Resource:   map[string]any{},
	})
	require.NoError(t, err)
	require.NotNil(t, line, "the fixture input must be an Effect")
	return line, key.Public().(ed25519.PublicKey)
}

func TestGoCollectorFixture(t *testing.T) {
	line, public := sealFixtureRecord(t)
	volatile := fixtureVolatile()
	// The sealed record is checked on its own first, so -update never writes
	// a record that would fail below.
	_, err := VerifyRecord(line, public)
	require.NoError(t, err, "sealed record does not verify")
	sealed := decode(t, line)
	for member, pattern := range volatile {
		value, _ := sealed[member].(string)
		require.Regexp(t, pattern, value, "sealed %s", member)
	}
	if *update {
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		require.NoError(t, encoder.Encode(sealed))
		require.NoError(t, os.WriteFile(goCollectorFixture, out.Bytes(), 0o644))
	}
	pinned, err := os.ReadFile(goCollectorFixture)
	require.NoError(t, err)

	// The fixture is a whole, verifiable record signed by the fixture key, so
	// its own capsule_id and signature are checked too.
	id, err := VerifyRecord(pinned, public)
	require.NoError(t, err, "fixture record does not verify")
	fixture := decode(t, pinned)
	assert.Equal(t, id, fixture["capsule_id"])
	assertFixtureMatches(t, "", volatile, fixture, sealed)
}

// assertFixtureMatches compares the fixture (want) with the sealed record
// (got) member by member. path is the dotted member path ("" at the top).
func assertFixtureMatches(t *testing.T, path string, volatile map[string]*regexp.Regexp, want, got any) {
	t.Helper()
	const hint = "; if the record changed on purpose, regenerate the fixture (see goCollectorFixture)"
	if pattern, ok := volatile[path]; ok {
		for side, value := range map[string]any{"fixture": want, "sealed": got} {
			text, isString := value.(string)
			if assert.True(t, isString, "%s %s is %T, not a string%s", side, path, value, hint) {
				assert.Regexp(t, pattern, text, "%s %s%s", side, path, hint)
			}
		}
		return
	}
	wantObject, wantIsObject := want.(map[string]any)
	gotObject, gotIsObject := got.(map[string]any)
	if !wantIsObject || !gotIsObject {
		assert.Equal(t, want, got, "member %s%s", path, hint)
		return
	}
	assert.Equal(t, sortedKeys(wantObject), sortedKeys(gotObject), "members of %q%s", path, hint)
	for key, value := range wantObject {
		if other, ok := gotObject[key]; ok {
			child := key
			if path != "" {
				child = path + "." + key
			}
			assertFixtureMatches(t, child, volatile, value, other)
		}
	}
}
