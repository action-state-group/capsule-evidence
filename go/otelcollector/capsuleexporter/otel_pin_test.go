// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

func otelMeasureAlloc(fn func()) uint64 {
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

// TestOtelPinAttributesAndBlockValues pins AttributeValue, Attributes,
// FactsFromSpan, BuildBlock, and Sealer.Seal byte for byte on untouched main
// across every OTLP attribute value type and adversarial edge case.
func TestOtelPinAttributesAndBlockValues(t *testing.T) {
	const (
		traceHex  = "4bf92f3577b34da6a3ce929d0e0e4736"
		spanHex   = "00f067aa0ba902b7"
		parentHex = "00f067aa0ba902b8"
	)

	t.Run("every OTLP attribute value type including bytes, nested maps, mixed arrays, and empty key", func(t *testing.T) {
		m := pcommon.NewMap()
		m.PutStr("k_str", "hello")
		m.PutBool("k_bool", true)
		m.PutInt("k_int", 42)
		m.PutInt("k_big", 9007199254740993) // > 2^53
		m.PutDouble("k_float", 1.5)
		m.PutDouble("k_nan", math.NaN())
		m.PutDouble("k_pos_inf", math.Inf(1))
		m.PutDouble("k_neg_inf", math.Inf(-1))
		m.PutEmptyBytes("k_bytes").FromRaw([]byte{0xde, 0xad, 0xbe, 0xef})
		m.PutEmptyMap("k_map").PutStr("nested", "secret")
		m.PutEmpty("k_empty")
		m.PutStr("", "empty-key-val")
		m.PutStr("k_invalid_utf8", "bad-\xff")

		// Duplicate key: second PutStr overwrites the first in pcommon.Map.
		m.PutStr("k_dup", "first")
		m.PutStr("k_dup", "second")

		// Mixed valid array (scalar + nested array): kept.
		mixedOK := m.PutEmptySlice("k_mixed_ok")
		mixedOK.AppendEmpty().SetStr("a")
		mixedOK.AppendEmpty().SetBool(false)
		mixedOK.AppendEmpty().SetInt(7)
		mixedOK.AppendEmpty().SetDouble(2.5)
		inner := mixedOK.AppendEmpty().SetEmptySlice()
		inner.AppendEmpty().SetStr("nested")
		inner.AppendEmpty().SetInt(9)

		// Mixed arrays containing bytes, map, or empty: whole array dropped.
		mixedBytes := m.PutEmptySlice("k_mixed_bytes")
		mixedBytes.AppendEmpty().SetStr("ok")
		mixedBytes.AppendEmpty().SetEmptyBytes().FromRaw([]byte{1, 2})

		mixedMap := m.PutEmptySlice("k_mixed_map")
		mixedMap.AppendEmpty().SetInt(1)
		mixedMap.AppendEmpty().SetEmptyMap().PutStr("a", "b")

		mixedEmpty := m.PutEmptySlice("k_mixed_empty")
		mixedEmpty.AppendEmpty().SetBool(true)
		mixedEmpty.AppendEmpty() // ValueTypeEmpty

		got := Attributes(m)
		assert.Equal(t, "hello", got["k_str"])
		assert.Equal(t, true, got["k_bool"])
		assert.Equal(t, int64(42), got["k_int"])
		assert.Equal(t, int64(9007199254740993), got["k_big"])
		assert.Equal(t, 1.5, got["k_float"])
		assert.True(t, math.IsNaN(got["k_nan"].(float64)))
		assert.True(t, math.IsInf(got["k_pos_inf"].(float64), 1))
		assert.True(t, math.IsInf(got["k_neg_inf"].(float64), -1))
		assert.Equal(t, "empty-key-val", got[""])
		assert.Equal(t, "bad-\xff", got["k_invalid_utf8"])
		assert.Equal(t, "second", got["k_dup"])
		assert.Equal(t, []any{"a", false, int64(7), 2.5, []any{"nested", int64(9)}}, got["k_mixed_ok"])

		// Dropped types must be absent.
		for _, dropped := range []string{"k_bytes", "k_map", "k_empty", "k_mixed_bytes", "k_mixed_map", "k_mixed_empty"} {
			_, present := got[dropped]
			assert.False(t, present, "expected %s to be dropped", dropped)
		}
		assert.Len(t, got, 12)
	})

	t.Run("BuildBlock exact JSON bytes for default, clear, missing parent, >2^53, NaN, Inf, empty key, invalid UTF-8", func(t *testing.T) {
		// 1. Default digested block with missing parent, mixed array float->string, and omitted >2^53 / NaN / +Inf / -Inf / "" key.
		facts := SpanFacts{
			Name:         "invoke_tool",
			TraceID:      traceHex,
			SpanID:       spanHex,
			ParentSpanID: "", // missing parent
			Flags:        0x101,
			TraceState:   "vendor=opaque",
			Resource: map[string]any{
				"service.name":        "svc-a",
				"service.version":     "1.2.3",
				"service.instance.id": "dropped-not-clear-safe",
				"":                    "empty-key-dropped",
			},
			Attributes: map[string]any{
				"http.request.method":           "POST",
				"gen_ai.request.model":          "gpt-test",
				"gen_ai.request.temperature":    0.25,                     // float -> RFC 8785 decimal string
				"gen_ai.usage.input_tokens":     int64(9007199254740993),  // > 2^53 -> omitted
				"gen_ai.usage.output_tokens":    int64(-9007199254740993), // < -2^53 -> omitted
				"gen_ai.request.top_p":          math.NaN(),               // NaN -> omitted
				"gen_ai.request.top_k":          math.Inf(1),              // +Inf -> omitted
				"gen_ai.request.seed":           math.Inf(-1),             // -Inf -> omitted
				"gen_ai.request.stop_sequences": []any{"stop", 1.5, int64(2), true},
				"gen_ai.response.id":            "resp-123", // DigestOnly -> SHA-256
				"gen_ai.workflow.name":          "checkout", // conditional (not admitted here)
				"gen_ai.tool.name":              "transfer",
				"gen_ai.input.messages":         "never-enters-secret",
				"":                              "empty-key-dropped",
			},
		}
		block, err := BuildBlock(facts, BlockOptions{})
		require.NoError(t, err)
		gotJSON, err := jsonv2.Marshal(block, jsonv2.Deterministic(true))
		require.NoError(t, err)
		assert.Equal(t,
			`{"resource":{"service.name":"svc-a","service.version":"1.2.3"},"semconv":{"gen_ai.request.model":"gpt-test","gen_ai.request.stop_sequences":["stop","1.5",2,true],"gen_ai.request.temperature":"0.25","gen_ai.response.id":"`+Digest("resp-123")+`","gen_ai.tool.name":"transfer","source":"`+DefaultSemconvSource+`"},"span_id":"`+Digest(spanHex)+`","trace_flags":"01","trace_id":"`+Digest(traceHex)+`","tracestate_digest":"`+Digest("vendor=opaque")+`"}`,
			string(gotJSON))
		var roundTripped any
		dec := json.NewDecoder(bytes.NewReader(gotJSON))
		dec.UseNumber()
		require.NoError(t, dec.Decode(&roundTripped))
		assert.Empty(t, BlockProblems(roundTripped))

		// Array containing NaN or >2^53 drops the entire attribute, while valid attributes stay.
		factsArr := SpanFacts{
			TraceID: traceHex, SpanID: spanHex,
			Attributes: map[string]any{
				"gen_ai.request.stop_sequences": []any{"ok", math.NaN()},
				"gen_ai.request.model":          "kept",
			},
		}
		blockArr, err := BuildBlock(factsArr, BlockOptions{})
		require.NoError(t, err)
		arrJSON, err := jsonv2.Marshal(blockArr, jsonv2.Deterministic(true))
		require.NoError(t, err)
		assert.Equal(t,
			`{"semconv":{"gen_ai.request.model":"kept","source":"`+DefaultSemconvSource+`"},"span_id":"`+Digest(spanHex)+`","trace_id":"`+Digest(traceHex)+`"}`,
			string(arrJSON))

		// Missing / all-zero / malformed parent_span_id all omit parent_span_id identically.
		for _, badParent := range []string{"", "0000000000000000", "not-hex"} {
			f := SpanFacts{TraceID: traceHex, SpanID: spanHex, ParentSpanID: badParent}
			b, err := BuildBlock(f, BlockOptions{ClearTraceContext: true})
			require.NoError(t, err)
			raw, err := jsonv2.Marshal(b, jsonv2.Deterministic(true))
			require.NoError(t, err)
			assert.Equal(t, `{"span_id":"00f067aa0ba902b7","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}`, string(raw), badParent)
		}

		// Valid parent + ClearTraceContext + AdmitConditional + DigestOnly.
		fClear := SpanFacts{
			Name: "call", TraceID: traceHex, SpanID: spanHex, ParentSpanID: parentHex,
			Attributes: map[string]any{
				"gen_ai.workflow.name": "checkout",
				"gen_ai.response.id":   "resp-9",
			},
		}
		bClear, err := BuildBlock(fClear, BlockOptions{
			ClearTraceContext: true,
			AdmitConditional:  map[string]bool{"gen_ai.workflow.name": true},
		})
		require.NoError(t, err)
		clearJSON, err := jsonv2.Marshal(bClear, jsonv2.Deterministic(true))
		require.NoError(t, err)
		assert.Equal(t,
			`{"parent_span_id":"00f067aa0ba902b8","semconv":{"gen_ai.response.id":"`+Digest("resp-9")+`","gen_ai.workflow.name":"checkout","source":"`+DefaultSemconvSource+`"},"span_id":"00f067aa0ba902b7","span_name":"call","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}`,
			string(clearJSON))
		assert.Empty(t, BlockProblems(bClear))

		// Invalid UTF-8 in clear-safe attribute: BuildBlock keeps it as string; Sealer.Seal refuses with exact jsonv2 error.
		seed, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
		priv := ed25519.NewKeyFromSeed(seed)
		sealer, err := NewSealer("acme", "agent@v1", priv, BlockOptions{})
		require.NoError(t, err)
		sealer.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
		_, err = sealer.Seal(SpanFacts{
			Name: "op", TraceID: traceHex, SpanID: spanHex,
			Attributes: map[string]any{"gen_ai.request.model": "bad-\xff"},
		})
		require.Error(t, err)
		assert.Equal(t, `encode block: jsontext: invalid UTF-8 within "/semconv/gen_ai.request.model" after offset 35`, err.Error())

		// Two faults at once: malformed trace_id AND all-zero span_id -> trace_id checked first.
		_, err = BuildBlock(SpanFacts{TraceID: "bad", SpanID: "0000000000000000"}, BlockOptions{})
		require.Error(t, err)
		assert.Equal(t, "trace id: not lowercase hex of the W3C length", err.Error())

		_, err = BuildBlock(SpanFacts{TraceID: "00000000000000000000000000000000", SpanID: "bad"}, BlockOptions{})
		require.Error(t, err)
		assert.Equal(t, "trace id: all zeros, which W3C Trace Context defines as invalid", err.Error())

		_, err = BuildBlock(SpanFacts{TraceID: traceHex, SpanID: "0000000000000000"}, BlockOptions{})
		require.Error(t, err)
		assert.Equal(t, "span id: all zeros, which W3C Trace Context defines as invalid", err.Error())

		_, err = sealer.Seal(SpanFacts{TraceID: "bad", SpanID: "bad"})
		require.Error(t, err)
		assert.Equal(t, "invalid span ids: trace id: not lowercase hex of the W3C length", err.Error())
	})

	t.Run("resource with service.name NaN and service.version >2^53 omits both", func(t *testing.T) {
		factsAllBad := SpanFacts{
			TraceID: traceHex,
			SpanID:  spanHex,
			Resource: map[string]any{
				"service.name":    math.NaN(),
				"service.version": int64(9007199254740993),
			},
		}
		blockAllBad, err := BuildBlock(factsAllBad, BlockOptions{})
		require.NoError(t, err)
		_, hasResource := blockAllBad["resource"]
		assert.False(t, hasResource)
		rawAllBad, err := jsonv2.Marshal(blockAllBad, jsonv2.Deterministic(true))
		require.NoError(t, err)
		assert.Equal(t,
			`{"span_id":"`+Digest(spanHex)+`","trace_id":"`+Digest(traceHex)+`"}`,
			string(rawAllBad))

		factsPartial := SpanFacts{
			TraceID: traceHex,
			SpanID:  spanHex,
			Resource: map[string]any{
				"service.name":      math.NaN(),
				"service.version":   int64(9007199254740993),
				"service.namespace": "prod",
			},
		}
		blockPartial, err := BuildBlock(factsPartial, BlockOptions{})
		require.NoError(t, err)
		rawPartial, err := jsonv2.Marshal(blockPartial, jsonv2.Deterministic(true))
		require.NoError(t, err)
		assert.Equal(t,
			`{"resource":{"service.namespace":"prod"},"span_id":"`+Digest(spanHex)+`","trace_id":"`+Digest(traceHex)+`"}`,
			string(rawPartial))
		assert.Empty(t, BlockProblems(blockPartial))
	})
}

// TestOtelPinClassifyVerdicts pins Classify across all 4 priority rules,
// non-ASCII/empty/non-string inputs, and two-fault priority cases.
func TestOtelPinClassifyVerdicts(t *testing.T) {
	cases := []struct {
		name  string
		attrs map[string]any
		want  Classification
	}{
		{"empty attrs fail-safe Effect", map[string]any{}, Effect},
		{"empty key ignored -> Effect", map[string]any{"": "GET"}, Effect},
		{"inference without tool -> Observation", map[string]any{"gen_ai.operation.name": "chat"}, Observation},
		{"inference with blank python-space tool -> Observation", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": "\x1c \t"}, Observation},
		{"inference with tool falls through to HTTP GET -> Observation", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": "search", "http.request.method": "GET"}, Observation},
		{"inference with tool falls through to HTTP POST -> Effect", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": "pay", "http.request.method": "POST"}, Effect},
		{"HTTP GET overrides DB INSERT (two signals)", map[string]any{"http.request.method": "get", "db.operation.name": "INSERT"}, Observation},
		{"HTTP non-ASCII method -> Effect", map[string]any{"http.request.method": "g\u00e9t"}, Effect},
		{"DB SELECT with ASCII trim/fold overrides messaging send", map[string]any{"db.operation.name": " select\t", "messaging.operation.type": "send"}, Observation},
		{"DB INSERT overrides messaging receive", map[string]any{"db.operation.name": "insert", "messaging.operation.type": "receive"}, Effect},
		{"DB non-ASCII long-s falls through to RPC Get -> Observation", map[string]any{"db.operation.name": "\u017felect", "rpc.method": "GetUser"}, Observation},
		{"DB non-string ignored, falls through to messaging receive -> Observation", map[string]any{"db.operation.name": int64(1), "messaging.operation.type": "RECEIVE"}, Observation},
		{"messaging send overrides RPC Get -> Effect", map[string]any{"messaging.operation.type": " send ", "rpc.method": "GetUser"}, Effect},
		{"messaging receive overrides RPC Create -> Observation", map[string]any{"messaging.operation.type": "receive", "rpc.method": "CreateUser"}, Observation},
		{"RPC mutating Create -> Effect", map[string]any{"rpc.method": "CreateOrder"}, Effect},
		{"RPC query List -> Observation", map[string]any{"rpc.method": "ListOrders"}, Observation},
		{"RPC unknown falls back to Effect", map[string]any{"rpc.method": "Ping"}, Effect},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, Classify(tc.attrs), tc.name)
	}
}

// TestOtelPinMetricsAndFactoryAndConfig pins all 5 metric names & counts,
// factory CreateTraces, Config.Validate, and openOutput full error texts.
func TestOtelPinMetricsAndFactoryAndConfig(t *testing.T) {
	t.Run("Config.Validate two faults at once exact error text", func(t *testing.T) {
		err := (&Config{
			OutputPath:       "/tmp/a",
			LedgerPath:       "/tmp/b",
			AdmitConditional: []string{"not.a.row"},
		}).Validate()
		require.Error(t, err)
		assert.Equal(t,
			"operator is required\ndeveloper is required\nsigning_key_file is required\noutput_path and ledger_path are mutually exclusive: set exactly one\nadmit_conditional: \"not.a.row\" is not a clear-safe-conditional row",
			err.Error())
	})

	t.Run("openOutput partial line and group-readable exact error texts", func(t *testing.T) {
		dir := t.TempDir()
		partial := filepath.Join(dir, "partial.jsonl")
		require.NoError(t, os.WriteFile(partial, []byte(`{"no":"newline"}`), 0o600))
		_, err := openOutput(partial)
		require.Error(t, err)
		assert.Equal(t, "output_path "+partial+" ends in a partial line from an earlier failed write; move it aside and start a new file", err.Error())

		wide := filepath.Join(dir, "wide.jsonl")
		require.NoError(t, os.WriteFile(wide, nil, 0o644))
		require.NoError(t, os.Chmod(wide, 0o644))
		_, err = openOutput(wide)
		require.Error(t, err)
		assert.Equal(t, "output_path "+wide+" is accessible to group or others (mode -rw-r--r--); allow only the Collector's user (chmod 600)", err.Error())
	})

	t.Run("all five metric names, unit, counts, and written record bytes", func(t *testing.T) {
		tel := newTelemetry(t)
		cfg, pub := testConfig(t)
		exp, err := NewFactory().CreateTraces(context.Background(), telemetrySettings(tel, "pin"), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))

		traces := ptrace.NewTraces()
		rs := traces.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "pin-svc")
		spans := rs.ScopeSpans().AppendEmpty().Spans()

		// 1. Sealable effect span with missing parent + mixed attributes.
		s1 := spans.AppendEmpty()
		s1.SetName("charge")
		s1.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		s1.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
		s1.Attributes().PutStr("http.request.method", "POST")
		s1.Attributes().PutStr("gen_ai.tool.name", "charge_card")
		s1.Attributes().PutInt("gen_ai.usage.input_tokens", 9007199254740993) // > 2^53 -> omitted
		s1.Attributes().PutDouble("gen_ai.request.top_p", math.NaN())         // NaN -> omitted
		s1.Attributes().PutEmptyBytes("secret.bytes").FromRaw([]byte{9, 9})
		s1.Attributes().PutEmptyMap("secret.map").PutStr("k", "v")
		s1.Attributes().PutStr("", "empty-key")

		// 2. Observation span (HTTP GET).
		s2 := spans.AppendEmpty()
		s2.SetName("read")
		s2.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		s2.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 9}))
		s2.Attributes().PutStr("http.request.method", "GET")

		// 3. Invalid effect span (all-zero span id).
		s3 := spans.AppendEmpty()
		s3.SetName("bad")
		s3.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		s3.Attributes().PutStr("http.request.method", "POST")

		// 4. Failed effect span (invalid UTF-8 in clear-safe attribute).
		s4 := spans.AppendEmpty()
		s4.SetName("utf8bad")
		s4.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		s4.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 10}))
		s4.Attributes().PutStr("gen_ai.request.model", "bad-\xff")

		require.NoError(t, exp.ConsumeTraces(context.Background(), traces))
		require.NoError(t, exp.Shutdown(context.Background()))

		assert.Equal(t, Counts{Sealed: 1, Observed: 1, Invalid: 1, Failed: 1, Dropped: 0}, exported(t, tel, "capsule/pin"))

		data, err := os.ReadFile(cfg.OutputPath)
		require.NoError(t, err)
		require.True(t, bytes.HasSuffix(data, []byte("\n")))
		lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
		require.Len(t, lines, 1)

		id, err := VerifyRecord(lines[0], pub)
		require.NoError(t, err)
		assert.Len(t, id, 64)
		present, problems := RecordBlockProblems(lines[0])
		assert.True(t, present)
		assert.Empty(t, problems)
		ref, status := RecordSpan(lines[0])
		assert.Equal(t, SpanNamed, status)
		assert.Equal(t, SpanRef{
			TraceDigest: Digest("0102030405060708090a0b0c0d0e0f10"),
			SpanDigest:  Digest("0102030405060708"),
		}, ref)

		// Pin exact deterministic block bytes inside the written record.
		var outer struct {
			ModelAttestation struct {
				ComputeAttestation map[string]json.RawMessage `json:"compute_attestation"`
			} `json:"model_attestation"`
		}
		require.NoError(t, json.Unmarshal(lines[0], &outer))
		assert.Equal(t,
			`{"resource":{"service.name":"pin-svc"},"semconv":{"gen_ai.tool.name":"charge_card","source":"`+DefaultSemconvSource+`"},"span_id":"`+Digest("0102030405060708")+`","trace_id":"`+Digest("0102030405060708090a0b0c0d0e0f10")+`"}`,
			string(outer.ModelAttestation.ComputeAttestation[BlockKey]))

		// Also pin dropped counter via unstarted exporter.
		unstarted := newExporter(cfg, zap.NewNop())
		unstarted.handle(SpanFacts{TraceID: "0102030405060708090a0b0c0d0e0f10", SpanID: "0102030405060708"})
		assert.Equal(t, Counts{Dropped: 1}, unstarted.Counts())
	})

	t.Run("createTraces with non-*Config returns exact error text", func(t *testing.T) {
		settings := exportertest.NewNopSettings(component.MustNewType(TypeName))
		traces, err := createTraces(context.Background(), settings, struct{}{})
		assert.Nil(t, traces)
		require.Error(t, err)
		assert.Equal(t, "expected *Config, got struct {}", err.Error())

		traces, err = createTraces(context.Background(), settings, nil)
		assert.Nil(t, traces)
		require.Error(t, err)
		assert.Equal(t, "expected *Config, got <nil>", err.Error())
	})
}

// TestOtelPinVerifyAndRecordSpanAndNesting pins VerifyRecord*, RecordBlockProblems,
// BlockProblems, RecordSpan, and allocation-bounded nesting cost on untouched main.
func TestOtelPinVerifyAndRecordSpanAndNesting(t *testing.T) {
	seed, _ := hex.DecodeString("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	otherSeed, _ := hex.DecodeString("3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50")
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)

	identity, err := emit.NewEd25519SigningIdentity(priv)
	require.NoError(t, err)
	blockJSON := []byte(`{"semconv":{"gen_ai.tool.name":"pay","source":"` + DefaultSemconvSource + `"},"span_id":"00f067aa0ba902b7","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}`)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: "pin/1", ActionType: emit.ActionTypeFYI,
			Operator: "acme", Developer: "agent@v1",
			Timestamp:      time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Provenance:     emit.ProvenanceCollector,
			ComputeMembers: []emit.Extension{{Name: BlockKey, Value: blockJSON}},
		},
		Payload:     map[string]any{"span_name": "op"},
		AgentOutput: map[string]any{"status": "OK"},
		Runtime:     Runtime,
		Identity:    identity,
	})
	require.NoError(t, err)
	var rec map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(sealed.Payload, &rec))
	rec["signature"], _ = json.Marshal(hex.EncodeToString(sealed.Envelope))
	rec["key_id"], _ = json.Marshal(hex.EncodeToString(pub))
	validLine, err := json.Marshal(rec)
	require.NoError(t, err)

	t.Run("VerifyRecordTrustedKeys exact verdicts and full error texts", func(t *testing.T) {
		id, err := VerifyRecord(validLine, pub)
		require.NoError(t, err)
		assert.Equal(t, sealed.CapsuleID, id)

		// Single untrusted key vs multiple untrusted keys exact wording.
		_, err = VerifyRecordTrustedKeys(validLine, [][]byte{otherPub})
		require.Error(t, err)
		assert.Equal(t, "envelope is not signed by the trusted key", err.Error())

		_, err = VerifyRecordTrustedKeys(validLine, [][]byte{otherPub, bytes.Repeat([]byte{0xaa}, 32)})
		require.Error(t, err)
		assert.Equal(t, "envelope is not signed by a trusted key", err.Error())

		// Duplicate top-level key refused.
		dupLine := bytes.Replace(validLine, []byte(`"provenance":"collector"`), []byte(`"provenance":"collector","provenance":"collector"`), 1)
		_, err = VerifyRecord(dupLine, pub)
		require.Error(t, err)
		assert.Equal(t, `decode capsule payload: duplicate object key "provenance"`, err.Error())

		// Invalid UTF-8 refused.
		badUTF8 := append(bytes.Clone(validLine[:len(validLine)-1]), []byte(",\"x\":\"\xff\"}")...)
		_, err = VerifyRecord(badUTF8, pub)
		require.Error(t, err)
		assert.Equal(t, "decode capsule payload: JSON must be UTF-8", err.Error())

		// Two faults at once: tampered capsule_id + bad hex signature -> capsule_id checked first.
		badTwo := mapsCloneRaw(rec)
		badTwo["capsule_id"] = json.RawMessage(`"` + strings.Repeat("0", 64) + `"`)
		badTwo["signature"] = json.RawMessage(`"zz"`)
		badTwoRaw, _ := json.Marshal(badTwo)
		_, err = VerifyRecord(badTwoRaw, pub)
		require.Error(t, err)
		assert.Equal(t, "AAC Class 1 verification failed: check=2 severity=error code=capsule_id_mismatch detail=recomputed "+sealed.CapsuleID+" != carried 0000000000000000000000000000000000000000000000000000000000000000", err.Error())

		// Bad hex signature.
		badSig := mapsCloneRaw(rec)
		badSig["signature"] = json.RawMessage(`"zz"`)
		badSigRaw, _ := json.Marshal(badSig)
		_, err = VerifyRecord(badSigRaw, pub)
		require.Error(t, err)
		assert.Equal(t, "signature is not hex: encoding/hex: invalid byte: U+007A 'z'", err.Error())

		// Mismatched key_id.
		badKeyID := mapsCloneRaw(rec)
		badKeyID["key_id"] = json.RawMessage(`"` + hex.EncodeToString(otherPub) + `"`)
		badKeyIDRaw, _ := json.Marshal(badKeyID)
		_, err = VerifyRecord(badKeyIDRaw, pub)
		require.Error(t, err)
		assert.Equal(t, "key_id is not the key that signed the envelope", err.Error())
	})

	t.Run("BlockProblems and RecordSpan on two faults, empty key, >2^53, NaN, Inf, duplicate key, invalid UTF-8", func(t *testing.T) {
		// Clear valid block -> SpanNamed with digested TraceDigest and SpanDigest.
		ref, status := RecordSpan(validLine)
		assert.Equal(t, SpanNamed, status)
		assert.Equal(t, SpanRef{
			TraceDigest: Digest("4bf92f3577b34da6a3ce929d0e0e4736"),
			SpanDigest:  Digest("00f067aa0ba902b7"),
		}, ref)

		// Multiple faults at once + empty key + >2^53 + NaN + Inf.
		multi := map[string]any{
			"trace_id":   "not-hex",
			"span_id":    Digest("00f067aa0ba902b7"),
			"span_name":  "clear-name-with-digest-span", // triggers mixed_id_forms
			"tracestate": "vendor=1",                    // triggers tracestate_in_clear
			"":           "empty-key",                   // triggers block_member_not_allowed
			"resource": map[string]any{
				"service.name": json.Number("9007199254740993"), // > 2^53 -> resource_malformed
				"":             "x",                             // resource_member_not_allowed
			},
			"semconv": map[string]any{
				"source":               DefaultSemconvSource,
				"gen_ai.request.model": math.NaN(), // NaN -> semconv_malformed
				"":                     "x",        // semconv_member_not_allowed
			},
		}
		assert.Equal(t, []string{
			"block_member_not_allowed",
			"mixed_id_forms",
			"resource_malformed",
			"resource_member_not_allowed",
			"semconv_malformed",
			"semconv_member_not_allowed",
			"trace_id_malformed",
			"tracestate_in_clear",
		}, BlockProblems(multi))

		assert.False(t, isClearValue(math.NaN()))
		assert.False(t, isClearValue(math.Inf(1)))
		assert.False(t, isClearValue(math.Inf(-1)))
		assert.False(t, isClearValue(json.Number("9007199254740993")))
		assert.True(t, isClearValue(json.Number("9007199254740991")))
		assert.False(t, isClearValue(json.Number("-9007199254740992")))
		assert.True(t, isClearValue(json.Number("-9007199254740991")))

		// Duplicate key inside block -> jsonv2 refuses -> not present / SpanNoBlock.
		dupBlock := []byte(`{"model_attestation":{"compute_attestation":{"` + BlockKey + `":{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7"}}}}`)
		present, problems := RecordBlockProblems(dupBlock)
		assert.False(t, present)
		assert.Empty(t, problems)
		_, status = RecordSpan(dupBlock)
		assert.Equal(t, SpanNoBlock, status)

		// Malformed block -> RecordSpan returns SpanMalformed.
		badBlock := []byte(`{"model_attestation":{"compute_attestation":{"` + BlockKey + `":{"trace_id":"bad","span_id":"00f067aa0ba902b7"}}}}`)
		present, problems = RecordBlockProblems(badBlock)
		assert.True(t, present)
		assert.Equal(t, []string{"trace_id_malformed"}, problems)
		_, status = RecordSpan(badBlock)
		assert.Equal(t, SpanMalformed, status)
	})

	t.Run("nesting cost allocation bounds for AttributeValue, RecordBlockProblems, RecordSpan, and isClearValue", func(t *testing.T) {
		// 1. Deep nested JSON array in RecordBlockProblems / RecordSpan (~50 KiB, depth 200).
		const depth = 200
		elem := `"` + strings.Repeat("x", 220) + `",`
		deepArr := strings.Repeat(`[`+elem, depth) + `"leaf"` + strings.Repeat(`]`, depth)
		deepLine := []byte(`{"model_attestation":{"compute_attestation":{"` + BlockKey + `":{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","semconv":{"source":"` + DefaultSemconvSource + `","gen_ai.request.stop_sequences":` + deepArr + `}}}}}`)

		var present bool
		var problems []string
		allocProb := otelMeasureAlloc(func() {
			present, problems = RecordBlockProblems(deepLine)
		})
		t.Logf("RecordBlockProblems depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepLine), allocProb, float64(allocProb)/float64(len(deepLine)))
		assert.True(t, present)
		assert.Empty(t, problems)
		assert.Less(t, allocProb, 100*uint64(len(deepLine)), "RecordBlockProblems must stay under 100x input size")

		var ref SpanRef
		var st SpanStatus
		allocSpan := otelMeasureAlloc(func() {
			ref, st = RecordSpan(deepLine)
		})
		t.Logf("RecordSpan depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepLine), allocSpan, float64(allocSpan)/float64(len(deepLine)))
		assert.Equal(t, SpanNamed, st)
		assert.Equal(t, Digest("4bf92f3577b34da6a3ce929d0e0e4736"), ref.TraceDigest)
		assert.Less(t, allocSpan, 100*uint64(len(deepLine)), "RecordSpan must stay under 100x input size")

		// 2. Deep pcommon.Slice in AttributeValue (depth=2000, ~48 KiB serialized).
		const sDepth = 2000
		root := pcommon.NewValueSlice()
		cur := root.Slice()
		for range sDepth {
			cur.AppendEmpty().SetStr("k0123456789abcdef")
			cur = cur.AppendEmpty().SetEmptySlice()
		}
		cur.AppendEmpty().SetStr("leaf")
		approxSize := uint64(sDepth * 24)
		var conv any
		var ok bool
		allocAttr := otelMeasureAlloc(func() {
			conv, ok = AttributeValue(root)
		})
		t.Logf("AttributeValue depth=%d approx=%dB alloc=%dB ratio=%.1fx", sDepth, approxSize, allocAttr, float64(allocAttr)/float64(approxSize))
		assert.True(t, ok)
		assert.NotNil(t, conv)
		assert.Less(t, allocAttr, 100*approxSize, "AttributeValue must stay under 100x input size")
	})
}

func mapsCloneRaw(in map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
