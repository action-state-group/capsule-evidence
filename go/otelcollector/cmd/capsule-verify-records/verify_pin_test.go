// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/otelcollector/capsuleexporter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cmdMeasureAlloc(fn func()) uint64 {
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

func writePEMPublicKey(t *testing.T, dir, name string, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	return p
}

func sealFixedRecord(t *testing.T, priv ed25519.PrivateKey, actionID string, prov emit.Provenance, blockJSON []byte) ([]byte, string) {
	t.Helper()
	identity, err := emit.NewEd25519SigningIdentity(priv)
	require.NoError(t, err)
	var members []emit.Extension
	if len(blockJSON) > 0 {
		members = []emit.Extension{{Name: capsuleexporter.BlockKey, Value: blockJSON}}
	}
	res, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: actionID, ActionType: emit.ActionTypeFYI,
			Operator: "acme", Developer: "agent@v1",
			Timestamp:      time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Provenance:     prov,
			ComputeMembers: members,
		},
		Payload:  map[string]any{"n": 1},
		Identity: identity,
	})
	require.NoError(t, err)
	var rec map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(res.Payload, &rec))
	rec["signature"], _ = json.Marshal(hex.EncodeToString(res.Envelope))
	rec["key_id"], _ = json.Marshal(hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	line, err := json.Marshal(rec)
	require.NoError(t, err)
	return line, res.CapsuleID
}

// TestVerifyRecordsPinFullOutputsAndAdversarial pins capsule-verify-records
// byte for byte across valid records, malformed blocks, missing parents,
// duplicate/empty/>2^53/invalid-UTF-8 inputs, two faults at once, key loading
// (Ed25519, ML-DSA, bad PEM), and allocation-bounded nesting cost.
func TestVerifyRecordsPinFullOutputsAndAdversarial(t *testing.T) {
	seed, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	dir := t.TempDir()
	pubPath := writePEMPublicKey(t, dir, "ed.pem", pub)

	// ML-DSA-65 public key loading pin (exercises loadPublicKey switch).
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsaPath := writePEMPublicKey(t, dir, "mldsa.pem", mldsaPriv.Public())
	rawMLDSA, err := loadPublicKey(mldsaPath)
	require.NoError(t, err)
	assert.Len(t, rawMLDSA, mldsa.MLDSA65PublicKeySize)

	rawEd, err := loadPublicKey(pubPath)
	require.NoError(t, err)
	assert.Equal(t, []byte(pub), rawEd)

	// Bad PEM key file -> exact error text.
	badPEM := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(badPEM, []byte("not pem"), 0o600))
	_, err = loadPublicKey(badPEM)
	require.Error(t, err)
	assert.Equal(t, badPEM+": expected a PEM PUBLIC KEY", err.Error())

	t.Run("loadPublicKey refusals direct and through command", func(t *testing.T) {
		// Real signed record so a broken key check proceeds to run() instead of
		// exiting 2 on a missing input file.
		recLine, _ := sealFixedRecord(t, priv, "act/key-refusal", emit.ProvenanceCollector, nil)
		recPath := filepath.Join(dir, "key-refusal.jsonl")
		require.NoError(t, os.WriteFile(recPath, append(recLine, '\n'), 0o600))

		ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ecdsaPath := writePEMPublicKey(t, dir, "ecdsa-p256.pem", &ecdsaPriv.PublicKey)

		mldsa44Priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		mldsa44Path := writePEMPublicKey(t, dir, "mldsa44.pem", mldsa44Priv.Public())

		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		require.NoError(t, err)
		privTypePath := filepath.Join(dir, "private-type.pem")
		require.NoError(t, os.WriteFile(privTypePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pubDER}), 0o600))

		corruptDERPath := filepath.Join(dir, "corrupt-der.pem")
		require.NoError(t, os.WriteFile(corruptDERPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not-valid-der")}), 0o600))

		exactCases := []struct {
			name    string
			keyPath string
			wantErr string
		}{
			{
				name:    "ECDSA P-256 public key",
				keyPath: ecdsaPath,
				wantErr: ecdsaPath + ": not an Ed25519, ML-DSA-65 or ML-DSA-87 key",
			},
			{
				name:    "ML-DSA-44 public key",
				keyPath: mldsa44Path,
				wantErr: mldsa44Path + ": not an Ed25519, ML-DSA-65 or ML-DSA-87 key",
			},
			{
				name:    "PEM block type PRIVATE KEY",
				keyPath: privTypePath,
				wantErr: privTypePath + ": expected a PEM PUBLIC KEY",
			},
		}
		for _, tc := range exactCases {
			t.Run(tc.name, func(t *testing.T) {
				raw, err := loadPublicKey(tc.keyPath)
				assert.Nil(t, raw)
				require.EqualError(t, err, tc.wantErr)

				var out, errOut bytes.Buffer
				code := command([]string{"-public-key-file", tc.keyPath, recPath}, &out, &errOut)
				assert.Equal(t, 2, code)
				assert.Empty(t, out.String())
				assert.Equal(t, tc.wantErr+"\n", errOut.String())
			})
		}

		t.Run("corrupt DER inside PUBLIC KEY PEM", func(t *testing.T) {
			raw, err := loadPublicKey(corruptDERPath)
			assert.Nil(t, raw)
			require.Error(t, err)
			var structErr asn1.StructuralError
			require.ErrorAs(t, err, &structErr)

			var out, errOut bytes.Buffer
			code := command([]string{"-public-key-file", corruptDERPath, recPath}, &out, &errOut)
			assert.Equal(t, 2, code)
			assert.Empty(t, out.String())
			assert.Equal(t, err.Error()+"\n", errOut.String())
		})
	})

	t.Run("provenanceLabel adversarial inputs and nesting-cost bound", func(t *testing.T) {
		assert.Equal(t, `"collector"`, provenanceLabel([]byte(`{"provenance":"collector"}`)))
		assert.Equal(t, `not declared`, provenanceLabel([]byte(`{"":1,"Provenance":"collector"}`)))
		assert.Equal(t, `ambiguous (duplicate key)`, provenanceLabel([]byte(`{"provenance":"collector","provenance":"gate"}`)))
		assert.Equal(t, `9007199254740993 (not a string)`, provenanceLabel([]byte(`{"provenance":9007199254740993}`)))
		assert.Equal(t, `{"a":1,"b":[true,null]} (not a string)`, provenanceLabel([]byte(`{"provenance":{"b":[true,null],"a":1}}`)))
		assert.Equal(t, `unreadable`, provenanceLabel([]byte("{\"provenance\":\"bad-\xff\"}")))
		assert.Equal(t, `unreadable`, provenanceLabel([]byte(`{"provenance":"collector"} trailing`)))

		// Nesting-cost allocation bound for provenanceLabel skipping a 2000-deep non-provenance value (~44 KiB).
		const depth = 2000
		deepSkip := []byte(`{"x":` + strings.Repeat(`{"k0123456789abcdef":`, depth) + `"v"` + strings.Repeat(`}`, depth) + `,"provenance":"collector"}`)
		var lbl string
		alloc := cmdMeasureAlloc(func() {
			lbl = provenanceLabel(deepSkip)
		})
		t.Logf("provenanceLabel depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepSkip), alloc, float64(alloc)/float64(len(deepSkip)))
		assert.Equal(t, `"collector"`, lbl)
		assert.Less(t, alloc, 100*uint64(len(deepSkip)), "provenanceLabel must stay under 100x input size")
	})

	t.Run("full command stdout, stderr, exit codes on valid, malformed block, two faults, empty file", func(t *testing.T) {
		// Record 1: valid collector record with valid trace context (missing parent).
		goodBlock := []byte(`{"semconv":{"gen_ai.tool.name":"pay","source":"` + capsuleexporter.DefaultSemconvSource + `"},"span_id":"00f067aa0ba902b7","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}`)
		rec1, id1 := sealFixedRecord(t, priv, "act/1", emit.ProvenanceCollector, goodBlock)
		// Record 2: valid gate record naming the SAME span (causes span grouping).
		rec2, id2 := sealFixedRecord(t, priv, "act/2", emit.ProvenanceGate, goodBlock)
		// Record 3: valid collector record with MALFORMED block (triggers warn, verdict stays ok).
		badBlock := []byte(`{"span_id":"00f067aa0ba902b7","trace_id":"not-hex","tracestate":"v=1"}`)
		rec3, id3 := sealFixedRecord(t, priv, "act/3", emit.ProvenanceCollector, badBlock)
		// Record 4: two faults at once (duplicate provenance + invalid signature).
		dupRec := bytes.Replace(rec1, []byte(`"provenance":"collector"`), []byte(`"provenance":"collector","provenance":"gate"`), 1)
		// Record 5: invalid UTF-8 line.
		badUTF8 := []byte("{\"provenance\":\"bad-\xff\"}")

		f1 := filepath.Join(dir, "a.jsonl")
		f2 := filepath.Join(dir, "empty.jsonl")
		require.NoError(t, os.WriteFile(f1, append(bytes.Join([][]byte{rec1, rec2, rec3, dupRec, badUTF8}, []byte("\n")), '\n'), 0o600))
		require.NoError(t, os.WriteFile(f2, nil, 0o600))

		var out, errOut bytes.Buffer
		code := command([]string{"-public-key-file", pubPath, f1, f2}, &out, &errOut)
		assert.Equal(t, 1, code)
		assert.Empty(t, errOut.String())

		want := "ok   " + id1 + " [provenance \"collector\"]\n" +
			"ok   " + id2 + " [provenance \"gate\"]\n" +
			"ok   " + id3 + " [provenance \"collector\"]\n" +
			"warn " + f1 + ":3 " + id3 + ": trace context (org.agentactioncapsule.otel block) is malformed (trace_id_malformed, tracestate_in_clear); it is not used, and the verdict above is unchanged\n" +
			"FAIL " + f1 + ":4 [provenance ambiguous (duplicate key)]: decode capsule payload: duplicate object key \"provenance\"\n" +
			"FAIL " + f1 + ":5 [provenance unreadable]: decode capsule payload: JSON must be UTF-8\n" +
			"FAIL " + f2 + ": holds no record\n" +
			"5 records, 2 failed\n" +
			"by declared provenance:\n" +
			"  \"collector\": 2 records, 0 failed\n" +
			"  \"gate\": 1 record, 0 failed\n" +
			"  ambiguous (duplicate key): 1 record, 1 failed\n" +
			"  unreadable: 1 record, 1 failed\n" +
			"by span (trace and span id digests; records listed together name the same span, and none is evidence for another):\n" +
			"  trace " + capsuleexporter.Digest("4bf92f3577b34da6a3ce929d0e0e4736") + " span " + capsuleexporter.Digest("00f067aa0ba902b7") + ": 2 records\n" +
			"    " + f1 + ":1 " + id1 + " [provenance \"collector\"]\n" +
			"    " + f1 + ":2 " + id2 + " [provenance \"gate\"]\n" +
			"not grouped: 2 failed verification, 1 with malformed trace context\n"
		assert.Equal(t, want, out.String())

		// Clean single-file pass -> exit 0.
		fGood := filepath.Join(dir, "good.jsonl")
		require.NoError(t, os.WriteFile(fGood, append(rec1, '\n'), 0o600))
		out.Reset()
		errOut.Reset()
		code = command([]string{"-public-key-file", pubPath, fGood}, &out, &errOut)
		assert.Equal(t, 0, code)
		assert.Empty(t, errOut.String())
		assert.Equal(t,
			"ok   "+id1+" [provenance \"collector\"]\n1 record, 0 failed\nby declared provenance:\n  \"collector\": 1 record, 0 failed\n",
			out.String())

		// Missing flags -> exit 2 + exact usage.
		out.Reset()
		errOut.Reset()
		code = command(nil, &out, &errOut)
		assert.Equal(t, 2, code)
		assert.Empty(t, out.String())
		assert.Equal(t, usage+"\n", errOut.String())
	})
}
