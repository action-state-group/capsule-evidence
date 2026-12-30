// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func artifactMeasureAlloc(fn func()) uint64 {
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

// TestArtifactPinVerifyRecordAndPaddingAndNesting pins Verify, Prepare,
// verifyCapsuleBytes, verifyPadding, digestAt, and commitmentAt byte for byte
// on untouched main across all adversarial JSON inputs and nesting cost.
func TestArtifactPinVerifyRecordAndPaddingAndNesting(t *testing.T) {
	seed, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	identity, err := emit.NewEd25519SigningIdentity(priv)
	require.NoError(t, err)

	payloadBytes := []byte(`{"x":1}`)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "pin/1",
			ActionType: emit.ActionTypeFYI,
			Operator:   "op-a",
			Developer:  "dev-a",
			Timestamp:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		},
		Payload:  json.RawMessage(payloadBytes),
		Identity: identity,
	})
	require.NoError(t, err)

	rec, err := Prepare(Record{
		CapsuleID:        sealed.CapsuleID,
		Capsule:          sealed.Payload,
		ProducerEnvelope: sealed.Envelope,
		Artifacts: []Artifact{
			{Name: "payload", Binding: PayloadDigest, Content: payloadBytes, State: Present},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, rawDigest(payloadBytes), rec.Artifacts[0].ContentSHA256)

	ver, err := Verify(rec, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	assert.Equal(t, map[string]ArtifactVerification{
		"payload": {State: Present, Bound: true, Verified: true},
	}, ver)

	t.Run("verifyCapsuleBytes and verifyPadding adversarial inputs and full error texts", func(t *testing.T) {
		nonce := strings.Repeat("a", 64)
		padBody := map[string]any{
			"record_type":    PaddingRecordType,
			"epistemic_type": "producer_claim",
			"store_nonce":    nonce,
		}
		padID, err := emit.DigestJSON(padBody)
		require.NoError(t, err)
		padRaw := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, padID, nonce))
		dec, err := verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: padRaw})
		require.NoError(t, err)
		assert.Equal(t, PaddingRecordType, dec["record_type"])

		// 1. Duplicate member -> refused by DecodePayload.
		dupPad := bytes.Replace(padRaw, []byte(`"record_type":"padding"`), []byte(`"record_type":"padding","record_type":"padding"`), 1)
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: dupPad})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, `invalid artifact record: capsule verification: decode capsule payload: duplicate object key "record_type"`, err.Error())

		// 2. Case-different member ("Epistemic_Type") -> refused as unknown member in padding record.
		casePad := bytes.Replace(padRaw, []byte(`"epistemic_type":`), []byte(`"Epistemic_Type":`), 1)
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: casePad})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, `invalid artifact record: padding record carries "Epistemic_Type"`, err.Error())

		// 3. Number / null where string expected (store_nonce).
		numNonce := bytes.Replace(padRaw, []byte(`"`+nonce+`"`), []byte(`123`), 1)
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: numNonce})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: padding record store_nonce", err.Error())

		nullNonce := bytes.Replace(padRaw, []byte(`"`+nonce+`"`), []byte(`null`), 1)
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: nullNonce})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: padding record store_nonce", err.Error())

		// 4. Unknown member and member named "" in padding record.
		for _, k := range []string{"extra", ""} {
			raw := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q,%q:1}`, padID, nonce, k))
			_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: raw})
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, fmt.Sprintf("invalid artifact record: padding record carries %q", k), err.Error())
		}

		// 5. Number > 2^53 and 1e400 in capsule bytes.
		bigCap := append(bytes.Clone(sealed.Payload[:len(sealed.Payload)-1]), []byte(`,"x":9007199254740993}`)...)
		_, err = verifyCapsuleBytes(Record{CapsuleID: sealed.CapsuleID, Capsule: bigCap})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: capsule verification: AAC Class 1 verification failed: check=1 severity=error code=unsafe_integer_in_digest_field detail=integer outside the JS-safe range (+/-9007199254740991) at x; large integers MUST be exact decimal strings for cross-impl digest reproducibility (impl guard ahead of -00; see -01 flag)", err.Error())

		hugeCap := append(bytes.Clone(sealed.Payload[:len(sealed.Payload)-1]), []byte(`,"x":1e400}`)...)
		_, err = verifyCapsuleBytes(Record{CapsuleID: sealed.CapsuleID, Capsule: hugeCap})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: capsule verification: AAC Class 1 verification failed: check=1 severity=error code=float_in_digest_field detail=floating-point value at x; §5.1 forbids it", err.Error())

		// 6. Invalid UTF-8 in capsule bytes.
		badUTF8 := append(bytes.Clone(sealed.Payload[:len(sealed.Payload)-1]), []byte(",\"x\":\"\xff\"}")...)
		_, err = verifyCapsuleBytes(Record{CapsuleID: sealed.CapsuleID, Capsule: badUTF8})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: capsule verification: decode capsule payload: JSON must be UTF-8", err.Error())

		// 7. Two faults at once in padding: unknown member + bad epistemic_type + bad nonce -> unknown member checked first.
		twoPad := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"bad","store_nonce":123,"extra":1}`, padID))
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: twoPad})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, `invalid artifact record: padding record carries "extra"`, err.Error())

		// Bad epistemic_type + bad store_nonce -> epistemic_type checked first.
		twoPad2 := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"bad","store_nonce":123}`, padID))
		_, err = verifyCapsuleBytes(Record{CapsuleID: padID, Capsule: twoPad2})
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: padding record epistemic_type", err.Error())

		// 8. digestAt exact output & error texts (valid, missing, non-string, malformed, unsupported).
		wantHex := strings.Repeat("b", 64)
		gotDigest, err := digestAt(map[string]any{"effect": map[string]any{"request_digest": wantHex}}, EffectRequestDigest)
		require.NoError(t, err)
		assert.Equal(t, wantHex, gotDigest)

		_, err = digestAt(map[string]any{"effect": map[string]any{"request_digest": 123}}, EffectRequestDigest)
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: malformed effect.request_digest", err.Error())

		_, err = digestAt(map[string]any{}, EffectResponseDigest)
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: missing effect.response_digest", err.Error())

		_, err = digestAt(map[string]any{}, DigestField("bogus"))
		require.ErrorIs(t, err, ErrInvalid)
		assert.Equal(t, "invalid artifact record: unsupported digest field bogus", err.Error())
	})

	t.Run("nesting cost allocation bound for verifyCapsuleBytes and commitmentAt", func(t *testing.T) {
		const depth = 120
		key := strings.Repeat("k", 400)
		deepVal := strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth)
		deepCap := append(bytes.Clone(sealed.Payload[:len(sealed.Payload)-1]), []byte(`,"x_deep":`+deepVal+`}`)...)
		allocVerify := artifactMeasureAlloc(func() {
			_, _ = verifyCapsuleBytes(Record{CapsuleID: sealed.CapsuleID, Capsule: deepCap})
		})
		t.Logf("verifyCapsuleBytes depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepCap), allocVerify, float64(allocVerify)/float64(len(deepCap)))
		assert.Less(t, allocVerify, 100*uint64(len(deepCap)), "verifyCapsuleBytes must stay under 100x input size")

		var mark string
		allocCommit := artifactMeasureAlloc(func() {
			mark = commitmentAt(deepCap, PayloadDigest)
		})
		t.Logf("commitmentAt depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deepCap), allocCommit, float64(allocCommit)/float64(len(deepCap)))
		assert.Equal(t, "", mark)
		assert.Less(t, allocCommit, 100*uint64(len(deepCap)), "commitmentAt must stay under 100x input size")
	})
}
