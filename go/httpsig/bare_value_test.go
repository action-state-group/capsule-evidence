// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBareValueConstructorsAccessorsAndString(t *testing.T) {
	t.Run("zero_invalid", func(t *testing.T) {
		var v BareValue
		assert.Equal(t, BareInvalid, v.Kind())
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		s, ok := v.AsString()
		assert.False(t, ok)
		assert.Empty(t, s)
		tok, ok := v.AsToken()
		assert.False(t, ok)
		assert.Empty(t, tok)
		b, ok := v.AsBytes()
		assert.False(t, ok)
		assert.Nil(t, b)
		bv, ok := v.AsBool()
		assert.False(t, ok)
		assert.False(t, bv)
		assert.Equal(t, "<invalid>", v.String())
	})

	t.Run("int", func(t *testing.T) {
		v := IntValue(-42)
		assert.Equal(t, BareInt, v.Kind())
		n, ok := v.AsInt()
		assert.True(t, ok)
		assert.Equal(t, int64(-42), n)
		s, ok := v.AsString()
		assert.False(t, ok)
		assert.Empty(t, s)
		tok, ok := v.AsToken()
		assert.False(t, ok)
		assert.Empty(t, tok)
		b, ok := v.AsBytes()
		assert.False(t, ok)
		assert.Nil(t, b)
		bv, ok := v.AsBool()
		assert.False(t, ok)
		assert.False(t, bv)
		assert.Equal(t, "-42", v.String())
	})

	t.Run("string", func(t *testing.T) {
		v := StringValue("ed25519")
		assert.Equal(t, BareString, v.Kind())
		s, ok := v.AsString()
		assert.True(t, ok)
		assert.Equal(t, "ed25519", s)
		tok, ok := v.AsToken()
		assert.False(t, ok)
		assert.Empty(t, tok)
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		b, ok := v.AsBytes()
		assert.False(t, ok)
		assert.Nil(t, b)
		bv, ok := v.AsBool()
		assert.False(t, ok)
		assert.False(t, bv)
		assert.Equal(t, "ed25519", v.String())
	})

	t.Run("token", func(t *testing.T) {
		v := TokenValue(Token("ed25519"))
		assert.Equal(t, BareToken, v.Kind())
		tok, ok := v.AsToken()
		assert.True(t, ok)
		assert.Equal(t, Token("ed25519"), tok)
		s, ok := v.AsString()
		assert.False(t, ok)
		assert.Empty(t, s)
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		b, ok := v.AsBytes()
		assert.False(t, ok)
		assert.Nil(t, b)
		bv, ok := v.AsBool()
		assert.False(t, ok)
		assert.False(t, bv)
		assert.Equal(t, "ed25519", v.String())
	})

	t.Run("bytes", func(t *testing.T) {
		v := BytesValue([]byte{1, 2, 3})
		assert.Equal(t, BareBytes, v.Kind())
		b, ok := v.AsBytes()
		assert.True(t, ok)
		assert.Equal(t, []byte{1, 2, 3}, b)
		s, ok := v.AsString()
		assert.False(t, ok)
		assert.Empty(t, s)
		tok, ok := v.AsToken()
		assert.False(t, ok)
		assert.Empty(t, tok)
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		bv, ok := v.AsBool()
		assert.False(t, ok)
		assert.False(t, bv)
		assert.Equal(t, "[1 2 3]", v.String())
	})

	t.Run("bool_true", func(t *testing.T) {
		v := BoolValue(true)
		assert.Equal(t, BareBool, v.Kind())
		bv, ok := v.AsBool()
		assert.True(t, ok)
		assert.True(t, bv)
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		s, ok := v.AsString()
		assert.False(t, ok)
		assert.Empty(t, s)
		tok, ok := v.AsToken()
		assert.False(t, ok)
		assert.Empty(t, tok)
		b, ok := v.AsBytes()
		assert.False(t, ok)
		assert.Nil(t, b)
		assert.Equal(t, "true", v.String())
	})

	t.Run("bool_false", func(t *testing.T) {
		v := BoolValue(false)
		assert.Equal(t, BareBool, v.Kind())
		bv, ok := v.AsBool()
		assert.True(t, ok)
		assert.False(t, bv)
		n, ok := v.AsInt()
		assert.False(t, ok)
		assert.Zero(t, n)
		assert.Equal(t, "false", v.String())
	})
}

func TestVerifyRefusesHexTokenKeyID(t *testing.T) {
	// Find a deterministic Ed25519 key whose lowercase hex encoding starts with
	// a-f so it parses as a valid RFC 8941 Token as well as a 64-hex key ID.
	var key ed25519.PrivateKey
	var keyHex string
	for b := byte(0); ; b++ {
		var seed [ed25519.SeedSize]byte
		seed[0] = b
		cand := ed25519.NewKeyFromSeed(seed[:])
		pub, ok := cand.Public().(ed25519.PublicKey)
		require.True(t, ok)
		h := hex.EncodeToString(pub)
		if h[0] >= 'a' && h[0] <= 'f' {
			key, keyHex = cand, h
			break
		}
	}

	target := "https://example.invalid/evidence"
	body := []byte("payload")
	digest := ContentDigest(body)
	params := `("@method" "@target-uri" "content-digest");created=1760702400;keyid=` + keyHex + `;alg="ed25519"`
	base := "\"@method\": POST\n\"@target-uri\": " + target + "\n\"content-digest\": " + digest + "\n\"@signature-params\": " + params
	sig := ed25519.Sign(key, []byte(base))
	h := http.Header{
		"Content-Digest":  []string{digest},
		"Signature-Input": []string{Label + "=" + params},
		"Signature":       []string{Label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":"},
	}

	_, err := Verify(http.MethodPost, target, h, body)
	require.ErrorIs(t, err, ErrNotVerified)
	assert.Contains(t, err.Error(), "keyid is not an Ed25519 public key in lowercase hex")
}
