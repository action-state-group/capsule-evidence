// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const uri = "https://seller.example/evidence-requests"

func signed(t *testing.T, key ed25519.PrivateKey, body []byte, at time.Time) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, uri, bytes.NewReader(body))
	require.NoError(t, err)
	Sign(req, body, key, at)
	return req
}

func TestSignThenVerify(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	at := time.Unix(1_700_000_000, 0)
	body := []byte(`{"nonce":"n"}`)
	req := signed(t, key, body, at)
	got, err := Verify(http.MethodPost, uri, req.Header, body)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)), got.KeyID)
	assert.True(t, got.Created.Equal(at))
	assert.True(t, got.Expires.IsZero())
}

func TestVerifyRefuses(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	otherID := hex.EncodeToString(other.Public().(ed25519.PublicKey))
	body := []byte(`{"nonce":"n"}`)
	edit := func(name string, change func(string) string) func(http.Header) {
		return func(h http.Header) { h.Set(name, change(h.Get(name))) }
	}
	for name, c := range map[string]struct {
		method, uri string
		body        []byte
		header      func(http.Header)
	}{
		"changed body":       {body: []byte(`{"nonce":"m"}`)},
		"other URI":          {uri: uri + "?x=1"},
		"other method":       {method: http.MethodPut},
		"no signature":       {header: func(h http.Header) { h.Del("Signature") }},
		"no signature input": {header: func(h http.Header) { h.Del("Signature-Input") }},
		"no digest":          {header: func(h http.Header) { h.Del("Content-Digest") }},
		"another key's keyid": {header: edit("Signature-Input", func(v string) string {
			i := strings.Index(v, `keyid="`) + len(`keyid="`)
			return v[:i] + otherID + v[i+64:]
		})},
		"changed created":    {header: edit("Signature-Input", func(v string) string { return strings.Replace(v, "created=17", "created=18", 1) })},
		"digest not covered": {header: edit("Signature-Input", func(v string) string { return strings.Replace(v, ` "content-digest"`, "", 1) })},
		"another alg":        {header: edit("Signature-Input", func(v string) string { return strings.Replace(v, `"ed25519"`, `"ed448"`, 1) })},
		"another label":      {header: edit("Signature-Input", func(v string) string { return strings.Replace(v, "sig1=", "sig2=", 1) })},
	} {
		t.Run(name, func(t *testing.T) {
			req := signed(t, key, body, time.Unix(1_700_000_000, 0))
			method, target, sent := http.MethodPost, uri, body
			if c.method != "" {
				method = c.method
			}
			if c.uri != "" {
				target = c.uri
			}
			if c.body != nil {
				sent = c.body
			}
			if c.header != nil {
				c.header(req.Header)
			}
			got, err := Verify(method, target, req.Header, sent)
			require.ErrorIs(t, err, ErrNotVerified)
			assert.Empty(t, got.KeyID)
		})
	}
}

func TestSignGetHasNoDigest(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, uri, nil)
	require.NoError(t, err)
	Sign(req, nil, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)), time.Unix(1, 0))
	assert.Empty(t, req.Header.Get("Content-Digest"))
	assert.Contains(t, req.Header.Get("Signature-Input"), getComponents)
}

// Signature parameters Sign does not write are still checked: each of these is
// signed by the key it names, and refused or read for what it says.
func TestVerifySignedParameters(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	body := []byte("x")
	signedWith := func(params string) http.Header {
		input := bodyComponents + params
		base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + ContentDigest(body) + "\n\"@signature-params\": " + input
		h := http.Header{}
		h.Set("Content-Digest", ContentDigest(body))
		h.Set("Signature-Input", "sig1="+input)
		h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
		return h
	}
	got, err := Verify(http.MethodPost, uri, signedWith(`;keyid="`+id+`";created=10;expires=20`), body)
	require.NoError(t, err)
	assert.True(t, got.Expires.Equal(time.Unix(20, 0)))
	for name, params := range map[string]string{
		"no created":       `;keyid="` + id + `"`,
		"created a string": `;keyid="` + id + `";created="10"`,
		"expires a string": `;keyid="` + id + `";created=10;expires="20"`,
		"no keyid":         `;created=10`,
		"keyid not a key":  `;keyid="abc";created=10`,
		"keyid uppercase":  `;keyid="` + strings.ToUpper(id) + `";created=10`,
	} {
		_, err = Verify(http.MethodPost, uri, signedWith(params), body)
		assert.ErrorIs(t, err, ErrNotVerified, name)
	}
}

// A repeated Dictionary key means its last value (RFC 8941 §3.2), so the
// digest checked is the one any other conforming reader takes. Each field here
// is signed as sent.
func TestVerifyTakesTheLastRepeatedDigest(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	body := []byte("x")
	verify := func(digest string) error {
		input := bodyComponents + `;keyid="` + id + `";created=10`
		base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + digest + "\n\"@signature-params\": " + input
		h := http.Header{}
		h.Set("Content-Digest", digest)
		h.Set("Signature-Input", "sig1="+input)
		h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
		_, err := Verify(http.MethodPost, uri, h, body)
		return err
	}
	right, wrong := ContentDigest(body), ContentDigest([]byte("y"))
	require.NoError(t, verify(wrong+", "+right))
	require.ErrorIs(t, verify(right+", "+wrong), ErrNotVerified)
}

// A field a conforming signer never writes is refused, whatever else holds.
func TestVerifyRefusesMalformedFields(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	body := []byte(`{"nonce":"n"}`)
	short := "sig1=:" + base64.StdEncoding.EncodeToString([]byte("short")) + ":"
	for name, c := range map[string]struct{ header, value, reason string }{
		"signature of another length": {"Signature", short, "Ed25519 signature"},
		"signature not bytes":         {"Signature", `sig1="text"`, "Ed25519 signature"},
		"digest not a dictionary":     {"Content-Digest", `"unterminated`, "not a Dictionary"},
		"digest by another algorithm": {"Content-Digest", "sha-512=:AAAA:", "no sha-256"},
	} {
		req := signed(t, key, body, time.Unix(1_700_000_000, 0))
		req.Header.Set(c.header, c.value)
		_, err := Verify(http.MethodPost, uri, req.Header, body)
		require.ErrorIs(t, err, ErrNotVerified, name)
		assert.Contains(t, err.Error(), c.reason, name)
	}
	for name, extra := range map[string]string{"a field it does not sign": ` "date"`, "a component twice": ` "@method"`} {
		req := signed(t, key, body, time.Unix(1_700_000_000, 0))
		req.Header.Set("Signature-Input", strings.Replace(req.Header.Get("Signature-Input"), `"@method"`, `"@method"`+extra, 1))
		_, err := Verify(http.MethodPost, uri, req.Header, body)
		require.ErrorIs(t, err, ErrNotVerified, name)
		assert.Contains(t, err.Error(), "each once", name)
	}
}
