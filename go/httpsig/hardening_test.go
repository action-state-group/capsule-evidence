// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestByteSequenceRejectsCRLF(t *testing.T) {
	// Go's base64.StdEncoding.DecodeString silently strips \r and \n; RFC 8941 §4.2.7 forbids them.
	for _, raw := range []string{
		"a=:YW\r\nJj:",
		"a=:YW\rJj:",
		"a=:YW\nJj:",
		"a=:\r\naGk=:",
		"a=:aGk=\n:",
	} {
		_, err := ParseDictionary(raw)
		require.EqualError(t, err, "byte sequence is not base64", "%q", raw)
	}

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	body := []byte(`{"nonce":"n"}`)
	req := signed(t, key, body, time.Unix(1_700_000_000, 0))
	d := req.Header.Get("Content-Digest")
	req.Header.Set("Content-Digest", d[:12]+"\r\n"+d[12:])
	_, err := Verify(http.MethodPost, uri, req.Header, body)
	require.ErrorIs(t, err, ErrNotVerified)
	assert.Contains(t, err.Error(), "not a Dictionary")
}

func TestVerifyHeaderOWSAndNonOWSWhitespace(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	body := []byte(`{"nonce":"ows"}`)

	// HTTP OWS (SP and HTAB) around headers is accepted.
	for _, ws := range []string{" ", "\t", " \t "} {
		req := signed(t, key, body, time.Unix(1_700_000_000, 0))
		for _, h := range []string{"Signature-Input", "Signature", "Content-Digest"} {
			req.Header.Set(h, ws+req.Header.Get(h)+ws)
		}
		got, err := Verify(http.MethodPost, uri, req.Header, body)
		require.NoError(t, err, "ws=%q", ws)
		assert.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)), got.KeyID)
	}

	// Non-OWS whitespace (\v, \f, \r, \n, NBSP) is NOT trimmed and must be rejected.
	for _, ws := range []string{"\v", "\f", "\r", "\n", "\u00a0"} {
		for _, h := range []string{"Signature-Input", "Signature", "Content-Digest"} {
			for _, side := range []string{"leading", "trailing"} {
				req := signed(t, key, body, time.Unix(1_700_000_000, 0))
				v := req.Header.Get(h)
				if side == "leading" {
					req.Header.Set(h, ws+v)
				} else {
					req.Header.Set(h, v+ws)
				}
				_, err := Verify(http.MethodPost, uri, req.Header, body)
				require.ErrorIs(t, err, ErrNotVerified, "ws=%q header=%s side=%s", ws, h, side)
			}
		}
	}

	// Multi-value header joining with OWS trimming still works.
	req := signed(t, key, body, time.Unix(1_700_000_000, 0))
	digest := req.Header.Get("Content-Digest")
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	joinedDigest := "sha-512=:AAAA:, " + digest
	input := bodyComponents + `;keyid="` + id + `";created=1700000000`
	base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + joinedDigest + "\n\"@signature-params\": " + input
	h := http.Header{}
	h.Add("Content-Digest", "\tsha-512=:AAAA:")
	h.Add("Content-Digest", digest+" ")
	h.Set("Signature-Input", "sig1="+input)
	h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
	_, err := Verify(http.MethodPost, uri, h, body)
	require.NoError(t, err)
}
