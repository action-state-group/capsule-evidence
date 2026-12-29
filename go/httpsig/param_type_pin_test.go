// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Pin Verify behavior when RFC 8941 structured-field values carry the wrong
// bare-item kind (Token, Integer, Boolean, or String where another kind is
// required).
func TestVerifyRefusesMistypedStructuredFieldValues(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	id := hex.EncodeToString(key[ed25519.SeedSize:])
	body := []byte(`{"nonce":"pin"}`)
	digest := ContentDigest(body)

	signed := func(components, params, cd string) http.Header {
		input := components + params
		base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + cd + "\n\"@signature-params\": " + input
		h := http.Header{}
		h.Set("Content-Digest", cd)
		h.Set("Signature-Input", "sig1="+input)
		h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
		return h
	}

	cases := []struct {
		name       string
		components string
		params     string
		digest     string
		wantErr    string
	}{
		{
			name:       "alg token instead of string",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=10;alg=ed25519`,
			digest:     digest,
			wantErr:    "alg is not ed25519",
		},
		{
			name:       "alg int instead of string",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=10;alg=1`,
			digest:     digest,
			wantErr:    "alg is not ed25519",
		},
		{
			name:       "alg bool instead of string",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=10;alg=?1`,
			digest:     digest,
			wantErr:    "alg is not ed25519",
		},
		{
			name:       "keyid int instead of string",
			components: bodyComponents,
			params:     `;keyid=123;created=10;alg="ed25519"`,
			digest:     digest,
			wantErr:    "lowercase hex",
		},
		{
			name:       "keyid token instead of string",
			components: bodyComponents,
			params:     `;keyid=abc;created=10;alg="ed25519"`,
			digest:     digest,
			wantErr:    "lowercase hex",
		},
		{
			name:       "created bool instead of int",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=?1;alg="ed25519"`,
			digest:     digest,
			wantErr:    "no created time",
		},
		{
			name:       "expires token instead of int",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=10;expires=later;alg="ed25519"`,
			digest:     digest,
			wantErr:    "expires is not a time",
		},
		{
			name:       "content-digest string instead of bytes",
			components: bodyComponents,
			params:     `;keyid="` + id + `";created=10;alg="ed25519"`,
			digest:     `sha-256="not-bytes"`,
			wantErr:    "Content-Digest does not match the body",
		},
		{
			name:       "component token instead of string",
			components: `(method "@target-uri" "content-digest")`,
			params:     `;keyid="` + id + `";created=10;alg="ed25519"`,
			digest:     digest,
			wantErr:    "each once",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(http.MethodPost, uri, signed(tc.components, tc.params, tc.digest), body)
			require.ErrorIs(t, err, ErrNotVerified)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
