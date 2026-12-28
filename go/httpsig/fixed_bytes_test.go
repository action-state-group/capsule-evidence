// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected bytes were written by the released go/v0.19.0, not by the code
// under test. A change to any of them changes what another party must verify.
const (
	fixedTarget = `https://xn--bcher-kva.example/%E8%B3%A3%E6%96%B9/%C3%A9?q=%C3%A9&n=18446744073709551615`
	fixedBody   = `{"nonce":"n","x_unknown":{"large":18446744073709551616,"note":"賣方 café 🧾"}}`
	fixedDigest = `sha-256=:1XzT94Soqlxz2McyTjZ8D2gmLYqMsllmyWhO4gaJtEA=:`
	fixedInput  = `sig1=("@method" "@target-uri" "content-digest");created=1700000000;keyid="ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";alg="ed25519"`
	fixedSig    = `sig1=:wpaiZkgm6ZPQQx+kfFWkcXXSZDApEPSb0GJ4bMbFtaLkgGWvNGy80ukdu1aUzbQ06c1dgXcI5Pf6UJZ5yqBXAA==:`
	// A signer newer than this reader adds a Dictionary member and parameters
	// it does not know; the parameters are part of the signed bytes.
	newerInput = `sig9=("@method");created=1, sig1=("@method" "@target-uri" "content-digest");created=1700000000;keyid="ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";alg="ed25519";tag="kept";large=999999999999999`
	newerSig   = `sig1=:arxUk869o157YYQQazvnp8n4phi7Sd1PUbqkOW9GfhKQgGhzKrMfRBHn1uYO+ErfNQ5GWwkfiY7jjgZ16iiABA==:`
)

func fixedKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

func TestFixedSignedBytes(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://bücher.example/賣方/é?q=%C3%A9&n=18446744073709551615#dropped", nil)
	require.NoError(t, err)
	Sign(req, []byte(fixedBody), fixedKey(), time.Unix(1_700_000_000, 0))
	assert.Equal(t, fixedTarget, TargetURI(req.URL))
	assert.Equal(t, []string{fixedDigest}, req.Header.Values("Content-Digest"))
	assert.Equal(t, []string{fixedInput}, req.Header.Values("Signature-Input"))
	assert.Equal(t, []string{fixedSig}, req.Header.Values("Signature"))
}

func TestFixedNewerSignatureStillVerifies(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Digest", fixedDigest)
	h.Set("Signature-Input", newerInput)
	h.Set("Signature", newerSig)
	got, err := Verify(http.MethodPost, fixedTarget, h, []byte(fixedBody))
	require.NoError(t, err)
	assert.Equal(t, "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c", got.KeyID)
	assert.Equal(t, int64(1_700_000_000), got.Created.Unix())

	_, err = Verify(http.MethodPost, fixedTarget, h, []byte(fixedBody+" "))
	require.ErrorIs(t, err, ErrNotVerified)
	assert.EqualError(t, err, "request signature does not verify: Content-Digest does not match the body")
}
