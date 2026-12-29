// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"

	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// b64url decodes unpadded base64url strictly: only its alphabet, and the
// canonical encoding. Go's own Strict decoder still skips carriage returns and
// newlines, which would let a signature or key with a line break verify.
var b64url = strictB64{}

type strictB64 struct{}

var rawURL = base64.RawURLEncoding.Strict()

func (strictB64) DecodeString(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, base64.CorruptInputError(i)
		}
	}
	return rawURL.DecodeString(s)
}

func (strictB64) EncodedLen(n int) int { return rawURL.EncodedLen(n) }

func (strictB64) EncodeToString(b []byte) string { return rawURL.EncodeToString(b) }

// jwk is one member of a business profile's keys[] (RFC 7517), as retained
// by the relying party.
type jwk struct {
	Kid    wireStr            `json:"kid"`
	Use    wireStr            `json:"use"`
	KeyOps wireSlice[wireStr] `json:"key_ops"`
	Kty    wireStr            `json:"kty"`
	Crv    wireStr            `json:"crv"`
	X      wireStr            `json:"x"`
	Y      wireStr            `json:"y"`
	Alg    wireStr            `json:"alg"`
	Pub    wireStr            `json:"pub"`
	Priv   wirePresent        `json:"priv"`
}

// keySet is the retained copy of keys[] the relying party supplies in its
// trust policy. The adapter never fetches a profile.
type keySet []jwk

// parseKeySet reads a JWK Set ({"keys": [...]}) or a bare keys[] array.
func parseKeySet(text []byte) (keySet, error) {
	var raw wireSlice[wireObj[jwk]]
	switch jsontext.Value(text).Kind() {
	case '{':
		var set jwkSetWire
		if err := jsonv2.Unmarshal(text, &set); err != nil {
			return nil, ijsonError(text, err)
		}
		raw = set.Keys
	case '[':
		if err := jsonv2.Unmarshal(text, &raw); err != nil {
			return nil, ijsonError(text, err)
		}
	default:
		if _, err := ijson.Parse(text); err != nil {
			return nil, err
		}
		return nil, errors.New(`neither a JWK Set nor a keys[] array`)
	}
	return keySetFromSlice(raw)
}

func keySetFromSlice(raw wireSlice[wireObj[jwk]]) (keySet, error) {
	if !raw.valid {
		return nil, errors.New(`neither a JWK Set nor a keys[] array`)
	}
	ks := make(keySet, 0, len(raw.items))
	for i, e := range raw.items {
		if e.val == nil {
			return nil, fmt.Errorf("keys[%d] is not an object", i)
		}
		ks = append(ks, *e.val)
	}
	return ks, nil
}

// lookup finds the key for kid among the keys usable for signature
// verification. UCP's Identity Resolution Algorithm step 4 skips a key marked
// use:"enc" and a key whose key_ops is present without "verify" (RFC 7517
// §4.2, §4.3); a key with use:"sig", or with neither member, is eligible. The
// first eligible key with that kid is used.
func (ks keySet) lookup(kid string) (jwk, bool, string) {
	skipped := ""
	for _, k := range ks {
		if k.Kid.val != kid {
			continue
		}
		if k.Use.is("enc") {
			skipped = `use:"enc"`
			continue
		}
		if k.KeyOps.present {
			verify := false
			for _, op := range k.KeyOps.items {
				if op.is("verify") {
					verify = true
				}
			}
			if !verify {
				skipped = `key_ops without "verify"`
				continue
			}
		}
		return k, true, ""
	}
	return jwk{}, false, skipped
}

// publicKey decodes the JWK's public key: an EC key on P-256, P-384 or P-521
// (RFC 7518 §6.2), or an OKP Ed25519 key (RFC 8037). errUnsupportedKey marks
// a well-formed key of a type this verifier does not implement.
func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch kty := k.Kty.val; kty {
	case "EC":
		var curve elliptic.Curve
		var size int
		switch k.Crv.val {
		case "P-256":
			curve, size = elliptic.P256(), 32
		case "P-384":
			curve, size = elliptic.P384(), 48
		case "P-521":
			curve, size = elliptic.P521(), 66
		default:
			return nil, fmt.Errorf("%w: EC curve %q", errUnsupportedKey, k.Crv.val)
		}
		x, err := b64url.DecodeString(k.X.val)
		if err != nil || len(x) != size {
			return nil, fmt.Errorf("EC x is not %d base64url octets", size)
		}
		y, err := b64url.DecodeString(k.Y.val)
		if err != nil || len(y) != size {
			return nil, fmt.Errorf("EC y is not %d base64url octets", size)
		}
		point := append(append([]byte{4}, x...), y...)
		key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errors.New("EC point is not on the curve")
		}
		return key, nil
	case "OKP":
		if k.Crv.val != "Ed25519" {
			return nil, fmt.Errorf("%w: OKP curve %q", errUnsupportedKey, k.Crv.val)
		}
		x, err := b64url.DecodeString(k.X.val)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("Ed25519 x is not 32 base64url octets")
		}
		return ed25519.PublicKey(x), nil
	default:
		return nil, fmt.Errorf("%w: kty %q", errUnsupportedKey, kty)
	}
}

var errUnsupportedKey = errors.New("unsupported key type")

type ecThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type okpThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
}

// thumbprint is the RFC 7638 SHA-256 JWK thumbprint, base64url.
func (k jwk) thumbprint() (string, error) {
	var raw []byte
	var err error
	switch k.Kty.val {
	case "EC":
		raw, err = jsonv2.Marshal(ecThumbprint{Crv: k.Crv.val, Kty: "EC", X: k.X.val, Y: k.Y.val})
	case "OKP":
		raw, err = jsonv2.Marshal(okpThumbprint{Crv: k.Crv.val, Kty: "OKP", X: k.X.val})
	default:
		return "", fmt.Errorf("%w: kty %q", errUnsupportedKey, k.Kty.val)
	}
	if err != nil {
		return "", err
	}
	c, err := jcsRaw(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// verifyECDSA checks a fixed-width r||s signature (RFC 7518 §3.4, RFC 9421
// §3.3.1) over message under hash h.
func verifyECDSA(pub *ecdsa.PublicKey, h crypto.Hash, message, sig []byte) bool {
	size := (pub.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*size {
		return false
	}
	hh := h.New()
	hh.Write(message)
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	return ecdsa.Verify(pub, hh.Sum(nil), r, s)
}
