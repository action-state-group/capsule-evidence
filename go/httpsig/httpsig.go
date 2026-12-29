// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// The profile is draft-mih-agent-evidence-request-05, "Requester
// Authentication": label sig1, alg ed25519, keyid the requester's Ed25519
// public key as 64 lowercase hex characters, covering @method, @target-uri
// and Content-Digest, with a created parameter.

// Label is the signature's label in Signature-Input and Signature.
const Label = "sig1"

const (
	// A request with a body covers the method, the target and the body's digest.
	bodyComponents = `("@method" "@target-uri" "content-digest")`
	// A body-less GET covers the method and the target only.
	getComponents = `("@method" "@target-uri")`
)

// TargetURI is the request target as it is transmitted: the absolute URI with
// an empty path sent as "/", the escaped path as net/http sends it, the query
// kept and no fragment.
func TargetURI(u *url.URL) string {
	t := *u
	t.Fragment, t.RawFragment, t.User = "", "", nil
	// net/http drops an IPv6 zone from the Host it writes (the zone only
	// picks the interface to dial), so it is not part of the signed target.
	if h := t.Hostname(); strings.Contains(h, "%") {
		bare := h[:strings.IndexByte(h, '%')]
		t.Host = "[" + bare + "]"
		if port := u.Port(); port != "" {
			t.Host = net.JoinHostPort(bare, port)
		}
	}
	// The Host net/http writes: its own conversion (an all-ASCII name is kept
	// as typed, case included; only a non-ASCII one is made Punycode).
	if h, err := httpguts.PunycodeHostPort(t.Host); err == nil {
		t.Host = h
	}
	if t.Path == "" && t.RawPath == "" {
		t.Path = "/"
	}
	return t.String()
}

// ContentDigest is the Content-Digest field value of body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	var buf [len("sha-256=::") + 44]byte
	out := append(buf[:0], "sha-256=:"...)
	out = base64.StdEncoding.AppendEncode(out, sum[:])
	out = append(out, ':')
	return string(out)
}

// Sign sets the signature headers on a request about to be sent. body is the
// exact bytes sent. A GET carries no body and no Content-Digest.
func Sign(req *http.Request, body []byte, key ed25519.PrivateKey, created time.Time) {
	components, digest := getComponents, ""
	if req.Method != http.MethodGet {
		components, digest = bodyComponents, ContentDigest(body)
		req.Header.Set("Content-Digest", digest)
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		panic("httpsig: ed25519.PrivateKey.Public did not return ed25519.PublicKey")
	}
	var sigInputBuf [256]byte
	sigInput := append(sigInputBuf[:0], Label+"="...)
	paramsStart := len(sigInput)
	sigInput = append(sigInput, components...)
	sigInput = append(sigInput, ";created="...)
	sigInput = strconv.AppendInt(sigInput, created.Unix(), 10)
	sigInput = append(sigInput, `;keyid="`...)
	sigInput = hex.AppendEncode(sigInput, pub)
	sigInput = append(sigInput, `";alg="ed25519"`...)
	params := sigInput[paramsStart:]

	var baseBuf [512]byte
	base := baseBuf[:0]
	base = append(base, `"@method": `...)
	base = append(base, req.Method...)
	base = append(base, "\n\"@target-uri\": "...)
	base = append(base, TargetURI(req.URL)...)
	base = append(base, '\n')
	if digest != "" {
		base = append(base, `"content-digest": `...)
		base = append(base, digest...)
		base = append(base, '\n')
	}
	base = append(base, `"@signature-params": `...)
	base = append(base, params...)

	req.Header.Set("Signature-Input", string(sigInput))
	var sigBuf [128]byte
	sigVal := append(sigBuf[:0], Label+"=:"...)
	sigVal = base64.StdEncoding.AppendEncode(sigVal, ed25519.Sign(key, base))
	sigVal = append(sigVal, ':')
	req.Header.Set("Signature", string(sigVal))
}

// Signature is what a verified signature says.
type Signature struct {
	// KeyID is the signer's Ed25519 public key in lowercase hex: the
	// signature verified under it.
	KeyID   string
	Created time.Time
	// Expires is zero when the signature states none.
	Expires time.Time
}

// ErrNotVerified is a request whose signature or Content-Digest does not
// verify; the message says which part.
var ErrNotVerified = errors.New("request signature does not verify")

func notVerified(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotVerified, fmt.Sprintf(format, args...))
}

// Verify checks the signature of a received request with a body: method and
// targetURI as the signer saw them, the header fields as received and the
// body bytes. targetURI is the public URI the requester was given, which the
// server states; it is not rebuilt from the Host field. It requires
// Content-Digest, so a GET signed by Sign does not verify here.
//
// Verify reads no clock and keeps no state. Whether Created is inside the
// caller's window, whether Expires has passed and whether the request is a
// replay are the caller's to decide, as is whether it serves KeyID at all.
func Verify(method, targetURI string, header http.Header, body []byte) (Signature, error) {
	input, err := member(headerField(header, "Signature-Input"))
	if err != nil || !input.IsList {
		return Signature{}, notVerified("Signature-Input has no %s inner list", Label)
	}
	signature, err := member(headerField(header, "Signature"))
	if err != nil || signature.IsList {
		return Signature{}, notVerified("Signature has no %s byte sequence", Label)
	}
	sig, ok := signature.Item.Val.AsBytes()
	if !ok || len(sig) != ed25519.SignatureSize {
		return Signature{}, notVerified("Signature has no %s byte sequence of an Ed25519 signature", Label)
	}

	digest := headerField(header, "Content-Digest")
	if err = checkDigest(digest, body); err != nil {
		return Signature{}, err
	}
	const (
		seenMethod uint8 = 1 << iota
		seenTargetURI
		seenDigest
		allComponents = seenMethod | seenTargetURI | seenDigest
	)
	var buf [512]byte
	base := buf[:0]
	var seen uint8
	for _, c := range input.Inner {
		name, ok := c.Val.AsString()
		var bit uint8
		var val string
		if ok && len(c.Params) == 0 {
			switch name {
			case "@method":
				bit, val = seenMethod, method
			case "@target-uri":
				bit, val = seenTargetURI, targetURI
			case "content-digest":
				bit, val = seenDigest, digest
			}
		}
		if bit == 0 || seen&bit != 0 {
			return Signature{}, notVerified("it covers something other than @method, @target-uri and content-digest, each once")
		}
		seen |= bit
		base = append(base, '"')
		base = append(base, name...)
		base = append(base, `": `...)
		base = append(base, val...)
		base = append(base, '\n')
	}
	if seen != allComponents {
		return Signature{}, notVerified("it does not cover all of @method, @target-uri and content-digest")
	}

	var out Signature
	if alg, ok := input.Param("alg"); ok {
		if s, isStr := alg.AsString(); !isStr || s != "ed25519" {
			return Signature{}, notVerified("alg is not ed25519")
		}
	}
	created, ok := input.Param("created")
	seconds, isInt := created.AsInt()
	if !ok || !isInt {
		return Signature{}, notVerified("it has no created time")
	}
	out.Created = time.Unix(seconds, 0)
	if expires, ok := input.Param("expires"); ok {
		if seconds, isInt = expires.AsInt(); !isInt {
			return Signature{}, notVerified("expires is not a time")
		}
		out.Expires = time.Unix(seconds, 0)
	}
	keyID, _ := input.Param("keyid")
	out.KeyID, _ = keyID.AsString()
	var public [ed25519.PublicKeySize]byte
	if !decodeLowerHex32(out.KeyID, &public) {
		return Signature{}, notVerified("keyid is not an Ed25519 public key in lowercase hex")
	}
	base = append(base, `"@signature-params": `...)
	base, err = appendInnerList(base, input.Inner, input.Params)
	if err != nil {
		return Signature{}, notVerified("Signature-Input cannot be serialized")
	}
	if !ed25519.Verify(public[:], base, sig) {
		return Signature{}, notVerified("the signature is not by keyid over this method, URI and body")
	}
	// Avoid retaining the full Signature-Input header via the zero-alloc parser slice.
	out.KeyID = strings.Clone(out.KeyID)
	return out, nil
}

// HTTP OWS (RFC 9110 §5.5, RFC 9421 §2.1): SP and HTAB only, not \r, \n, \v,
// \f or Unicode whitespace.
const httpOWS = " \t"

func headerField(header http.Header, name string) string {
	return strings.Trim(strings.Join(header.Values(name), ", "), httpOWS)
}

func fromLowerHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

func decodeLowerHex32(s string, dst *[ed25519.PublicKeySize]byte) bool {
	if len(s) != ed25519.PublicKeySize*2 {
		return false
	}
	for i := range ed25519.PublicKeySize {
		hi, ok1 := fromLowerHex(s[2*i])
		lo, ok2 := fromLowerHex(s[2*i+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = hi<<4 | lo
	}
	return true
}

// member is the Label member of a Dictionary field.
func member(field string) (Member, error) {
	members, err := ParseDictionary(field)
	if err != nil {
		return Member{}, err
	}
	for _, m := range members {
		if m.Key == Label {
			return m, nil
		}
	}
	return Member{}, errors.New("no " + Label)
}

func checkDigest(field string, body []byte) error {
	members, err := ParseDictionary(field)
	if err != nil {
		return notVerified("Content-Digest is not a Dictionary")
	}
	for _, m := range members {
		if m.Key != "sha-256" || m.IsList {
			continue
		}
		got, ok := m.Item.Val.AsBytes()
		want := sha256.Sum256(body)
		if ok && subtle.ConstantTimeCompare(got, want[:]) == 1 {
			return nil
		}
		return notVerified("Content-Digest does not match the body")
	}
	return notVerified("there is no sha-256 Content-Digest")
}
