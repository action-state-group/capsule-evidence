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
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// The profile is draft-mih-agent-evidence-request-04, "Requester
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
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// Sign sets the signature headers on a request about to be sent. body is the
// exact bytes sent. A GET carries no body and no Content-Digest.
func Sign(req *http.Request, body []byte, key ed25519.PrivateKey, created time.Time) {
	components, digest := getComponents, ""
	if req.Method != http.MethodGet {
		components, digest = bodyComponents, ContentDigest(body)
		req.Header.Set("Content-Digest", digest)
	}
	pub := key.Public().(ed25519.PublicKey)
	params := fmt.Sprintf(`%s;created=%s;keyid="%s";alg="ed25519"`, components, strconv.FormatInt(created.Unix(), 10), hex.EncodeToString(pub))
	base := fmt.Sprintf("\"@method\": %s\n\"@target-uri\": %s\n", req.Method, TargetURI(req.URL))
	if digest != "" {
		base += fmt.Sprintf("\"content-digest\": %s\n", digest)
	}
	base += `"@signature-params": ` + params
	req.Header.Set("Signature-Input", Label+"="+params)
	req.Header.Set("Signature", Label+"=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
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
	sig, ok := signature.Item.Val.([]byte)
	if !ok || len(sig) != ed25519.SignatureSize {
		return Signature{}, notVerified("Signature has no %s byte sequence of an Ed25519 signature", Label)
	}

	digest := headerField(header, "Content-Digest")
	if err = checkDigest(digest, body); err != nil {
		return Signature{}, err
	}
	values := map[string]string{"@method": method, "@target-uri": targetURI, "content-digest": digest}
	var base strings.Builder
	var covered []string
	for _, c := range input.Inner {
		name, ok := c.Val.(string)
		if _, known := values[name]; !ok || !known || len(c.Params) > 0 || slices.Contains(covered, name) {
			return Signature{}, notVerified("it covers something other than @method, @target-uri and content-digest, each once")
		}
		covered = append(covered, name)
		fmt.Fprintf(&base, "\"%s\": %s\n", name, values[name])
	}
	if len(covered) != len(values) {
		return Signature{}, notVerified("it does not cover all of @method, @target-uri and content-digest")
	}

	var out Signature
	if alg, ok := input.Param("alg"); ok && alg != "ed25519" {
		return Signature{}, notVerified("alg is not ed25519")
	}
	created, ok := input.Param("created")
	seconds, isInt := created.(int64)
	if !ok || !isInt {
		return Signature{}, notVerified("it has no created time")
	}
	out.Created = time.Unix(seconds, 0)
	if expires, ok := input.Param("expires"); ok {
		if seconds, isInt = expires.(int64); !isInt {
			return Signature{}, notVerified("expires is not a time")
		}
		out.Expires = time.Unix(seconds, 0)
	}
	keyID, _ := input.Param("keyid")
	out.KeyID, _ = keyID.(string)
	public, err := hex.DecodeString(out.KeyID)
	if err != nil || len(public) != ed25519.PublicKeySize || out.KeyID != hex.EncodeToString(public) {
		return Signature{}, notVerified("keyid is not an Ed25519 public key in lowercase hex")
	}
	params, err := SerializeInnerList(input.Inner, input.Params)
	if err != nil {
		return Signature{}, notVerified("Signature-Input cannot be serialized")
	}
	base.WriteString(`"@signature-params": ` + params)
	if !ed25519.Verify(public, []byte(base.String()), sig) {
		return Signature{}, notVerified("the signature is not by keyid over this method, URI and body")
	}
	return out, nil
}

// HTTP OWS (RFC 9110 §5.5, RFC 9421 §2.1): SP and HTAB only, not \r, \n, \v,
// \f or Unicode whitespace.
const httpOWS = " \t"

func headerField(header http.Header, name string) string {
	return strings.Trim(strings.Join(header.Values(name), ", "), httpOWS)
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
		got, ok := m.Item.Val.([]byte)
		want := sha256.Sum256(body)
		if ok && subtle.ConstantTimeCompare(got, want[:]) == 1 {
			return nil
		}
		return notVerified("Content-Digest does not match the body")
	}
	return notVerified("there is no sha-256 Content-Digest")
}
