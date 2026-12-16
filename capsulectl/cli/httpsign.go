package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/spf13/cobra"
	"golang.org/x/net/http/httpguts"
)

// This file is the requester authentication of the HTTP API: Evidence Request
// -04, "Requester Authentication" (agent-action-capsule
// spec/draft-mih-agent-evidence-request-04.md at 91c6df7f, "A requester
// authenticates a POST with an HTTP Message Signature", and "Pending and
// Polling" for the status GET). The profile is the one the hosted sellers
// already verify (the ARD demo's demo/ard/httpsig.py, sign and verify):
// RFC 9421, label sig1, alg ed25519, keyid the 64-hex public key, and a
// SHA-256 Content-Digest (RFC 9530). The signature and the Content-Digest are
// carriage: they are headers of one request, never part of the request octets,
// its digest or any record.

const (
	httpSigLabel = "sig1"
	// A POST covers the method, the target and the body's digest.
	httpSigPostComponents = `("@method" "@target-uri" "content-digest")`
	// The status GET has no body, so -04 asks for the method and target only.
	httpSigGetComponents = `("@method" "@target-uri")`
)

// httpSigner signs the requests of one verb run under one key.
type httpSigner struct {
	key ed25519.PrivateKey
	now func() time.Time
}

// signKeyHelp is the flag text of both verbs.
const signKeyHelp = "A seed file (as `key generate` writes it, not a hex key): sign the request as Evidence Request -04 requires (an RFC 9421 HTTP Message Signature) with this Ed25519 key; the request must carry a `nonce` member. `http poll` signs the status GET under the same key, and the signature goes only to the --location you name"

// newHTTPSigner reads --signing-key-file (an Ed25519 seed file, as `key generate`
// writes it: owner-only). No flag means no signature and an unchanged request.
func newHTTPSigner(c *cobra.Command) (*httpSigner, error) {
	path, _ := c.Flags().GetString("signing-key-file")
	if path == "" {
		if c.Flags().Changed("signing-key-file") {
			// An empty variable in a script must not send an unsigned request.
			return nil, InputError("--signing-key-file is empty: name the seed file, or leave the flag out to send the request unsigned")
		}
		return nil, nil
	}
	key, err := PrivateKey(Secret{File: path})
	if err != nil {
		return nil, err
	}
	return &httpSigner{key: key, now: time.Now}, nil
}

// requireNonce refuses, before anything is sent, a request that cannot be
// authenticated: an authenticated request MUST carry a nonce, and a responder
// refuses one without it as request_malformed (draft, "Requester Authentication").
// The request parser's own reading decides, so a differently-cased member name
// is no nonce.
func requireNonce(request []byte) error {
	check := evidencerequest.ParseRequest(evidencerequest.Message{Octets: request, MediaType: evidencerequest.MediaTypeJSON})
	if check.Reason != "" || check.Request.Nonce == "" {
		return InputError("--signing-key-file signs the request, and a signed request must carry a `nonce`: add a `nonce` member (any fresh string) to the request JSON")
	}
	return nil
}

// targetURI is the request target as it is transmitted: the absolute URI with
// an empty path sent as "/", the escaped path as net/http sends it, the query
// kept and no fragment.
func targetURI(u *url.URL) string {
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

func contentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// sign sets the signature headers on a request about to be sent. body is the
// exact bytes sent (nil for the status GET).
func (s *httpSigner) sign(req *http.Request, body []byte) {
	components := httpSigGetComponents
	digest := ""
	if req.Method == http.MethodPost {
		components = httpSigPostComponents
		digest = contentDigest(body)
		req.Header.Set("Content-Digest", digest)
	}
	pub := s.key.Public().(ed25519.PublicKey)
	params := fmt.Sprintf(`%s;created=%s;keyid="%s";alg="ed25519"`, components, strconv.FormatInt(s.now().Unix(), 10), hex.EncodeToString(pub))
	base := fmt.Sprintf("\"@method\": %s\n\"@target-uri\": %s\n", req.Method, targetURI(req.URL))
	if digest != "" {
		base += fmt.Sprintf("\"content-digest\": %s\n", digest)
	}
	base += `"@signature-params": ` + params
	sig := ed25519.Sign(s.key, []byte(base))
	req.Header.Set("Signature-Input", httpSigLabel+"="+params)
	req.Header.Set("Signature", httpSigLabel+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
}
