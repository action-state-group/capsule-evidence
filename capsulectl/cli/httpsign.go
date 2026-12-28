// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"net/http"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/httpsig"
	"github.com/spf13/cobra"
)

// This file is the requester authentication of the HTTP API: Evidence Request
// -05, "Requester Authentication" (agent-action-capsule
// spec/draft-mih-agent-evidence-request-05.md at d876d296, "A requester
// authenticates a POST with an HTTP Message Signature", and "Pending and
// Polling" for the status GET). The profile is the one the hosted sellers
// already verify (the ARD demo's demo/ard/httpsig.py, sign and verify):
// RFC 9421, label sig1, alg ed25519, keyid the 64-hex public key, and a
// SHA-256 Content-Digest (RFC 9530). The signature and the Content-Digest are
// carriage: they are headers of one request, never part of the request octets,
// its digest or any record.

// httpSigner signs the requests of one verb run under one key.
type httpSigner struct {
	key ed25519.PrivateKey
	now func() time.Time
}

// signKeyHelp is the flag text of both verbs.
const signKeyHelp = "A key file (a hex seed as `key generate` writes it, or an unencrypted PEM Ed25519 key; not a hex key): sign the request as Evidence Request -05 requires (an RFC 9421 HTTP Message Signature) with this Ed25519 key; the request must carry a `nonce` member. `http poll` signs the status GET under the same key, and the signature goes only to the --location you name"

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

// sign sets the signature headers on a request about to be sent. body is the
// exact bytes sent (nil for the status GET).
func (s *httpSigner) sign(req *http.Request, body []byte) {
	httpsig.Sign(req, body, s.key, s.now())
}
