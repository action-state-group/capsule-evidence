// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/httpsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The responders below verify Evidence Request -04 "Requester Authentication"
// on their own, from the received request, without calling the signer's code:
// a signer and a verifier written from the same misreading would agree.

const sigSkew = 300 * time.Second

var (
	postSigInput = regexp.MustCompile(`^sig1=\("@method" "@target-uri" "content-digest"\);created=(\d{1,12});keyid="([0-9a-f]{64})";alg="ed25519"$`)
	getSigInput  = regexp.MustCompile(`^sig1=\("@method" "@target-uri"\);created=(\d{1,12});keyid="([0-9a-f]{64})";alg="ed25519"$`)
	sigValue     = regexp.MustCompile(`^sig1=:([A-Za-z0-9+/=]+):$`)
)

// verifyRequestSignature checks the signature a received request carries and
// returns the keyid that made it. The target is rebuilt from the request line.
func verifyRequestSignature(r *http.Request, body []byte, now time.Time) (string, error) {
	input := r.Header.Get("Signature-Input")
	form := getSigInput
	if r.Method == http.MethodPost {
		form = postSigInput
	}
	m := form.FindStringSubmatch(input)
	if m == nil {
		return "", errors.New("no signature of the required form: " + input)
	}
	created, _ := strconv.ParseInt(m[1], 10, 64)
	if d := now.Sub(time.Unix(created, 0)); d > sigSkew || d < -sigSkew {
		return "", errors.New("created is outside the window")
	}
	target := "http://" + r.Host + r.RequestURI
	base := fmt.Sprintf("\"@method\": %s\n\"@target-uri\": %s\n", r.Method, target)
	if r.Method == http.MethodPost {
		if got := r.Header.Get("Content-Digest"); got != contentDigestForTest(body) {
			return "", errors.New("Content-Digest does not match the body")
		}
		base += fmt.Sprintf("\"content-digest\": %s\n", r.Header.Get("Content-Digest"))
	}
	base += `"@signature-params": ` + strings.TrimPrefix(input, "sig1=")
	s := sigValue.FindStringSubmatch(r.Header.Get("Signature"))
	if s == nil {
		return "", errors.New("no Signature")
	}
	sig, err := base64.StdEncoding.DecodeString(s[1])
	if err != nil {
		return "", err
	}
	pub, _ := hex.DecodeString(m[2])
	if !ed25519.Verify(pub, []byte(base), sig) {
		return "", errors.New("the signature does not verify")
	}
	return m[2], nil
}

func contentDigestForTest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// signedResponder accepts requests signed by one key only. It records what it
// saw: the keyids that verified and the refusals.
type signedResponder struct {
	*httptest.Server
	accept   string // the one keyid it knows
	answer   []byte
	defer202 bool
	mu       sync.Mutex
	seen     []string // "POST ok", "GET refused: ...", ...
	targets  []string
	nonces   []string
}

func newSignedResponder(t *testing.T, accept string, answer []byte, defer202 bool) *signedResponder {
	t.Helper()
	r := &signedResponder{accept: accept, answer: answer, defer202: defer202}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Path == wellKnownManifest {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, goodManifest(""))
			return
		}
		body, _ := io.ReadAll(req.Body)
		key, err := verifyRequestSignature(req, body, time.Now())
		r.mu.Lock()
		defer r.mu.Unlock()
		if err == nil && key != r.accept {
			err = errors.New("key not known")
		}
		if err != nil {
			r.seen = append(r.seen, req.Method+" refused: "+err.Error())
			w.WriteHeader(http.StatusUnauthorized) // an intermediary-style challenge: never a reply
			return
		}
		r.seen = append(r.seen, req.Method+" ok")
		r.targets = append(r.targets, "http://"+req.Host+req.RequestURI)
		if req.Method == http.MethodPost {
			var f struct{ Nonce string }
			_ = json.Unmarshal(body, &f)
			r.nonces = append(r.nonces, f.Nonce)
			if r.defer202 {
				w.Header().Set("Location", "/evidence/status")
				w.WriteHeader(http.StatusAccepted)
				return
			}
		}
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(r.answer)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *signedResponder) log() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// seedFile writes a seed the way `key generate` does and returns its path and keyid.
func seedFile(t *testing.T, seed byte) (string, ed25519.PrivateKey, string) {
	t.Helper()
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	path := filepath.Join(t.TempDir(), "seed")
	require.NoError(t, os.WriteFile(path, []byte(hex.EncodeToString(raw)), 0o600))
	key := ed25519.NewKeyFromSeed(raw)
	return path, key, hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func TestHTTPSignMatchesTheHostedSellersVerifier(t *testing.T) {
	// The vector is httpsig.py's own output (the ARD demo's demo/ard):
	// ed25519 is deterministic, so Go must produce the same bytes.
	var v struct {
		Seed, Method, Body, KeyID string
		Created                   int64
		TargetURI                 string            `json:"target_uri"`
		Headers                   map[string]string `json:"headers"`
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "httpsign_vector.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &v))
	seed, _ := hex.DecodeString(v.Seed)
	s := &httpSigner{key: ed25519.NewKeyFromSeed(seed), now: func() time.Time { return time.Unix(v.Created, 0) }}
	req, err := http.NewRequest(v.Method, v.TargetURI, strings.NewReader(v.Body))
	require.NoError(t, err)
	s.sign(req, []byte(v.Body))
	for h, want := range v.Headers {
		assert.Equal(t, want, req.Header.Get(h), h)
	}
	assert.Equal(t, v.KeyID, hex.EncodeToString(s.key.Public().(ed25519.PublicKey)))
}

func TestHTTPSignedAskIsAcceptedAndCarriesANonce(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, keyid := seedFile(t, 7)
	r := newSignedResponder(t, keyid, answerFor(t, f.key, f.octets), false)

	rep, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, []string{"POST ok"}, r.log())
	assert.Equal(t, []string{"n1"}, r.nonces)
	// The signature is carriage: the request file is untouched, and the digest the report names is the unsigned octets'.
	assert.Equal(t, requestDigest(f.octets), rep.RequestDigest)
}

func TestHTTPUnsignedAskSendsNoSignatureAndIsNotAReply(t *testing.T) {
	f := newHTTPAskFixture(t)
	_, _, keyid := seedFile(t, 7)
	r := newSignedResponder(t, keyid, answerFor(t, f.key, f.octets), false)

	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status, "a 401 challenge is not a reply")
	assert.Contains(t, strings.Join(rep.Notes, " "), "--signing-key-file", "an unsigned ask that meets a 401 is told how to sign")
	require.Len(t, r.log(), 1)
	assert.Contains(t, r.log()[0], "refused: no signature of the required form", "no flag, no signature header")
}

func TestHTTPSignedAskWithAnUnknownKeyIsNotAReply(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, _ := seedFile(t, 7)
	_, _, other := seedFile(t, 9)
	r := newSignedResponder(t, other, answerFor(t, f.key, f.octets), false)

	rep, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)
	assert.Equal(t, []string{"POST refused: key not known"}, r.log())
	assert.NoFileExists(t, f.output)
}

func TestHTTPSignedAskRefusesARequestWithoutANonceBeforeSending(t *testing.T) {
	f := newHTTPAskFixture(t)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(f.octets, &fields))
	delete(fields, "nonce")
	noNonce, err := json.Marshal(fields)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.request, noNonce, 0o600))
	seedPath, _, keyid := seedFile(t, 7)
	r := newSignedResponder(t, keyid, nil, false)

	_, err = f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonce")
	assert.Empty(t, r.log(), "nothing was sent")
}

func TestHTTPSigningKeyMustBeAnOwnerOnlySeedAndNeverEchoesIt(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, _ := seedFile(t, 7)
	require.NoError(t, os.Chmod(seedPath, 0o644))
	r := newSignedResponder(t, "", nil, false)
	_, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.Error(t, err)
	assert.Empty(t, r.log())

	bad := filepath.Join(t.TempDir(), "bad")
	require.NoError(t, os.WriteFile(bad, []byte("not-a-seed"), 0o600))
	_, err = f.run(t, "ask", "--origin", r.URL, "--signing-key-file", bad)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "not-a-seed")
	assert.Empty(t, r.log())
}

func TestHTTPSignedAskThenSignedPollOfADeferredAnswer(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, keyid := seedFile(t, 7)
	wrongPath, _, _ := seedFile(t, 9)
	r := newSignedResponder(t, keyid, answerFor(t, f.key, f.octets), true)
	// the status resource answers with the reply once its GET verifies
	rep, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.ErrorIs(t, err, ErrPartial, "a 202 is not a reply")
	require.Equal(t, r.URL+"/evidence/status", rep.Location)

	// an unsigned GET of the status resource is refused: never a reply
	rep, err = f.run(t, "poll", "--location", rep.Location)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)
	// the wrong key's GET is refused too
	rep, err = f.run(t, "poll", "--location", r.URL+"/evidence/status", "--signing-key-file", wrongPath)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)

	rep, err = f.run(t, "poll", "--location", r.URL+"/evidence/status", "--signing-key-file", seedPath)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	log := r.log()
	require.Len(t, log, 4)
	assert.Equal(t, "POST ok", log[0])
	assert.Contains(t, log[1], "GET refused: no signature")
	assert.Equal(t, "GET refused: key not known", log[2])
	assert.Equal(t, "GET ok", log[3], "the status GET is signed over the method and target alone, under the same key")
}

func TestHTTPSignedAskNeverSendsTheSignatureToALocationItDidNotName(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, keyid := seedFile(t, 7)
	foreign := newSignedResponder(t, keyid, nil, false)
	r := newSignedResponder(t, keyid, nil, true)
	r.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Path == wellKnownManifest {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, goodManifest(""))
			return
		}
		w.Header().Set("Location", foreign.URL+"/evidence/status")
		w.WriteHeader(http.StatusAccepted)
	})
	rep, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, foreign.URL+"/evidence/status", rep.Location, "reported, never followed")
	assert.Empty(t, foreign.log(), "ask follows no Location: the foreign host saw nothing")
}

func TestHTTPSignedTargetIsTheRequestAsTransmitted(t *testing.T) {
	// The signed target is rebuilt by the responder from the request line.
	for name, suffix := range map[string]string{
		"empty path":   "",
		"escaped path": "/a%2Fb/c%20d",
		"query":        "/evidence/request?x=1&y=%2F",
	} {
		t.Run(name, func(t *testing.T) {
			f := newHTTPAskFixture(t)
			seedPath, _, keyid := seedFile(t, 7)
			r := newSignedResponder(t, keyid, answerFor(t, f.key, f.octets), false)
			rep, err := f.run(t, "ask", "--request-url", r.URL+suffix, "--signing-key-file", seedPath)
			require.NoError(t, err, rep.Why)
			assert.Equal(t, []string{"POST ok"}, r.log())
			want := r.URL + suffix
			if suffix == "" {
				want += "/"
			}
			assert.Equal(t, []string{want}, r.targets)
		})
	}
	u, err := url.Parse("https://h.example")
	require.NoError(t, err)
	assert.Equal(t, "https://h.example/", httpsig.TargetURI(u))
	u, err = url.Parse("https://user:pw@h.example/p%2Fq?z=1#frag")
	require.NoError(t, err)
	assert.Equal(t, "https://h.example/p%2Fq?z=1", httpsig.TargetURI(u), "no fragment and no credentials in the target")
	_, err = requireHTTPURL("https://h.example/x#frag", "the request URL", false)
	require.Error(t, err, "a fragment URL is still refused")
}

func TestHTTPSignatureWindowAndTamperingAreRefusedByTheVerifier(t *testing.T) {
	_, key, _ := seedFile(t, 7)
	body := []byte(`{"nonce":"n1"}`)
	now := time.Unix(1790000000, 0)
	s := &httpSigner{key: key, now: func() time.Time { return now }}
	req := httptest.NewRequest(http.MethodPost, "http://h.example/evidence/request", strings.NewReader(string(body)))
	s.sign(req, body)
	req.RequestURI = req.URL.RequestURI() // a server sees the origin form
	_, err := verifyRequestSignature(req, body, now)
	require.NoError(t, err)
	_, err = verifyRequestSignature(req, body, now.Add(sigSkew+time.Second))
	assert.Error(t, err, "created is checked against the verifier's clock")
	_, err = verifyRequestSignature(req, append([]byte(nil), []byte(`{"nonce":"n2"}`)...), now)
	assert.Error(t, err, "a tampered body fails the Content-Digest")
	req.Header.Set("Content-Digest", contentDigestForTest([]byte(`{"nonce":"n2"}`)))
	_, err = verifyRequestSignature(req, []byte(`{"nonce":"n2"}`), now)
	assert.Error(t, err, "a swapped digest fails the signature")
	req2 := httptest.NewRequest(http.MethodPost, "http://h.example/other", strings.NewReader(string(body)))
	req2.Header = req.Header.Clone()
	req2.RequestURI = req2.URL.RequestURI()
	_, err = verifyRequestSignature(req2, body, now)
	assert.Error(t, err, "the signature does not move to another target")
}

func TestHTTPSignedRefusalIsAReplyButAChallengeIsNot(t *testing.T) {
	f := newHTTPAskFixture(t)
	seedPath, _, keyid := seedFile(t, 7)
	refusal := answerFor(t, f.key, f.octets)
	r := newSignedResponder(t, keyid, refusal, false)
	rep, err := f.run(t, "ask", "--origin", r.URL, "--signing-key-file", seedPath)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	written, err := os.ReadFile(f.output)
	require.NoError(t, err)
	assert.Equal(t, refusal, written)
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusProxyAuthRequired} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			g := newHTTPAskFixture(t)
			c := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) { w.WriteHeader(code) })
			rep, err := g.run(t, "ask", "--origin", c.URL, "--signing-key-file", seedPath)
			require.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, httpPending, rep.Status)
		})
	}
}
