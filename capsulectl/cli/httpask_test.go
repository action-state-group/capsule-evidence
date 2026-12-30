// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/httpsig"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// httpResponder is a test responder: the manifest at the well-known URI and a
// request URL whose behavior a test sets.
type httpResponder struct {
	*httptest.Server
	mu      sync.Mutex
	posted  [][]byte
	ctypes  []string
	handler func(w http.ResponseWriter, body []byte)
	status  http.HandlerFunc // the status resource, when a test sets one
}

func newHTTPResponder(t *testing.T, manifest func(base string) string, handler func(w http.ResponseWriter, body []byte)) *httpResponder {
	t.Helper()
	r := &httpResponder{handler: handler}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodGet && req.URL.Path == wellKnownManifest:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, manifest(r.URL))
		case req.Method == http.MethodPost && req.URL.Path == "/evidence/request":
			body, _ := io.ReadAll(req.Body)
			r.mu.Lock()
			r.posted = append(r.posted, body)
			r.ctypes = append(r.ctypes, req.Header.Get("Content-Type"))
			r.mu.Unlock()
			r.handler(w, body)
		case req.URL.Path == "/evidence/status" && r.status != nil:
			r.status(w, req)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func goodManifest(base string) string {
	return `{"bindings":["http"],"drafts":"draft-mih-agent-evidence-request-04","request_url":"/evidence/request","subject_forms":["full_history"]}`
}

func reply200(body []byte) func(http.ResponseWriter, []byte) {
	return func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(body)
	}
}

type httpAskFixture struct {
	dir     string
	request string
	octets  []byte
	key     ed25519.PrivateKey
	output  string
	ops     httpOps
}

func invokeHTTP(t *testing.T, ops httpOps, args ...string) (string, error) {
	t.Helper()
	root, _ := buildTreeFor(false, args, []*cobra.Command{httpCommandsWith(ops)})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func newHTTPAskFixture(t *testing.T) *httpAskFixture {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	f := &httpAskFixture{dir: t.TempDir(), key: key}
	f.octets = requestWith(t, "n1", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	f.request = filepath.Join(f.dir, "request.json")
	require.NoError(t, os.WriteFile(f.request, f.octets, 0o600))
	f.output = filepath.Join(f.dir, "reply.json")
	return f
}

func (f *httpAskFixture) run(t *testing.T, verb string, args ...string) (httpAskReport, error) {
	t.Helper()
	all := append([]string{"http", verb, "--request", f.request, "--allow-private-network"}, args...)
	if !slices.Contains(all, "--output") {
		all = append(all, "--output", f.output)
	}
	out, err := invokeHTTP(t, f.ops, all...)
	var rep httpAskReport
	if len(out) > 0 && out[0] == '{' {
		require.NoError(t, json.Unmarshal([]byte(out), &rep), out)
	} else {
		require.Error(t, err, out)
	}
	return rep, err
}

// recorded runs `request --response` on the file `http ask` wrote, and returns
// the bytes the recorder's command receives: the existing verb takes this file.
func recorded(t *testing.T, path string) []byte {
	t.Helper()
	signer, _, _ := ed25519.GenerateKey(rand.Reader)
	checkpoint, _, _ := ed25519.GenerateKey(rand.Reader)
	var got EvidenceRequestInput
	cmd := EvidenceRequestCommand(func(_ *cobra.Command, _ Profile, in EvidenceRequestInput) error {
		got = in
		return nil
	})
	require.NoError(t, runShared(t, cmd, "--response", path, "--for", "r1", "--responder-key", hex.EncodeToString(signer), "--responder-checkpoint-key", hex.EncodeToString(checkpoint)))
	return got.Response
}

func TestHTTPAskDiscoversTheRequestURLAndRecordsAnArtifact(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)
	r := newHTTPResponder(t, goodManifest, reply200(answer))

	rep, err := f.run(t, "ask", "--origin", r.URL, "--output", f.output)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, "envelope", rep.Outcome)
	assert.Equal(t, r.URL+"/evidence/request", rep.RequestURL, "the relative request_url is resolved against the origin")
	assert.Equal(t, []string{"draft-mih-agent-evidence-request-04"}, rep.Drafts)
	assert.Equal(t, requestDigest(f.octets), rep.RequestDigest)

	require.Len(t, r.posted, 1)
	assert.Equal(t, f.octets, r.posted[0], "the request octets are POSTed untouched")
	assert.Equal(t, []string{"application/json"}, r.ctypes)
	written, err := os.ReadFile(f.output)
	require.NoError(t, err)
	assert.Equal(t, answer, written, "the reply bytes are written exactly as received")
	assert.Equal(t, answer, recorded(t, f.output), "`request --response` takes this file")
}

func TestHTTPAskCarriesASignedRefusalAsAReply(t *testing.T) {
	f := newHTTPAskFixture(t)
	refusal, err := os.ReadFile(filepath.Join("testdata", "evidence-request", "no_such_record.answer.json"))
	require.NoError(t, err)
	r := newHTTPResponder(t, goodManifest, reply200(refusal))

	rep, err := f.run(t, "ask", "--request-url", r.URL+"/evidence/request", "--output", f.output)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, "refusal", rep.Outcome)
	assert.Equal(t, refusal, recorded(t, f.output))
}

// Anything that is not a 200 reply leaves the request pending: a proxy's 403
// or 407 page is never a refusal, whatever it says (draft, "Asking").
func TestHTTPAskNonRepliesStayPendingAndAreNeverRefusals(t *testing.T) {
	refusal, err := os.ReadFile(filepath.Join("testdata", "evidence-request", "no_such_record.answer.json"))
	require.NoError(t, err)
	cases := map[string]func(http.ResponseWriter, []byte){
		"403": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(refusal) // even refusal-shaped bytes under a 403
		},
		"407 page": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="corp"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			_, _ = io.WriteString(w, "<html>sign in</html>")
		},
		"500": func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusInternalServerError) },
		"200 html": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>captive portal</html>")
		},
		"200 error object": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			_, _ = io.WriteString(w, `{"error":"sign in"}`)
		},
		"200 with a content type parameter": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(refusal)
		},
		"200 empty": func(w http.ResponseWriter, _ []byte) { w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON) },
		"redirect": func(w http.ResponseWriter, req []byte) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
		},
		"200 not a map": func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
			_, _ = io.WriteString(w, `[1,2]`)
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHTTPAskFixture(t)
			r := newHTTPResponder(t, goodManifest, handler)
			rep, err := f.run(t, "ask", "--origin", r.URL, "--output", f.output)
			require.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, httpPending, rep.Status)
			assert.Empty(t, rep.Outcome, "a non-reply is never a refusal")
			assert.NoFileExists(t, f.output, "nothing is written for a non-reply")
		})
	}
}

func TestHTTPAskClosedConnectionIsPending(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		conn, _, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_ = conn.Close()
	})
	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)
}

// A 200 in the reply position that is a reply but fails the reply rules was
// received: it is saved and never routed to an absence.
func TestHTTPAskReceivedInvalidReplyIsNotAnAbsence(t *testing.T) {
	f := newHTTPAskFixture(t)
	bad := []byte(`{"artifact_digest":"00","reason":"policy_declined"}`)
	r := newHTTPResponder(t, goodManifest, reply200(bad))
	rep, err := f.run(t, "ask", "--origin", r.URL, "--output", f.output)
	require.ErrorIs(t, err, ErrInput)
	assert.Equal(t, httpInvalidReply, rep.Status)
	assert.NotErrorIs(t, err, ErrPartial)
	saved, readErr := os.ReadFile(f.output)
	require.NoError(t, readErr)
	assert.Equal(t, bad, saved)
}

func TestHTTPAskDeferredAnswerIsPendingUntilTheFinalPoll(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)
	var ready bool
	var mu sync.Mutex
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Location", "/evidence/status")
		w.WriteHeader(http.StatusAccepted)
	})
	r.status = func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !ready {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(answer)
	}

	rep, err := f.run(t, "ask", "--origin", r.URL, "--output", f.output)
	require.ErrorIs(t, err, ErrPartial, "a 202 is not a reply and records nothing")
	assert.Equal(t, httpPending, rep.Status)
	assert.Equal(t, r.URL+"/evidence/status", rep.Location, "a relative Location is resolved")
	assert.NoFileExists(t, f.output)

	rep, err = f.run(t, "poll", "--location", rep.Location, "--output", f.output)
	require.ErrorIs(t, err, ErrPartial, "204: still pending after the final read")
	assert.Equal(t, httpPending, rep.Status)

	mu.Lock()
	ready = true
	mu.Unlock()
	rep, err = f.run(t, "poll", "--location", r.URL+"/evidence/status", "--output", f.output)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	written, readErr := os.ReadFile(f.output)
	require.NoError(t, readErr)
	assert.Equal(t, answer, written)
}

func TestHTTPAskRefusesAManifestWithoutAnHTTPRequestURL(t *testing.T) {
	for name, manifest := range map[string]string{
		"bindings without http": `{"bindings":["a2a"],"request_url":"/evidence/request"}`,
		"http without a url":    `{"bindings":["http"]}`,
		"not json":              `nope`,
		"non-string binding":    `{"bindings":["http",42],"request_url":"/evidence/request"}`,
		"null drafts":           `{"bindings":["http"],"drafts":null,"request_url":"/evidence/request"}`,
		"null profiles":         `{"bindings":["http"],"profiles":null,"request_url":"/evidence/request"}`,
		"non-string drafts":     `{"bindings":["http"],"drafts":[1],"request_url":"/evidence/request"}`,
		"not an http url":       `{"bindings":["http"],"request_url":"ftp://x/y"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newHTTPAskFixture(t)
			r := newHTTPResponder(t, func(string) string { return manifest }, reply200(nil))
			_, err := f.run(t, "ask", "--origin", r.URL)
			require.Error(t, err)
			assert.Empty(t, r.posted, "nothing is sent to a URL the manifest did not name for http")
		})
	}
}

func TestHTTPAskNeedsEitherAnOriginOrARequestURL(t *testing.T) {
	f := newHTTPAskFixture(t)
	_, err := f.run(t, "ask")
	require.ErrorIs(t, err, ErrInput)
	_, err = f.run(t, "ask", "--origin", "http://x", "--request-url", "http://y")
	require.ErrorIs(t, err, ErrInput)
	_, err = f.run(t, "ask", "--origin", "http://x", "--media-type", "application/cbor")
	require.ErrorIs(t, err, ErrInput)
}

// Without --allow-private-network a direct dial to a loopback responder is
// refused, and so is plain http.
func TestHTTPAskKeepsThePublicAddressGuardOnDirectDials(t *testing.T) {
	t.Parallel()
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200(answerFor(t, f.key, f.octets)))
	out, err := invokeHTTP(t, httpOps{}, "http", "ask", "--request", f.request, "--request-url", r.URL+"/evidence/request")
	require.ErrorIs(t, err, ErrInput, out)
	assert.Empty(t, r.posted)
}

// fakeProxy answers every request, plain or CONNECT, with 407, on a private
// address: a proxy of your own network is reachable without
// --allow-private-network, and its 407 is not a reply.
func fakeProxy(t *testing.T) (addr string, hits func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				mu.Lock()
				seen = append(seen, strings.TrimSpace(line))
				mu.Unlock()
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(l) == "" {
						break
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func TestHTTPAskGoesThroughAConfiguredProxyAndItsChallengeIsNotARefusal(t *testing.T) {
	t.Parallel()
	for name, scheme := range map[string]string{"http proxy": "http", "https connect": "https"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, hits := fakeProxy(t)
			proxyURL, err := url.Parse("http://" + addr)
			require.NoError(t, err)
			ops := httpOps{client: func(allow bool) *http.Client { return httpAskClientWith(allow, http.ProxyURL(proxyURL)) }}
			f := newHTTPAskFixture(t)
			// A name that is not loopback, so the environment's proxy rules apply.
			target := scheme + "://responder.invalid/evidence/request"
			args := []string{"http", "ask", "--request", f.request, "--request-url", target, "--output", f.output}
			if scheme == "http" {
				args = append(args, "--allow-private-network")
			}
			// https needs no flag: the proxy address is exempt from the guard.
			out, err := invokeHTTP(t, ops, args...)
			require.ErrorIs(t, err, ErrPartial, out)
			var rep httpAskReport
			require.NoError(t, json.Unmarshal([]byte(out), &rep))
			assert.Equal(t, httpPending, rep.Status)
			assert.Empty(t, rep.Outcome)
			require.NotEmpty(t, hits(), "the request went to the proxy")
			if scheme == "https" {
				assert.True(t, strings.HasPrefix(hits()[0], "CONNECT responder.invalid:443"), hits()[0])
			}
		})
	}
}

func TestHTTPClassifyReplyOnlyTrustsStatusTypeAndShape(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	good := answerFor(t, key, []byte("x"))
	media := evidencerequest.MediaTypeJSON
	status, outcome, _ := classifyHTTPReply(httpExchange{status: 200, contentType: media, body: good}, media)
	assert.Equal(t, httpAnswered, status)
	assert.Equal(t, "envelope", outcome)
	for _, code := range []int{201, 202, 204, 301, 400, 401, 403, 404, 407, 429, 500, 502, 503} {
		status, _, _ = classifyHTTPReply(httpExchange{status: code, contentType: media, body: good}, media)
		assert.Equal(t, httpPending, status, "HTTP %d", code)
	}
	status, _, _ = classifyHTTPReply(httpExchange{err: io.ErrUnexpectedEOF}, media)
	assert.Equal(t, httpPending, status)

	for name, c := range map[string]struct {
		body, status, outcome string
	}{
		"envelope without a profile member": {`{"artifact_digest":"00"}`, httpAnswered, "envelope"},
		"refusal":                           {`{"reason":"policy_declined"}`, httpAnswered, "refusal"},
		"both markers":                      {`{"artifact_digest":"00","reason":"x"}`, httpInvalidReply, ""},
		"duplicate member, envelope":        {`{"artifact_digest":"00","artifact_digest":"01"}`, httpInvalidReply, ""},
		"duplicate member, refusal":         {`{"reason":"a","reason":"b"}`, httpInvalidReply, ""},
		"neither marker":                    {`{"error":"x"}`, httpPending, ""},
		"not an object":                     {`"x"`, httpPending, ""},
		"truncated object":                  {`{"reason":"a"`, httpPending, ""},
	} {
		status, outcome, _ := classifyHTTPReply(httpExchange{status: 200, contentType: media, body: []byte(c.body)}, media)
		assert.Equal(t, c.status, status, name)
		assert.Equal(t, c.outcome, outcome, name)
	}
}

// A 202's Location is still the way to the final read when its body cannot be
// read, so it must not be lost to the generic pending path.
func TestHTTPAskKeepsTheLocationOfA202WhoseBodyIsTooLarge(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Location", "/evidence/status")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(make([]byte, maxHTTPReplyBytes+1024))
	})
	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, r.URL+"/evidence/status", rep.Location)
}

// A reply larger than the recorder reads is a read failure to fix, never a
// missing reply that could be recorded as an absence.
func TestHTTPAskRefusesAReplyTheRecorderCannotRead(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(make([]byte, maxHTTPReplyBytes+1024))
	})
	_, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrInput)
	assert.NoFileExists(t, f.output)
}

// The reply file is create-only, and --output is required before anything is
// sent: an output path that is the request file must not truncate it.
func TestHTTPAskNeverOverwritesAFile(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200(answerFor(t, f.key, f.octets)))
	_, err := f.run(t, "ask", "--origin", r.URL, "--output", f.request)
	require.Error(t, err)
	kept, readErr := os.ReadFile(f.request)
	require.NoError(t, readErr)
	assert.Equal(t, f.octets, kept)

	out, err := invokeHTTP(t, httpOps{}, "http", "ask", "--request", f.request, "--origin", r.URL, "--allow-private-network")
	require.ErrorIs(t, err, ErrInput, out)
	assert.Empty(t, r.posted, "without --output nothing is sent")
}

func TestHTTPPollSaysWhenItIsNotTheFinalRead(t *testing.T) {
	r := newHTTPResponder(t, goodManifest, nil)
	r.status = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	for name, deadline := range map[string]time.Time{
		"window open":   time.Now().Add(time.Hour),
		"window closed": time.Now().Add(-time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			f := newHTTPAskFixture(t)
			require.NoError(t, os.WriteFile(f.request, requestWith(t, "n2", deadline), 0o600))
			rep, err := f.run(t, "poll", "--location", r.URL+"/evidence/status")
			require.ErrorIs(t, err, ErrPartial)
			require.Len(t, rep.Notes, 1)
			if name == "window open" {
				assert.Contains(t, rep.Notes[0], "not the final read")
			} else {
				assert.Contains(t, rep.Notes[0], "final read found nothing")
			}
		})
	}
}

// A proxied manifest read must not exempt a later direct POST from the
// public-address guard.
func TestHTTPAskProxyChoiceIsPerRequest(t *testing.T) {
	t.Parallel()
	addr, _ := fakeProxy(t)
	proxyURL, err := url.Parse("http://" + addr)
	require.NoError(t, err)
	proxy := func(r *http.Request) (*url.URL, error) {
		if r.Method == http.MethodGet {
			return proxyURL, nil
		}
		return nil, nil
	}
	r := newHTTPResponder(t, goodManifest, reply200(nil))
	client := httpAskClientWith(false, proxy)
	// GET goes to the proxy (a 407), the direct POST to the same address is refused.
	ex := httpDo(t.Context(), client, http.MethodGet, "http://"+addr+"/x", "", nil, "application/json", nil)
	require.NoError(t, ex.err)
	assert.Equal(t, http.StatusProxyAuthRequired, ex.status)
	ex = httpDo(t.Context(), client, http.MethodPost, "http://"+addr+"/x", "application/json", strings.NewReader("{}"), "application/json", nil)
	require.Error(t, ex.err, "a direct dial to a private address is refused")
	_ = r
}

// A proxy's large error page is still not a reply: the recorder's size cap
// applies only to a response in the reply position.
func TestHTTPAskOversizeNonReplyStaysPending(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(make([]byte, maxHTTPReplyBytes+1024))
	})
	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)
}

// An output that cannot be created is found before the request is sent.
func TestHTTPAskRefusesAnUnusableOutputBeforeSending(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200(answerFor(t, f.key, f.octets)))
	for name, out := range map[string]string{
		"parent is a file":      filepath.Join(f.request, "reply.json"),
		"parent does not exist": filepath.Join(f.dir, "missing", "reply.json"),
	} {
		_, err := f.run(t, "ask", "--origin", r.URL, "--output", out)
		require.ErrorIs(t, err, ErrInput, name)
	}
	assert.Empty(t, r.posted)
}

// Whether a read is the final one is decided when it is sent.
func TestHTTPPollFinalReadIsDecidedBeforeSending(t *testing.T) {
	r := newHTTPResponder(t, goodManifest, nil)
	// The window closes while the answer is on its way.
	f := newHTTPAskFixture(t)
	deadline := time.Now().Add(3 * time.Second)
	require.NoError(t, os.WriteFile(f.request, requestWith(t, "n3", deadline), 0o600))
	r.status = func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3500 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}
	rep, err := f.run(t, "poll", "--location", r.URL+"/evidence/status")
	require.ErrorIs(t, err, ErrPartial)
	require.Len(t, rep.Notes, 1)
	assert.Contains(t, rep.Notes[0], "not the final read")

	// A request with no deadline gets its window from --window-end.
	g := newHTTPAskFixture(t)
	noDeadline := requestWith(t, "n4", time.Time{})
	require.NoError(t, os.WriteFile(g.request, noDeadline, 0o600))
	r.status = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	rep, err = g.run(t, "poll", "--location", r.URL+"/evidence/status", "--window-end", time.Now().Add(-time.Minute).Format(time.RFC3339))
	require.ErrorIs(t, err, ErrPartial)
	require.Len(t, rep.Notes, 1)
	assert.Contains(t, rep.Notes[0], "final read found nothing")
}

func TestHTTPPollWindowEndIsOnlyForARequestWithoutADeadline(t *testing.T) {
	r := newHTTPResponder(t, goodManifest, nil)
	r.status = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	f := newHTTPAskFixture(t) // its request names a deadline
	_, err := f.run(t, "poll", "--location", r.URL+"/evidence/status", "--window-end", "2020-01-01T00:00:00Z")
	require.ErrorIs(t, err, ErrInput)
}

func TestHTTPAskRefusesAnUnwritableOutputDirectoryBeforeSending(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200(answerFor(t, f.key, f.octets)))
	dir := filepath.Join(f.dir, "ro")
	require.NoError(t, os.Mkdir(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "x"); err == nil { // running as a user who can write anyway
		_ = f.Close()
		t.Skip("the directory is writable for this user")
	}
	_, err := f.run(t, "ask", "--origin", r.URL, "--output", filepath.Join(dir, "reply.json"))
	require.ErrorIs(t, err, ErrInput)
	assert.Empty(t, r.posted)
}

// pollClock replaces the polling loop's clock, sleep and jitter: nothing
// really waits, and the responder reads the same clock to see when it was read.
type pollClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
	jitter func(max time.Duration) time.Duration
}

func fakePollClock(t *testing.T, start time.Time) *pollClock {
	t.Helper()
	return &pollClock{now: start, jitter: func(max time.Duration) time.Duration { return max }}
}

func (c *pollClock) ops() httpOps {
	return httpOps{
		now: func() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now },
		sleep: func(_ context.Context, d time.Duration) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.sleeps = append(c.sleeps, d)
			c.now = c.now.Add(d)
			return nil
		},
		jitter: func(max time.Duration) time.Duration { return c.jitter(max) },
	}
}

func (c *pollClock) at() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

// statusResponder serves a status resource whose answers a test scripts, one
// per GET, and records the fake time of each.
type statusResponder struct {
	*httptest.Server
	clock *pollClock
	steps []func(w http.ResponseWriter)
	mu    sync.Mutex
	reads []time.Time
}

func newStatusResponder(t *testing.T, clock *pollClock, steps ...func(w http.ResponseWriter)) *statusResponder {
	t.Helper()
	r := &statusResponder{clock: clock, steps: steps}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		n := len(r.reads)
		r.reads = append(r.reads, clock.at())
		r.mu.Unlock()
		if n >= len(r.steps) {
			n = len(r.steps) - 1
		}
		r.steps[n](w)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *statusResponder) readTimes() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.reads...)
}

func pending204(retryAfter string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func answer200(body []byte) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(body)
	}
}

func statusOnly(code int) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(code) }
}

// pollWindowStart is a day before the fixture request's 2026-12-20 deadline.
var pollWindowStart = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

func TestHTTPAskRecordsTheRetryAfterOfA202InBothForms(t *testing.T) {
	t.Parallel()
	for name, header := range map[string]string{
		"delta-seconds": "90",
		"http-date":     pollWindowStart.Add(90 * time.Second).Format(http.TimeFormat),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := fakePollClock(t, pollWindowStart)
			f := newHTTPAskFixture(t)
			f.ops = clock.ops()
			r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
				w.Header().Set("Location", "/evidence/status")
				w.Header().Set("Retry-After", header)
				w.WriteHeader(http.StatusAccepted)
			})
			rep, err := f.run(t, "ask", "--origin", r.URL)
			require.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, "2026-12-19T00:01:30Z", rep.RetryAfter)
		})
	}
}

func TestHTTPPollWaitNeverReadsBeforeItsNotBefore(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	r := newStatusResponder(t, clock, answer200(answerFor(t, f.key, f.octets)))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait", "--not-before", "2026-12-19T00:01:30Z")
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, []time.Time{pollWindowStart.Add(90 * time.Second)}, r.readTimes(), "the first read of a separate poll honors the POST's Retry-After")
}

func TestHTTPPollWaitHonorsRetryAfterOf204AndSavesTheAnswer(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	answer := answerFor(t, f.key, f.octets)
	r := newStatusResponder(t, clock, pending204("30"), pending204(pollWindowStart.Add(30*time.Second+2*time.Minute).Format(http.TimeFormat)), answer200(answer))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, []time.Time{pollWindowStart, pollWindowStart.Add(30 * time.Second), pollWindowStart.Add(150 * time.Second)}, r.readTimes())
	written, err := os.ReadFile(f.output)
	require.NoError(t, err)
	assert.Equal(t, answer, written)
}

func TestHTTPPollWaitBacksOffWithJitterAndStopsAtTheCap(t *testing.T) {
	t.Parallel()
	for name, jitter := range map[string]func(time.Duration) time.Duration{
		"full jitter at the top": func(max time.Duration) time.Duration { return max },
		"no jitter":              func(time.Duration) time.Duration { return 0 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := fakePollClock(t, pollWindowStart)
			clock.jitter = jitter
			f := newHTTPAskFixture(t)
			f.ops = clock.ops()
			r := newStatusResponder(t, clock, pending204(""))
			rep, err := f.run(t, "poll", "--location", r.URL, "--wait", "--max-retries", "5")
			require.ErrorIs(t, err, ErrPartial)
			assert.Equal(t, httpPending, rep.Status)
			assert.Len(t, r.readTimes(), 5, "the cap bounds the reads")
			assert.Contains(t, strings.Join(rep.Notes, " "), "final read is still due")
			// delays are bounded by 1s, 2s, 4s, 8s (the ceiling is 60s)
			clock.mu.Lock()
			defer clock.mu.Unlock()
			if name == "no jitter" {
				assert.Empty(t, clock.sleeps, "a zero jitter delay is no wait")
				return
			}
			require.Len(t, clock.sleeps, 4)
			for i, d := range clock.sleeps {
				assert.Equal(t, time.Second<<i, d)
			}
		})
	}
}

func TestHTTPPollWaitTakesTheFinalReadAfterTheWindowWhateverRetryAfterSays(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	answer := answerFor(t, f.key, f.octets)
	// a Retry-After a week out, past the 2026-12-20 deadline; the answer exists only for the final read
	r := newStatusResponder(t, clock, pending204("604800"), answer200(answer))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status, "a reply that first arrives on the final read is saved")
	reads := r.readTimes()
	require.Len(t, reads, 2)
	assert.Equal(t, time.Date(2026, 12, 20, 0, 0, 1, 0, time.UTC), reads[1], "the final read is sent one second after the window, not a week later")
}

func TestHTTPPollWaitFinalReadFindingNothingIsNotStillDue(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	r := newStatusResponder(t, clock, pending204("604800"))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.ErrorIs(t, err, ErrPartial)
	notes := strings.Join(rep.Notes, " ")
	assert.Contains(t, notes, "final read found nothing")
	assert.NotContains(t, notes, "still due")
	assert.NoFileExists(t, f.output)
}

func TestHTTPPollWaitBacksOffWhenRetryAfterCannotBeRead(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	r := newStatusResponder(t, clock, pending204("soon"))
	_, err := f.run(t, "poll", "--location", r.URL, "--wait", "--max-retries", "4")
	require.ErrorIs(t, err, ErrPartial)
	clock.mu.Lock()
	defer clock.mu.Unlock()
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, clock.sleeps, "an unreadable Retry-After is backoff, never a stale not-before")
}

func TestHTTPPollWaitNeedsAWindow(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	f.octets = requestWith(t, "n1", time.Time{})
	require.NoError(t, os.WriteFile(f.request, f.octets, 0o600))
	r := newStatusResponder(t, clock, pending204(""))
	_, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--window-end")
	assert.Empty(t, r.readTimes(), "nothing was read")
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait", "--window-end", "2026-12-19T00:00:03Z", "--max-retries", "9")
	require.ErrorIs(t, err, ErrPartial, rep.Why)
	_, err = f.run(t, "poll", "--location", r.URL, "--not-before", "2026-12-19T00:00:03Z", "--output", filepath.Join(f.dir, "o2.json"))
	require.Error(t, err, "--not-before is for --wait")
}

func TestHTTPPollWaitKeepsTheExistingClassificationOnEveryRead(t *testing.T) {
	t.Parallel()
	t.Run("an invalid reply is saved and ends the wait", func(t *testing.T) {
		t.Parallel()
		clock := fakePollClock(t, pollWindowStart)
		f := newHTTPAskFixture(t)
		f.ops = clock.ops()
		bad := []byte(`{"artifact_digest":"x","reason":"y"}`)
		r := newStatusResponder(t, clock, pending204("5"), answer200(bad), answer200(answerFor(t, f.key, f.octets)))
		rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
		require.Error(t, err)
		assert.Equal(t, httpInvalidReply, rep.Status)
		assert.Len(t, r.readTimes(), 2)
		written, rerr := os.ReadFile(f.output)
		require.NoError(t, rerr)
		assert.Equal(t, bad, written, "the received bytes are kept")
	})
	t.Run("a 200 that is not a reply keeps waiting", func(t *testing.T) {
		t.Parallel()
		clock := fakePollClock(t, pollWindowStart)
		f := newHTTPAskFixture(t)
		f.ops = clock.ops()
		html := func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>")
		}
		r := newStatusResponder(t, clock, html, answer200(answerFor(t, f.key, f.octets)))
		rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
		require.NoError(t, err)
		assert.Equal(t, httpAnswered, rep.Status)
		assert.Len(t, r.readTimes(), 2)
	})
	t.Run("a terminal status before the window ends this run with no further read", func(t *testing.T) {
		t.Parallel()
		clock := fakePollClock(t, pollWindowStart)
		f := newHTTPAskFixture(t)
		f.ops = clock.ops()
		r := newStatusResponder(t, clock, pending204("5"), statusOnly(http.StatusUnauthorized), answer200(answerFor(t, f.key, f.octets)))
		rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
		require.ErrorIs(t, err, ErrPartial)
		assert.Equal(t, httpPending, rep.Status)
		assert.Len(t, r.readTimes(), 2, "no GET after the 401")
		notes := strings.Join(rep.Notes, " ")
		assert.Contains(t, notes, "final read is still due")
		assert.Contains(t, notes, "--signing-key-file")
	})
	t.Run("a 404 on the post-window read is the final read's outcome, not still due", func(t *testing.T) {
		t.Parallel()
		clock := fakePollClock(t, pollWindowStart)
		f := newHTTPAskFixture(t)
		f.ops = clock.ops()
		r := newStatusResponder(t, clock, pending204("604800"), statusOnly(http.StatusNotFound))
		rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
		require.ErrorIs(t, err, ErrPartial)
		assert.Equal(t, 404, rep.HTTPStatus)
		assert.NotContains(t, strings.Join(rep.Notes, " "), "still due")
		assert.Len(t, r.readTimes(), 2)
	})
}

func TestHTTPPollWaitSignsEveryRead(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	seedPath, _, keyid := seedFile(t, 7)
	answer := answerFor(t, f.key, f.octets)
	var mu sync.Mutex
	var verdicts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got, err := verifyRequestSignature(req, nil, time.Now())
		mu.Lock()
		verdicts = append(verdicts, fmt.Sprint(err == nil && got == keyid))
		n := len(verdicts)
		mu.Unlock()
		if n < 3 {
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write(answer)
	}))
	t.Cleanup(srv.Close)
	rep, err := f.run(t, "poll", "--location", srv.URL+"/s", "--wait", "--signing-key-file", seedPath)
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Equal(t, []string{"true", "true", "true"}, verdicts)
}

func TestHTTPPollWithoutWaitStaysASingleRead(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	r := newStatusResponder(t, clock, pending204("5"))
	_, err := f.run(t, "poll", "--location", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.Len(t, r.readTimes(), 1)
	assert.Empty(t, clock.sleeps)
}

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"0": now, "120": now.Add(2 * time.Minute),
		"Sat, 19 Dec 2026 00:05:00 GMT": now.Add(5 * time.Minute),
	} {
		got, ok := parseRetryAfter(in, now)
		assert.True(t, ok, in)
		assert.True(t, want.Equal(got), in)
	}
	for _, bad := range []string{"", "soon", "-5", "1.5"} {
		_, ok := parseRetryAfter(bad, now)
		assert.False(t, ok, bad)
	}
}

func TestHTTPRetryAfterHandoffKeepsFractionalSeconds(t *testing.T) {
	t.Parallel()
	start := pollWindowStart.Add(500 * time.Millisecond)
	clock := fakePollClock(t, start)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Location", "/evidence/status")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusAccepted)
	})
	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	require.Equal(t, "2026-12-19T00:00:01.5Z", rep.RetryAfter)
	s := newStatusResponder(t, clock, answer200(answerFor(t, f.key, f.octets)))
	_, err = f.run(t, "poll", "--location", s.URL, "--wait", "--not-before", rep.RetryAfter)
	require.NoError(t, err)
	assert.Equal(t, []time.Time{start.Add(time.Second)}, s.readTimes(), "the first read is not a fraction of a second early")
}

func TestHTTPPollWaitTakesTheFinalReadWhenTheWindowClosesDuringTheLastCappedRead(t *testing.T) {
	t.Parallel()
	deadline := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	clock := fakePollClock(t, deadline.Add(-time.Second))
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	answer := answerFor(t, f.key, f.octets)
	closeWindow := func(w http.ResponseWriter) { // the window closes while this read is answered
		clock.mu.Lock()
		clock.now = deadline.Add(time.Second)
		clock.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
	r := newStatusResponder(t, clock, closeWindow, answer200(answer))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait", "--max-retries", "1")
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status, "the cap did not skip the final read")
	assert.Len(t, r.readTimes(), 2)
}

func TestHTTPPollWaitReportsAFinalReadTheInterruptStoppedAsStillDue(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)) // the window has closed
	f := newHTTPAskFixture(t)
	r := newStatusResponder(t, clock, pending204(""))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rep := &httpAskReport{}
	err := pollWait(ctx, rep, r.URL, evidencerequest.MediaTypeJSON, f.output, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), time.Time{}, 8, nil, true, clock.ops())
	require.NoError(t, err)
	assert.Equal(t, httpPending, rep.Status)
	assert.Contains(t, strings.Join(rep.Notes, " "), "still due")
	assert.Empty(t, r.readTimes())
}

func TestHTTPSigningKeyFlagGivenEmptyIsRefusedNotSentUnsigned(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newSignedResponder(t, "", nil, false)
	for _, verb := range []string{"ask", "poll"} {
		args := []string{verb, "--signing-key-file", ""}
		if verb == "ask" {
			args = append(args, "--origin", r.URL)
		} else {
			args = append(args, "--location", r.URL+"/s")
		}
		_, err := f.run(t, args[0], args[1:]...)
		require.Error(t, err, verb)
		assert.Contains(t, err.Error(), "--signing-key-file is empty", verb)
	}
	assert.Empty(t, r.log(), "nothing was sent")
}

func TestHTTPSignedRequestNeedsTheNonceTheRequestParserReads(t *testing.T) {
	f := newHTTPAskFixture(t)
	require.NoError(t, requireNonce(f.octets))
	renamed := []byte(strings.Replace(string(f.octets), `"nonce"`, `"Nonce"`, 1))
	require.Error(t, requireNonce(renamed), "a differently-cased member is no nonce")
	require.Error(t, requireNonce([]byte(`{"nonce":""}`)))
}

func TestHTTPSignedTargetUsesTheASCIIHostNetHTTPWrites(t *testing.T) {
	u, err := url.Parse("https://bücher.example:8443/x?q=1")
	require.NoError(t, err)
	assert.Equal(t, "https://xn--bcher-kva.example:8443/x?q=1", httpsig.TargetURI(u))
	for in, want := range map[string]string{
		"https://plain.example/x":            "https://plain.example/x",
		"https://Seller.Example./x":          "https://Seller.Example./x", // an ASCII name keeps its case, as net/http writes it
		"https://www.GÖPHER.com:9/x":         "https://www.xn--GPHER-1oa.com:9/x",
		"http://[fe80::1%25en0]:8080/status": "http://[fe80::1]:8080/status", // the zone is dropped, as on the wire
		"https://[::1]:8443":                 "https://[::1]:8443/",
	} {
		u, err := url.Parse(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, httpsig.TargetURI(u), in)
	}
}

type cancelOnReadBody struct{ cancel func() }

func (b cancelOnReadBody) Read([]byte) (int, error) { b.cancel(); return 0, context.Canceled }
func (cancelOnReadBody) Close() error               { return nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPPollWaitFinalReadThatGotAStatusBeforeTheInterruptIsNotStillDue(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)) // the window has closed
	f := newHTTPAskFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	ops := clock.ops()
	ops.client = func(bool) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			// the 404 arrives, then the interrupt cuts the body read
			return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: cancelOnReadBody{cancel}}, nil
		})}
	}
	rep := &httpAskReport{}
	require.NoError(t, pollWait(ctx, rep, "http://status.invalid/s", evidencerequest.MediaTypeJSON, f.output, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), time.Time{}, 8, nil, true, ops))
	assert.Equal(t, 404, rep.HTTPStatus)
	assert.NotContains(t, strings.Join(rep.Notes, " "), "still due", "the final read got its answer")
}

func TestHTTPPollWaitRetriesADroppedConnectionBeforeTheWindowCloses(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, pollWindowStart)
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	answer := answerFor(t, f.key, f.octets)
	drop := func(w http.ResponseWriter) { // close the connection with no response
		hj, _, _ := w.(http.Hijacker).Hijack()
		_ = hj.Close()
	}
	r := newStatusResponder(t, clock, drop, drop, answer200(answer))
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.NoError(t, err)
	assert.Equal(t, httpAnswered, rep.Status)
	assert.Len(t, r.readTimes(), 3, "two dropped connections were retried, and count toward the cap")
}

func TestHTTPPollWaitDroppedConnectionOnTheFinalReadEndsTheRun(t *testing.T) {
	t.Parallel()
	clock := fakePollClock(t, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)) // the window has closed
	f := newHTTPAskFixture(t)
	f.ops = clock.ops()
	drop := func(w http.ResponseWriter) { hj, _, _ := w.(http.Hijacker).Hijack(); _ = hj.Close() }
	r := newStatusResponder(t, clock, drop)
	rep, err := f.run(t, "poll", "--location", r.URL, "--wait")
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, httpPending, rep.Status)
	assert.Len(t, r.readTimes(), 1)
}

func TestHTTPUnsignedPollHintsAtSigningOn401And403And404(t *testing.T) {
	t.Parallel()
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			f := newHTTPAskFixture(t)
			clock := fakePollClock(t, pollWindowStart)
			f.ops = clock.ops()
			r := newStatusResponder(t, clock, statusOnly(code))
			rep, err := f.run(t, "poll", "--location", r.URL)
			require.ErrorIs(t, err, ErrPartial)
			assert.Contains(t, strings.Join(rep.Notes, " "), "--signing-key-file")
		})
	}
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusNotFound) })
	rep, err := f.run(t, "ask", "--origin", r.URL)
	require.ErrorIs(t, err, ErrPartial)
	assert.NotContains(t, strings.Join(rep.Notes, " "), "--signing-key-file", "a 404 on the POST is a wrong URL more than missing auth")
}

// The flag help says what the code does at both limits: a Retry-After or
// --not-before past the window is cut to just after it, and --max-retries ends
// the run with the window still open and the final read left to the caller.
func TestHTTPPollWaitHelpNamesTheWindowAndTheCapLimits(t *testing.T) {
	t.Parallel()
	poll := httpPollCommand(httpOps{})
	wait := poll.Flags().Lookup("wait")
	notBefore := poll.Flags().Lookup("not-before")
	require.NotNil(t, wait)
	require.NotNil(t, notBefore)
	for _, want := range []string{
		"any status other than 204 (such as a 401, 404 or 5xx), ends the run; if none does, the final read is taken just after the window closes",
		"a time past the window is cut to just after it",
		"After --max-retries reads that find nothing while the window is still open, it stops and leaves the final read to you",
	} {
		assert.Contains(t, wait.Usage, want)
	}
	assert.Contains(t, notBefore.Usage, "a time past the window is cut to just after it")
}

func TestHTTPPollWaitRefusesPrivateAddressWithoutOptIn(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })

	f := newHTTPAskFixture(t)
	req := requestWith(t, "poll-wait-private", time.Now().UTC().Add(time.Hour))
	require.NoError(t, os.WriteFile(f.request, req, 0o600))
	target := "https://" + ln.Addr().String() + "/s"
	out, err := invokeHTTP(t, httpOps{}, "http", "poll", "--request", f.request, "--location", target, "--output", f.output, "--wait", "--max-retries", "1")
	require.ErrorIs(t, err, ErrPartial, out)
	var rep httpAskReport
	require.NoError(t, json.Unmarshal([]byte(out), &rep), out)
	assert.Equal(t, httpPending, rep.Status)
	assert.Contains(t, rep.Why, "not a public address")
	assert.Zero(t, conns.Load(), "the private-address guard refused before any connection reached the server")
	assert.NoFileExists(t, f.output)
}

func TestHTTPAskDefaultProxyFromEnvironment(t *testing.T) {
	t.Parallel()
	addr, hits := fakeProxy(t)
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), exe, "-test.v", "-test.run=^TestHTTPAskDefaultProxyFromEnvironmentHelper$")
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY":
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(cmd.Env,
		"CAPSULE_TEST_PROXY_HELPER=1",
		"HTTPS_PROXY=http://"+addr,
		"NO_PROXY=10.0.0.1",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	got := hits()
	require.Len(t, got, 1, "only the non-NO_PROXY request should reach the proxy: %v", got)
	assert.True(t, strings.HasPrefix(got[0], "CONNECT proxied.invalid:443"), got[0])
}

func TestHTTPAskDefaultProxyFromEnvironmentHelper(t *testing.T) {
	if os.Getenv("CAPSULE_TEST_PROXY_HELPER") != "1" {
		return
	}
	req := requestWith(t, "proxy-env", time.Date(2030, 12, 20, 0, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Not in NO_PROXY: default httpAskClientFor(false) routes via HTTPS_PROXY
	// (exempt from the private-address guard), receiving fakeProxy's 407.
	proxied, err := HTTPAsk(ctx, req, HTTPEndpoint{RequestURL: "https://proxied.invalid/evidence/request"}, HTTPAskOptions{})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskPending, proxied.Status)
	assert.Contains(t, proxied.Why, "Proxy Authentication Required")

	// Listed in NO_PROXY: default httpAskClientFor(false) bypasses HTTPS_PROXY
	// and dials directly through the private-address guard.
	direct, err := HTTPAsk(ctx, req, HTTPEndpoint{RequestURL: "https://10.0.0.1/evidence/request"}, HTTPAskOptions{})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskPending, direct.Status)
	assert.Contains(t, direct.Why, "not a public address")
}
