// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests of the exported HTTPAsk, the function `http ask` calls. The verb's own
// tests (httpask_test.go) cover the verb's report and exit status.

func (r *httpResponder) postCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.posted)
}

// A reply of exactly the caller's limit is read, and one byte over is refused
// with an input error that names the caller's limit.
func TestHTTPAskExportReadLimitIsExact(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)
	r := newHTTPResponder(t, goodManifest, reply200(answer))
	endpoint := HTTPEndpoint{RequestURL: r.URL + "/evidence/request"}

	res, err := HTTPAsk(t.Context(), f.octets, endpoint, HTTPAskOptions{MaxReplyBytes: len(answer), AllowPrivateNetwork: true})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskAnswered, res.Status)
	assert.Equal(t, "envelope", res.Outcome)
	assert.Equal(t, answer, res.Reply)
	assert.Equal(t, endpoint.RequestURL, res.RequestURL)

	_, err = HTTPAsk(t.Context(), f.octets, endpoint, HTTPAskOptions{MaxReplyBytes: len(answer) - 1, AllowPrivateNetwork: true})
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, err.Error(), "larger than "+strconv.Itoa(len(answer)-1)+" bytes")
}

// The limit also bounds the manifest read; a manifest over it ends discovery
// before anything is posted.
func TestHTTPAskExportReadLimitBoundsTheManifest(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200([]byte(`{"error":"x"}`)))
	size := len(goodManifest(r.URL))

	res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: r.URL}, HTTPAskOptions{MaxReplyBytes: size, AllowPrivateNetwork: true})
	require.NoError(t, err)
	assert.Equal(t, r.URL+"/evidence/request", res.RequestURL, "a manifest of exactly the limit is read")
	assert.Equal(t, 1, r.postCount())

	_, err = HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: r.URL}, HTTPAskOptions{MaxReplyBytes: size - 1, AllowPrivateNetwork: true})
	require.ErrorIs(t, err, ErrNoAnswer)
	assert.Equal(t, 1, r.postCount(), "no POST after a failed discovery")
}

func TestHTTPAskExportRefusesBadOptionsAndEndpoints(t *testing.T) {
	f := newHTTPAskFixture(t)
	r := newHTTPResponder(t, goodManifest, reply200(nil))
	url := r.URL + "/evidence/request"
	for name, c := range map[string]struct {
		ep   HTTPEndpoint
		opts HTTPAskOptions
	}{
		"neither":           {HTTPEndpoint{}, HTTPAskOptions{AllowPrivateNetwork: true}},
		"both":              {HTTPEndpoint{Origin: r.URL, RequestURL: url}, HTTPAskOptions{AllowPrivateNetwork: true}},
		"negative limit":    {HTTPEndpoint{RequestURL: url}, HTTPAskOptions{MaxReplyBytes: -1, AllowPrivateNetwork: true}},
		"limit at MaxInt":   {HTTPEndpoint{RequestURL: url}, HTTPAskOptions{MaxReplyBytes: math.MaxInt, AllowPrivateNetwork: true}},
		"credentials":       {HTTPEndpoint{RequestURL: "http://u:p@" + strings.TrimPrefix(r.URL, "http://") + "/x"}, HTTPAskOptions{AllowPrivateNetwork: true}},
		"unsupported":       {HTTPEndpoint{RequestURL: "ftp://example.test/x"}, HTTPAskOptions{AllowPrivateNetwork: true}},
		"plain http, no ok": {HTTPEndpoint{RequestURL: url}, HTTPAskOptions{}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := HTTPAsk(t.Context(), f.octets, c.ep, c.opts)
			require.ErrorIs(t, err, ErrInput)
		})
	}
	assert.Zero(t, r.postCount())

	// The largest accepted limit is one below math.MaxInt: the read bound plus
	// one byte must not overflow.
	f2 := newHTTPAskFixture(t)
	answer := answerFor(t, f2.key, f2.octets)
	r2 := newHTTPResponder(t, goodManifest, reply200(answer))
	res, err := HTTPAsk(t.Context(), f2.octets, HTTPEndpoint{RequestURL: r2.URL + "/evidence/request"}, HTTPAskOptions{MaxReplyBytes: math.MaxInt - 1, AllowPrivateNetwork: true})
	require.NoError(t, err)
	assert.Equal(t, answer, res.Reply)
}

// A redirect is never followed, on the manifest read or on the POST: the
// address the redirect names receives nothing.
func TestHTTPAskExportRefusesRedirects(t *testing.T) {
	f := newHTTPAskFixture(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)

	t.Run("post", func(t *testing.T) {
		r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", target.URL+"/x")
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: r.URL}, HTTPAskOptions{AllowPrivateNetwork: true})
		require.NoError(t, err)
		assert.Equal(t, HTTPAskPending, res.Status, "a redirect is not a reply")
		assert.Empty(t, res.Reply)
		assert.Zero(t, hits.Load())
	})
	t.Run("manifest", func(t *testing.T) {
		moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			http.Redirect(w, req, target.URL+wellKnownManifest, http.StatusFound)
		}))
		t.Cleanup(moved.Close)
		_, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: moved.URL}, HTTPAskOptions{AllowPrivateNetwork: true})
		require.ErrorIs(t, err, ErrNoAnswer)
		assert.Zero(t, hits.Load())
	})
}

// A manifest's request_url is held to the same rules as an endpoint's: one that
// is plain http or names credentials is refused unless the call opted in.
func TestHTTPAskExportHoldsTheManifestRequestURLToTheSameRules(t *testing.T) {
	for name, requestURL := range map[string]string{
		"plain http":  "http://10.0.0.5/evidence/request",
		"credentials": "https://u:p@responder.test/evidence/request",
		"fragment":    "https://responder.test/evidence/request#x",
	} {
		t.Run(name, func(t *testing.T) {
			manifest := `{"bindings":["http"],"request_url":"` + requestURL + `"}`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
				_, _ = w.Write([]byte(manifest))
			}))
			t.Cleanup(srv.Close)
			base, _ := url.Parse(srv.URL)
			_, _, _, err := manifestRequestURL(t.Context(), httpAskClientFor(true), base, false, maxHTTPReplyBytes)
			require.ErrorIs(t, err, ErrInput)
		})
	}
}

// Without the opt-in a loopback endpoint is refused at the dial, after name
// resolution, for https as well as plain http; with it the dial is made.
func TestHTTPAskExportLocalNetworkOptIn(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)

	plain := newHTTPResponder(t, goodManifest, reply200(answer))
	_, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{RequestURL: plain.URL + "/evidence/request"}, HTTPAskOptions{})
	require.ErrorIs(t, err, ErrInput, "plain http needs the opt-in")
	assert.Zero(t, plain.postCount())
	res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{RequestURL: plain.URL + "/evidence/request"}, HTTPAskOptions{AllowPrivateNetwork: true})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskAnswered, res.Status)

	var tlsHits atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { tlsHits.Add(1) }))
	t.Cleanup(secure.Close)
	endpoint := HTTPEndpoint{RequestURL: secure.URL + "/evidence/request"}

	res, err = HTTPAsk(t.Context(), f.octets, endpoint, HTTPAskOptions{})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskPending, res.Status)
	assert.Contains(t, res.Why, "not a public address", "the dial itself is refused")

	res, err = HTTPAsk(t.Context(), f.octets, endpoint, HTTPAskOptions{AllowPrivateNetwork: true})
	require.NoError(t, err)
	assert.Equal(t, HTTPAskPending, res.Status)
	assert.NotContains(t, res.Why, "not a public address", "with the opt-in the dial is made (the test server's certificate is then untrusted)")
	assert.Zero(t, tlsHits.Load(), "an untrusted certificate stops the request before it is handled")
}

// A call that did not opt in stays restrictive while another verb has lifted
// the process-wide switch, and two calls with opposite options do not affect
// each other (run with -race).
func TestHTTPAskExportOptInIsPerCall(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)
	plain := newHTTPResponder(t, goodManifest, reply200(answer))
	secure := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(secure.Close)

	old := allowPrivateAddresses
	allowPrivateAddresses = true
	t.Cleanup(func() { allowPrivateAddresses = old })

	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, err := HTTPAsk(context.Background(), f.octets, HTTPEndpoint{RequestURL: plain.URL + "/evidence/request"}, HTTPAskOptions{AllowPrivateNetwork: true})
			if err != nil || res.Status != HTTPAskAnswered {
				errs <- "opted-in call: " + res.Status + " " + errString(err)
			}
		}()
		go func() {
			defer wg.Done()
			res, err := HTTPAsk(context.Background(), f.octets, HTTPEndpoint{RequestURL: secure.URL + "/evidence/request"}, HTTPAskOptions{})
			if err != nil || !strings.Contains(res.Why, "not a public address") {
				errs <- "restrictive call: " + res.Why + " " + errString(err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A proxied manifest read must not exempt a later direct POST from the guard:
// the export's client routes per request like the verb's.
func TestHTTPAskExportProxyChoiceIsPerRequest(t *testing.T) {
	addr, _ := fakeProxy(t)
	proxyURL, err := url.Parse("http://" + addr)
	require.NoError(t, err)
	old := httpProxyFunc
	t.Cleanup(func() { httpProxyFunc = old })
	httpProxyFunc = func(r *http.Request) (*url.URL, error) {
		if r.Method == http.MethodGet {
			return proxyURL, nil
		}
		return nil, nil
	}
	client := httpAskClientFor(false)
	ex := httpDo(t.Context(), client, http.MethodGet, "http://"+addr+"/x", "", nil, "application/json", nil)
	require.NoError(t, ex.err)
	assert.Equal(t, http.StatusProxyAuthRequired, ex.status)
	ex = httpDo(t.Context(), client, http.MethodPost, "http://"+addr+"/x", "application/json", strings.NewReader("{}"), "application/json", nil)
	require.Error(t, ex.err, "a direct dial to a private address is refused")
}

// The three outcomes, a deferred answer, and the bytes kept for each.
func TestHTTPAskExportOutcomes(t *testing.T) {
	f := newHTTPAskFixture(t)
	answer := answerFor(t, f.key, f.octets)
	opts := HTTPAskOptions{AllowPrivateNetwork: true}

	t.Run("answered with a drafts signal", func(t *testing.T) {
		r := newHTTPResponder(t, goodManifest, reply200(answer))
		res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: r.URL}, opts)
		require.NoError(t, err)
		assert.Equal(t, HTTPAskAnswered, res.Status)
		assert.Equal(t, http.StatusOK, res.HTTPStatus)
		assert.Equal(t, evidencerequest.MediaTypeJSON, res.ContentType)
		assert.Equal(t, []string{"draft-mih-agent-evidence-request-04"}, res.Drafts)
		assert.Equal(t, f.octets, func() []byte { r.mu.Lock(); defer r.mu.Unlock(); return r.posted[0] }())
	})
	t.Run("invalid reply keeps its bytes", func(t *testing.T) {
		bad := []byte(`{"artifact_digest":"00","reason":"policy_declined"}`)
		r := newHTTPResponder(t, goodManifest, reply200(bad))
		res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{Origin: r.URL}, opts)
		require.NoError(t, err)
		assert.Equal(t, HTTPAskInvalidReply, res.Status)
		assert.Equal(t, bad, res.Reply)
	})
	t.Run("not a reply is pending and carries no bytes", func(t *testing.T) {
		for name, h := range map[string]func(http.ResponseWriter, []byte){
			"403": func(w http.ResponseWriter, _ []byte) { w.WriteHeader(http.StatusForbidden) },
			"200 html": func(w http.ResponseWriter, _ []byte) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html></html>"))
			},
			"oversized 403": func(w http.ResponseWriter, _ []byte) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(make([]byte, 64))
			},
		} {
			r := newHTTPResponder(t, goodManifest, h)
			res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{RequestURL: r.URL + "/evidence/request"}, HTTPAskOptions{MaxReplyBytes: 16, AllowPrivateNetwork: true})
			require.NoError(t, err, name)
			assert.Equal(t, HTTPAskPending, res.Status, name)
			assert.Empty(t, res.Reply, name)
			assert.Empty(t, res.Outcome, name)
		}
	})
	t.Run("202 is pending with its Location and Retry-After", func(t *testing.T) {
		r := newHTTPResponder(t, goodManifest, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", "/evidence/status")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write(make([]byte, 64)) // over the limit below: the Location survives
		})
		res, err := HTTPAsk(t.Context(), f.octets, HTTPEndpoint{RequestURL: r.URL + "/evidence/request"}, HTTPAskOptions{MaxReplyBytes: 16, AllowPrivateNetwork: true})
		require.NoError(t, err)
		assert.Equal(t, HTTPAskPending, res.Status)
		assert.Equal(t, r.URL+"/evidence/status", res.Location)
		assert.NotEmpty(t, res.RetryAfter)
		assert.Empty(t, res.Reply)
	})
}

// publicOnly keeps its behavior: it still honors the process-wide switch, and
// checkPublicAddress never does.
func TestPublicOnlyWrapsTheUnconditionalCheck(t *testing.T) {
	old := allowPrivateAddresses
	t.Cleanup(func() { allowPrivateAddresses = old })

	allowPrivateAddresses = false
	assert.NoError(t, publicOnly("tcp", "8.8.8.8:443", nil))
	assert.Error(t, publicOnly("tcp", "127.0.0.1:1", nil))
	assert.Error(t, publicOnly("tcp", "10.0.0.1:1", nil))

	allowPrivateAddresses = true
	assert.NoError(t, publicOnly("tcp", "10.0.0.1:1", nil), "the switch lifts publicOnly")
	assert.Error(t, checkPublicAddress("10.0.0.1:1"), "and never the unconditional check")
	assert.Error(t, checkPublicAddress("[::1]:1"))
	assert.NoError(t, checkPublicAddress("8.8.8.8:443"))
}

// A manifest that names an https request_url on a private address passes URL
// validation (it is https) and is then refused by the dial guard, with no
// request sent. The two steps are run on their own because an end-to-end run
// needs a public https origin to read the manifest from.
func TestHTTPAskExportManifestTargetOnAPrivateAddressIsRefusedAtTheDial(t *testing.T) {
	var hits atomic.Int32
	private := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(private.Close)
	manifest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", evidencerequest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"bindings":["http"],"request_url":"` + private.URL + `/evidence/request"}`))
	}))
	t.Cleanup(manifest.Close)
	origin, err := url.Parse(manifest.URL)
	require.NoError(t, err)

	target, _, _, err := manifestRequestURL(t.Context(), httpAskClientFor(true), origin, false, maxHTTPReplyBytes)
	require.NoError(t, err, "an https request_url passes URL validation")
	assert.Equal(t, private.URL+"/evidence/request", target)

	ex := httpDoLimit(t.Context(), httpAskClientFor(false), http.MethodPost, target, evidencerequest.MediaTypeJSON, strings.NewReader("{}"), evidencerequest.MediaTypeJSON, nil, maxHTTPReplyBytes)
	require.Error(t, ex.err)
	assert.Contains(t, ex.err.Error(), "not a public address")
	assert.Zero(t, hits.Load())
}
