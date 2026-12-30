// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/spf13/cobra"
)

// This file is the HTTP carriage of an evidence request: Evidence Request -05,
// "HTTP API" and "Carriage Rules" (agent-action-capsule
// spec/draft-mih-agent-evidence-request-05.md, commit d876d296). It moves
// bytes and classifies what comes back; it signs and judges nothing. The reply
// is recorded with the existing `request --response`, and an absence with
// `request --absent-until`, so nothing here is a second recorder.

const (
	// wellKnownManifest is the registered well-known URI of the manifest
	// (RFC 8615; the draft's "Discovery: the Manifest").
	wellKnownManifest = "/.well-known/evidence-manifest"
	// maxHTTPReplyBytes bounds one reply or manifest read, and is the most
	// `request --response` reads (MaxInput), so a reply this verb reports as
	// answered is one the recorder can read.
	maxHTTPReplyBytes = MaxInput
	httpAskTimeout    = 60 * time.Second
)

// Statuses of an HTTP exchange. Only answered carries a reply to record.
const (
	httpAnswered = "answered"
	// httpPending: nothing in the reply position arrived. It is never a
	// refusal, and the request stays pending until its deadline (draft,
	// "Asking": "Not a reply").
	httpPending = "pending"
	// httpInvalidReply: a reply in the reply position whose bytes fail the
	// reply rules. It was received, so it is never routed to an absence.
	httpInvalidReply = "invalid_reply"
)

type httpAskReport struct {
	Status        string   `json:"status"`
	RequestURL    string   `json:"request_url"`
	RequestDigest string   `json:"request_digest"`
	HTTPStatus    int      `json:"http_status,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	Outcome       string   `json:"outcome,omitempty"`
	ReplyDigest   string   `json:"reply_digest,omitempty"`
	Output        string   `json:"output,omitempty"`
	Why           string   `json:"why,omitempty"`
	Location      string   `json:"location,omitempty"`
	RetryAfter    string   `json:"retry_after,omitempty"`
	Drafts        []string `json:"manifest_drafts,omitempty"`
	Profiles      []string `json:"manifest_profiles,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// errReplyTooLarge: the body is larger than the read limit (by default the
// recorder's, MaxInput). It is a read failure to report, not a missing reply:
// an absence would be wrong.
var errReplyTooLarge = fmt.Errorf("the response is larger than %d bytes, the most `request --response` reads", maxHTTPReplyBytes)

// replyTooLargeError is errReplyTooLarge for one call's limit.
type replyTooLargeError struct{ limit int }

func (e *replyTooLargeError) Error() string {
	if e.limit == maxHTTPReplyBytes {
		return errReplyTooLarge.Error()
	}
	return fmt.Sprintf("the response is larger than %d bytes, this call's read limit", e.limit)
}

func (e *replyTooLargeError) Is(target error) bool { return target == errReplyTooLarge }

// httpExchange is one response read, with no judgement yet.
type httpExchange struct {
	status      int
	contentType string
	location    string
	retryAfter  string
	body        []byte
	err         error
}

// routedTransport sends each request the way its own proxy choice says: with
// no proxy for the URL it dials directly through the public-address guard,
// with one it dials the configured proxy, which is not held to that guard (a
// proxy of your own network is the point of the proxy path). The choice is
// made per request, so a proxied manifest read never exempts a later direct
// POST.
type routedTransport struct {
	direct   *http.Transport
	plain    *net.Dialer
	proxy    func(*http.Request) (*url.URL, error)
	mu       sync.Mutex
	viaProxy map[string]*http.Transport
}

func (t *routedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u, err := t.proxy(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return t.direct.RoundTrip(r)
	}
	t.mu.Lock()
	tr := t.viaProxy[u.String()]
	if tr == nil {
		tr = &http.Transport{Proxy: http.ProxyURL(u), DialContext: t.plain.DialContext}
		t.viaProxy[u.String()] = tr
	}
	t.mu.Unlock()
	return tr.RoundTrip(r)
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach every
// transport this one routes to.
func (t *routedTransport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tr := range t.viaProxy {
		tr.CloseIdleConnections()
	}
}

// httpAskClientFor is the client of one HTTPAsk or poll call: its guard
// carries the call's own opt-in and never reads allowPrivateAddresses.
func httpAskClientFor(allowPrivate bool) *http.Client { return httpAskClientWith(allowPrivate, nil) }

// httpAskClientWith builds the client of an HTTP ask or poll call around a
// per-call private-network opt-in and proxy selector. Redirects are never
// followed: a redirect would carry the request to an address the asker never
// named, and a redirect is not a reply.
func httpAskClientWith(allowPrivate bool, proxy func(*http.Request) (*url.URL, error)) *http.Client {
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	guard := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if allowPrivate {
			return nil
		}
		return checkPublicAddress(address)
	}}
	return &http.Client{
		Timeout: httpAskTimeout,
		Transport: &routedTransport{
			direct:   &http.Transport{DialContext: guard.DialContext},
			plain:    &net.Dialer{Timeout: 10 * time.Second},
			proxy:    proxy,
			viaProxy: map[string]*http.Transport{},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// httpDo sends one request and reads at most maxHTTPReplyBytes of the body. A
// transport failure is returned in err and is not a reply.
func httpDo(ctx context.Context, client *http.Client, method, target, media string, body io.Reader, accept string, signer *httpSigner) httpExchange {
	return httpDoLimit(ctx, client, method, target, media, body, accept, signer, maxHTTPReplyBytes)
}

// httpDoLimit is httpDo with the caller's read limit (below math.MaxInt).
func httpDoLimit(ctx context.Context, client *http.Client, method, target, media string, body io.Reader, accept string, signer *httpSigner, limit int) httpExchange {
	var sent []byte
	if signer != nil && body != nil {
		// The digest covers exactly the bytes sent.
		var err error
		if sent, err = io.ReadAll(body); err != nil {
			return httpExchange{err: err}
		}
		body = bytes.NewReader(sent)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return httpExchange{err: err}
	}
	if signer != nil {
		signer.sign(req, sent)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		return httpExchange{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	// The headers are kept even when the body cannot be read: a 202's Location
	// is still the way to the final read.
	loc := ""
	if l, e := resp.Location(); e == nil {
		loc = l.String()
	}
	ex := httpExchange{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), location: loc, retryAfter: resp.Header.Get("Retry-After")}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		ex.err = err
		return ex
	}
	if len(data) > limit {
		ex.err = &replyTooLargeError{limit: limit}
		return ex
	}
	ex.body = data
	return ex
}

// requireHTTPURL checks a URL the asker will contact: an absolute http(s) URL
// with no credentials. Plain http is for a network of your own and needs
// --allow-private-network, which also lifts the public-address guard.
func requireHTTPURL(raw, what string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, InputError(what + " must be an absolute http(s) URL with no credentials or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowPrivate {
			return nil, InputError(what + " is plain http: the request would cross the network unprotected (--allow-private-network for a network of your own)")
		}
	default:
		return nil, InputError(what + " must be an https URL")
	}
	return u, nil
}

// classifyHTTPReply applies the carriage rules to one response in the reply
// position: Carriage Rules 5 and 6 and "Asking". Only a 200 whose
// Content-Type is exactly the request's media type, with bytes that are a
// reply, is a reply. Anything else leaves the request pending and is never a
// refusal: not a proxy's 403 or 407 page, not a 200 error object.
func classifyHTTPReply(ex httpExchange, media string) (status, outcome, why string) {
	switch {
	case ex.err != nil:
		return httpPending, "", "no response: " + ex.err.Error()
	case ex.status != http.StatusOK:
		return httpPending, "", fmt.Sprintf("HTTP %d is not a reply", ex.status)
	case ex.contentType != media:
		return httpPending, "", fmt.Sprintf("the Content-Type %q is not the request's %q", ex.contentType, media)
	}
	envelope, refusal, ok := topLevelReplyMarkers(ex.body)
	switch {
	case !ok:
		return httpPending, "", "the body is not a JSON object"
	case !envelope && !refusal:
		// An error object a proxy or a gateway wrote: a transport condition
		// ("Telling the Replies Apart": bytes carrying neither are not a reply).
		return httpPending, "", "the body is neither an envelope nor a refusal"
	case envelope && refusal:
		return httpInvalidReply, "", "the reply carries both artifact_digest and reason"
	}
	if _, err := evidencerequest.Decode(evidencerequest.Message{Octets: ex.body, MediaType: media}); err != nil {
		// A duplicate member name is a reply that failed verification (draft,
		// "Values"): received, so never an absence.
		return httpInvalidReply, "", err.Error()
	}
	if refusal {
		return httpAnswered, "refusal", ""
	}
	// Whether the reply verifies under the responder's key and the deployment's
	// profile is the recorder's to judge, `request --response`.
	return httpAnswered, "envelope", ""
}

// topLevelReplyMarkers reads which of artifact_digest and reason the object's
// own members name, tolerating a duplicate member name (which the strict
// decoder refuses); ok is false when the body is not a JSON object.
func topLevelReplyMarkers(body []byte) (envelope, refusal, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false, false, false
	}
	for dec.More() {
		key, err := dec.Token()
		name, isText := key.(string)
		if err != nil || !isText {
			return false, false, false
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return false, false, false
		}
		envelope = envelope || name == "artifact_digest"
		refusal = refusal || name == "reason"
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return false, false, false
	}
	return envelope, refusal, true
}

// fillReply finishes a report from a classified exchange and writes the reply
// bytes to output (create-only: the file is never one that already exists, so a
// reply cannot overwrite the request).
func fillReply(rep *httpAskReport, ex httpExchange, media, output string) error {
	// Only a response in the reply position is held to the recorder's size: a
	// proxy's large 403 page is still just not a reply.
	if errors.Is(ex.err, errReplyTooLarge) && ex.status == http.StatusOK && ex.contentType == media {
		return Hint(ErrInput, ex.err.Error())
	}
	rep.HTTPStatus, rep.ContentType = ex.status, ex.contentType
	rep.Status, rep.Outcome, rep.Why = classifyHTTPReply(ex, media)
	if rep.Status == httpPending {
		return nil
	}
	rep.ReplyDigest = requestDigest(ex.body)
	if err := AtomicFile(output, ex.body, false); err != nil {
		return err
	}
	rep.Output = output
	return nil
}

// finishHTTP prints the report and maps its status to the exit: an answer is
// success, a missing reply is the partial class every carriage uses for
// "pending", and a received invalid reply is an input problem to look at.
func finishHTTP(c *cobra.Command, rep *httpAskReport) error {
	if err := Output(c, rep); err != nil {
		return err
	}
	switch rep.Status {
	case httpPending:
		return ErrPartial
	case httpInvalidReply:
		return Hint(ErrInput, "the responder sent a reply that fails the reply rules; it is saved and is not an absence: "+rep.Why)
	}
	return nil
}

// outputIsNew refuses an --output that exists, before anything is sent: the
// reply is never written over a request, an earlier reply or any other file.
func outputIsNew(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return InputError(path + " exists: --output is a new file, the reply is never written over another")
	} else if !errors.Is(err, os.ErrNotExist) {
		return InputError("--output cannot be used: " + err.Error())
	}
	// The reply arrives once and is not asked for again: a directory that
	// cannot hold it is found before the request is sent.
	dir := filepath.Dir(path)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return InputError("--output's directory " + dir + " does not exist or is not a directory")
	}
	probe, err := os.CreateTemp(dir, ".capsule-probe-*")
	if err != nil {
		return InputError("--output's directory cannot be written: " + err.Error())
	}
	_ = probe.Close()
	return os.Remove(probe.Name())
}

func httpMediaFlag(c *cobra.Command) (string, error) {
	media, _ := c.Flags().GetString("media-type")
	if media != evidencerequest.MediaTypeJSON {
		return "", InputError("--media-type is application/json: the recorder `request --response` reads JSON, so a CBOR reply has no way to be recorded yet")
	}
	return media, nil
}

// manifestRequestURL reads the manifest at origin and returns its request_url
// and the version signals it states (draft, "Discovery: the Manifest").
func manifestRequestURL(ctx context.Context, client *http.Client, origin *url.URL, allowPrivate bool, limit int) (target string, drafts, profiles []string, err error) {
	u := *origin
	u.Path, u.RawQuery = wellKnownManifest, ""
	ex := httpDoLimit(ctx, client, http.MethodGet, u.String(), "", nil, evidencerequest.MediaTypeJSON, nil, limit)
	if ex.err != nil {
		return "", nil, nil, Hint(ErrNoAnswer, "the manifest could not be read: "+ex.err.Error())
	}
	if ex.status != http.StatusOK {
		return "", nil, nil, Hint(ErrNoAnswer, fmt.Sprintf("the manifest request answered HTTP %d", ex.status))
	}
	if ex.contentType != evidencerequest.MediaTypeJSON {
		return "", nil, nil, Hint(ErrNoAnswer, fmt.Sprintf("the manifest's Content-Type %q is not application/json", ex.contentType))
	}
	// The strict decoder refuses a duplicate member, so one request_url decides
	// where the request goes; member names match exactly.
	root, err := evidencerequest.Decode(evidencerequest.Message{Octets: ex.body, MediaType: evidencerequest.MediaTypeJSON})
	fields, isMap := root.(map[string]any)
	if err != nil || !isMap {
		return "", nil, nil, Hint(ErrNoAnswer, "the manifest is not a well-formed JSON object")
	}
	for _, name := range []string{"bindings", "drafts", "profiles"} {
		if v, present := fields[name]; present && v == nil {
			return "", nil, nil, Hint(ErrNoAnswer, "the manifest's "+name+" is null: the manifest is malformed")
		}
	}
	bindings, ok := manifestTokens(fields["bindings"])
	if !ok {
		return "", nil, nil, Hint(ErrNoAnswer, "the manifest's bindings are not text strings: the manifest is malformed")
	}
	requestURL, _ := fields["request_url"].(string)
	if !slices.Contains(bindings, "http") {
		return "", nil, nil, InputError("the manifest's bindings do not list http: this responder is not asked over HTTP here")
	}
	if requestURL == "" {
		return "", nil, nil, InputError("the manifest lists http but names no request_url")
	}
	resolved, err := origin.Parse(requestURL)
	if err != nil {
		return "", nil, nil, InputError("the manifest's request_url is not a URL")
	}
	if _, err := requireHTTPURL(resolved.String(), "the manifest's request_url", allowPrivate); err != nil {
		return "", nil, nil, err
	}
	drafts, okD := manifestTokens(fields["drafts"])
	profiles, okP := manifestTokens(fields["profiles"])
	if !okD || !okP {
		return "", nil, nil, Hint(ErrNoAnswer, "the manifest's drafts or profiles are not text strings: the manifest is malformed")
	}
	return resolved.String(), drafts, profiles, nil
}

// manifestTokens reads a manifest member that is a text string or an array of
// text strings; anything else reads as absent.
func manifestTokens(v any) (tokens []string, ok bool) {
	if v == nil {
		return nil, true
	}
	if text, isText := v.(string); isText {
		return []string{text}, true
	}
	list, isList := v.([]any)
	if !isList {
		return nil, false
	}
	for _, e := range list {
		text, isText := e.(string)
		if !isText {
			return nil, false
		}
		tokens = append(tokens, text)
	}
	return tokens, true
}

// Outcomes of HTTPAsk, the Status of a result. Only HTTPAskAnswered and
// HTTPAskInvalidReply carry reply bytes.
const (
	HTTPAskAnswered     = httpAnswered
	HTTPAskPending      = httpPending
	HTTPAskInvalidReply = httpInvalidReply
)

// HTTPEndpoint names where to send a request: exactly one of Origin (the
// responder's origin, whose manifest names the request URL) or RequestURL.
type HTTPEndpoint struct {
	Origin     string
	RequestURL string
}

// HTTPAskOptions are the caller's choices.
type HTTPAskOptions struct {
	// MaxReplyBytes bounds the manifest read and the reply read: a body of
	// exactly this many bytes is read, one byte more is refused. Zero means
	// MaxInput, the most `request --response` reads; a caller whose store
	// reads less passes its own limit. A negative value, or one at or above
	// math.MaxInt, is refused.
	MaxReplyBytes int
	// AllowPrivateNetwork reaches plain http and loopback, private and
	// link-local hosts, for a network of your own. It is this call's own
	// choice and does not read or set any process-wide state. A configured
	// HTTP(S) proxy is always reachable.
	AllowPrivateNetwork bool

	signer *httpSigner // set by the `http ask` verb only
	ops    *httpOps    // set by tests via httpCommandsWith
}

// HTTPAskResult is what one HTTPAsk call found.
type HTTPAskResult struct {
	// Status is HTTPAskAnswered, HTTPAskPending (nothing in the reply position
	// arrived, or the answer was deferred with a 202) or HTTPAskInvalidReply (a
	// reply that fails the reply rules: received, so never an absence).
	Status string
	// Reply is the response body when Status is answered or invalid_reply.
	Reply []byte
	// RequestURL is the URL the request was sent to: the endpoint's, or the
	// manifest's request_url.
	RequestURL  string
	HTTPStatus  int
	ContentType string
	// Outcome is "envelope" or "refusal" for an answered reply.
	Outcome string
	// Why says why a result is pending or invalid.
	Why string
	// Location and RetryAfter (RFC 3339) come from a 202.
	Location   string
	RetryAfter string
	// Drafts and Profiles are the manifest's version signals (Origin only).
	Drafts   []string
	Profiles []string
}

// HTTPAsk sends one Evidence Request over the HTTP API and classifies what
// comes back: Evidence Request -05 (agent-action-capsule spec/draft-mih-agent-
// evidence-request-05.md, d115c48f) "HTTP API" (Discovery: the Manifest and
// Asking) and "Carriage Rules". It moves bytes and judges nothing: whether a
// reply verifies is the caller's, for example store.VerifyRecordPayloadReply.
//
// The checks are the `http ask` verb's, which calls this function: https only
// (plain http only with AllowPrivateNetwork), no credentials in a URL, a
// manifest's request_url held to the same rules, no private destination
// without AllowPrivateNetwork (a direct connection is checked after name
// resolution; with a configured HTTP(S) proxy the proxy resolves and reaches
// the destination, so its policy applies there), no redirects,
// reads bounded by MaxReplyBytes, and only a 200 whose Content-Type is the
// request's media type with reply bytes is a reply; anything else is pending.
//
// request holds the request octets as JSON (application/json, the media type
// the recorder reads); they are sent as given and labelled as such.
//
// Errors are the verb's: an input problem (ErrInput) for a bad endpoint,
// options or an oversized reply in the reply position, and ErrNoAnswer when
// discovery found no usable manifest.
func HTTPAsk(ctx context.Context, request []byte, endpoint HTTPEndpoint, opts HTTPAskOptions) (HTTPAskResult, error) {
	if (endpoint.Origin == "") == (endpoint.RequestURL == "") {
		return HTTPAskResult{}, InputError("exactly one of the endpoint's Origin (whose manifest names the request URL) or RequestURL is required")
	}
	limit := opts.MaxReplyBytes
	switch {
	case limit == 0:
		limit = maxHTTPReplyBytes
	case limit < 0 || limit >= math.MaxInt:
		return HTTPAskResult{}, InputError("the read limit must be positive and below the largest int")
	}
	media := evidencerequest.MediaTypeJSON
	ctx, cancel := context.WithTimeout(ctx, 2*httpAskTimeout)
	defer cancel()
	ops := opts.ops.resolved()
	client := ops.client(opts.AllowPrivateNetwork)
	defer client.CloseIdleConnections()
	var res HTTPAskResult
	target := endpoint.RequestURL
	if endpoint.Origin != "" {
		o, err := requireHTTPURL(endpoint.Origin, "--origin", opts.AllowPrivateNetwork)
		if err != nil {
			return res, err
		}
		if target, res.Drafts, res.Profiles, err = manifestRequestURL(ctx, client, o, opts.AllowPrivateNetwork, limit); err != nil {
			return res, err
		}
	}
	if _, err := requireHTTPURL(target, "the request URL", opts.AllowPrivateNetwork); err != nil {
		return res, err
	}
	res.RequestURL = target
	ex := httpDoLimit(ctx, client, http.MethodPost, target, media, bytes.NewReader(request), media, opts.signer, limit)
	res.HTTPStatus = ex.status
	if ex.status == http.StatusAccepted {
		// A 202 is not a reply and records nothing (draft, "Pending and
		// Polling"); its Location is the way to the final read.
		res.Status, res.Why, res.Location = httpPending, "HTTP 202: the answer was deferred", ex.location
		if at, ok := parseRetryAfter(ex.retryAfter, ops.now()); ok {
			res.RetryAfter = at.UTC().Format(time.RFC3339Nano)
		}
		if ex.location == "" {
			res.Why = "HTTP 202 without a Location: the answer was deferred but cannot be fetched"
		}
		return res, nil
	}
	// Only a response in the reply position is held to the limit: a proxy's
	// large 403 page is still just not a reply.
	if errors.Is(ex.err, errReplyTooLarge) && ex.status == http.StatusOK && ex.contentType == media {
		return res, Hint(ErrInput, ex.err.Error())
	}
	res.ContentType = ex.contentType
	res.Status, res.Outcome, res.Why = classifyHTTPReply(ex, media)
	if res.Status != httpPending {
		res.Reply = ex.body
	}
	return res, nil
}

func httpCommands() *cobra.Command { return httpCommandsWith(httpOps{}) }

func httpCommandsWith(ops httpOps) *cobra.Command {
	group := &cobra.Command{Use: "http", Short: "Carry evidence requests and answers over the HTTP API of Evidence Request -05"}
	group.AddCommand(httpAskCommand(ops), httpPollCommand(ops))
	return group
}

func httpAskCommand(ops httpOps) *cobra.Command {
	var requestPath, origin, direct, output string
	var allow bool
	cmd := &cobra.Command{Use: "ask", Short: "POST an evidence request to a responder's HTTP API; only a 200 reply is a reply, anything else leaves the request pending (a proxy's 403 or 407 page is never a refusal)", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		media, err := httpMediaFlag(c)
		if err != nil {
			return err
		}
		if requestPath == "" || output == "" || (origin == "") == (direct == "") {
			return InputError("--request, --output (a file that does not exist yet: the reply is written there before it is recorded) and exactly one of --origin (the responder's origin, whose manifest names the request URL) or --request-url are required")
		}
		octets, deadline, err := requestOf(requestPath, media)
		if err != nil {
			return err
		}
		signer, err := newHTTPSigner(c)
		if err != nil {
			return err
		}
		if signer != nil {
			if err := requireNonce(octets); err != nil {
				return err
			}
		}
		if err := outputIsNew(output); err != nil {
			return err
		}
		res, err := HTTPAsk(c.Context(), octets, HTTPEndpoint{Origin: origin, RequestURL: direct}, HTTPAskOptions{AllowPrivateNetwork: allow, signer: signer, ops: &ops})
		if err != nil {
			return err
		}
		rep := &httpAskReport{RequestDigest: requestDigest(octets), RequestURL: res.RequestURL, Drafts: res.Drafts, Profiles: res.Profiles,
			Status: res.Status, HTTPStatus: res.HTTPStatus, ContentType: res.ContentType, Outcome: res.Outcome, Why: res.Why}
		if deadline.IsZero() {
			rep.Notes = append(rep.Notes, "the request has no deadline: the wait closes at your own timeout")
		}
		if res.HTTPStatus == http.StatusAccepted {
			rep.ContentType, rep.Location = "", res.Location
			if res.RetryAfter != "" {
				rep.RetryAfter = res.RetryAfter
				rep.Notes = append(rep.Notes, "the responder asks not to be read before "+rep.RetryAfter+": pass it to `http poll --wait --not-before`")
			}
			if res.Location != "" {
				rep.Notes = append(rep.Notes, "after the deadline, read the status resource once with `http poll --location` before recording an absence")
			}
			return finishHTTP(c, rep)
		}
		if res.Status != httpPending {
			rep.ReplyDigest = requestDigest(res.Reply)
			if err := AtomicFile(output, res.Reply, false); err != nil {
				return err
			}
			rep.Output = output
		}
		if signer == nil && (res.HTTPStatus == http.StatusUnauthorized || res.HTTPStatus == http.StatusForbidden) {
			rep.Notes = append(rep.Notes, signatureHint(res.HTTPStatus))
		}
		if rep.Status == httpPending {
			rep.Notes = append(rep.Notes, "nothing arrived in the reply position: the request is still pending; record `request --absent-until` only once the window has closed")
		}
		return finishHTTP(c, rep)
	}}
	f := cmd.Flags()
	f.StringVar(&requestPath, "request", "", "The request octets to send, as `request --output` wrote them")
	f.StringVar(&origin, "origin", "", "The responder's origin (https://host): its /.well-known/evidence-manifest names the request URL")
	f.StringVar(&direct, "request-url", "", "The request URL to POST to, skipping discovery")
	f.StringVar(&output, "output", "", "Required: write the reply bytes here (a file that must not exist yet); record them with `request --response`")
	f.String("media-type", evidencerequest.MediaTypeJSON, "The request's media type; only application/json, which `request --response` reads")
	f.BoolVar(&allow, "allow-private-network", false, "Reach loopback, private and link-local hosts, and plain http; a configured HTTP(S) proxy is always reachable")
	f.String("signing-key-file", "", signKeyHelp)
	return cmd
}

func httpPollCommand(ops httpOps) *cobra.Command {
	var location, output, requestPath, windowEnd, notBeforeFlag string
	var allow, wait bool
	var maxRetries int
	cmd := &cobra.Command{Use: "poll", Short: "GET the status resource of a deferred (202) request once (or, with --wait, until the window closes); a 200 reply under the ask's rules is the answer, anything else is not a reply", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		media, err := httpMediaFlag(c)
		if err != nil {
			return err
		}
		if location == "" || requestPath == "" || output == "" {
			return InputError("--location (the URL `http ask` printed), --request (the request that was sent) and --output (a file that does not exist yet) are required")
		}
		octets, deadline, err := requestOf(requestPath, media)
		if err != nil {
			return err
		}
		// The status GET is signed under the key that signed the POST; the
		// --location the operator names is the only URL the signature goes to.
		signer, err := newHTTPSigner(c)
		if err != nil {
			return err
		}
		if windowEnd != "" {
			t, e := time.Parse(time.RFC3339, windowEnd)
			if e != nil {
				return InputError("--window-end is an RFC 3339 time")
			}
			if !deadline.IsZero() {
				return InputError("--window-end is for a request that names no deadline: this one's deadline is its window")
			}
			deadline = t
		}
		var notBefore time.Time
		if notBeforeFlag != "" {
			if !wait {
				return InputError("--not-before is for --wait: a single read is sent when you run it")
			}
			if notBefore, err = time.Parse(time.RFC3339Nano, notBeforeFlag); err != nil {
				return InputError("--not-before is an RFC 3339 time (the `retry_after` `http ask` printed)")
			}
		}
		if wait && deadline.IsZero() {
			return InputError("--wait needs the end of your window: the request's deadline, or --window-end for one that names none (without it there is no final read to take)")
		}
		if maxRetries < 1 {
			return InputError("--max-retries is at least 1")
		}
		if _, err := requireHTTPURL(location, "--location", allow); err != nil {
			return err
		}
		if err := outputIsNew(output); err != nil {
			return err
		}
		if wait {
			rep := &httpAskReport{RequestURL: location, RequestDigest: requestDigest(octets)}
			if err := pollWait(c.Context(), rep, location, media, output, deadline, notBefore, maxRetries, signer, allow, ops); err != nil {
				return err
			}
			return finishHTTP(c, rep)
		}
		ctx, cancel := context.WithTimeout(c.Context(), 2*httpAskTimeout)
		defer cancel()
		client := ops.resolved().client(allow)
		defer client.CloseIdleConnections()
		rep := &httpAskReport{RequestURL: location, RequestDigest: requestDigest(octets)}
		// Whether this read is the final one is decided before it is sent: a
		// GET sent while the window is open is not the final read, however
		// late its answer arrives.
		final := !deadline.IsZero() && time.Now().After(deadline)
		ex := httpDo(ctx, client, http.MethodGet, location, "", nil, media, signer)
		if ex.status == http.StatusNoContent && ex.err == nil {
			rep.Status, rep.HTTPStatus, rep.Why = httpPending, ex.status, "HTTP 204: still pending"
			if !final {
				rep.Notes = append(rep.Notes, "the request's window has not closed (or is not known: the request names no deadline, give --window-end): this is not the final read; read again after the window, before recording an absence")
			} else {
				rep.Notes = append(rep.Notes, "the window has closed and the final read found nothing: record `request --absent-until`")
			}
			return finishHTTP(c, rep)
		}
		if err := fillReply(rep, ex, media, output); err != nil {
			return err
		}
		if signer == nil && needsSignatureHint(ex.status) {
			rep.Notes = append(rep.Notes, signatureHint(ex.status))
		}
		return finishHTTP(c, rep)
	}}
	f := cmd.Flags()
	f.StringVar(&location, "location", "", "The status resource URL `http ask` printed for a 202")
	f.StringVar(&requestPath, "request", "", "The request octets that were sent")
	f.StringVar(&windowEnd, "window-end", "", "RFC 3339 end of your wait, for a request that names no deadline; the read is final only if sent after it")
	f.StringVar(&output, "output", "", "Required: write the reply bytes here (a file that must not exist yet); record them with `request --response`")
	f.String("media-type", evidencerequest.MediaTypeJSON, "The request's media type; only application/json")
	f.BoolVar(&allow, "allow-private-network", false, "Reach loopback, private and link-local hosts, and plain http")
	f.String("signing-key-file", "", signKeyHelp)
	f.BoolVar(&wait, "wait", false, "Keep reading the status resource until a reply, or any status other than 204 (such as a 401, 404 or 5xx), ends the run; if none does, the final read is taken just after the window closes. Waits until the time the responder's Retry-After states (a time past the window is cut to just after it), or backs off exponentially with jitter without one. After --max-retries reads that find nothing while the window is still open, it stops and leaves the final read to you")
	f.StringVar(&notBeforeFlag, "not-before", "", "With --wait: RFC 3339 time before which not to read (the `retry_after` `http ask` printed for the 202); a time past the window is cut to just after it")
	f.IntVar(&maxRetries, "max-retries", 8, "With --wait: the most reads that find nothing yet before this run stops and leaves the final read to you")
	return cmd
}

// httpOps holds the clock, sleep, jitter and client seams of `http ask` and
// `http poll`; a zero value uses the real defaults.
type httpOps struct {
	client func(allowPrivate bool) *http.Client
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	jitter func(time.Duration) time.Duration
}

func (o *httpOps) resolved() httpOps {
	var out httpOps
	if o != nil {
		out = *o
	}
	if out.client == nil {
		out.client = httpAskClientFor
	}
	if out.now == nil {
		out.now = time.Now
	}
	if out.sleep == nil {
		out.sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if out.jitter == nil {
		out.jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(mrand.Int64N(int64(max) + 1))
		}
	}
	return out
}

const (
	pollBackoffBase = time.Second
	pollBackoffCeil = time.Minute
)

// parseRetryAfter reads a Retry-After value (RFC 9110 10.2.3): delta-seconds
// or an HTTP-date. A value that is neither is no Retry-After.
func parseRetryAfter(v string, now time.Time) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, false
	}
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return now.Add(time.Duration(n) * time.Second), true
	}
	if t, err := http.ParseTime(v); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// needsSignatureHint: an unauthenticated requester can be told "no" with a
// 401, or with a 403 or 404 (a responder that took a signed POST "answers no
// other GET" of its status resource).
func needsSignatureHint(code int) bool {
	return code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound
}

func signatureHint(code int) string {
	return fmt.Sprintf("HTTP %d: the responder may require a signed request (Evidence Request -05 \"Requester Authentication\"): add --signing-key-file SEED_FILE", code)
}

const stillDue = "the final read is still due: read the status resource once after the window closes (`http poll`), and record `request --absent-until` only after it"

// pollWait is `http poll --wait` (Evidence Request -05, "Pending and
// Polling"): it never reads before the time a Retry-After states, backs off
// exponentially with jitter without one, stops after maxRetries reads that
// found nothing, and takes the final read after the window closes whatever a
// Retry-After states. Every response is classified as the single read does.
func pollWait(ctx context.Context, rep *httpAskReport, location, media, output string, window, notBefore time.Time, maxRetries int, signer *httpSigner, allow bool, ops httpOps) error {
	ops = ops.resolved()
	retries := 0
	client := ops.client(allow) // one client: its connections are reused across reads
	defer client.CloseIdleConnections()
	for {
		// The next read: not before notBefore, and a read the window has not
		// closed on is not the final one, so a Retry-After past the window is
		// cut to the first instant after it.
		at := notBefore
		if !at.Before(window) {
			at = window.Add(time.Second)
		}
		if d := at.Sub(ops.now()); d > 0 {
			if err := ops.sleep(ctx, d); err != nil {
				rep.Status, rep.Why = httpPending, "stopped before the window closed: "+err.Error()
				rep.Notes = append(rep.Notes, stillDue)
				return nil
			}
		}
		final := ops.now().After(window) // decided before sending, as the single read does
		ex := httpDo(ctx, client, http.MethodGet, location, "", nil, media, signer)
		*rep = httpAskReport{RequestURL: rep.RequestURL, RequestDigest: rep.RequestDigest, Notes: rep.Notes}
		// A Retry-After that cannot be read is no Retry-After: backoff applies.
		notBefore = time.Time{}
		if t, ok := parseRetryAfter(ex.retryAfter, ops.now()); ok {
			notBefore = t
			rep.RetryAfter = t.UTC().Format(time.RFC3339Nano)
		}
		switch {
		case ex.err == nil && ex.status == http.StatusNoContent:
			rep.Status, rep.HTTPStatus, rep.Why = httpPending, ex.status, "HTTP 204: still pending"
		case ex.err == nil && ex.status == http.StatusOK:
			if err := fillReply(rep, ex, media, output); err != nil {
				return err
			}
		case ex.err != nil && ex.status == 0 && ctx.Err() == nil && !final:
			// A transport failure before the window closes is retried like a
			// 204 (it counts toward the cap): unattended polling outlives a
			// dropped connection.
			rep.Status, rep.Why = httpPending, "no response: "+ex.err.Error()
		default:
			// Any other status ends this run: it is not a reply, and polling
			// a 401 or a 404 again changes nothing. A transport failure on the
			// final read, or after an interrupt, ends it too.
			if err := fillReply(rep, ex, media, output); err != nil {
				return err
			}
			if signer == nil && needsSignatureHint(ex.status) {
				rep.Notes = append(rep.Notes, signatureHint(ex.status))
			}
			// A final read the interrupt stopped before it was sent is still due.
			if !final || (ctx.Err() != nil && ex.status == 0) {
				rep.Notes = append(rep.Notes, stillDue)
			}
			return nil
		}
		if rep.Status != httpPending { // answered, or an invalid reply: saved
			return nil
		}
		if final {
			rep.Notes = append(rep.Notes, "the window has closed and the final read found nothing: record `request --absent-until`")
			return nil
		}
		retries++
		// The cap ends the run only while the window is open: a read sent
		// just before it closed leaves the final read to take now.
		if retries >= maxRetries && !ops.now().After(window) {
			rep.Notes = append(rep.Notes, fmt.Sprintf("stopped after %d reads that found nothing (--max-retries): %s", retries, stillDue))
			return nil
		}
		if notBefore.IsZero() && !ops.now().After(window) { // no Retry-After: exponential backoff with full jitter
			shift := min(retries-1, 6)
			ceil := min(pollBackoffBase<<shift, pollBackoffCeil)
			notBefore = ops.now().Add(ops.jitter(ceil))
		}
	}
}
