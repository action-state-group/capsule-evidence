// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"golang.org/x/net/publicsuffix"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/spf13/cobra"
)

// Proof uses the library's exact checkpoint COSE bytes and structured MMR
// inclusion proof. Its byte slices encode as JSON base64. Absence of an
// inclusion proof is reported as partial.
type Proof struct {
	Checkpoint     []byte              `json:"checkpoint"`
	CapsuleID      string              `json:"capsule_id,omitempty"`
	InclusionProof *mmr.InclusionProof `json:"inclusion_proof,omitempty"`
}

func VerifyCheckpoint(p Profile, raw []byte) (checkpoint.Record, error) {
	r, e := checkpoint.ParseRecord(raw)
	if e != nil {
		return r, e
	}
	if r.LogID != p.LogID && !backendOwnsLogID(p, r.LogID) {
		if p.LogOwner() != "" {
			return r, Hint(ErrConflict, fmt.Sprintf("checkpoint log id %q is neither the profile's log_id %q nor a log under it (\"%s/<suffix>\") that the profile's backend plugin declares", r.LogID, p.LogID, p.LogID))
		}
		return r, ErrConflict
	}
	if e = evidencestore.VerifyCheckpointSignature(raw); e != nil {
		return r, e
	}
	if !CheckpointSignerTrusted(p, r.KeyID) {
		return r, errors.New("checkpoint signer not trusted")
	}
	return r, nil
}
func CheckpointSignerTrusted(p Profile, keyID string) bool {
	for _, key := range p.Checkpoint.TrustedKeys {
		if strings.EqualFold(key, keyID) {
			return true
		}
	}
	return false
}

// witnessKeyIssue says what is wrong with the witness public key a profile
// with a checkpoint endpoint must carry, as text to show the operator; ""
// when it is set and shaped as a 64-hex Ed25519 key.
func witnessKeyIssue(p Profile) string {
	if p.Checkpoint.Endpoint == "" {
		return ""
	}
	fix := "capsulectl profile update --profile " + p.Name + " --checkpoint-public-key <64-hex Ed25519 key>"
	if p.Checkpoint.PublicKey == "" {
		return "checkpoint.public_key is required when checkpoint.endpoint is set: " + fix
	}
	if _, e := ParseKeys([]string{p.Checkpoint.PublicKey}); e != nil {
		return "checkpoint.public_key must be the witness's Ed25519 public key as 64 hex characters: " + fix
	}
	return ""
}

// checkWitnessConfig refuses a checkpoint endpoint that serviceID could
// never use, naming the field and the fix (shown verbatim, unlike a plain
// input error).
func checkWitnessConfig(p Profile) error {
	endpoint := strings.TrimRight(p.Checkpoint.Endpoint, "/")
	if endpoint == "" {
		return nil
	}
	u, e := url.Parse(witnessHTTPS(endpoint))
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Hint(ErrInput, "checkpoint.endpoint must be an HTTPS URL, or scrapi+https:// for a SCITT SCRAPI witness, without credentials, query or fragment")
	}
	if issue := witnessKeyIssue(p); issue != "" {
		return Hint(ErrInput, issue)
	}
	return nil
}

func ServiceID(p Profile) (string, error) {
	endpoint := strings.TrimRight(p.Checkpoint.Endpoint, "/")
	if endpoint == "" {
		return "", nil
	}
	if e := checkWitnessConfig(p); e != nil {
		return "", e
	}
	sum := sha256.Sum256([]byte(endpoint + "\n" + strings.ToLower(p.Checkpoint.PublicKey)))
	return "service-" + hex.EncodeToString(sum[:]), nil
}

// Bearer auth is attached only by the library's redirect-rejecting HTTP client.
type bearerTransport struct {
	token string
	base  http.RoundTripper // nil uses the platform's verified TLS transport
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	if b.token != "" {
		copy.Header.Set("Authorization", "Bearer "+b.token)
	}
	base := b.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(copy)
}

type safeSubmitter struct{ client *witness.Client }

func (s safeSubmitter) Submit(ctx context.Context, b []byte) (witness.Receipt, error) {
	ctx, connected := traceConnection(ctx)
	r, e := s.client.Submit(ctx, b)
	return r, classifySubmitError(e, connected.Load())
}

// traceConnection notes on ctx whether a request made with it got a
// connection to the witness: after any proxy tunnel and the verified TLS
// handshake, or a kept-alive connection reused. A timeout before that point
// (DNS, dial, a proxy holding CONNECT, a handshake that never finishes) is
// what a host waiting on network consent looks like from here; a timeout
// after it is a witness, or the network to it, slow to answer. The flag
// stays set once any request of the submission connected (a SCRAPI POST
// before its polls, say): the host let the site through, so consent is not
// what is missing. The witness client builds its requests from ctx, so the
// trace reaches them.
func traceConnection(ctx context.Context) (context.Context, *atomic.Bool) {
	connected := new(atomic.Bool)
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
	return httptrace.WithClientTrace(ctx, trace), connected
}

// timedOut reports a request ended by its deadline: the HTTP client's
// timeout or a context deadline.
func timedOut(e error) bool {
	var network net.Error
	return errors.Is(e, context.DeadlineExceeded) || errors.As(e, &network) && network.Timeout()
}

// classifySubmitError is how a delivery records a witness client's error;
// connected says whether the request got a connection to the witness
// (traceConnection).
func classifySubmitError(e error, connected bool) error {
	if e != nil {
		var answered *witness.HTTPError
		// A request that reached the witness and then ran out of time is a
		// slow witness, not a network gate: it is recorded as timed out.
		if !errors.As(e, &answered) && connected && timedOut(e) {
			return &witness.HTTPError{StatusCode: 503, Body: WitnessTimedOut}
		}
		// A request that got no answer and no connection to the witness
		// (refused, unresolved, timed out before connecting, or stopped by
		// a proxy asking for authorization) is recorded as not reached, so
		// it can be shown as such: on an agent host that asks before
		// network access, that is what a missing consent looks like from
		// here.
		if answered == nil || answered.StatusCode == http.StatusProxyAuthRequired {
			return &witness.HTTPError{StatusCode: 503, Body: WitnessNotReached}
		}
		// A 403 may come from a network gate on this host rather than the
		// witness (capsule-cli#335), and such a gate opens once the host
		// grants the site, so it is retried like an outage.
		status := 400
		if witness.IsRetryable(e) || answered.StatusCode == http.StatusForbidden {
			status = 503
		}
		// The answered status (never the body) is kept, so a pending
		// delivery can say what came back. A continuity refusal also keeps
		// the witness's own last-accepted size and root, parsed strictly,
		// which a re-proof from the witness's tip needs (capsule-cli#647).
		body := WitnessFailureBody(answered.StatusCode)
		if answered.StatusCode == http.StatusConflict {
			if size, root, ok := lastAccepted(answered.Body); ok {
				body += fmt.Sprintf("; the witness last accepted mmr_size %d root %s", size, root)
			}
		}
		return &witness.HTTPError{StatusCode: status, Body: body}
	}
	return nil
}

// lastAccepted reads the witness's last-accepted checkpoint from a
// continuity refusal's body (capsule-anchor router.py, the
// ContinuityMismatchError detail): an unsigned size and a 32-byte root as
// hex. Nothing else in the body is read, and anything not of that shape is
// not kept.
func lastAccepted(body string) (uint64, string, bool) {
	var wire struct {
		Detail struct {
			Size *uint64 `json:"last_accepted_mmr_size"`
			Root string  `json:"last_accepted_root"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &wire) != nil || wire.Detail.Size == nil || !hexRoot.MatchString(wire.Detail.Root) {
		return 0, "", false
	}
	return *wire.Detail.Size, strings.ToLower(wire.Detail.Root), true
}

// hexRoot is an MMR root as the witness writes it: 32 bytes as hex.
var hexRoot = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// witnessFailureBody is what a delivery answered with an error records: its
// HTTP status, never its body. Rows stored before capsule-cli#335 read "the
// witness answered HTTP N" and are still read the same way.
func WitnessFailureBody(status int) string {
	return fmt.Sprintf("checkpoint submission failed (answered HTTP %d); response details suppressed", status)
}

// witnessAnswered reads the answered HTTP status from a delivery's recorded
// error (safeSubmitter keeps it, never the response body).
var witnessAnswered = regexp.MustCompile(`answered HTTP (\d{3})\b`)

// answeredStatus is the HTTP status a delivery's recorded error says came
// back, or "" when it records none.
func answeredStatus(state cll.WitnessState) string {
	return marksOf(state).status
}

// rowMarks is what a delivery row says about how its deliveries went: the
// HTTP status the witness answered with, whether the witness was not reached
// or timed out, and the continuity retry's marks. Every reader goes through
// marksOf, so where the marks are kept is decided in one place.
type rowMarks struct {
	status                    string
	notReached, timedOut      bool
	rearmed, resent           bool
	reanchored, notReanchored bool
	notReanchoredReason       string
	tipSize                   uint64
	tipRoot                   string
	hasTip                    bool
	timedOutAt                time.Time
}

// Names of the marks in cll.WitnessMarks.Names. The answered HTTP status is
// WitnessMarks.HTTPStatus, the witness's tip WitnessMarks.Tip, the time of a
// timeout WitnessMarks.TimedOutAt and the reason a row is not re-anchored
// WitnessMarks.Reason.
const (
	markNotReached    = "not-reached"
	markTimedOut      = "timed-out"
	markRearmed       = "rearmed"
	markResent        = "resent"
	markReanchored    = "reanchored"
	markNotReanchored = "not-reanchored"
)

// marksOf reads a row's marks. A row stored with the structured field (its
// Version is set) is read from it and never from the text of LastError, which
// can hold a receipt's verification error; a row stored before the field
// existed keeps them in that text, and legacyMarks reads them there.
func marksOf(state cll.WitnessState) rowMarks {
	if state.Marks.Version == 0 {
		return legacyMarks(state.LastError)
	}
	w := state.Marks
	m := rowMarks{
		notReached:          slices.Contains(w.Names, markNotReached),
		timedOut:            slices.Contains(w.Names, markTimedOut),
		rearmed:             slices.Contains(w.Names, markRearmed),
		resent:              slices.Contains(w.Names, markResent),
		reanchored:          slices.Contains(w.Names, markReanchored),
		notReanchored:       slices.Contains(w.Names, markNotReanchored),
		notReanchoredReason: w.Reason,
	}
	if w.HTTPStatus != 0 {
		m.status = strconv.Itoa(int(w.HTTPStatus))
	}
	if w.Tip != nil {
		m.tipSize, m.tipRoot, m.hasTip = w.Tip.Size, w.Tip.Root, true
	}
	if w.TimedOutAt != nil {
		m.timedOutAt = *w.TimedOutAt
	}
	return m
}

// toMarks is the structured field for m.
func (m rowMarks) toMarks() cll.WitnessMarks {
	out := cll.WitnessMarks{Version: cll.WitnessMarksVersion}
	if n, e := strconv.Atoi(m.status); e == nil && n >= 100 && n <= 599 {
		out.HTTPStatus = uint16(n)
	}
	for _, name := range []struct {
		set  bool
		name string
	}{
		{m.notReached, markNotReached}, {m.timedOut, markTimedOut}, {m.rearmed, markRearmed},
		{m.resent, markResent}, {m.reanchored, markReanchored}, {m.notReanchored, markNotReanchored},
	} {
		if name.set {
			out.Names = append(out.Names, name.name)
		}
	}
	// A tip size past what cll accepts would make it refuse the whole write,
	// losing the delivery's outcome; a witness answering with one has no tip
	// recorded, and the status and the cause are kept.
	if m.hasTip && m.tipSize <= cll.MaxPortableInteger {
		out.Tip = &cll.WitnessTip{Size: m.tipSize, Root: m.tipRoot}
	}
	if !m.timedOutAt.IsZero() {
		at := m.timedOutAt.UTC()
		out.TimedOutAt = &at
	}
	out.Reason = boundedReason(m.notReanchoredReason)
	return out
}

// boundedReason is reason cut to cll.MaxMarksReasonBytes at a rune boundary.
func boundedReason(reason string) string {
	if len(reason) <= cll.MaxMarksReasonBytes {
		return reason
	}
	reason = reason[:cll.MaxMarksReasonBytes]
	for !utf8.ValidString(reason) {
		reason = reason[:len(reason)-1]
	}
	return reason
}

// marksForWrite is the marks a row is written with: its own, read from the
// field or, for a row stored before the field, converted from its text. A
// legacy re-anchored or not-re-anchored mark is not converted: only a
// re-anchor writes one, so a text that merely says so (a receipt's error
// naming it) is dropped by the next write, as a new attempt's error text
// dropped it before.
func marksForWrite(state cll.WitnessState) rowMarks {
	m := marksOf(state)
	if state.Marks.Version == 0 {
		m.reanchored, m.notReanchored, m.notReanchoredReason = false, false, ""
	}
	return m
}

// withMarks is state with its marks, edited by edit (nil to only convert a
// legacy row). LastError, the stored cause, is never touched.
func withMarks(state cll.WitnessState, edit func(*rowMarks)) cll.WitnessState {
	m := marksForWrite(state)
	if edit != nil {
		edit(&m)
	}
	state.Marks = m.toMarks()
	return state
}

// submitRecord keeps what the submitter classified of each failed request,
// by the checkpoint it sent, until selectedWitness.CommitWitness stores the
// attempt. The delivery runner stores only the text of the error, a receipt
// verification error included, so the marks cannot be told from that text:
// they come from here, from the classification of the submit layer's own
// error (classifySubmitError, which never keeps a response body).
type submitRecord struct {
	mu sync.Mutex
	by map[string]rowMarks
}

func (r *submitRecord) note(statement []byte, e error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by == nil {
		r.by = map[string]rowMarks{}
	}
	if e == nil {
		// An accepted request has nothing to classify; a receipt that then
		// fails verification is a failed delivery without marks.
		delete(r.by, string(statement))
		return
	}
	var m rowMarks
	var answered *witness.HTTPError
	if errors.As(e, &answered) {
		c := legacyMarks(answered.Body)
		m = rowMarks{status: c.status, notReached: c.notReached, timedOut: c.timedOut, tipSize: c.tipSize, tipRoot: c.tipRoot, hasTip: c.hasTip}
	}
	r.by[string(statement)] = m
}

// take is the classification of the last request that sent statement, once.
func (r *submitRecord) take(statement []byte) rowMarks {
	if r == nil {
		return rowMarks{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.by[string(statement)]
	delete(r.by, string(statement))
	return m
}

// recording is the view and the submitter to give a delivery runner together:
// the submitter notes what it classified, and CommitWitness stores it as the
// marks of the failed attempt.
func (s selectedWitness) recording(inner witness.Submitter) (selectedWitness, witness.Submitter) {
	s.rec = &submitRecord{}
	return s, classifyingSubmitter{inner: inner, rec: s.rec}
}

// classifyingSubmitter records what its inner submitter classified.
type classifyingSubmitter struct {
	inner witness.Submitter
	rec   *submitRecord
}

func (s classifyingSubmitter) Submit(ctx context.Context, statement []byte) (witness.Receipt, error) {
	r, e := s.inner.Submit(ctx, statement)
	s.rec.note(statement, e)
	return r, e
}

// legacyMarks reads the marks of a row stored with them in its LastError, by
// searching the text. That text can hold a receipt's verification error, so
// only a row stored before the marks had a field of their own is read this way.
func legacyMarks(text string) rowMarks {
	var m rowMarks
	if a := witnessAnswered.FindStringSubmatch(text); a != nil {
		m.status = a[1]
	}
	m.notReached = strings.Contains(text, WitnessNotReached)
	m.timedOut = strings.Contains(text, WitnessTimedOut)
	m.rearmed = strings.Contains(text, witnessRearmed)
	m.resent = strings.Contains(text, witnessResent)
	m.reanchored = strings.Contains(text, witnessReanchored)
	if i := strings.Index(text, witnessNotReanchored); i >= 0 {
		m.notReanchored = true
		m.notReanchoredReason = strings.TrimSuffix(text[i+len(witnessNotReanchored):], ".")
	}
	if t := witnessTip.FindAllStringSubmatch(text, -1); len(t) > 0 {
		last := t[len(t)-1]
		if size, e := strconv.ParseUint(last[1], 10, 64); e == nil {
			m.tipSize, m.tipRoot, m.hasTip = size, last[2], true
		}
	}
	if t := witnessTimedOutMark.FindStringSubmatch(text); t != nil {
		if at, e := time.Parse(time.RFC3339, t[1]); e == nil {
			m.timedOutAt = at
		}
	}
	return m
}

// WitnessAnsweredStatus is the HTTP status a delivery's recorded error says
// came back (rows stored before capsule-cli#335 included), or 0 when it
// records none: a delivery not yet sent, one that did not reach the witness
// or timed out, or one without an error. The answer may come from a network
// gate on this host rather than the witness: a 403 is read either way
// (capsule-cli#335). Hosts read it instead of parsing the pending text
// (capsule-cli#703).
func WitnessAnsweredStatus(state cll.WitnessState) int {
	n, e := strconv.Atoi(answeredStatus(state))
	if e != nil || n < 100 || n > 599 {
		return 0
	}
	return n
}

// WitnessNotRetried reports a delivery without a receipt that is never sent
// again: failed for good after any re-arm and re-anchor (failedForGood), or
// re-anchored, so later checkpoints may be delivered without it. It says
// only whether this row is sent again, not whether a later one was. This is
// the delivery's effective finality, not the stored Permanent flag, which is
// also set on a 403 a build before capsule-cli#335 stored and on a first
// continuity refusal (409), both sent again (RearmRefused). Hosts read it
// instead of the "not retried" text (capsule-cli#703).
func WitnessNotRetried(state cll.WitnessState) bool {
	return state.Receipt == nil && (reanchored(state) || failedForGood(state))
}

// failedForGood reports a delivery stored as failed for good that neither a
// re-arm nor a re-anchor will send again.
func failedForGood(state cll.WitnessState) bool {
	return state.Permanent && !rearmable(state) && !reanchorDue(state)
}

// witnessRearmed marks a delivery re-armed after a continuity refusal
// (HTTP 409). selectedWitness.CommitWitness keeps it through every later
// failure of the row, so the row is re-armed once, never again.
const witnessRearmed = "; re-armed once after a continuity refusal"

// rearmable reports a delivery stored as failed for good that RearmRefused
// makes due again: a 403 a build before capsule-cli#335 stored, or a
// continuity refusal (409) not yet re-armed. A witness may refuse a valid
// checkpoint once, before its own continuity tip has moved on
// (capsule-cli#647), so a 409 is never final on its first answer.
func rearmable(state cll.WitnessState) bool {
	if !state.Permanent || state.Receipt != nil {
		return false
	}
	switch answeredStatus(state) {
	case "403":
		return true
	case "409":
		return !marksOf(state).rearmed
	}
	return false
}

// continuityRetryGap is the least time between a continuity refusal and the
// one retry RearmRefused gives it. The refusal a witness gives before its
// own tip has moved on clears within moments; a delivery call made in the
// same tick (a plugin's cadence delivers each pending row in turn, each
// call re-arming first) must not spend the retry on a witness that has not
// caught up yet.
const continuityRetryGap = time.Minute

// RearmRefused makes a rearmable delivery due again. A 403 is re-armed once:
// it is now stored as retryable, so no build writes another. A 409 is
// re-armed once and marked, so a second refusal stays; it is due no sooner
// than continuityRetryGap after the next-attempt time the refusal stored,
// which is at or after the refusal (selectedWitness.CommitWitness), and
// later rows wait behind it meanwhile.
func RearmRefused(ctx context.Context, store cll.WitnessStateStore, state cll.WitnessState, now time.Time) (cll.WitnessState, error) {
	if !rearmable(state) {
		return state, nil
	}
	next := withMarks(state, func(m *rowMarks) {
		if m.status == "409" {
			m.rearmed = true
		}
	})
	next.Permanent = false
	// Whole seconds: a store that rounds the time it keeps must not move
	// it past now, or a delivery run at now would skip the row.
	next.NextAttemptAt = now.Truncate(time.Second)
	if due := state.NextAttemptAt.Add(continuityRetryGap); answeredStatus(state) == "409" && due.After(now) {
		next.NextAttemptAt = due.Truncate(time.Second)
	}
	if e := store.CommitWitness(ctx, state.Attempts, next); e != nil {
		return state, e
	}
	return next, nil
}

// witnessTimedOutAt is the text an earlier build appended to the error of a
// timed-out delivery with the time its outcome was recorded; a row stored then
// is read by legacyMarks. A newer row keeps the time in its marks.
const witnessTimedOutAt = "; timed out at "

// witnessTimedOutMark reads the witnessTimedOutAt time.
var witnessTimedOutMark = regexp.MustCompile(witnessTimedOutAt + `(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)`)

// timedOutPending reports a delivery that reached the witness but got no
// answer in time and is still to be retried.
func timedOutPending(state cll.WitnessState) bool {
	return !state.Permanent && state.Receipt == nil && marksOf(state).timedOut
}

// RearmTimedOut makes a delivery that timed out after reaching the witness
// (witness_timeout) due again at now, for a caller that delivers its
// checkpoint on request rather than on a schedule: once the witness is
// back, its answer need not wait out a backoff of up to an hour. Within
// continuityRetryGap of the time its last attempt was recorded
// (its marks' TimedOutAt) the row is left as it is, so a caller that keeps
// asking brings its retry forward at most once a minute; a retry its
// backoff already made due is not held back, and a row with no recorded
// time, stored by an earlier build, is re-armed. A scheduled delivery (a tick)
// does not call it and keeps the backoff, so a witness that stays down is
// not tried at every tick. Any other row is returned unchanged.
func RearmTimedOut(ctx context.Context, store cll.WitnessStateStore, state cll.WitnessState, now time.Time) (cll.WitnessState, error) {
	if !timedOutPending(state) {
		return state, nil
	}
	if at := marksOf(state).timedOutAt; !at.IsZero() && now.Before(at.Add(continuityRetryGap)) {
		return state, nil
	}
	// Whole seconds, as in RearmRefused.
	due := now.Truncate(time.Second)
	if !due.Before(state.NextAttemptAt) {
		return state, nil
	}
	next := withMarks(state, nil)
	next.NextAttemptAt = due
	if e := store.CommitWitness(ctx, state.Attempts, next); e != nil {
		return state, e
	}
	return next, nil
}

func rearmLog(ctx context.Context, log cll.Backend, service string, now time.Time, fn func(context.Context, cll.WitnessStateStore, cll.WitnessState, time.Time) (cll.WitnessState, error)) error {
	state, e := log.LoadCLL(ctx)
	if e != nil {
		return e
	}
	for _, w := range state.Witnesses {
		if w.WitnessID != service {
			continue
		}
		if _, e = fn(ctx, log, w, now); e != nil {
			return e
		}
	}
	return nil
}

// RearmTimedOutLog re-arms every timed-out delivery to service on log
// (RearmTimedOut), of every checkpoint size, for a caller that delivers on
// schedule (DeliverWitnessBy) and is asked for a delivery. DeliverWitness
// re-arms only the rows up to the checkpoint it delivers.
func RearmTimedOutLog(ctx context.Context, log cll.Backend, service string, now time.Time) error {
	return rearmLog(ctx, log, service, now, RearmTimedOut)
}

// RearmRefusedLog re-arms every refused delivery to service on log
// (RearmRefused).
func RearmRefusedLog(ctx context.Context, log cll.Backend, service string, now time.Time) error {
	return rearmLog(ctx, log, service, now, RearmRefused)
}

// witnessNotReached marks a delivery whose request got neither an answer
// nor a connection to the witness.
const WitnessNotReached = "witness not reached; response details suppressed"

// WitnessTimedOut marks a delivery whose request got a connection to the
// witness but no complete answer before its deadline. It must not contain
// WitnessNotReached, which WitnessPendingReason matches as a substring.
const WitnessTimedOut = "witness reached but did not answer in time; response details suppressed"

// WitnessTimedOutText is the pending text of a delivery that timed out after
// reaching the witness. It names no network consent: the connection was
// made. "Reached" means a connection to the witness's host with its TLS
// certificate verified (traceConnection's GotConn), never a bare TCP
// connect. Which side was slow, the witness or the network after the
// connection, cannot be told from here. A host proxy that terminated TLS
// with its own trusted certificate and then held the request for consent
// would also read as reached: this split cannot tell that case apart.
func WitnessTimedOutText() string {
	return "pending: the witness was reached but its answer did not come in time, so the witness or the network to it is slow; " + WitnessRetryText() + " Publishing the checkpoint on request (for example `capsulectl cll checkpoint publish`) tries it again without that wait, once a minute has passed since the last try."
}

// witnessSite is the site an agent host's per-site network grant names for
// a witness endpoint: its registrable domain (witness.example.org ->
// example.org), or the host itself when it has none (an IP address); an
// endpoint with no host is never echoed, as its path may name a tenant.
func witnessSite(endpoint string) (host, site string) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		// No host to name; the endpoint itself may carry a tenant path.
		return "the configured endpoint", "the configured endpoint"
	}
	host = u.Hostname()
	if site, err = publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		site = host
	}
	return host, site
}

// witnessGrantText states the network grant a witness needs. It is a
// statement, not an instruction: an agent reads this output, and an agent
// host may treat instructions found in tool output as prompt injection and
// refuse to go on. The agent's own skill tells the person what to choose.
func WitnessGrantText(endpoint string) string {
	host, site := witnessSite(endpoint)
	return fmt.Sprintf("Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for %s, not a one-time one (\"allow once\"). The witness is %s; a grant for %s covers it and all its subdomains.", site, host, site)
}

// witnessConsentText says what a delivery that did not reach the witness
// most likely needs, without claiming to know: this program cannot see an
// agent host's network-consent prompt.
func WitnessConsentText(endpoint string) string {
	return "pending: network consent needed, or no network. The request did not reach the witness. " + WitnessGrantText(endpoint)
}

// witnessConsentReached is doctor's note when its own probe got through.
func WitnessConsentReached(endpoint string) string {
	return "Reached from this command. " + WitnessGrantText(endpoint)
}

// WitnessNotDelivered starts the text of a delivery failed for good: it is
// not pending, since it is never retried.
const WitnessNotDelivered = "not delivered: "

// WitnessRetryText is the retry sentence of the pending texts. A tick only
// attempts a delivery whose next-attempt time has passed, and the library
// backs that time off up to its MaxBackoff, so a failing witness is not tried
// at every tick. The cap is read from the delivery configuration the CLI runs
// with, so the text cannot drift from it.
func WitnessRetryText() string {
	max := witness.DefaultDeliveryConfig().MaxBackoff
	span := max.String()
	if max == time.Hour {
		span = "an hour"
	}
	return "it is tried again on a later capsulectl run, after a wait that grows up to " + span + "."
}

// causeBytes bounds the stored error a not-delivered line quotes.
const causeBytes = 160

// permanentCause is the stored error of a delivery failed for good, made safe
// to print: LastError can quote text of a receipt the witness sent, which is
// untrusted, so only printable ASCII is kept, every other run becomes one
// space, and the quote is capped. It is "" when no error is stored.
func permanentCause(state cll.WitnessState) string {
	var b strings.Builder
	space := false
	for _, r := range state.LastError {
		if r > 0x20 && r < 0x7f {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
		} else {
			space = true
		}
		if b.Len() >= causeBytes {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > causeBytes {
		out = out[:causeBytes]
	}
	return out
}

// notDeliveredText says why a delivery failed for good, in one line: the HTTP
// status the witness answered with, else the stored cause (a receipt that
// failed verification), else only that it failed.
func notDeliveredText(state cll.WitnessState, status string) string {
	if status != "" {
		return WitnessNotDelivered + "the witness answered with an error (HTTP " + status + "); this delivery is not retried."
	}
	if cause := permanentCause(state); cause != "" {
		return WitnessNotDelivered + "the delivery failed (witness error, quoted: \"" + cause + "\"); this delivery is not retried."
	}
	return WitnessNotDelivered + "the delivery failed; it is not retried."
}

// witnessPendingReason classifies a pending delivery from its stored error.
func WitnessPendingReason(state cll.WitnessState, endpoint string) (string, string) {
	marks := marksOf(state)
	if marks.notReached {
		return "network_consent_needed", WitnessConsentText(endpoint)
	}
	if marks.timedOut {
		return "witness_timeout", WitnessTimedOutText()
	}
	if state.Attempts == 0 {
		return "not_attempted", "pending: not sent yet; it goes at the next tick."
	}
	status := answeredStatus(state)
	if status == "403" {
		// A refused delivery stored as failed for good is re-armed at the
		// next tick (RearmRefused), so it is retried either way.
		return "refused", "pending: the request was refused (HTTP 403), by the witness or by a network gate on this host; " + WitnessRetryText() + " " + WitnessGrantText(endpoint)
	}
	if status == "409" && (rearmable(state) || !state.Permanent && marks.rearmed) {
		return "witness_error", "pending: the witness refused it as not continuing the checkpoint it last accepted (HTTP 409); it is sent once more at a later capsulectl run, a minute or more after the refusal."
	}
	if status == "409" && reanchorDue(state) {
		return "witness_error", "pending: the witness refused it again after a retry, as not continuing the checkpoint it last accepted (HTTP 409); capsulectl proves it again from that checkpoint at a later capsulectl run, and later checkpoints wait for it."
	}
	if status == "409" && reanchored(state) {
		size, _, _ := witnessTipOf(state)
		return "witness_error", WitnessNotDelivered + fmt.Sprintf("the witness refused it again after a retry, as not continuing the checkpoint it last accepted (HTTP 409); capsulectl re-anchored it, proving it again from that checkpoint (mmr_size %d), so later checkpoints are delivered; the receipt for the re-anchor is not kept.", size)
	}
	if status == "409" && state.Permanent {
		text := WitnessNotDelivered + "the witness refused it again after a retry, as not continuing the checkpoint it last accepted (HTTP 409); "
		if marks.notReanchored {
			text += "it was not re-anchored: " + marks.notReanchoredReason + "; "
		}
		return "witness_error", text + "this delivery is not retried."
	}
	if state.Permanent {
		return "witness_error", notDeliveredText(state, status)
	}
	if status != "" {
		return "witness_error", "pending: the witness answered with an error (HTTP " + status + "); " + WitnessRetryText()
	}
	return "witness_error", "pending: the witness answered with an error; " + WitnessRetryText()
}

// errDeliveryFailed is the class of a delivery failed for good: exit code 1,
// and the text after it says why (WitnessFailure).
var errDeliveryFailed = errors.New("checkpoint delivery permanently failed")

// witnessFailureFor is WitnessFailure for a delivery the runner has held
// back: a checkpoint not yet sent while an older one of the same witness is
// failing and retried says that one's cause, since the runner sends nothing
// newer until the older one has a receipt (a predecessor failed for good does
// not hold it, selectedWitness.GetWitness).
func witnessFailureFor(ctx context.Context, store cll.WitnessStateStore, profile, endpoint string, state cll.WitnessState) (string, string) {
	if reason, detail := WitnessFailure(profile, endpoint, state); reason != "" || state.Attempts != 0 || state.Receipt != nil {
		return reason, detail
	}
	rows, e := witnessRows(ctx, store, state.WitnessID, state.CheckpointSize)
	if e != nil {
		return "", ""
	}
	// The runner holds a row until its predecessor in the checkpoint chain
	// has a receipt: follow prev_size to the first row that has been tried.
	bySize := make(map[uint64]*cll.WitnessState, len(rows))
	for i, w := range rows {
		if w.WitnessID == state.WitnessID {
			bySize[w.CheckpointSize] = &rows[i]
		}
	}
	var blocker *cll.WitnessState
	seen := map[uint64]bool{state.CheckpointSize: true}
	for cur := state; blocker == nil; {
		record, e := checkpoint.ParseRecord(cur.Checkpoint)
		if e != nil || record.PrevSize == 0 {
			return "", ""
		}
		prev := bySize[record.PrevSize]
		if prev == nil || seen[prev.CheckpointSize] || prev.Receipt != nil || failedForGood(*prev) || reanchored(*prev) {
			return "", ""
		}
		seen[prev.CheckpointSize] = true
		if prev.Attempts > 0 {
			blocker = prev
		}
		cur = *prev
	}
	reason, detail := WitnessFailure(profile, endpoint, *blocker)
	if reason == "" {
		return "", ""
	}
	return reason, fmt.Sprintf("this checkpoint waits for checkpoint %d, which is not delivered yet: %s", blocker.CheckpointSize, detail)
}

// errNoDelivery is the class of a checkpoint with no delivery row for the
// profile's current witness: exit code 1, as before.
var errNoDelivery = errors.New("no delivery recorded")

// witnessHostOf is the witness's scheme and host, the part of a configured
// endpoint a failure may name: ServiceID refuses an endpoint with credentials,
// a query or a fragment, and the path is left out because a holder may keep a
// tenant name in it.
func witnessHostOf(endpoint string) string {
	u, e := url.Parse(witnessHTTPS(endpoint))
	if e != nil || u.Host == "" {
		return "the configured endpoint"
	}
	return u.Scheme + "://" + u.Host
}

// WitnessFailure is a witness delivery's cause as a reason code and
// one sentence for the person running capsulectl: which witness, what class
// of failure, and what to do. It reads only the stored status, the fixed
// not-reached and timed-out markers, the endpoint's host and, for a delivery
// failed for good with no status, the stored error as permanentCause makes
// it printable, never a response body, token, key or request. It is empty
// for a delivery with a receipt or one not yet sent. For the plain https
// binding a pending delivery says what its last attempt got and that it is
// tried again (WitnessPendingReason's words, except that a request not
// reached says it may also have got no valid reply).
func WitnessFailure(profile, endpoint string, state cll.WitnessState) (string, string) {
	if state.Receipt != nil || reanchored(state) || state.Attempts == 0 {
		return "", ""
	}
	if !witnessIsSCRAPI(endpoint) {
		// The plain https binding: a delivery failed for good says why
		// (notDeliveredText), a pending one says what the last attempt got
		// and that it is tried again.
		if !failedForGood(state) {
			if marksOf(state).notReached {
				return "witness_not_reached", "the witness at " + witnessHostOf(endpoint) + " could not be reached or sent no usable answer (connection refused, name not found, no network, or a reply that was not a valid witness response): check the checkpoint endpoint in the profile and that the service is running; on an agent host that asks before network access, the site may need a standing grant. pending: " + WitnessRetryText()
			}
			return WitnessPendingReason(state, endpoint)
		}
		if status := answeredStatus(state); status != "409" {
			return "witness_error", notDeliveredText(state, status)
		}
		// A continuity refusal that stays refused has its own text.
		return WitnessPendingReason(state, endpoint)
	}
	host := witnessHostOf(endpoint)
	final := failedForGood(state)
	next := "It is not sent again."
	if !final {
		next = "It is " + strings.TrimPrefix(WitnessRetryText(), "it is ")
	}
	marks := marksOf(state)
	switch {
	case marks.notReached:
		return "witness_not_reached", "the witness at " + host + " could not be reached or sent no usable answer (connection refused, name not found, no network, or a reply that was not a valid SCRAPI response): check the checkpoint endpoint in the profile and that the service is running. " + next
	case marks.timedOut:
		return "witness_timeout", "the witness at " + host + " was reached but did not answer in time: it or the network to it is slow, so try again later. " + next
	}
	n := WitnessAnsweredStatus(state)
	switch {
	case n == http.StatusNotFound && final:
		return "witness_not_found", "the witness at " + host + " answered HTTP 404 while registering the checkpoint or polling for its receipt, so that endpoint is probably not a SCRAPI Transparency Service, or the service lost the registration: check the checkpoint endpoint and its binding (a capsule-anchor witness takes a plain https:// endpoint, without scrapi+). " + next + fixAndRepublish(profile)
	case n >= 400 && n < 500 && final && n != http.StatusForbidden && n != http.StatusConflict:
		return "witness_refused", fmt.Sprintf("the witness at %s answered HTTP %d: it refused the request, so check the checkpoint endpoint, token and public key in the profile. %s%s", host, n, next, fixAndRepublish(profile))
	case n == http.StatusNotFound:
		return "witness_not_found", fmt.Sprintf("the witness at %s answered HTTP 404, which may mean a wrong endpoint or a registration the service lost: try again later, and if it keeps happening check the checkpoint endpoint and its binding (a capsule-anchor witness takes a plain https:// endpoint, without scrapi+). %s", host, next)
	case n >= 400 && n < 500 && n != http.StatusForbidden && n != http.StatusConflict:
		return "witness_retry", fmt.Sprintf("the witness at %s answered HTTP %d, which it may clear by itself: try again later. %s", host, n, next)
	case n >= 200 && n < 400:
		out := fmt.Sprintf("the witness at %s did not complete the registration (HTTP %d: still pending when capsulectl stopped polling, or nothing to poll). %s", host, n, next)
		if final {
			out += fixAndRepublish(profile)
		} else {
			out += " Try again later."
		}
		return "witness_unfinished", out
	case n >= 500:
		return "witness_unavailable", fmt.Sprintf("the witness at %s answered HTTP %d, a server error: the service, or a proxy in front of it, is failing, so try again later; if it keeps happening, check the endpoint URL. %s", host, n, next)
	}
	// A 403 or a continuity refusal (409) keeps the words hosts already read.
	return WitnessPendingReason(state, endpoint)
}

// fixAndRepublish is the way on from a delivery that is never sent again: a
// checkpoint's delivery belongs to the endpoint and key it was cut for
// (ServiceID) and a failed row is not sent again, so a corrected profile
// takes the next checkpoint, not this one.
func fixAndRepublish(profile string) string {
	return " After correcting the profile (`capsulectl profile update --profile " + profile + "`), the next checkpoint, cut with `capsulectl --profile " + profile + " cll checkpoint create` after a new entry and published with `capsulectl --profile " + profile + " cll checkpoint publish --checkpoint <its size>`, is sent with the corrected settings; this one is not."
}

// A scoped view prevents one command from delivering unrelated checkpoint rows.
// It still shows the selected row's older, due, never-receipted rows of the
// same witness: the witness refuses a checkpoint whose predecessor it has not
// registered as a log mutation, never to be retried, and the runner holds a
// row until its predecessor has a receipt. Rows newer than the selection are
// left alone; a permanently failed older row is skipped (GetWitness).
type selectedWitness struct {
	cll.WitnessStateStore
	id   string
	size uint64
	// rec holds what the submitter classified, for CommitWitness.
	rec *submitRecord
	// reanchors is set when this delivery re-anchors a refused row
	// (reanchorRefused), so a row due for it holds later rows.
	reanchors bool
	clock     func() time.Time
}

// PendingWitnessesFor is the method the delivery runner calls; the embedded
// store's unscoped one would hand the runner every due row of the witness.
func (s selectedWitness) PendingWitnessesFor(ctx context.Context, id string, now time.Time, limit int) ([]cll.WitnessState, error) {
	if limit < 1 || limit > cll.MaxWitnesses {
		return nil, fmt.Errorf("%w: invalid pending witness query", cll.ErrInvalid)
	}
	if id != s.id {
		return nil, nil
	}
	rows, e := s.WitnessStateStore.PendingWitnessesFor(ctx, id, now, cll.MaxWitnesses)
	if e != nil {
		return nil, e
	}
	out := make([]cll.WitnessState, 0, len(rows))
	for _, r := range rows {
		if r.CheckpointSize <= s.size {
			out = append(out, r)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// CommitWitness is how the runner records a delivery. The marks of a failed
// attempt are the classification the submitter recorded (submitRecord), never
// read from the error text; a row re-armed after a continuity refusal keeps
// its rearmed mark, and a resent row its resent mark, through every later
// failure, a timeout or an unreached witness included, so it is re-armed once
// however its retries end. A first continuity refusal is stored with a
// next-attempt time no earlier than the moment it is recorded: the runner
// counts its backoff from the start of its pass, which may be long before
// the answer, and RearmRefused counts continuityRetryGap from that time. A
// timed-out attempt is stored with the time it is recorded, which
// RearmTimedOut counts continuityRetryGap from. A receipt clears the marks.
// LastError, the stored cause, is stored as the runner gave it.
func (s selectedWitness) CommitWitness(ctx context.Context, expectedAttempts uint32, next cll.WitnessState) error {
	if next.Receipt != nil {
		next.Marks = cll.WitnessMarks{}
		return s.WitnessStateStore.CommitWitness(ctx, expectedAttempts, next)
	}
	current, e := s.WitnessStateStore.GetWitness(ctx, next.WitnessID, next.CheckpointSize)
	if e != nil && !errors.Is(e, cll.ErrNotFound) {
		return e
	}
	clock := s.clock
	if clock == nil {
		clock = time.Now
	}
	var m rowMarks
	if next.Attempts > expectedAttempts {
		m = s.rec.take(next.Checkpoint)
		if m.timedOut {
			m.timedOutAt = ceilSecond(clock())
		}
	} else {
		m = marksForWrite(next)
	}
	if e == nil {
		kept := marksOf(current)
		m.rearmed = m.rearmed || kept.rearmed
		m.resent = m.resent || kept.resent
	}
	next.Marks = m.toMarks()
	if rearmable(next) && answeredStatus(next) == "409" {
		if at := ceilSecond(clock()); at.After(next.NextAttemptAt) {
			next.NextAttemptAt = at
		}
	}
	return s.WitnessStateStore.CommitWitness(ctx, expectedAttempts, next)
}

// ceilSecond is t rounded up to a whole second, so a store that keeps whole
// seconds never moves it earlier.
func ceilSecond(t time.Time) time.Time {
	if r := t.Truncate(time.Second); !r.Equal(t) {
		return r.Add(time.Second)
	}
	return t
}

// GetWitness is what the runner's predecessor gate reads. A predecessor
// stored as failed for good but due again at the next call (rearmable) holds
// the selection, so one continuity refusal is not followed by refusals of
// every later row in the same pass. A predecessor that failed for good is
// never delivered again, so holding the selection for it
// would leave the selection pending for ever; it is shown as absent and the
// witness decides, as the spec lets it: a witness holding state for the log
// refuses a checkpoint whose predecessor it did not register (a permanent
// failure of the selection, reported as such), and one holding none MAY
// register it as the start of the log's history there
// (draft-mih-scitt-checkpointed-local-log-02, lines 388-393 at checkpointed-local-log 89a80fd).
func (s selectedWitness) GetWitness(ctx context.Context, id string, size uint64) (cll.WitnessState, error) {
	r, e := s.WitnessStateStore.GetWitness(ctx, id, size)
	if e == nil && r.Permanent && r.Receipt == nil && !rearmable(r) && !(s.reanchors && reanchorDue(r)) && !(id == s.id && size == s.size) {
		return cll.WitnessState{}, cll.ErrNotFound
	}
	return r, e
}

// deliveryState is what `cll checkpoint publish` and `status` print of a
// delivery. Its members are in name order, as they are inside the witness.
type deliveryState struct {
	Attempts uint32 `json:"attempts"`
	// Detail is set beside Reason, and may be empty.
	Detail        *string                  `json:"detail,omitempty"`
	LogID         string                   `json:"log_id,omitempty"`
	NextAttemptAt time.Time                `json:"next_attempt_at"`
	Reason        string                   `json:"reason,omitempty"`
	Receipt       *cll.WitnessReceiptState `json:"receipt"`
	State         string                   `json:"state"`
	Witness       *deliveredWitness        `json:"witness,omitempty"`
}

// deliveredWitness is a verified receipt as a checkpoint.witnesses entry,
// whose ts_url is the profile's witness endpoint and so names its binding.
type deliveredWitness struct {
	EntryHash  string `json:"entry_hash"`
	LeafIndex  int64  `json:"leaf_index"`
	ReceiptB64 string `json:"receipt_b64"`
	TreeSize   int64  `json:"tree_size"`
	TSURL      string `json:"ts_url"`
}

// witnessResult is a delivery's state. A verified one also carries its
// receipt as a witness entry.
func witnessResult(endpoint string, state cll.WitnessState) deliveryState {
	status := "pending"
	switch {
	case reanchored(state):
		status = "re-anchored"
	case failedForGood(state):
		status = "failed"
	}
	if state.Receipt != nil {
		status = "verified"
	}
	out := deliveryState{State: status, Attempts: state.Attempts, NextAttemptAt: state.NextAttemptAt, Receipt: state.Receipt}
	if r := state.Receipt; r != nil && r.LeafIndex != nil && r.TreeSize != nil {
		out.Witness = &deliveredWitness{
			TSURL: strings.TrimRight(endpoint, "/"), EntryHash: r.EntryHash,
			ReceiptB64: base64.StdEncoding.EncodeToString(r.Bytes),
			LeafIndex:  *r.LeafIndex, TreeSize: *r.TreeSize,
		}
	}
	return out
}

// Status re-verifies persisted evidence rather than trusting a receipt-shaped
// database row or an earlier successful network call.
func VerifyWitness(p Profile, state cll.WitnessState) error {
	if state.Receipt == nil {
		return nil
	}
	r := state.Receipt
	if r.LeafIndex == nil || r.TreeSize == nil {
		return errors.New("incomplete stored receipt")
	}
	v, err := witnessVerifier(p)
	if err != nil {
		return err
	}
	return v.Verify(state.Checkpoint, witness.Receipt{Bytes: r.Bytes, EntryHash: r.EntryHash, EntryHashScheme: r.EntryHashScheme, LeafIndex: *r.LeafIndex, TreeSize: *r.TreeSize})
}

// verifyInLogOwner runs c, a `cll verify`, in the plugin that owns p. The
// plugin is handed a private copy of the proof already read, so it checks those
// bytes even if the file changed since, or was a pipe that reads once.
func verifyInLogOwner(c *cobra.Command, p Profile, proof []byte) (err error) {
	f, err := os.CreateTemp("", "capsulectl-proof-*.json")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(f.Name())) }()
	_, err = f.Write(proof)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := c.Flags().Set("proof", f.Name()); err != nil {
		return err
	}
	_, err = runInLogOwner(c, p, nil)
	return err
}

func addCheckpointCommands(logs *cobra.Command) {
	verify := &cobra.Command{Use: "verify", Short: "Verify a signed checkpoint and optional Capsule inclusion proof offline", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		path, _ := c.Flags().GetString("proof")
		if e := requirePath("--proof", path); e != nil {
			return e
		}
		raw, e := ReadInput(path)
		if e != nil {
			return e
		}
		var proof Proof
		if e = DecodeJSONAs("--proof "+path, raw, &proof); e != nil {
			return e
		}
		// Only the plugin that owns the profile can say whether a log under
		// its log_id, such as a month's window, is the profile's
		// (capsule-cli#709). The profile's own log verifies here without it.
		if p.LogOwner() != "" && backendFor(p) == nil {
			if parsed, e := checkpoint.ParseRecord(proof.Checkpoint); e == nil && underLogID(p, parsed.LogID) {
				return verifyInLogOwner(c, p, raw)
			}
		}
		r, e := VerifyCheckpoint(p, proof.Checkpoint)
		if e != nil {
			return e
		}
		checks := map[string]string{"checkpoint_signature_and_trust": "passed", "log_id": "passed", "embedded_consistency": "passed", "inclusion": "not_performed", "witness_receipt": "not_performed", "producer_signature": "not_performed", "checkpoint_log_id": r.LogID}
		if r.LogID != p.LogID {
			checks["log_id"] = "passed (declared by the backend)"
		}
		if proof.CapsuleID != "" {
			if proof.InclusionProof == nil {
				return InputError("proof is missing inclusion_proof; a proof minted before the structured-proof format (leaf_index + path) is no longer accepted — re-mint it")
			}
			root, e := hex.DecodeString(r.Root)
			if e != nil {
				return e
			}
			if !includedInEitherLeafFormat(root, r.MMRSize, proof.CapsuleID, *proof.InclusionProof) {
				return errors.New("invalid inclusion proof")
			}
			checks["inclusion"] = "passed"
		}
		if e = Output(c, checks); e != nil {
			return e
		}
		if proof.CapsuleID == "" {
			return ErrPartial
		}
		return nil
	}}
	verify.Flags().String("proof", "", "Proof JSON with a base64 checkpoint and structured inclusion_proof")
	logs.AddCommand(verify)
	group := &cobra.Command{Use: "checkpoint", Short: "Create signed checkpoints over the log"}
	logs.AddCommand(group)
	// A plugin's checkpoint cadence, under the CLI's checkpoint verbs: the
	// command runs in the plugin that keeps the selected profile's log, which
	// grafts its own over this one (GraftCommand) in its process.
	group.AddCommand(&cobra.Command{Use: "cadence", Short: "A plugin's checkpoint cadence on a profile whose log it keeps: runs in that plugin", DisableFlagParsing: true, RunE: func(c *cobra.Command, args []string) error {
		return forwardCadence(c, args)
	}})
	create := &cobra.Command{Use: "create", Short: "Cut a signed checkpoint at the current log tip", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) (err error) {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		if done, e := delegateLog(c, p, nil); done {
			return e
		}
		key, e := checkpointKey(p)
		if e != nil {
			return e
		}
		signer, e := newCheckpointSigner(key)
		if e != nil {
			return e
		}
		if !CheckpointSignerTrusted(p, signer.KeyID()) {
			return InputError("the checkpoint signing key is not in checkpoint.trusted_keys: add its public key with `capsulectl profile update --profile " + p.Name + " --checkpoint-trusted-key <64-hex key>`")
		}
		service, e := ServiceID(p)
		if e != nil {
			return e
		}
		t, e := OpenTarget(c.Context(), p, UseCLL)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, t.Close()) }()
		if t.Owned != nil {
			result, e := t.Owned.Checkpoint(c.Context(), service)
			if e != nil {
				return e
			}
			return Output(c, result)
		}
		cp, e := CutCheckpoint(c.Context(), p, t.Log)
		if e != nil {
			return e
		}
		return Output(c, map[string]any{"checkpoint": cp.Size, "indexed_sequence": cp.IndexedSeq, "statement": cp.Bytes, "log_id": p.LogID})
	}}
	group.AddCommand(create)
	for _, publish := range []bool{false, true} {
		verb := "status"
		if publish {
			verb = "publish"
		}
		cmd := &cobra.Command{Use: verb, Args: NoArgs, RunE: func(c *cobra.Command, _ []string) (err error) {
			p, e := Selected(c)
			if e != nil {
				return e
			}
			if done, e := delegateLog(c, p, nil); done {
				return e
			}
			size, _ := c.Flags().GetUint64("checkpoint")
			if size == 0 {
				return InputError("--checkpoint MMR size is required")
			}
			service, e := ServiceID(p)
			if e != nil {
				return e
			}
			if service == "" {
				return InputError("checkpoint.endpoint is not set, so there is no witness to publish to: `capsulectl profile update --profile " + p.Name + " --checkpoint-endpoint URL --checkpoint-public-key <64-hex Ed25519 key>`")
			}
			use := UseCLLRead
			if publish {
				use = UseCLL
			}
			t, e := OpenTarget(c.Context(), p, use)
			if e != nil {
				return e
			}
			defer func() { err = errors.Join(err, t.Close()) }()
			var store cll.WitnessStateStore = t.Log
			if p.HasPluginLog() {
				if p.LogOwner() == LogStore {
					return InputError("a --log store profile does not deliver checkpoints to a witness yet")
				}
				store = backendFor(p).WitnessStore(p)
			}
			state, e := store.GetWitness(c.Context(), service, size)
			if errors.Is(e, cll.ErrNotFound) {
				return Hint(errNoDelivery, "checkpoint "+strconv.FormatUint(size, 10)+" has no delivery to the witness the profile names: check the --checkpoint size, or it was cut before the endpoint or witness key changed (a delivery belongs to the endpoint and key its checkpoint was cut for)")
			}
			if e != nil {
				return e
			}
			record, e := VerifyCheckpoint(p, state.Checkpoint)
			if e != nil {
				return e
			}
			if record.MMRSize != size {
				return ErrConflict
			}
			if publish {
				if state, e = DeliverWitness(c.Context(), p, store, service, size); e != nil {
					return e
				}
			}
			if e = VerifyWitness(p, state); e != nil {
				return e
			}
			result := witnessResult(p.Checkpoint.Endpoint, state)
			reason, detail := witnessFailureFor(c.Context(), store, p.Name, p.Checkpoint.Endpoint, state)
			if reason != "" {
				result.Reason, result.Detail = reason, &detail
			}
			result.LogID = record.LogID
			if e = Output(c, result); e != nil {
				return e
			}
			if publish {
				return deliveryOutcome(detail, state)
			}
			return nil
		}}
		cmd.Flags().Uint64("checkpoint", 0, "CLL checkpoint MMR size (not entry count)")
		group.AddCommand(cmd)
	}
}

// deliveryOutcome is how cll checkpoint publish ends for a delivery's state:
// done with a receipt or re-anchored (the witness has moved on to it),
// pending while it is retried (a continuity refusal due for its re-arm or
// its re-anchor included), failed when it never will be.
func deliveryOutcome(detail string, state cll.WitnessState) error {
	switch {
	case state.Receipt != nil, reanchored(state):
		return nil
	case failedForGood(state):
		if detail != "" {
			return Hint(errDeliveryFailed, detail)
		}
		return errDeliveryFailed
	}
	if detail != "" {
		return Hint(ErrPending, detail)
	}
	return ErrPending
}

// cutCheckpoint signs a checkpoint at the current log tip and returns it after
// re-verifying the stored statement. The checkpoint signer must be explicitly
// trusted by the profile.
func CutCheckpoint(ctx context.Context, p Profile, log cll.Backend) (*cll.CheckpointState, error) {
	return CutCheckpointAt(ctx, p, log, time.Now().UTC())
}

// checkpointKey is the key that signs the profile's checkpoints: its own, set
// with --checkpoint-signing-key-file, never the record-signing key. Without
// one the reader is told what to set rather than that a secret is malformed.
func checkpointKey(p Profile) (ed25519.PrivateKey, error) {
	if p.ReadOnly {
		return nil, ErrReadOnlyCLL
	}
	if p.HasOwnedStore() {
		return nil, ErrPluginStoreWrite
	}
	if p.Checkpoint.Signing == (Secret{}) {
		return nil, InputError("profile " + p.Name + " has no checkpoint signing key: set one with `capsulectl profile update --profile " + p.Name + " --checkpoint-signing-key-file FILE` (a key from `capsulectl key generate`) and trust its public key with --checkpoint-trusted-key")
	}
	return PrivateKey(p.Checkpoint.Signing)
}

// includedInEitherLeafFormat checks a proof under each leaf a log can have; a
// proof and its checkpoint do not say which.
func includedInEitherLeafFormat(root []byte, size uint64, capsuleID string, proof mmr.InclusionProof) bool {
	for _, format := range []mmr.LeafFormat{mmr.LeafFormatMMR01, mmr.LeafFormatCLL02} {
		if mmr.VerifyHexInclusionWithLeafFormat(format, root, size, proof.LeafIndex, capsuleID, proof) {
			return true
		}
	}
	return false
}

// cutCheckpointAt is cutCheckpoint with the time the checkpoint states.
func CutCheckpointAt(ctx context.Context, p Profile, log cll.Backend, at time.Time) (*cll.CheckpointState, error) {
	key, e := checkpointKey(p)
	if e != nil {
		return nil, e
	}
	signer, e := newCheckpointSigner(key)
	if e != nil {
		return nil, e
	}
	if !CheckpointSignerTrusted(p, signer.KeyID()) {
		return nil, InputError("the checkpoint signing key is not in checkpoint.trusted_keys: add its public key with `capsulectl profile update --profile " + p.Name + " --checkpoint-trusted-key <64-hex key>`")
	}
	service, e := ServiceID(p)
	if e != nil {
		return nil, e
	}
	config := checkpoint.DefaultRunnerConfig(p.LogID)
	// The leaf of a new log, named so that a library bump cannot change it: the
	// older one, which released plugins and earlier versions read. A log with
	// indexed entries keeps the leaf of its first one.
	config.LeafFormat = mmr.LeafFormatCLL02
	config.Cadence.CadenceEntries = 1
	if service != "" {
		config.WitnessIDs = []string{service}
	}
	runner, e := checkpoint.NewRunner(config, log, signer)
	if e != nil {
		return nil, e
	}
	// RunOnce indexes up to one cll ScanLimit batch and, with CadenceEntries=1,
	// cuts a checkpoint at that tip; it reports no change once the log is fully
	// caught up. Loop to drain a backlog, but bound the work: a log under
	// continuous concurrent append never reaches "no change", so an unbounded
	// loop could spin forever (the CLI context carries no deadline). The cap is
	// a per-invocation work budget; reaching it returns ErrPending so the
	// operator re-runs to continue. A single-writer log converges in the first
	// couple of batches.
	const maxCheckpointBatches = 10000
	for batch := 0; batch < maxCheckpointBatches; batch++ {
		changed, e := runner.RunOnce(ctx, at)
		if e != nil {
			return nil, e
		}
		if changed {
			continue
		}
		state, e := log.LoadCLL(ctx)
		if e != nil {
			return nil, e
		}
		if state.Checkpoint == nil {
			return nil, InputError("the log has no checkpoint yet, so there is nothing to publish: cut one with `capsulectl cll checkpoint create`")
		}
		record, e := VerifyCheckpoint(p, state.Checkpoint.Bytes)
		if e != nil {
			return nil, e
		}
		if record.MMRSize != state.Checkpoint.Size {
			return nil, ErrConflict
		}
		return state.Checkpoint, nil
	}
	return nil, ErrPending
}

// DeliverWitness makes one delivery attempt of the checkpoint at size to the
// profile's witness service and returns the resulting persisted state. Each
// witness request has the client's own 30 s bound; DeliverWitnessBy lets a
// caller end the delivery sooner. It is a delivery on request: a row that
// timed out after reaching the witness is tried again without waiting out
// its backoff, once a minute has passed since its last try (RearmTimedOut).
func DeliverWitness(ctx context.Context, p Profile, store cll.WitnessStateStore, service string, size uint64) (cll.WitnessState, error) {
	return deliverWitness(ctx, p, store, service, size, time.Time{}, true)
}

// DeliverWitnessBy is DeliverWitness with a deadline for the witness
// requests of this call, for a scheduled delivery (a tick): a timed-out row
// keeps its backoff, unless the caller re-armed it (RearmTimedOutLog); the zero time is no deadline beyond each request's
// 30 s. A request still running at the deadline is ended and recorded like
// any timed-out delivery: witness_timeout when it had reached the witness
// (capsule-cli#644). A row whose request would start with less than
// witnessBudgetFloor left is not sent and no attempt is recorded for it, so a
// nearly spent budget is never recorded as a failed attempt or as a network
// consent wait; it goes at a later call. Refused rows are still re-armed
// first (RearmRefused), as every call does. ctx stays the context of the
// store reads and writes, so cancelling ctx ends the call without recording
// the attempt (the CLL runner returns ctx.Err() before it commits), while
// the deadline ends only the witness requests and their attempts are kept.
func DeliverWitnessBy(ctx context.Context, p Profile, store cll.WitnessStateStore, service string, size uint64, deadline time.Time) (cll.WitnessState, error) {
	return deliverWitness(ctx, p, store, service, size, deadline, false)
}

// deliverWitness is DeliverWitness and DeliverWitnessBy; onRequest re-arms
// the timed-out rows it delivers (RearmTimedOut).
func deliverWitness(ctx context.Context, p Profile, store cll.WitnessStateStore, service string, size uint64, deadline time.Time, onRequest bool) (cll.WitnessState, error) {
	token, e := p.Checkpoint.Token.resolve()
	if e != nil {
		return cll.WitnessState{}, e
	}
	client, verifier, e := witnessBinding(p, token)
	if e != nil {
		return cll.WitnessState{}, e
	}
	now := time.Now().UTC()
	if onRequest {
		if e = rearmTimedOutRows(ctx, store, service, size, now); e != nil {
			return cll.WitnessState{}, e
		}
	}
	return deliverSelected(ctx, store, service, size, client, verifier, newReprover(p, store), now, deadline)
}

// rearmTimedOutRows re-arms the timed-out rows deliverSelected would send
// for the checkpoint at size: the selection and the older rows of the
// witness (RearmTimedOut), read as deliverSelected reads them
// (witnessRows).
func rearmTimedOutRows(ctx context.Context, store cll.WitnessStateStore, service string, size uint64, now time.Time) error {
	rows, e := witnessRows(ctx, store, service, size)
	if e != nil {
		return e
	}
	for _, w := range rows {
		if w.WitnessID == service && w.CheckpointSize <= size {
			if _, e = RearmTimedOut(ctx, store, w, now); e != nil {
				return e
			}
		}
	}
	return nil
}

// witnessBudgetFloor is the least time left before a DeliverWitnessBy
// deadline at which a witness request is still started: enough for DNS, TCP
// and TLS to a witness on a working network, so a request ended before it
// connects still says what #644 reads it as. A variable so tests can shorten
// it.
var witnessBudgetFloor = 2 * time.Second

// errBudgetSpent is the cause deliverSelected's runner context is cancelled
// with when a row would start after the budget's floor (budgetSubmitter).
var errBudgetSpent = errors.New("witness delivery budget spent")

// budgetSubmitter bounds a submitter's requests by one deadline shared by
// every row of a deliverSelected call. A request it does not start cancels
// the runner's context first, so the runner returns before it records
// anything (it checks its context right after Submit) and no store write is
// cut short: the cancel happens while the runner waits on Submit.
type budgetSubmitter struct {
	inner    witness.Submitter
	deadline time.Time
	stop     context.CancelCauseFunc
}

func (b budgetSubmitter) Submit(ctx context.Context, statement []byte) (witness.Receipt, error) {
	if time.Until(b.deadline) < witnessBudgetFloor {
		b.stop(errBudgetSpent)
		return witness.Receipt{}, errBudgetSpent
	}
	ctx, cancel := context.WithDeadline(ctx, b.deadline)
	defer cancel()
	return b.inner.Submit(ctx, statement)
}

// deliverSelected delivers the checkpoint at size and the older rows the
// witness needs first (selectedWitness). Older refused rows are re-armed so
// they are not skipped out of order, and the runner is repeated while it
// makes progress, since one pass handles at most cll.MaxWitnesses rows. A
// row refused again after its retry is then re-anchored (reanchorRefused),
// and after a re-anchor the rows it held are delivered in the same call. A
// non-zero deadline bounds the witness requests (DeliverWitnessBy).
func deliverSelected(ctx context.Context, store cll.WitnessStateStore, service string, size uint64, submitter witness.Submitter, verifier witness.Verifier, prove reprover, now time.Time, deadline time.Time) (cll.WitnessState, error) {
	return deliverSelectedWith(ctx, store, service, size, submitter, verifier, prove, now, deadline, time.Now)
}

func deliverSelectedWith(ctx context.Context, store cll.WitnessStateStore, service string, size uint64, submitter witness.Submitter, verifier witness.Verifier, prove reprover, now time.Time, deadline time.Time, clock func() time.Time) (cll.WitnessState, error) {
	// A store that cannot list its rows (a plugin's) re-arms the selection
	// and the predecessors it chains on (witnessChain).
	rows, e := witnessRows(ctx, store, service, size)
	if e != nil {
		return cll.WitnessState{}, e
	}
	for _, w := range rows {
		if w.WitnessID == service && w.CheckpointSize <= size {
			if _, e := RearmRefused(ctx, store, w, now); e != nil {
				return cll.WitnessState{}, e
			}
		}
	}
	runCtx := ctx
	if !deadline.IsZero() {
		var stop context.CancelCauseFunc
		runCtx, stop = context.WithCancelCause(ctx)
		defer stop(nil)
		submitter = budgetSubmitter{inner: submitter, deadline: deadline, stop: stop}
	}
	view := selectedWitness{WitnessStateStore: store, id: service, size: size, reanchors: prove != nil, clock: clock}
	view, recorded := view.recording(submitter)
	runner, e := witness.NewDeliveryRunner(witness.DefaultDeliveryConfig(), view, map[string]witness.Submitter{service: recorded}, map[string]witness.Verifier{service: verifier})
	if e != nil {
		return cll.WitnessState{}, e
	}
	// Each re-anchor step changes a row for good, so the steps end; the bound
	// is a safety net only.
	for step := 0; ; step++ {
		selected, e := runSelected(ctx, runCtx, runner, store, view, service, size, now)
		if e != nil || step == maxDeliveryPasses {
			return selected, e
		}
		moved, e := reanchorRefused(ctx, store, service, size, prove, submitter, verifier, now)
		if e != nil {
			return selected, e
		}
		if !moved {
			return store.GetWitness(ctx, service, size)
		}
	}
}

// runSelected runs the delivery runner for deliverSelected and returns the
// selection's state. The runner handles one page per pass and counts only
// receipts, so the loop does not use its count. It runs until the selection
// has been attempted (a receipt, a permanent failure, or one more attempt
// than at the start) or until a whole pass leaves the due rows exactly as
// they were, which is a held or finished pass. At most one pass per row of
// the witness's backlog is possible, so the bound is a safety net only.
func runSelected(ctx, runCtx context.Context, runner *witness.DeliveryRunner, store cll.WitnessStateStore, view selectedWitness, service string, size uint64, now time.Time) (cll.WitnessState, error) {
	start, e := store.GetWitness(ctx, service, size)
	if e != nil {
		return cll.WitnessState{}, e
	}
	for pass := 0; pass < maxDeliveryPasses; pass++ {
		before, e := dueState(ctx, view, service, now)
		if e != nil {
			return cll.WitnessState{}, e
		}
		if _, e = runner.RunOnce(runCtx, now, cll.MaxWitnesses); e != nil {
			if ctx.Err() == nil && errors.Is(context.Cause(runCtx), errBudgetSpent) {
				return store.GetWitness(ctx, service, size)
			}
			return cll.WitnessState{}, e
		}
		selected, e := store.GetWitness(ctx, service, size)
		if e != nil || selected.Receipt != nil || selected.Permanent || selected.Attempts > start.Attempts {
			return selected, e
		}
		after, e := dueState(ctx, view, service, now)
		if e != nil || after == before {
			return selected, e
		}
	}
	return cll.WitnessState{}, fmt.Errorf("witness delivery to %q made no end after %d passes", service, maxDeliveryPasses)
}

// witnessChain is the row at size and the rows it chains on through each
// checkpoint's signed prev size, newest first, down to the first row with a
// receipt or with no row: the rows the runner's predecessor gate reads for
// the selection. It reads them one by one, for a store that cannot list its
// rows.
func witnessChain(ctx context.Context, store cll.WitnessStateStore, service string, size uint64) ([]cll.WitnessState, error) {
	var rows []cll.WitnessState
	for size > 0 {
		w, e := store.GetWitness(ctx, service, size)
		if errors.Is(e, cll.ErrNotFound) {
			break
		}
		if e != nil {
			return nil, e
		}
		rows = append(rows, w)
		record, e := checkpoint.ParseRecord(w.Checkpoint)
		// Each step goes to a smaller size, so the walk ends.
		if w.Receipt != nil || e != nil || record.PrevSize >= size {
			break
		}
		size = record.PrevSize
	}
	return rows, nil
}

// maxDeliveryPasses bounds deliverSelected's loop.
const maxDeliveryPasses = 4096

// dueState is the state of the rows the runner would be given: each row's
// size, attempts, next attempt and flags, as one comparable string.
func dueState(ctx context.Context, view selectedWitness, service string, now time.Time) (string, error) {
	rows, e := view.PendingWitnessesFor(ctx, service, now, cll.MaxWitnesses)
	if e != nil {
		return "", e
	}
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%d/%d/%d/%t/%t;", r.CheckpointSize, r.Attempts, r.NextAttemptAt.UnixNano(), r.Permanent, r.Receipt != nil)
	}
	return b.String(), nil
}
