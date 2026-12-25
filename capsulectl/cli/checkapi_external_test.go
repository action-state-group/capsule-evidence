// SPDX-License-Identifier: Apache-2.0

package cli_test

// These tests import the check API the way a plugin that keeps its own log
// does: from outside the cli package, with a log of its own (memLog) and no
// access to the core's internals.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
)

// memLog is a plugin's own log: records in order, an atomic claim, and the
// faults a test injects.
type memLog struct {
	mu      sync.Mutex
	records map[string]artifact.Record
	order   []string
	claimed map[string]bool

	signer         ed25519.PrivateKey // seals under this key instead of the one given
	publishErr     error              // the next Publish fails, nothing stored
	claimErr       error              // the next Claim fails before anything is stored
	claimAppendErr error              // the next Claim commits, then reports an error
	entriesErr     error
	claimCalls     atomic.Int32
}

func newMemLog() *memLog {
	return &memLog{records: map[string]artifact.Record{}, claimed: map[string]bool{}}
}

func (l *memLog) put(rec artifact.Record) {
	if _, ok := l.records[rec.CapsuleID]; !ok {
		l.records[rec.CapsuleID] = rec
		l.order = append(l.order, rec.CapsuleID)
	}
}

func (l *memLog) Publish(_ context.Context, r cli.Request, key ed25519.PrivateKey) (cli.Publication, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.publishErr != nil {
		err := l.publishErr
		l.publishErr = nil
		return cli.Publication{}, err
	}
	if l.signer != nil {
		key = l.signer
	}
	rec, err := cli.Seal(r, key)
	if err != nil {
		return cli.Publication{}, err
	}
	l.put(rec)
	return cli.Publication{CapsuleID: rec.CapsuleID, State: "appended"}, nil
}

func (l *memLog) Get(_ context.Context, id string) (artifact.Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.records[id]
	if !ok {
		return artifact.Record{}, artifact.ErrNotFound
	}
	return rec, nil
}

func (l *memLog) Entries(_ context.Context, fn func(string, artifact.Record) bool) error {
	l.mu.Lock()
	if l.entriesErr != nil {
		defer l.mu.Unlock()
		return l.entriesErr
	}
	ids := append([]string(nil), l.order...)
	recs := make([]artifact.Record, len(ids))
	for i, id := range ids {
		recs[i] = l.records[id]
	}
	l.mu.Unlock()
	for i, id := range ids {
		if fn(id, recs[i]) {
			return nil
		}
	}
	return nil
}

func (l *memLog) Claim(_ context.Context, rec artifact.Record) (string, bool, error) {
	l.claimCalls.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.claimErr != nil {
		err := l.claimErr
		l.claimErr = nil
		return "", false, err
	}
	if l.claimed[rec.CapsuleID] {
		return rec.CapsuleID, false, nil
	}
	l.claimed[rec.CapsuleID] = true
	l.put(rec)
	if l.claimAppendErr != nil {
		err := l.claimAppendErr
		l.claimAppendErr = nil
		return "", false, err
	}
	return rec.CapsuleID, true, nil
}

func (l *memLog) claims() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.claimed)
}

// purge drops a record's attachments, as a retention purge does: the signed
// capsule stays.
func (l *memLog) purge(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec := l.records[id]
	rec.Artifacts = nil
	l.records[id] = rec
}

const (
	allowJSON = `{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"sh","version":"1"}}`
	askJSON   = `{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"a person must look"}],"plugin":{"name":"sh","version":"1"}}`
	denyJSON  = `{"schema":"check-plugin-result/v0","decision":"refuse","reasons":[{"code":"no","text":"not allowed"}],"plugin":{"name":"sh","version":"1"}}`
)

type rig struct {
	t        *testing.T
	log      *memLog
	checker  cli.Checker
	approver ed25519.PrivateKey
	stdin    string // where the plugin copies what it read
}

// newRig pins a shell plugin running script, with a log, a signing key and
// one approver key of its own.
func newRig(t *testing.T, script string, mutate ...func(*cli.ProfileRulesChecker)) *rig {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	t.Setenv("CAPSULECTL_PLUGIN_ROOTS", root)
	stdin := filepath.Join(t.TempDir(), "stdin")
	body := "#!/bin/sh\n" + script
	path := filepath.Join(root, "check")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o755))
	sum := sha256.Sum256([]byte(body))
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	approverPub, approver, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pin := cli.ProfileRulesChecker{
		Command: []string{path, stdin},
		SHA256:  hex.EncodeToString(sum[:]),
		// The maximum allowed, as headroom on a loaded host: a slow plugin is
		// reported as a timeout. The timeout case overrides it with a short one.
		Timeout:      "60s",
		Protocol:     cli.CheckProtocol,
		ApproverKeys: []string{hex.EncodeToString(approverPub)},
	}
	for _, m := range mutate {
		m(&pin)
	}
	log := newMemLog()
	return &rig{t: t, log: log, approver: approver, stdin: stdin, checker: cli.Checker{
		Log: log, Key: key, Trusted: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)},
		Pin: pin, Operator: "op", Developer: "dev",
	}}
}

// printing is a plugin script that copies its input to $1 and prints out.
func printing(out string) string {
	return "cat > \"$1\"\ncat <<'EOF'\n" + out + "\nEOF\n"
}

func (r *rig) input() cli.CheckInput {
	return cli.CheckInput{
		Action:   cli.CheckAction{Name: "send", PayloadDigest: "sha256:" + hex.EncodeToString(make([]byte, 32)), ArgvDigest: "sha256:" + hex.EncodeToString(make([]byte, 32))},
		Identity: cli.CheckIdentity{Operator: "op", Developer: "dev"},
	}
}

func (r *rig) digest(name string) string {
	return cli.CheckActionDigest(name, "sha256:aa", []string{"send", "--to", "x"}, "/bin/send", "/work", []byte(`{"k":1}`))
}

func (r *rig) payload(id string) map[string]any {
	rec, err := r.log.Get(context.Background(), id)
	require.NoError(r.t, err)
	for _, a := range rec.Artifacts {
		if a.Name == "payload" {
			var m map[string]any
			require.NoError(r.t, json.Unmarshal(a.Content, &m))
			return m
		}
	}
	r.t.Fatal("no payload")
	return nil
}

// answer runs the plugin and seals its answer.
func (r *rig) answer(digest string) (cli.CheckOutcome, string) {
	r.t.Helper()
	out, err := r.checker.Run(r.t.Context(), r.input())
	require.NoError(r.t, err)
	id, err := r.checker.SealAnswer(r.t.Context(), digest, out)
	require.NoError(r.t, err)
	return out, id
}

// approval is a person's signed answer to an ask_human answer.
func (r *rig) approval(key ed25519.PrivateKey, answerID, digest, decision string) artifact.Record {
	r.t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": "check-human-answer/v0", "check_answer_capsule_id": answerID, "action_digest": digest, "decision": decision, "reason": "looked"})
	rec, err := cli.Seal(cli.Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{ActionID: "human:" + answerID[:8], ActionType: emit.ActionTypeFYI, Operator: "person", Developer: "person", Timestamp: time.Now().UTC()},
		Payload: body,
	}, key)
	require.NoError(r.t, err)
	return rec
}

func TestCheckAPIAllowBindsTheAnswerBytes(t *testing.T) {
	// Whitespace and member order are the plugin's own: the sealed bytes are exactly them.
	raw := "  " + allowJSON + "  \n"
	r := newRig(t, "cat > \"$1\"\nprintf '%s' '"+raw+"'\n")
	out, id := r.answer(r.digest("send"))
	assert.Equal(t, cli.DecisionAllow, out.Decision)
	assert.Equal(t, raw, string(out.Raw))

	rec, err := r.log.Get(t.Context(), id)
	require.NoError(t, err)
	var bound []byte
	for _, a := range rec.Artifacts {
		if a.Name == "agent_output" {
			bound = a.Content
		}
	}
	assert.Equal(t, raw, string(bound), "the capsule carries the plugin's bytes verbatim")
	checks, err := artifact.Verify(rec, r.checker.Trusted)
	require.NoError(t, err)
	assert.True(t, checks["agent_output"].Bound && checks["agent_output"].Verified)
	m := r.payload(id)
	assert.Equal(t, "check-answer/v0", m["kind"])
	assert.Equal(t, "allow", m["effective_decision"])
	assert.Equal(t, out.InputSHA256, m["input_sha256"])
}

func TestCheckAPISealAnswerTrustsOnlyTheRawBytes(t *testing.T) {
	r := newRig(t, printing(denyJSON))
	out, err := r.checker.Run(t.Context(), r.input())
	require.NoError(t, err)
	require.Equal(t, cli.DecisionRefuse, out.Decision)

	// A caller that rewrites the decision still seals what the bytes say.
	forged := out
	forged.Decision = cli.DecisionAllow
	id, err := r.checker.SealAnswer(t.Context(), r.digest("send"), forged)
	require.NoError(t, err)
	assert.Equal(t, "refuse", r.payload(id)["effective_decision"])

	// Missing bytes, or bytes that do not conform, seal nothing.
	for name, bad := range map[string]cli.CheckOutcome{
		"cleared raw":    {Decision: cli.DecisionAllow},
		"nonconforming":  {Decision: cli.DecisionAllow, Raw: []byte(`{"decision":"allow"}`)},
		"two values":     {Decision: cli.DecisionAllow, Raw: []byte(allowJSON + allowJSON)},
		"raw not a json": {Decision: cli.DecisionAllow, Raw: []byte("allow")},
	} {
		before := len(r.log.order)
		_, err := r.checker.SealAnswer(t.Context(), r.digest("send"), bad)
		assert.Error(t, err, name)
		assert.Len(t, r.log.order, before, name)
	}
}

func TestCheckAPIRefuseAndAskHuman(t *testing.T) {
	for decision, script := range map[string]string{cli.DecisionRefuse: denyJSON, cli.DecisionAskHuman: askJSON} {
		r := newRig(t, printing(script))
		out, id := r.answer(r.digest("send"))
		assert.Equal(t, decision, out.Decision)
		assert.Empty(t, out.Failure)
		assert.Equal(t, decision, r.payload(id)["effective_decision"])
		require.NotNil(t, out.Answer)
		assert.NotEmpty(t, out.Answer.Reasons)
	}
}

func TestCheckAPIEveryFailureClassRefuses(t *testing.T) {
	cases := map[string]struct {
		script string
		class  string
		mutate func(*cli.ProfileRulesChecker)
	}{
		"crashed":       {"cat >/dev/null; echo boom >&2; exit 3\n", cli.CheckFailureCrashed, nil},
		"timeout":       {"sleep 20\n", cli.CheckFailureTimeout, func(p *cli.ProfileRulesChecker) { p.Timeout = "1s" }},
		"malformed":     {"cat >/dev/null; echo not json\n", cli.CheckFailureMalformed, nil},
		"nonconforming": {"cat >/dev/null; echo '{\"schema\":\"check-plugin-result/v0\",\"decision\":\"maybe\"}'\n", cli.CheckFailureNonconforming, nil},
		"oversize":      {"cat >/dev/null; yes '{}' | head -c 2000000\n", cli.CheckFailureNonconforming, nil},
		"unavailable":   {printing(allowJSON), cli.CheckFailureUnavailable, func(p *cli.ProfileRulesChecker) { p.SHA256 = hex.EncodeToString(make([]byte, 32)) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var mutate []func(*cli.ProfileRulesChecker)
			if c.mutate != nil {
				mutate = append(mutate, c.mutate)
			}
			r := newRig(t, c.script, mutate...)
			out, id := r.answer(r.digest("send"))
			assert.Equal(t, cli.DecisionRefuse, out.Decision)
			assert.Equal(t, c.class, out.Failure)
			assert.NotEmpty(t, out.Detail)
			m := r.payload(id)
			assert.Equal(t, "refuse", m["effective_decision"])
			assert.Equal(t, c.class, m["failure"])
			rec, err := r.log.Get(t.Context(), id)
			require.NoError(t, err)
			for _, a := range rec.Artifacts {
				assert.NotEqual(t, "agent_output", a.Name, "a failure binds no agent output")
			}
		})
	}
}

func TestCheckAPIRunGuardsTheInput(t *testing.T) {
	// The pin does not opt in to send_payload: the payload never reaches stdin.
	r := newRig(t, printing(allowJSON))
	in := r.input()
	in.Action.Payload = json.RawMessage(`{"secret":"x"}`)
	out, err := r.checker.Run(t.Context(), in)
	require.NoError(t, err)
	require.Equal(t, cli.DecisionAllow, out.Decision)
	read, err := os.ReadFile(r.stdin)
	require.NoError(t, err)
	assert.NotContains(t, string(read), "secret")
	assert.Contains(t, string(read), cli.CheckInputSchema)

	// With the opt-in it does.
	r = newRig(t, printing(allowJSON), func(p *cli.ProfileRulesChecker) { p.SendPayload = true })
	in.Action.Payload = json.RawMessage(`{"secret":"x"}`)
	_, err = r.checker.Run(t.Context(), in)
	require.NoError(t, err)
	read, _ = os.ReadFile(r.stdin)
	assert.Contains(t, string(read), "secret")
	in.Action.Payload = json.RawMessage(`not json`)
	_, err = r.checker.Run(t.Context(), in)
	assert.ErrorIs(t, err, cli.ErrInput)

	// A context that is not one small JSON object, and a pin of another protocol, run nothing.
	for name, ctxBytes := range map[string]string{"null": `null`, "array": `[1]`, "oversize": `{"a":"` + string(make([]byte, 70<<10)) + `"}`} {
		in := r.input()
		in.Context = json.RawMessage(ctxBytes)
		_, err := r.checker.Run(t.Context(), in)
		assert.ErrorIs(t, err, cli.ErrInput, name)
	}
	r.checker.Pin.Protocol = ""
	_, err = r.checker.Run(t.Context(), r.input())
	assert.ErrorIs(t, err, cli.ErrInput)
}

func TestCheckAPIActionDigestBindsTheAction(t *testing.T) {
	d := cli.CheckActionDigest("send", "sha256:aa", []string{"send", "1"}, "/bin/send", "/w", []byte(`{}`))
	assert.Equal(t, d, cli.CheckActionDigest("send", "sha256:aa", []string{"send", "1"}, "/bin/send", "/w", []byte(`{}`)))
	assert.Regexp(t, `^[0-9a-f]{64}$`, d)
	for name, other := range map[string]string{
		"name":    cli.CheckActionDigest("pay", "sha256:aa", []string{"send", "1"}, "/bin/send", "/w", []byte(`{}`)),
		"payload": cli.CheckActionDigest("send", "sha256:bb", []string{"send", "1"}, "/bin/send", "/w", []byte(`{}`)),
		"argv":    cli.CheckActionDigest("send", "sha256:aa", []string{"send", "2"}, "/bin/send", "/w", []byte(`{}`)),
		"program": cli.CheckActionDigest("send", "sha256:aa", []string{"send", "1"}, "/bin/other", "/w", []byte(`{}`)),
		"cwd":     cli.CheckActionDigest("send", "sha256:aa", []string{"send", "1"}, "/bin/send", "/x", []byte(`{}`)),
		"context": cli.CheckActionDigest("send", "sha256:aa", []string{"send", "1"}, "/bin/send", "/w", []byte(`{"a":1}`)),
	} {
		assert.NotEqual(t, d, other, name)
	}
}

// askAndApprove runs an ask_human check and returns the answer id, the
// digest it was for and a person's allow.
func (r *rig) askAndApprove() (answerID, digest string, approval artifact.Record) {
	digest = r.digest("send")
	_, answerID = r.answer(digest)
	return answerID, digest, r.approval(r.approver, answerID, digest, cli.DecisionAllow)
}

func TestCheckAPIApprovalIsSingleUse(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()

	got, err := r.checker.Approve(t.Context(), approval, digest)
	require.NoError(t, err)
	assert.Equal(t, cli.DecisionAllow, got.Decision)
	assert.Equal(t, answerID, got.AnswerID)
	assert.Equal(t, approval.CapsuleID, got.HumanID)
	assert.NotEmpty(t, got.ClaimID)
	assert.Equal(t, 1, r.log.claims(), "the claim is taken inside Approve")

	// The action ran; its release record spends the answer for good.
	_, _, err = r.checker.SealActionRecord(t.Context(), digest, map[string]any{
		"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": got.HumanID, "ran": true})
	require.NoError(t, err)
	again, err := r.checker.Approve(t.Context(), approval, digest)
	require.ErrorIs(t, err, cli.ErrApprovalSpent)
	assert.Equal(t, answerID, again.AnswerID)
	assert.Empty(t, again.Decision, "a spent approval releases nothing")
}

func TestCheckAPIReleaseRecordSpendsAnswerEvenWithPurgedPayload(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	// A release record exists, its payload is purged and no claim entry was ever made.
	pub, _, err := r.checker.SealActionRecord(t.Context(), digest, map[string]any{
		"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": approval.CapsuleID, "ran": true})
	require.NoError(t, err)
	r.log.purge(pub.CapsuleID)
	require.Zero(t, r.log.claims())

	_, err = r.checker.Approve(t.Context(), approval, digest)
	require.ErrorIs(t, err, cli.ErrApprovalSpent)
	assert.Zero(t, r.log.claims(), "nothing was claimed for a spent answer")
}

func TestCheckAPIConcurrentCallersOnlyOneProceeds(t *testing.T) {
	r := newRig(t, printing(askJSON))
	_, digest, approval := r.askAndApprove()

	const callers = 24
	var proceeded, spent, other atomic.Int32
	var ran atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got, err := r.checker.Approve(context.Background(), approval, digest)
			switch {
			case err == nil && got.Decision == cli.DecisionAllow:
				proceeded.Add(1)
				ran.Add(1) // the governed action
			case errors.Is(err, cli.ErrApprovalSpent):
				spent.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	assert.Equal(t, int32(1), proceeded.Load(), "exactly one caller proceeds")
	assert.Equal(t, int32(callers-1), spent.Load())
	assert.Zero(t, other.Load())
	assert.Equal(t, int32(1), ran.Load())
	assert.Equal(t, 1, r.log.claims())
}

func TestCheckAPIClaimFailureRefuses(t *testing.T) {
	cause := errors.New("log unavailable")

	t.Run("failure before anything is stored", func(t *testing.T) {
		r := newRig(t, printing(askJSON))
		_, digest, approval := r.askAndApprove()
		r.log.claimErr = cause
		got, err := r.checker.Approve(t.Context(), approval, digest)
		require.ErrorIs(t, err, cli.ErrCheckClaim)
		assert.ErrorIs(t, err, cause, "the cause is kept")
		assert.Empty(t, got.Decision, "nothing may run")
		// The claim was never taken, so a retry may take it.
		got, err = r.checker.Approve(t.Context(), approval, digest)
		require.NoError(t, err)
		assert.Equal(t, cli.DecisionAllow, got.Decision)
	})

	t.Run("committed but reported as an error", func(t *testing.T) {
		r := newRig(t, printing(askJSON))
		_, digest, approval := r.askAndApprove()
		r.log.claimAppendErr = cause
		got, err := r.checker.Approve(t.Context(), approval, digest)
		require.ErrorIs(t, err, cli.ErrCheckClaim)
		assert.Empty(t, got.Decision, "an ambiguous claim runs nothing")
		// It did commit: the retry finds it spent and reports the same claim.
		retry, err := r.checker.Approve(t.Context(), approval, digest)
		require.ErrorIs(t, err, cli.ErrApprovalSpent)
		assert.Empty(t, retry.Decision)
		assert.Equal(t, 1, r.log.claims())
	})

	t.Run("a scan error before the claim", func(t *testing.T) {
		r := newRig(t, printing(askJSON))
		_, digest, approval := r.askAndApprove()
		r.log.entriesErr = cause
		_, err := r.checker.Approve(t.Context(), approval, digest)
		require.ErrorIs(t, err, cause)
		assert.Zero(t, r.log.claims())
		assert.Zero(t, r.log.claimCalls.Load(), "no claim is attempted when the log cannot be read")
	})
}

func TestCheckAPIRetryAfterInterruptionDoesNotRunTwice(t *testing.T) {
	r := newRig(t, printing(askJSON))
	_, digest, approval := r.askAndApprove()
	var ran atomic.Int32
	attempt := func(c cli.Checker) error {
		got, err := c.Approve(t.Context(), approval, digest)
		if err != nil {
			return err
		}
		if got.Decision == cli.DecisionAllow {
			ran.Add(1) // the action starts...
		}
		return nil
	}
	require.NoError(t, attempt(r.checker))
	// ...and the process dies before any action record: a new process, same log.
	restarted := r.checker
	err := attempt(restarted)
	require.ErrorIs(t, err, cli.ErrApprovalSpent)
	assert.Equal(t, int32(1), ran.Load(), "the action ran once")
}

func TestCheckAPIFrozenActionRecordCompletes(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	got, err := r.checker.Approve(t.Context(), approval, digest)
	require.NoError(t, err)
	record := map[string]any{"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": got.HumanID, "ran": true, "decision": "allow_by_human"}

	// The action's own hold record, citing the same answer, is not its record.
	_, _, err = r.checker.SealActionRecord(t.Context(), digest, map[string]any{"check": "answered", "answer_capsule_id": answerID, "ran": false})
	require.NoError(t, err)
	_, found, err := r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	assert.False(t, found, "a hold record is not the record of the run")

	// The action ran, then sealing its record fails: the frozen request comes back.
	r.log.publishErr = errors.New("disk full")
	_, frozen, err := r.checker.SealActionRecord(t.Context(), digest, record)
	require.Error(t, err)
	require.NotEmpty(t, frozen.Payload)
	assert.Contains(t, frozen.Capsule.ActionID, "check-release:"+answerID+":", "the release marker is in the signed action_id")
	_, found, _ = r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	assert.False(t, found)

	// Completing it seals exactly the frozen request, and nothing runs.
	pub, err := r.checker.PublishFrozen(t.Context(), frozen)
	require.NoError(t, err)
	id, found, err := r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, pub.CapsuleID, id)
	m := r.payload(id)
	assert.Equal(t, "check-action-record/v0", m["kind"])
	assert.Equal(t, true, m["ran"])

	// A second completion finds the record and has nothing to seal.
	again, found, err := r.checker.FindActionRecord(t.Context(), answerID, got.HumanID)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, id, again)
}

func TestCheckAPIApprovalRefusals(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, good := r.askAndApprove()

	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		approval artifact.Record
		digest   string
	}{
		"unpinned signer": {r.approval(otherKey, answerID, digest, cli.DecisionAllow), digest},
		"agent's own key": {r.approval(r.checker.Key, answerID, digest, cli.DecisionAllow), digest},
		"another action":  {good, r.digest("pay")},
		"bad decision":    {r.approval(r.approver, answerID, digest, "maybe"), digest},
		"unknown answer":  {r.approval(r.approver, hex.EncodeToString(make([]byte, 32)), digest, cli.DecisionAllow), digest},
	} {
		_, err := r.checker.Approve(t.Context(), tc.approval, tc.digest)
		assert.Error(t, err, name)
	}
	assert.Zero(t, r.log.claims(), "a refused approval claims nothing")

	// An approval that is not signed whole is refused: tamper with the payload.
	tampered := good
	tampered.Artifacts = append([]artifact.Artifact(nil), good.Artifacts...)
	for i := range tampered.Artifacts {
		if tampered.Artifacts[i].Name == "payload" {
			tampered.Artifacts[i].Content = []byte(`{"kind":"check-human-answer/v0","check_answer_capsule_id":"` + answerID + `","action_digest":"` + digest + `","decision":"allow","reason":"changed"}`)
		}
	}
	_, err := r.checker.Approve(t.Context(), tampered, digest)
	assert.Error(t, err, "a tampered payload")

	// No approver pinned: nothing can be approved. An approver pin holding the agent's own key is refused.
	r.checker.Pin.ApproverKeys = nil
	_, err = r.checker.Approve(t.Context(), good, digest)
	assert.Error(t, err)
	r.checker.Pin.ApproverKeys = []string{hex.EncodeToString(r.checker.Key.Public().(ed25519.PublicKey))}
	_, err = r.checker.Approve(t.Context(), good, digest)
	assert.ErrorIs(t, err, cli.ErrAgentKeyApprover)

	// A refuse by the person is claimed too: it ends the request.
	r.checker.Pin.ApproverKeys = []string{hex.EncodeToString(r.approver.Public().(ed25519.PublicKey))}
	refuse := r.approval(r.approver, answerID, digest, cli.DecisionRefuse)
	got, err := r.checker.Approve(t.Context(), refuse, digest)
	require.NoError(t, err)
	assert.Equal(t, cli.DecisionRefuse, got.Decision)
	assert.Equal(t, 1, r.log.claims())
}

func TestCheckAPIAnswerOutsideTheLogIsRefused(t *testing.T) {
	r := newRig(t, printing(askJSON))
	digest := r.digest("send")
	// An ask_human answer sealed by the right key but never appended to this log.
	out, err := r.checker.Run(t.Context(), r.input())
	require.NoError(t, err)
	other := newMemLog()
	elsewhere := r.checker
	elsewhere.Log = other
	answerID, err := elsewhere.SealAnswer(t.Context(), digest, out)
	require.NoError(t, err)
	stray, err := other.Get(t.Context(), answerID)
	require.NoError(t, err)
	// The stray capsule is readable through the log's Get but is not one of its entries.
	r.log.mu.Lock()
	r.log.records[answerID] = stray
	r.log.mu.Unlock()
	_, err = r.checker.Approve(t.Context(), r.approval(r.approver, answerID, digest, cli.DecisionAllow), digest)
	require.Error(t, err)
	assert.Zero(t, r.log.claims())
}

func TestCheckAPISealAnswerFailureStopsTheAction(t *testing.T) {
	r := newRig(t, printing(allowJSON))
	out, err := r.checker.Run(t.Context(), r.input())
	require.NoError(t, err)
	r.log.publishErr = errors.New("disk full")
	_, err = r.checker.SealAnswer(t.Context(), r.digest("send"), out)
	assert.Error(t, err)
	assert.Empty(t, r.log.order, "nothing is in the log, so nothing may run")
}

func TestCheckAPIRefusesAShortActionDigest(t *testing.T) {
	r := newRig(t, printing(allowJSON))
	out, err := r.checker.Run(t.Context(), r.input())
	require.NoError(t, err)
	for _, d := range []string{"", "abc"} {
		_, err := r.checker.SealAnswer(t.Context(), d, out)
		assert.ErrorIs(t, err, cli.ErrInput)
		_, err = r.checker.ActionRecordRequest(d, map[string]any{"check": "answered"})
		assert.ErrorIs(t, err, cli.ErrInput)
	}
	assert.Empty(t, r.log.order)
}

func TestCheckAPIFindActionRecordIgnoresARecordOfAnotherSigner(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	record := map[string]any{"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": approval.CapsuleID, "ran": true}

	_, wrong, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	r.log.signer = wrong
	_, _, err = r.checker.SealActionRecord(t.Context(), digest, record)
	require.NoError(t, err) // the log signed with the wrong key: its duty, not checked at publish
	_, found, err := r.checker.FindActionRecord(t.Context(), answerID, approval.CapsuleID)
	require.NoError(t, err)
	assert.False(t, found, "a record the checker did not sign is not its record")

	r.log.signer = nil
	_, _, err = r.checker.SealActionRecord(t.Context(), digest, record)
	require.NoError(t, err)
	_, found, err = r.checker.FindActionRecord(t.Context(), answerID, approval.CapsuleID)
	require.NoError(t, err)
	assert.True(t, found)
}

func TestCheckAPINilActionRecordDoesNotPanic(t *testing.T) {
	r := newRig(t, printing(allowJSON))
	req, err := r.checker.ActionRecordRequest(r.digest("send"), nil)
	require.NoError(t, err)
	assert.Contains(t, string(req.Payload), "check-action-record/v0")
	_, _, err = r.checker.SealActionRecord(t.Context(), r.digest("send"), nil)
	require.NoError(t, err)
}

func TestCheckAPIFindActionRecordIgnoresAnUnboundPayload(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	// A capsule signed by Key that commits to no payload, carrying an
	// attachment named payload whose fields match the record being looked for.
	forged, err := cli.Seal(cli.Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{ActionID: "forged:" + digest[:16], ActionType: emit.ActionTypeFYI, Operator: "op", Developer: "dev", Timestamp: time.Now().UTC()},
	}, r.checker.Key)
	require.NoError(t, err)
	body, _ := json.Marshal(map[string]any{"kind": "check-action-record/v0", "check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": approval.CapsuleID, "ran": true})
	forged.Artifacts = append(forged.Artifacts, artifact.Artifact{Name: "payload", State: artifact.Present, Content: body})
	r.log.mu.Lock()
	r.log.put(forged)
	r.log.mu.Unlock()
	_, found, err := r.checker.FindActionRecord(t.Context(), answerID, approval.CapsuleID)
	require.NoError(t, err)
	assert.False(t, found, "an unbound attachment is not a record")
}

func TestCheckAPIApproveRefusesAPinOfAnotherProtocol(t *testing.T) {
	r := newRig(t, printing(askJSON))
	_, digest, approval := r.askAndApprove()
	r.checker.Pin.Protocol = ""
	_, err := r.checker.Approve(t.Context(), approval, digest)
	require.ErrorIs(t, err, cli.ErrInput)
	assert.Zero(t, r.log.claims(), "nothing is claimed")
}

// The documented completion: the caller serializes FindActionRecord then
// PublishFrozen (here a mutex; the deal session lock in a plugin). However
// many callers complete the same frozen request, one record is sealed.
func TestCheckAPISerializedCompletionSealsOneRecord(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	got, err := r.checker.Approve(t.Context(), approval, digest)
	require.NoError(t, err)
	record := map[string]any{"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": got.HumanID, "ran": true}
	r.log.publishErr = errors.New("disk full")
	_, frozen, err := r.checker.SealActionRecord(t.Context(), digest, record)
	require.Error(t, err)

	var lock sync.Mutex
	var sealed atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lock.Lock()
			defer lock.Unlock()
			if _, found, err := r.checker.FindActionRecord(context.Background(), answerID, got.HumanID); err != nil || found {
				return
			}
			if _, err := r.checker.PublishFrozen(context.Background(), frozen); err == nil {
				sealed.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), sealed.Load())
	count := 0
	for _, id := range r.log.order {
		if r.payload(id)["kind"] == "check-action-record/v0" && r.payload(id)["ran"] == true {
			count++
		}
	}
	assert.Equal(t, 1, count)
}

func TestCheckAPIFindActionRecordFindsAReleaseRecordAfterAPurge(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, approval := r.askAndApprove()
	pub, _, err := r.checker.SealActionRecord(t.Context(), digest, map[string]any{
		"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": approval.CapsuleID, "ran": true})
	require.NoError(t, err)
	r.log.purge(pub.CapsuleID)
	id, found, err := r.checker.FindActionRecord(t.Context(), answerID, approval.CapsuleID)
	require.NoError(t, err)
	require.True(t, found, "the marker in the signed action_id survives the purge")
	assert.Equal(t, pub.CapsuleID, id)

	// A plugin's own record with no marker is found through its payload, so a purged one is not.
	own, _, err := r.checker.SealActionRecord(t.Context(), digest, map[string]any{"check": "answered", "answer_capsule_id": answerID, "ran": false})
	require.NoError(t, err)
	_, found, _ = r.checker.FindActionRecord(t.Context(), answerID, "")
	assert.True(t, found)
	r.log.purge(own.CapsuleID)
	_, found, _ = r.checker.FindActionRecord(t.Context(), answerID, "")
	assert.False(t, found)
}

func TestCheckAPIFindActionRecordNamesThePersonsApproval(t *testing.T) {
	r := newRig(t, printing(askJSON))
	answerID, digest, first := r.askAndApprove()
	second := r.approval(r.approver, answerID, digest, cli.DecisionAllow)
	require.NotEqual(t, first.CapsuleID, second.CapsuleID)
	_, _, err := r.checker.SealActionRecord(t.Context(), digest, map[string]any{
		"check": "answered", "answer_capsule_id": answerID, "human_answer_capsule_id": first.CapsuleID, "ran": true})
	require.NoError(t, err)
	_, found, err := r.checker.FindActionRecord(t.Context(), answerID, first.CapsuleID)
	require.NoError(t, err)
	assert.True(t, found)
	_, found, err = r.checker.FindActionRecord(t.Context(), answerID, second.CapsuleID)
	require.NoError(t, err)
	assert.False(t, found, "a run on another approval is not this one's record")
}
