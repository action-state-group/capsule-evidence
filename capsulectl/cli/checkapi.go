// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// The check-plugin API for a plugin that keeps its own log (docs/CHECK-PLUGIN.md,
// "Gating a plugin's own verbs"). The core's `record action` and `record
// answer` call this same code through a Target-backed CheckLog, so a plugin
// that supplies its own CheckLog gets the contract's guarantees unchanged:
// the answer bound byte for byte, a single-use approval claimed inside the
// approval check, the human-release record, and a frozen action record that
// completes without running anything twice.

// Failure classes of a configured plugin that could not answer. Each is a
// refuse: the action does not run.
const (
	CheckFailureUnavailable   = "unavailable"
	CheckFailureTimeout       = "timeout"
	CheckFailureCrashed       = "crashed"
	CheckFailureMalformed     = "malformed"
	CheckFailureNonconforming = "nonconforming"
)

var (
	// ErrApprovalSpent is a person's answer that was already used: its claim
	// is in the log, or an action record already ran on it. The action must
	// not run.
	ErrApprovalSpent = InputError("approval used, command did not run, ask again: a new check answer is needed")
	// ErrCheckClaim wraps a CheckLog.Claim failure: the approval could not be
	// claimed, so the action must not run.
	ErrCheckClaim = errors.New("the approval could not be claimed: the action must not run")
	// ErrAgentKeyApprover refuses an approver_keys pin that holds the signing
	// key: the agent's own key may not answer.
	ErrAgentKeyApprover = InputError("approver_keys must not contain the profile's own signing key: the agent's own key may not answer")
)

// CheckLog is the log a plugin keeps, as the check API needs it. The caller
// implements it over its own storage; every method acts on that one log.
type CheckLog interface {
	// Publish seals r with key, and only key, as a capsule of the log and
	// appends it. The returned CapsuleID is the id the log records the capsule
	// under, and Get must return it. Signing with key is the log's duty: the
	// API does not read the capsule back to check.
	Publish(ctx context.Context, r Request, key ed25519.PrivateKey) (Publication, error)
	// Get reads a capsule by id; a missing one is artifact.ErrNotFound.
	Get(ctx context.Context, id string) (artifact.Record, error)
	// Entries calls fn with every record of the log in order until fn returns
	// true. It may skip an entry only when the log holds the id but no capsule
	// (an id appended by `cll append`); any other record it cannot read is an
	// error, so a caller that decides on "not found" fails closed.
	Entries(ctx context.Context, fn func(id string, rec artifact.Record) bool) error
	// Claim stores rec and appends its id to the log only if the id is not
	// already there, as one atomic insert-if-absent: of any number of callers
	// presenting the same record, exactly one gets inserted == true. claimID is
	// the id the log holds the claim under.
	Claim(ctx context.Context, rec artifact.Record) (claimID string, inserted bool, err error)
}

// algorithmEdDSA is COSE's EdDSA algorithm identifier (RFC 9053).
const algorithmEdDSA = -8

// CheckIdentityLog is a CheckLog that can publish under a signing identity,
// which a Checker with an Identity needs. PublishWith seals r with identity,
// and only identity, and otherwise does what CheckLog.Publish does.
type CheckIdentityLog interface {
	PublishWith(ctx context.Context, r Request, identity emit.SigningIdentity) (Publication, error)
}

// Checker runs a pinned check plugin and seals its capsules into Log.
type Checker struct {
	Log CheckLog
	// Key signs every capsule the checker seals. It is never an approver.
	Key ed25519.PrivateKey
	// Trusted are the keys a check answer of this log must verify against.
	Trusted []ed25519.PublicKey
	// Identity, when set, signs every capsule the checker seals instead of
	// Key, and Log must be a CheckIdentityLog. It is never an approver. A Key
	// also set still counts as the checker's own when it looks for records it
	// sealed earlier.
	Identity *emit.SigningIdentity
	// TrustedCOSE are the ML-DSA keys a check answer may also verify against.
	TrustedCOSE []cosekey.Key
	// Pin is the profile's rules_checker pin: the plugin and its approver_keys.
	Pin       ProfileRulesChecker
	Operator  string
	Developer string
}

// CheckOutcome is what running the plugin came to: the effective decision
// (never allow on a failure), the failure class, and the plugin's parsed
// answer and verbatim output when it gave one.
type CheckOutcome struct {
	Decision    string
	Failure     string
	Detail      string
	Answer      *CheckAnswer
	Raw         []byte
	RawSHA256   string
	InputSHA256 string
	Truncated   bool
}

// Approval is what a verified approval releases: the person's decision, the
// ask_human answer and approval it rests on, and the claim that spent it.
type Approval struct {
	Decision, AnswerID, HumanID, ClaimID string
}

// Run runs the pinned plugin on in and classifies what came back. A plugin
// that could not answer is an outcome whose decision is refuse, never an
// error. An error is the caller's input breaking the contract, before any
// plugin ran: a pin of another protocol, a payload that is not JSON, or a
// context over 64 KiB or not one JSON object. The input's schema is set, and
// a payload is sent only when the pin opts in (send_payload).
func (c Checker) Run(ctx context.Context, in CheckInput) (CheckOutcome, error) {
	if c.Pin.Protocol != CheckProtocol {
		return CheckOutcome{}, InputError("the pin does not name protocol " + CheckProtocol + "; nothing was checked or run")
	}
	in.Schema = CheckInputSchema
	if !c.Pin.SendPayload {
		in.Action.Payload = nil
	} else if in.Action.Payload != nil && !json.Valid(in.Action.Payload) {
		return CheckOutcome{}, InputError("send_payload needs the payload to be JSON")
	}
	if in.Context != nil {
		var obj map[string]any
		if len(in.Context) > checkMaxContext || DecodeJSONAs("context", in.Context, &obj) != nil || obj == nil {
			return CheckOutcome{}, InputError("context must be one JSON object of at most 64 KiB")
		}
	}
	input, err := json.Marshal(in)
	if err != nil {
		return CheckOutcome{}, err
	}
	out := runCheckPlugin(ctx, c.Pin, input)
	out.InputSHA256 = checkSHA256Hex(input)
	return out, nil
}

// CheckActionDigest binds an approval to the action as run: its name, its
// payload digest, the exact argv, the program it resolves to, the working
// directory and the context it was checked with.
func CheckActionDigest(name, payloadDigest string, argv []string, program, cwd string, context []byte) string {
	return checkActionDigest(name, payloadDigest, argv, program, cwd, context)
}

func (c Checker) request(kind, digest string, payload map[string]any, idPrefix ...string) (Request, error) { //nolint:antislop // a JSON object of the caller's own members, with kind added
	if err := checkDigestLength(digest); err != nil {
		return Request{}, err
	}
	payload = maps.Clone(payload)
	if payload == nil {
		payload = map[string]any{}
	}
	payload["kind"] = kind
	body, err := json.Marshal(payload)
	if err != nil {
		return Request{}, err
	}
	prefix := kind
	if len(idPrefix) > 0 {
		prefix = idPrefix[0]
	}
	return c.sealRequest(prefix, digest, body), nil
}

func checkDigestLength(digest string) error {
	if len(digest) < 16 {
		return InputError("the action digest must be the 64 hex characters CheckActionDigest returns")
	}
	return nil
}

// sealRequest is the seal request for a check payload; digest has passed
// checkDigestLength.
func (c Checker) sealRequest(prefix, digest string, body []byte) Request {
	now := time.Now().UTC()
	return Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{
			ActionID:   fmt.Sprintf("%s:%s:%d", prefix, digest[:16], now.UnixNano()),
			ActionType: emit.ActionTypeFYI,
			Operator:   c.Operator,
			Developer:  c.Developer,
			Timestamp:  now,
		},
		Payload: body,
	}
}

// answerPayload is the payload of an answer capsule. Its fields are in the
// order of their JSON names, the order the payload has always had. A conforming
// answer carries Answer, Plugin and Reasons; a failure carries Failure and
// FailureDetail.
type answerPayload struct {
	ActionDigest       string         `json:"action_digest"`
	Answer             *CheckAnswer   `json:"answer,omitempty"`
	EffectiveDecision  string         `json:"effective_decision"`
	Failure            string         `json:"failure,omitempty"`
	FailureDetail      *string        `json:"failure_detail,omitempty"`
	InputSHA256        string         `json:"input_sha256"`
	Kind               string         `json:"kind"`
	Plugin             *CheckPluginID `json:"plugin,omitempty"`
	RawOutputSHA256    string         `json:"raw_output_sha256"`
	RawOutputTruncated bool           `json:"raw_output_truncated,omitempty"`
	Reasons            *[]CheckReason `json:"reasons,omitempty"`
}

// SealAnswer seals the plugin's outcome as the answer capsule of the log. It
// trusts only out.Raw, the plugin's verbatim output: a conforming answer is
// parsed from those bytes again (the decision, answer and digest come from
// them, whatever other fields say) and bound byte for byte as the capsule's
// agent_output, beside the parsed copy in the payload. An outcome with a
// failure class is sealed as a refuse. The action must not run unless this
// returns without error.
func (c Checker) SealAnswer(ctx context.Context, actionDigest string, out CheckOutcome) (string, error) {
	answer := answerPayload{ActionDigest: actionDigest, InputSHA256: out.InputSHA256, Kind: checkAnswerKind}
	if out.Failure != CheckFailureUnavailable { // an unavailable plugin never ran: no output to digest
		answer.RawOutputSHA256 = checkSHA256Hex(out.Raw)
	}
	var agentOutput json.RawMessage
	if out.Failure != "" {
		answer.EffectiveDecision = DecisionRefuse
		answer.Failure, answer.FailureDetail = out.Failure, &out.Detail
		answer.RawOutputTruncated = out.Truncated
	} else {
		parsed, err := ParseCheckAnswer(out.Raw)
		if err != nil {
			return "", fmt.Errorf("the outcome has no conforming answer bytes: %w", err)
		}
		answer.EffectiveDecision = parsed.Decision
		answer.Answer, answer.Plugin, answer.Reasons = &parsed, &parsed.Plugin, &parsed.Reasons
		agentOutput = json.RawMessage(out.Raw)
	}
	if err := checkDigestLength(actionDigest); err != nil {
		return "", err
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return "", err
	}
	req := c.sealRequest(checkAnswerKind, actionDigest, body)
	req.AgentOutput = agentOutput
	pub, err := c.publish(ctx, req)
	if err != nil {
		return "", err
	}
	return pub.CapsuleID, nil
}

// publish seals req through the log. The log signs with c.Identity when set,
// else c.Key, and only that: it is the log's documented duty, not checked
// here.
func (c Checker) publish(ctx context.Context, req Request) (Publication, error) {
	if c.Identity == nil {
		return c.Log.Publish(ctx, req, c.Key)
	}
	log, err := c.identityLog()
	if err != nil {
		return Publication{}, err
	}
	return log.PublishWith(ctx, req, *c.Identity)
}

// identityLog is the log as one that publishes under c.Identity.
func (c Checker) identityLog() (CheckIdentityLog, error) {
	log, ok := c.Log.(CheckIdentityLog)
	if !ok {
		return nil, InputError("the checker has a signing identity, but its log cannot publish under one")
	}
	return log, nil
}

// ownKeys are the public keys of what the checker signs with.
func (c Checker) ownKeys() (ed []ed25519.PublicKey, cose []cosekey.Key) {
	if c.Identity == nil || len(c.Key) != 0 {
		public, _ := c.Key.Public().(ed25519.PublicKey) // always one
		ed = append(ed, public)
	}
	if c.Identity != nil {
		if c.Identity.Algorithm() == algorithmEdDSA {
			ed = append(ed, ed25519.PublicKey(c.Identity.PublicKey()))
		} else {
			cose = append(cose, cosekey.Key{Pub: c.Identity.PublicKey()})
		}
	}
	return ed, cose
}

// ActionRecordRequest builds the action record's seal request without
// publishing it, so a caller can keep it frozen. A record that cites both
// answer_capsule_id and human_answer_capsule_id (it ran on a person's answer)
// gets the signed action_id prefix check-release:<answer id>, which is how
// the answer is later found spent even when the payload is purged.
func (c Checker) ActionRecordRequest(actionDigest string, record map[string]any) (Request, error) { //nolint:antislop // the record is the caller's own JSON object
	var idPrefix []string
	if id, ok := record["answer_capsule_id"].(string); ok && record["human_answer_capsule_id"] != nil {
		idPrefix = []string{checkReleasePrefix + id}
	}
	return c.request(checkRecordKind, actionDigest, record, idPrefix...)
}

// SealActionRecord seals the action record. The returned request is the
// frozen one, set even when publishing fails: after an action that already
// ran, the caller reports it pending and completes it later with
// PublishFrozen, and nothing runs again.
func (c Checker) SealActionRecord(ctx context.Context, actionDigest string, record map[string]any) (Publication, Request, error) { //nolint:antislop // the record is the caller's own JSON object
	req, err := c.ActionRecordRequest(actionDigest, record)
	if err != nil {
		return Publication{}, req, err
	}
	pub, err := c.publish(ctx, req)
	return pub, req, err
}

// PublishFrozen seals a request ActionRecordRequest built, exactly as frozen.
func (c Checker) PublishFrozen(ctx context.Context, req Request) (Publication, error) {
	return c.publish(ctx, req)
}

// FindActionRecord is whether the log already holds the action record that
// answers answerCapsuleID: humanAnswerCapsuleID is empty for a record of the
// plugin's own answer and names the person's answer for a release record. A
// completion looks here first so it does not seal a second record. A record
// that says approval_spent is not the action's record. Only a record signed
// by the checker's own signer (Identity, and Key when set) counts, and its
// payload, when readable, must be the original the signature commits to and
// name exactly these ids. A release record whose payload is purged is found by
// the check-release marker in its signed action_id alone, which names the
// answer but not the person's approval; any other record with no readable
// payload is not found.
func (c Checker) FindActionRecord(ctx context.Context, answerCapsuleID, humanAnswerCapsuleID string) (id string, found bool, err error) {
	own, ownCOSE := c.ownKeys()
	err = checkScan(ctx, c.Log, func(rid string, rec artifact.Record, _ map[string]any) bool { //nolint:antislop // any record's payload: any JSON object
		m, verr := verifiedPayload(rec, own, ownCOSE...)
		if verr == nil {
			human, _ := m["human_answer_capsule_id"].(string)
			if m["kind"] != checkRecordKind || m["check"] != "answered" || m["answer_capsule_id"] != answerCapsuleID || human != humanAnswerCapsuleID {
				return false
			}
			id, found = rid, true
			return true
		}
		if humanAnswerCapsuleID == "" {
			return false
		}
		// No verified payload: a purged release record still carries the
		// marker in its signed capsule.
		if _, verr := artifact.Verify(rec, own, trustMLDSA(ownCOSE)); verr != nil {
			return false
		}
		capsule, derr := emit.DecodePayload(rec.Capsule)
		if derr != nil {
			return false
		}
		if aid, _ := capsule["action_id"].(string); strings.HasPrefix(aid, checkReleasePrefix+answerCapsuleID+":") {
			id, found = rid, true
			return true
		}
		return false
	})
	return id, found, err
}

// Approve verifies a person's approval record for this action without asking
// the plugin again, and claims it. The approval is signed by a pinned
// approver key (never Key), answers an ask_human check answer the log holds
// (signed by a Trusted key, for the same action digest), and no earlier
// action record cites it. The claim is the last step, after every check that
// can refuse: the one caller whose Claim inserts proceeds, and everyone else
// gets ErrApprovalSpent. A Claim failure is ErrCheckClaim: nothing proceeds.
func (c Checker) Approve(ctx context.Context, approval artifact.Record, actionDigest string) (res Approval, err error) {
	keys, err := c.approverKeys()
	if err != nil {
		return res, err
	}
	// A log that cannot publish the action record is refused before the
	// approval is spent.
	if c.Identity != nil {
		if _, err = c.identityLog(); err != nil {
			return res, err
		}
	}
	m, err := verifiedPayload(approval, keys)
	if err != nil {
		return res, InputError(fmt.Sprintf("the approval is not a verified answer of a pinned approver key: %v", err))
	}
	if m["kind"] != checkHumanKind {
		return res, InputError("the approval is not a record answer capsule")
	}
	answerID, _ := m["check_answer_capsule_id"].(string)
	if m["action_digest"] != actionDigest || answerID == "" {
		return res, InputError("the approval answers another action than this command: run the command it was given for")
	}
	answerRec, err := c.Log.Get(ctx, answerID)
	if err != nil {
		return res, InputError("this profile's log holds no check answer for the approval")
	}
	am, err := verifiedPayload(answerRec, c.Trusted, c.TrustedCOSE...)
	if err != nil {
		return res, InputError(fmt.Sprintf("the check answer the approval answers does not verify: %v", err))
	}
	if held, err := c.answerHeld(ctx, answerID); err != nil {
		return res, err
	} else if !held {
		return res, InputError("this profile's log does not hold the check answer the approval answers")
	}
	if am["kind"] != checkAnswerKind || am["effective_decision"] != DecisionAskHuman || am["action_digest"] != actionDigest {
		return res, InputError("the approval does not answer an ask_human check of this action")
	}
	if used, err := c.answerReleased(ctx, answerID); err != nil {
		return res, err
	} else if used {
		claimRec, _ := c.claimRecord(answerRec)
		return Approval{AnswerID: answerID, ClaimID: claimRec.CapsuleID}, ErrApprovalSpent
	}
	d, _ := m["decision"].(string)
	if d != DecisionAllow && d != DecisionRefuse {
		return res, InputError("the approval's decision must be allow or refuse")
	}
	claimID, err := c.claim(ctx, answerRec)
	if err != nil {
		return Approval{AnswerID: answerID, ClaimID: claimID}, err
	}
	return Approval{Decision: d, AnswerID: answerID, HumanID: approval.CapsuleID, ClaimID: claimID}, nil
}

// approverKeys is the pin's approver_keys, refused when none is pinned or
// when the checker's own key is among them.
func (c Checker) approverKeys() ([]ed25519.PublicKey, error) {
	if c.Pin.Protocol != CheckProtocol {
		return nil, InputError("the pin does not name protocol " + CheckProtocol + "; no approval can be accepted")
	}
	keys, err := ParseKeys(c.Pin.ApproverKeys)
	if err != nil {
		return nil, err
	}
	own, _ := c.ownKeys()
	for _, key := range keys {
		if slices.ContainsFunc(own, func(o ed25519.PublicKey) bool { return o.Equal(key) }) {
			return nil, ErrAgentKeyApprover
		}
	}
	if len(keys) == 0 {
		return nil, InputError("no approver_keys are pinned for this profile's check plugin, so no human answer can be accepted")
	}
	return keys, nil
}

// claim takes the one-time claim on a person's answer before the action
// starts. The claim capsule is deterministic (its content depends only on the
// ask_human answer: fixed action id, operator and developer, and the answer's
// own timestamp), so every claimant presents the same capsule and the log's
// atomic Claim says whether this call inserted it first. A crash after the
// claim leaves the answer spent: a new check answer is needed.
func (c Checker) claim(ctx context.Context, answer artifact.Record) (string, error) {
	record, err := c.claimRecord(answer)
	if err != nil {
		return "", err
	}
	id, inserted, err := c.Log.Claim(ctx, record)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCheckClaim, err)
	}
	if !inserted {
		return id, ErrApprovalSpent
	}
	return id, nil
}

// claimPayload is the payload of a claim capsule, in the order of its JSON
// names: the claim's capsule id depends on these bytes.
type claimPayload struct {
	AnswerCapsuleID string `json:"answer_capsule_id"`
	Kind            string `json:"kind"`
}

// claimRecord is the claim capsule for an ask_human answer: deterministic, so
// every claimant, and a later reader, derives the same capsule id.
func (c Checker) claimRecord(answer artifact.Record) (artifact.Record, error) {
	capsule, err := emit.DecodePayload(answer.Capsule)
	if err != nil {
		return artifact.Record{}, err
	}
	ts, _ := capsule["timestamp"].(string)
	at, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return artifact.Record{}, InputError("the check answer carries no readable timestamp")
	}
	body, _ := json.Marshal(claimPayload{AnswerCapsuleID: answer.CapsuleID, Kind: checkClaimKind})
	req := Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{ActionID: "check-claim:" + answer.CapsuleID, ActionType: emit.ActionTypeFYI, Operator: "capsulectl", Developer: "capsulectl", Timestamp: at},
		Payload: body,
	}
	if c.Identity != nil {
		return SealWith(req, *c.Identity)
	}
	return Seal(req, c.Key)
}

// checkScan calls fn with the payload of every record of the log that carries
// one (nil when the payload is purged or absent: fn may still read the signed
// capsule). A read error stops the scan with that error.
func checkScan(ctx context.Context, log CheckLog, fn func(id string, rec artifact.Record, payload map[string]any) bool) error { //nolint:antislop // any record's payload: any JSON object
	return log.Entries(ctx, func(id string, rec artifact.Record) bool {
		m, err := checkPayloadOf(rec)
		if err != nil {
			m = nil
		}
		return fn(id, rec, m)
	})
}

// answerHeld is whether the ask_human answer is an entry of the log, not
// merely a record in a shared artifact store.
func (c Checker) answerHeld(ctx context.Context, answerID string) (bool, error) {
	var held bool
	err := checkScan(ctx, c.Log, func(id string, _ artifact.Record, _ map[string]any) bool { //nolint:antislop // any record's payload: any JSON object
		held = id == answerID
		return held
	})
	return held, err
}

// answerReleased is whether an earlier action record already ran on a
// person's answer to this ask_human answer.
func (c Checker) answerReleased(ctx context.Context, answerID string) (bool, error) {
	var used bool
	marker := checkReleasePrefix + answerID
	err := checkScan(ctx, c.Log, func(_ string, rec artifact.Record, m map[string]any) bool { //nolint:antislop // any record's payload: any JSON object
		// The signed capsule's action_id names the answer a record ran on, so
		// the check survives a purged payload.
		if capsule, err := emit.DecodePayload(rec.Capsule); err == nil {
			if id, _ := capsule["action_id"].(string); strings.HasPrefix(id, marker+":") {
				used = true
				return true
			}
		}
		used = m != nil && m["kind"] == checkRecordKind && m["answer_capsule_id"] == answerID && m["human_answer_capsule_id"] != nil
		return used
	})
	return used, err
}

// targetCheckLog is the core's CheckLog: the profile's own CLL and artifact
// store through its Target.
type targetCheckLog struct{ t *Target }

func (l targetCheckLog) Publish(ctx context.Context, r Request, key ed25519.PrivateKey) (Publication, error) {
	return l.t.Publish(ctx, r, key)
}

func (l targetCheckLog) PublishWith(ctx context.Context, r Request, identity emit.SigningIdentity) (Publication, error) {
	return l.t.PublishWith(ctx, r, identity)
}

func (l targetCheckLog) Get(ctx context.Context, id string) (artifact.Record, error) {
	return l.t.Artifacts.Get(ctx, id)
}

func (l targetCheckLog) Entries(ctx context.Context, fn func(id string, rec artifact.Record) bool) error {
	var after uint64
	for {
		entries, err := l.t.Log.ScanEntries(ctx, after, 500)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return nil
		}
		for _, e := range entries {
			after = e.Seq
			id := hex.EncodeToString(e.Value)
			rec, err := l.t.Artifacts.Get(ctx, id)
			if errors.Is(err, artifact.ErrNotFound) {
				continue // an id appended by `cll append` whose capsule this store does not hold
			}
			if err != nil {
				return fmt.Errorf("read log entry %d: %w", e.Seq, err)
			}
			if fn(id, rec) {
				return nil
			}
		}
	}
}

// Claim puts the claim capsule in the store and appends its id: the log's
// Append says whether this call inserted it first.
func (l targetCheckLog) Claim(ctx context.Context, record artifact.Record) (string, bool, error) {
	// Another claimant, signing with another key, may put the same capsule id
	// first with a different envelope: a conflict is fine when the stored
	// claim is there to read, and the append below then decides who is first.
	if _, err := l.t.Artifacts.Get(ctx, record.CapsuleID); err != nil {
		if !errors.Is(err, artifact.ErrNotFound) {
			return "", false, err
		}
		if putErr := l.t.Artifacts.Put(ctx, record); putErr != nil {
			if _, err = l.t.Artifacts.Get(ctx, record.CapsuleID); err != nil {
				return "", false, putErr
			}
		}
	}
	id, err := hex.DecodeString(record.CapsuleID)
	if err != nil {
		return "", false, err
	}
	res, err := l.t.Log.Append(ctx, cll.AppendInput{Value: id, AppendedAt: time.Now().UTC()})
	if err != nil {
		return "", false, ErrPending
	}
	return record.CapsuleID, res.Outcome == cll.AppendInserted, nil
}
