// SPDX-License-Identifier: Apache-2.0
//
// Package aacexport projects a signature-chain-verified Dapr 1.18 workflow
// history into an Agent Action Capsule (AAC) in format 4, built with
// capsule-evidence's emit.Build (spec_version emit.SpecVersion, draft -05).
//
// FromSignedHistory refuses to export a history whose chain does not
// verify: daprhistory.VerifyChain runs first, and any error it returns is
// wrapped and returned as-is, without producing a capsule.
package aacexport

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	emit "github.com/action-state-group/capsule-evidence/go"

	"github.com/action-state-group/capsule-evidence/adapters/dapr/daprhistory"
)

// ResultAttribute names the attribute of a terminal ExecutionCompleted event
// that carries the workflow's output as JSON text. Only that value, never the
// signature-chain head, can be the capsule's response digest: the profile
// requires a JSON digest over the actual response (§Effect Record).
const ResultAttribute = "result"

// EffectType is the effect.type this adapter records.
const EffectType = "dapr.workflow"

// EffectAttestation is the grade this adapter records on every effect it
// exports: "runtime_claimed" ("the executing runtime asserted completion;
// the capsule records that claim, not an observation" — spec §Effect
// Record). This is a deliberate, conservative choice, not a default we
// picked by omission: this adapter reads an already-signed, already-closed
// Dapr history after the fact. It does not sit on the Dapr execution path
// and does not itself observe the effect boundary the way a policy gate
// would ("gate_executed" — "the engine observed the effect boundary
// directly"). Grading the claim as gate_executed would overclaim what this
// PoC actually witnessed: a cryptographically verified *record* of
// completion, not a live observation of it. See README open questions.
const EffectAttestation = emit.AttestationRuntimeClaimed

// DefaultActionType is the `action_type` this adapter emits unless a caller
// overrides it: "fyi" (informational).
//
// This is the same conservative reasoning as EffectAttestation, applied to
// §"Identity and parties": action_type is "fyi" (informational) or "decide"
// (*a disposition was required*). A Dapr signed workflow history is a record
// of execution, not of a decision — it carries no gate, no approver, and no
// human-in-the-loop signal. Nothing this adapter can read establishes that a
// disposition was ever required, let alone how it was disposed.
//
// Emitting "decide" with no `disposition` block would therefore assert that a
// decision was required and then decline to say how it went. Class 1
// verification would not catch it (the verifier only checks the enum), which
// is exactly why the producer must not do it: this profile's whole thesis is
// the may/did distinction and the refusal to overclaim. A history export
// says "this ran" — that is "fyi".
//
// A caller with out-of-band knowledge that a workflow really did pass a gate
// would set Config.ActionType to "decide", but emit.Build then requires the
// corresponding disposition, which this adapter cannot supply (that
// information does not exist in Dapr's history today), so it refuses.
const DefaultActionType = emit.ActionTypeFYI

// DefaultIrreversibilityClass is the effect.irreversibility_class recorded
// unless Config.IrreversibilityClass overrides it. Format 4 requires a class
// on every effect and a signed Dapr history says nothing about whether a
// workflow's side effects can be undone, so the adapter assumes the
// conservative reading: a consequence that cannot be assumed reversible.
const DefaultIrreversibilityClass = emit.IrreversibilityOneWayConsequential

// Config carries producer-side overrides for FromSignedHistory.
type Config struct {
	// OperatorOverride, if non-empty, is used as the capsule's `operator`
	// field instead of the SPIFFE trust domain extracted from the signing
	// certificate. Dapr's SPIFFE trust domain is a reasonable default
	// stand-in for "the accountable tenant" but is not guaranteed to be
	// the right value for every deployment (a shared trust domain can
	// host multiple tenants); operators that need a different value
	// should set this.
	OperatorOverride string

	// ActionType, if non-empty, overrides DefaultActionType. It MUST be
	// "fyi" or "decide". Set "decide" only when the caller knows out of
	// band that a disposition was genuinely required for this workflow;
	// emit.Build then also requires the disposition, which a Dapr history
	// does not carry, so in practice this is refused today.
	ActionType emit.ActionType

	// IrreversibilityClass, if non-empty, overrides
	// DefaultIrreversibilityClass.
	IrreversibilityClass emit.IrreversibilityClass
}

// effectStatus derives effect.status from the terminal event type of a Dapr
// workflow history and whether that event carries the workflow's result.
// Only ExecutionStarted/Completed/Failed/Terminated are recognized (see the
// daprhistory package doc). A completed workflow with no result in the
// history is "dispatched": the capsule cannot bind a response it does not
// hold, and a confirmed effect needs one. Any other terminal event type is
// "dispatched" too (sent, result not yet observed).
func effectStatus(eventType string, hasResult bool) emit.EffectStatus {
	switch eventType {
	case daprhistory.EventExecutionCompleted:
		if hasResult {
			return emit.EffectConfirmed
		}
		return emit.EffectDispatched
	case daprhistory.EventExecutionFailed, daprhistory.EventExecutionTerminated:
		return emit.EffectFailed
	default:
		return emit.EffectDispatched
	}
}

// resultDigest returns the JSON digest of the workflow result carried by the
// last event, and whether the last event carried one. The attribute holds the
// result as JSON text; text that is not digestible JSON is an error, not a
// silent downgrade.
func resultDigest(last daprhistory.HistoryEvent) (digest string, has bool, err error) {
	raw, ok := last.Attributes[ResultAttribute]
	if !ok {
		return "", false, nil
	}
	// emit.DigestJSON takes the JSON text as is: it rejects duplicate member
	// names, invalid UTF-8 and surrogates, floats and trailing data, which a
	// decode into a Go value first would silently repair or drop.
	digest, err = emit.DigestJSON(json.RawMessage(raw))
	if err != nil {
		return "", false, fmt.Errorf("refusing to export: the workflow result in event %d is not a digestible JSON value: %w", last.Index, err)
	}
	return digest, true, nil
}

// FromSignedHistory verifies a Dapr 1.18 signed workflow history end to end
// and, only if the chain verifies, projects it into a format-4 Agent Action
// Capsule built by emit.Build.
//
// The mapping (see README for the full table and open questions):
//
//   - developer         <- the SPIFFE ID (URI SAN) of the certificate that
//     produced the history's final signature
//   - operator          <- the SPIFFE trust domain, or cfg.OperatorOverride
//   - action_id         <- the Dapr workflow instance ID
//   - timestamp         <- the last history event's timestamp
//   - action_type       <- "fyi" (DefaultActionType), or cfg.ActionType
//   - effect.status     <- "confirmed" when the workflow completed and the
//     completion event carries its result, "dispatched" when it completed
//     without one or is still running, "failed" when it failed or was
//     terminated
//   - effect.response_digest <- the JSON digest of that result (only when
//     confirmed); never the signature-chain head
//   - dapr_workflow     <- a namespaced payload member carrying chain head,
//     last event type, event count, SPIFFE ID, trust domain, workflow
//     name, and signature/cert table sizes
//
// FromSignedHistory refuses to export (returns a non-nil error and no
// capsule) when the signature chain does not verify.
func FromSignedHistory(
	events []daprhistory.HistoryEvent,
	sigs []daprhistory.HistorySignature,
	certs []daprhistory.CertEntry,
	verifyOpts daprhistory.VerifyOptions,
	cfg Config,
) (capsule map[string]interface{}, capsuleID string, err error) { //nolint:antislop // exported function FromSignedHistory returns emit.BuiltPayload.Value as an open Capsule map
	result, err := daprhistory.VerifyChain(events, sigs, certs, verifyOpts)
	if err != nil {
		return nil, "", fmt.Errorf("refusing to export: signed history chain does not verify: %w", err)
	}

	operator := cfg.OperatorOverride
	if operator == "" {
		operator = result.TrustDomain
	}
	if operator == "" {
		return nil, "", fmt.Errorf("refusing to export: no operator available (SPIFFE trust domain was empty and no OperatorOverride was configured)")
	}
	if result.SPIFFEID == "" {
		return nil, "", fmt.Errorf("refusing to export: no SPIFFE ID available for developer")
	}
	if result.InstanceID == "" {
		return nil, "", fmt.Errorf("refusing to export: no workflow instance ID available for action_id")
	}

	actionType := cfg.ActionType
	if actionType == "" {
		actionType = DefaultActionType
	}
	class := cfg.IrreversibilityClass
	if class == "" {
		class = DefaultIrreversibilityClass
	}

	// VerifyChain sorts its own copy of events by index, so the caller's slice
	// may be in any order: the event the result describes is the one with the
	// highest index, which VerifyChain succeeding guarantees exists.
	last := events[0]
	for _, e := range events[1:] {
		if e.Index > last.Index {
			last = e
		}
	}
	status := effectStatus(result.LastEventType, false)
	var responseDigest string
	if result.LastEventType == daprhistory.EventExecutionCompleted {
		digest, has, err := resultDigest(last)
		if err != nil {
			return nil, "", err
		}
		if has {
			responseDigest = digest
		}
		status = effectStatus(result.LastEventType, has)
	}

	daprWorkflow := map[string]string{
		"chain_head_digest": hex.EncodeToString(result.ChainHeadDigest[:]),
		"last_event_type":   result.LastEventType,
		"event_count":       strconv.Itoa(result.EventCount), // exact decimal string, never a JSON number (§5.1)
		"signature_count":   strconv.Itoa(result.SignatureCount),
		"cert_count":        strconv.Itoa(result.CertCount),
		"spiffe_id":         result.SPIFFEID,
		"trust_domain":      result.TrustDomain,
	}
	if result.WorkflowName != "" {
		daprWorkflow["workflow_name"] = result.WorkflowName
	}
	encodedWorkflow, err := json.Marshal(daprWorkflow)
	if err != nil {
		return nil, "", fmt.Errorf("encoding dapr_workflow: %w", err)
	}

	built, err := emit.Build(emit.Input{
		ActionID:   result.InstanceID,
		ActionType: actionType,
		Operator:   operator,
		Developer:  result.SPIFFEID,
		Timestamp:  result.LastEventTime,
		Effect: &emit.Effect{
			Type:                 EffectType,
			Status:               status,
			IrreversibilityClass: class,
			EffectAttestation:    EffectAttestation,
			ResponseDigest:       responseDigest,
		},
		Extensions: []emit.Extension{{Name: "dapr_workflow", Value: encodedWorkflow}},
	})
	if err != nil {
		return nil, "", fmt.Errorf("building capsule: %w", err)
	}
	return built.Value, built.CapsuleID, nil
}
