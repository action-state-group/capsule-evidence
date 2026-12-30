// SPDX-License-Identifier: Apache-2.0

package emit

const (
	// SpecVersion is the spec_version every Capsule this package builds
	// carries: a producer conforming to draft -05 emits -05. It mirrors
	// agent-action-capsule/go verify.CurrentSpecVersion.
	SpecVersion = "draft-mih-scitt-agent-action-capsule-05"
	// FormatVersion is the AAC serialization-suite version.
	FormatVersion = "4"
	// CanonicalizationID is the only profile emitted for format-4 Capsules.
	CanonicalizationID = "jcs"
	// ContentType is the Producer Envelope payload media type.
	ContentType = "application/agent-action-capsule-id"
)

// AcceptedSpecVersions are the spec_version values a verifier MUST accept:
// the draft revisions that define format 4. It mirrors agent-action-capsule/go
// verify.AcceptedSpecVersions and is informational only: spec_version selects
// no digest or verification algorithm, and an unrecognized value is never by
// itself a reason to reject, so VerifyCapsule never branches on it.
var AcceptedSpecVersions = []string{
	"draft-mih-scitt-agent-action-capsule-04",
	SpecVersion,
}

// ActionType states whether the Capsule is informational or records a decision.
type ActionType string

// ActionType values for the top-level action_type field.
const (
	ActionTypeFYI    ActionType = "fyi"
	ActionTypeDecide ActionType = "decide"
)

// Decision records how an action was disposed. The registry is extensible;
// these constants are the values seeded by AAC format 4.
type Decision string

// Decision values for the disposition.decision field.
const (
	DecisionAccept     Decision = "accept"
	DecisionReject     Decision = "reject"
	DecisionNeedsInput Decision = "needs_input"
	DecisionDeferred   Decision = "deferred"
)

// Approver identifies who disposed the action. Unlike registry-backed values,
// AAC defines this as a closed enumeration.
type Approver string

// Approver values for the disposition.approver field.
const (
	ApproverHuman        Approver = "human"
	ApproverPolicy       Approver = "policy"
	ApproverCounterparty Approver = "counterparty"
)

// VerdictClass classifies the terminal or open verdict. The registry is extensible.
type VerdictClass string

// VerdictClass values for the disposition.verdict_class field.
const (
	VerdictExecuted       VerdictClass = "executed"
	VerdictBlocked        VerdictClass = "blocked"
	VerdictHITLDispatched VerdictClass = "hitl_dispatched"
	VerdictDenied         VerdictClass = "denied"
	VerdictTimeout        VerdictClass = "timeout"
	VerdictErrored        VerdictClass = "errored"
	VerdictEngineFailure  VerdictClass = "engine_failure"
	VerdictDeferred       VerdictClass = "deferred"
	VerdictNeedsDecision  VerdictClass = "needs_decision"
	VerdictExpired        VerdictClass = "expired"
	VerdictEscalated      VerdictClass = "escalated"
	VerdictResolved       VerdictClass = "resolved"
	VerdictEpochBoundary  VerdictClass = "epoch_boundary"
)

// EffectStatus states how far an external effect progressed.
type EffectStatus string

// EffectStatus values for the effect.status field.
const (
	EffectPlanned    EffectStatus = "planned"
	EffectDispatched EffectStatus = "dispatched"
	EffectConfirmed  EffectStatus = "confirmed"
	EffectFailed     EffectStatus = "failed"
	EffectReverted   EffectStatus = "reverted"
)

// IrreversibilityClass orders effects by consequence. The registry is extensible.
type IrreversibilityClass string

// IrreversibilityClass values for the effect.irreversibility_class field.
const (
	IrreversibilityTwoWay              IrreversibilityClass = "two_way"
	IrreversibilityOneWayRecoverable   IrreversibilityClass = "one_way_recoverable"
	IrreversibilityOneWayConsequential IrreversibilityClass = "one_way_consequential"
	IrreversibilityOneWayTerminal      IrreversibilityClass = "one_way_terminal"

	// IrreversibilityNotStated says that the caller does not know the class.
	// It is never written: the Capsule is sealed without the member. Its value
	// is not valid UTF-8, which Build refuses to write, so no class can equal it.
	IrreversibilityNotStated IrreversibilityClass = "not stated\xff"
)

// EffectAttestation states who vouches for execution. The registry is extensible.
type EffectAttestation string

// EffectAttestation values for the effect.effect_attestation field.
const (
	AttestationGateExecuted   EffectAttestation = "gate_executed"
	AttestationRuntimeClaimed EffectAttestation = "runtime_claimed"
)

// ChainRelation states how a Capsule relates to its parent. The registry is extensible.
type ChainRelation string

// ChainRelation values for the chain.relation field.
const (
	// ChainConfirms links a later Capsule confirming its parent.
	ChainConfirms ChainRelation = "confirms"
	// ChainSupersedes links a Capsule that supersedes its parent.
	ChainSupersedes ChainRelation = "supersedes"
	// ChainEpochOpens links a Capsule that opens a new epoch (requires Input.EpochID).
	ChainEpochOpens ChainRelation = "epoch_opens"
	// ChainDuplicates links a backfilled Capsule to the contemporaneous twin
	// it duplicates (draft -05 §5.3(bis)); verifiers count the pair once,
	// the contemporaneous parent governing.
	ChainDuplicates ChainRelation = "duplicates"
)

// EffectMode is the effect assurance derived from an Effect.
type EffectMode string

// AttestationMode is the producer or transparency attestation tier.
type AttestationMode string

// LedgerMode is the custody tier derived from chain and receipt evidence.
type LedgerMode string

// Derived assurance values for the assurance.effect_mode,
// assurance.attestation_mode, and assurance.ledger_mode fields.
const (
	EffectModeNotApplicable         EffectMode      = "not_applicable"
	EffectModeDispatchedUnconfirmed EffectMode      = "dispatched_unconfirmed"
	EffectModeConfirmed             EffectMode      = "confirmed"
	AttestationModeSelfAttested     AttestationMode = "self_attested"
	AttestationModeAnchored         AttestationMode = "anchored"
	LedgerModeStandalone            LedgerMode      = "standalone"
	LedgerModeChained               LedgerMode      = "chained"
	LedgerModeAnchored              LedgerMode      = "anchored"
)

// Domain describes the epistemic role of the recorded action. The registry is extensible.
type Domain string

// Domain values for the top-level domain field.
const (
	DomainAction    Domain = "action"
	DomainMemory    Domain = "memory"
	DomainReasoning Domain = "reasoning"
)

// Provenance identifies the producer tier. The registry is extensible.
type Provenance string

// Provenance values for the top-level provenance field.
const (
	ProvenanceGate      Provenance = "gate"
	ProvenanceRuntime   Provenance = "runtime"
	ProvenanceCollector Provenance = "collector"
)

// ProvenanceModeValue states whether a Capsule is a contemporaneous
// observation or a backfilled import (draft -05 §5.3(bis)). A closed
// enumeration, unlike the registry-backed value types above.
type ProvenanceModeValue string

// ProvenanceModeValue values for the provenance_mode.mode field.
const (
	ProvenanceModeContemporaneous ProvenanceModeValue = "contemporaneous"
	ProvenanceModeBackfilled      ProvenanceModeValue = "backfilled"
)

// TimeRung caps the occurrence-time claim a backfilled Capsule may make
// (draft -05 §5.3(bis)). A closed enumeration.
type TimeRung string

// TimeRung values for the provenance_mode.time_rung field.
const (
	TimeRungSelfAttested TimeRung = "self_attested"
	TimeRungWitnessed    TimeRung = "witnessed"
)
