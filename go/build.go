// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/verify"
)

var hexDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

const maxJSONDepth = 1000

// Build validates input, derives assurance, computes capsule_id with the
// upstream AAC implementation, and returns deterministic JCS payload bytes.
func Build(input Input) (BuiltPayload, error) {
	if err := validateInput(input); err != nil {
		return BuiltPayload{}, err
	}

	specVersion := SpecVersion
	if input.specVersion != "" {
		specVersion = input.specVersion
	}
	payload := map[string]any{
		"spec_version":        specVersion,
		"format_version":      FormatVersion,
		"canonicalization_id": CanonicalizationID,
		"action_id":           input.ActionID,
		"action_type":         string(input.ActionType),
		"operator":            input.Operator,
		"developer":           input.Developer,
		"timestamp":           formatTimestamp(input.Timestamp),
		"assurance":           assuranceMap(input.Effect, input.Chain),
	}
	if input.EpochID != "" {
		payload["epoch_id"] = input.EpochID
	}
	if input.Domain != "" {
		payload["domain"] = string(input.Domain)
	}
	if input.Provenance != "" {
		payload["provenance"] = string(input.Provenance)
	}
	if input.ProvenanceMode != nil {
		payload["provenance_mode"] = provenanceModeMap(*input.ProvenanceMode)
	}
	if input.DecisionID != nil {
		payload["decision_id"] = *input.DecisionID
	}
	if input.Disposition != nil {
		payload["disposition"] = dispositionMap(*input.Disposition)
	}
	if input.Effect != nil {
		payload["effect"] = effectMap(*input.Effect)
	}
	if input.Chain != nil {
		payload["chain"] = map[string]any{
			"parent_capsule_id": input.Chain.ParentCapsuleID,
			"relation":          string(input.Chain.Relation),
		}
	}
	attestation, err := modelAttestationMap(input)
	if err != nil {
		return BuiltPayload{}, err
	}
	if attestation != nil {
		payload["model_attestation"] = attestation
	}
	if input.References != nil {
		references := make([]any, 0, len(input.References))
		for _, reference := range input.References {
			value := digestReferenceMap(digestReference{Type: reference.Type, DigestAlg: reference.DigestAlg, Digest: reference.Digest})
			if reference.CitationPurpose != "" {
				value["citation_purpose"] = reference.CitationPurpose
			}
			if reference.LogCoordinates != nil {
				coordinates, err := marshalDigestValue(reference.LogCoordinates)
				if err != nil {
					return BuiltPayload{}, fmt.Errorf("reference log coordinates: %w", err)
				}
				value["log_coordinates"] = coordinates
			}
			references = append(references, value)
		}
		payload["references"] = references
	}
	for _, extension := range input.Extensions {
		_, exists := payload[extension.Name]
		value, err := extensionRule.decode(extension, exists)
		if err != nil {
			return BuiltPayload{}, err
		}
		// decision_id is checked like Input.DecisionID, whichever way it arrives.
		if text, isString := value.(string); extension.Name == "decision_id" && (!isString || text == "") {
			return BuiltPayload{}, fmt.Errorf(`extension "decision_id" must be a non-empty string`)
		}
		payload[extension.Name] = value
	}
	if err := validatePayloadText(payload, "$"); err != nil {
		return BuiltPayload{}, err
	}

	capsuleID, err := canonical.ComputeCapsuleID(payload)
	if err != nil {
		return BuiltPayload{}, fmt.Errorf("compute capsule id: %w", withFloatRemedy(err))
	}
	payload["capsule_id"] = capsuleID
	class1 := verify.Verify(payload, nil, knownRegistries())
	if !class1.OK {
		return BuiltPayload{}, fmt.Errorf("built payload failed AAC Class 1: %w", newClass1Error(class1.Findings))
	}
	encoded, err := canonical.JCS(payload)
	if err != nil {
		return BuiltPayload{}, fmt.Errorf("encode canonical capsule payload: %w", err)
	}
	return BuiltPayload{CapsuleID: capsuleID, Value: payload, JSON: encoded}, nil
}

func modelAttestationMap(input Input) (map[string]any, error) { //nolint:antislop // populates exported BuiltPayload.Value["model_attestation"] and feeds canonical.ComputeCapsuleID
	result := make(map[string]any)
	if input.Model != nil {
		if input.Model.ModelID != "" {
			result["model_id"] = input.Model.ModelID
		}
		if input.Model.Provider != "" {
			result["provider"] = input.Model.Provider
		}
	}
	compute := computeAttestationMap(input.Compute, input.compute)
	if len(input.ComputeMembers) > 0 && len(compute) == 0 {
		return nil, fmt.Errorf("compute members need a compute attestation: a digest or a runtime")
	}
	for _, member := range input.ComputeMembers {
		_, exists := compute[member.Name]
		value, err := computeMemberRule.decode(member, exists)
		if err != nil {
			return nil, err
		}
		compute[member.Name] = value
	}
	if len(compute) > 0 {
		result["compute_attestation"] = compute
	}
	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}

func computeAttestationMap(attestation *ComputeAttestation, binding *computeAttestation) map[string]any { //nolint:antislop // populates exported BuiltPayload.Value["model_attestation"]["compute_attestation"] with open ComputeMembers
	result := make(map[string]any)
	if attestation != nil {
		if attestation.AgentInputDigest != "" {
			result["agent_input_digest"] = attestation.AgentInputDigest
		}
		if attestation.AgentOutputDigest != "" {
			result["agent_output_digest"] = attestation.AgentOutputDigest
		}
		if attestation.AgentInputCommitment != "" {
			result["agent_input_commitment"] = attestation.AgentInputCommitment
		}
		if attestation.AgentOutputCommitment != "" {
			result["agent_output_commitment"] = attestation.AgentOutputCommitment
		}
		if attestation.Runtime != "" {
			result["runtime"] = attestation.Runtime
		}
	}
	if binding != nil && binding.CarriedArtifact != nil {
		result["carried_artifact"] = digestReferenceMap(*binding.CarriedArtifact)
		result["carried_input_digest"] = binding.CarriedInputDigest
	}
	if binding != nil && len(binding.ComposedMembers) > 0 {
		members := make([]any, 0, len(binding.ComposedMembers))
		for _, member := range binding.ComposedMembers {
			members = append(members, digestReferenceMap(member))
		}
		result["composed_members"] = members
	}
	return result
}

// provenanceModeMap renders a producer-side ProvenanceMode into the wire
// shape §5.3(bis) defines: mode plus whichever companion fields are set.
// Field presence, not zero-value coercion, is what validateProvenanceMode
// already enforced by the time Build reaches this call.
func provenanceModeMap(mode ProvenanceMode) map[string]any { //nolint:antislop // populates exported BuiltPayload.Value["provenance_mode"] and feeds canonical.ComputeCapsuleID
	result := map[string]any{"mode": string(mode.Mode)}
	if mode.SourceRef != nil {
		result["source_ref"] = digestReferenceMap(digestReference{
			Type:      mode.SourceRef.Type,
			DigestAlg: mode.SourceRef.DigestAlg,
			Digest:    mode.SourceRef.Digest,
		})
	}
	if mode.SourceAssertedAt != "" {
		result["source_asserted_at"] = mode.SourceAssertedAt
	}
	if mode.ImportBatch != "" {
		result["import_batch"] = mode.ImportBatch
	}
	if mode.ImportedAt != "" {
		result["imported_at"] = mode.ImportedAt
	}
	if mode.TimeRung != "" {
		result["time_rung"] = string(mode.TimeRung)
	}
	return result
}

func digestReferenceMap(reference digestReference) map[string]any { //nolint:antislop // populates reference objects inside exported BuiltPayload.Value (references, source_ref, carried_artifact, composed_members)
	result := map[string]any{
		"type":       reference.Type,
		"digest_alg": reference.DigestAlg,
		"digest":     reference.Digest,
	}
	if reference.Slot != "" {
		result["slot"] = reference.Slot
	}
	return result
}

func validateInput(input Input) error {
	if strings.TrimSpace(input.ActionID) == "" {
		return fmt.Errorf("action id is required")
	}
	if strings.TrimSpace(input.Operator) == "" {
		return fmt.Errorf("operator is required")
	}
	if strings.TrimSpace(input.Developer) == "" {
		return fmt.Errorf("developer is required")
	}
	if input.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	if input.ActionType != ActionTypeFYI && input.ActionType != ActionTypeDecide {
		return fmt.Errorf("action type must be %q or %q", ActionTypeFYI, ActionTypeDecide)
	}
	if input.ActionType == ActionTypeDecide && input.Disposition == nil {
		return fmt.Errorf("decide action requires a disposition")
	}
	if input.DecisionID != nil && *input.DecisionID == "" {
		return fmt.Errorf("decision id must not be empty")
	}
	if input.Disposition != nil {
		if err := validateDisposition(*input.Disposition); err != nil {
			return err
		}
	}
	if (input.Effect == nil || input.Effect.Status == EffectPlanned || input.Effect.Status == EffectConfirmed) && input.Disposition != nil && input.Disposition.VerdictClass == VerdictErrored {
		return fmt.Errorf("an %q verdict needs an effect. For an action that threw and may have been sent, write "+
			`Effect: &emit.Effect{Type: <your action's type>, Status: "dispatched", `+
			`IrreversibilityClass: <your action's class>, EffectAttestation: "runtime_claimed"}`, VerdictErrored)
	}
	if input.Effect != nil {
		if err := validateEffect(*input.Effect); err != nil {
			return err
		}
	}
	if err := validateAttestation(input.Model, input.Compute); err != nil {
		return err
	}
	if input.compute != nil && hasAuthoredDigests(input.Compute) {
		return fmt.Errorf("carried or composed binding must not include agent input or output digest")
	}
	if input.Chain != nil {
		if !hexDigestPattern.MatchString(input.Chain.ParentCapsuleID) {
			return fmt.Errorf("chain parent capsule id must be 64 lowercase hex characters")
		}
		if input.Chain.Relation == "" {
			return fmt.Errorf("chain relation is required")
		}
		if input.Chain.Relation == ChainEpochOpens && input.EpochID == "" {
			return fmt.Errorf("epoch_opens chain requires epoch id")
		}
	}
	if err := validateProvenanceMode(input.ProvenanceMode); err != nil {
		return err
	}
	return nil
}

// validateProvenanceMode enforces §5.3(bis): mode "backfilled" REQUIRES the
// four companion fields and permits TimeRung; mode "contemporaneous" (the
// default) permits none of them. This is the same invariant the AAC Python
// reference's ProvenanceMode dataclass constructor enforces producer-side,
// ahead of Class 1 verification.
func validateProvenanceMode(mode *ProvenanceMode) error {
	if mode == nil {
		return nil
	}
	if mode.Mode != ProvenanceModeContemporaneous && mode.Mode != ProvenanceModeBackfilled {
		return fmt.Errorf("provenance mode must be %q or %q", ProvenanceModeContemporaneous, ProvenanceModeBackfilled)
	}
	if mode.SourceRef != nil && (mode.SourceRef.CitationPurpose != "" || mode.SourceRef.LogCoordinates != nil) {
		return fmt.Errorf("provenance mode source ref must not carry citation purpose or log coordinates")
	}
	companionsPresent := mode.SourceRef != nil || mode.SourceAssertedAt != "" || mode.ImportBatch != "" || mode.ImportedAt != ""
	if mode.Mode == ProvenanceModeBackfilled {
		var missing []string
		if mode.SourceRef == nil {
			missing = append(missing, "source ref")
		} else if strings.TrimSpace(mode.SourceRef.Type) == "" || strings.TrimSpace(mode.SourceRef.DigestAlg) == "" || strings.TrimSpace(mode.SourceRef.Digest) == "" {
			return fmt.Errorf("provenance mode source ref requires type, digest alg, and digest")
		}
		if strings.TrimSpace(mode.SourceAssertedAt) == "" {
			missing = append(missing, "source asserted at")
		}
		if strings.TrimSpace(mode.ImportBatch) == "" {
			missing = append(missing, "import batch")
		}
		if strings.TrimSpace(mode.ImportedAt) == "" {
			missing = append(missing, "imported at")
		}
		if len(missing) > 0 {
			return fmt.Errorf("backfilled provenance mode requires %s", strings.Join(missing, ", "))
		}
	} else if companionsPresent || mode.TimeRung != "" {
		return fmt.Errorf("provenance mode source ref, source asserted at, import batch, imported at, and time rung are meaningful only when mode is %q", ProvenanceModeBackfilled)
	}
	if mode.TimeRung != "" && mode.TimeRung != TimeRungSelfAttested && mode.TimeRung != TimeRungWitnessed {
		return fmt.Errorf("provenance mode time rung must be %q or %q", TimeRungSelfAttested, TimeRungWitnessed)
	}
	return nil
}

// formatTimestamp matches capsule-evidence's UTC datetime wire form: whole seconds
// omit the fraction, while non-zero microseconds always use six digits.
func formatTimestamp(timestamp time.Time) string {
	utc := timestamp.UTC().Truncate(time.Microsecond)
	if utc.Nanosecond() == 0 {
		return utc.Format(time.RFC3339)
	}
	return utc.Format("2006-01-02T15:04:05.000000Z")
}

func validateAttestation(model *Model, compute *ComputeAttestation) error {
	if model != nil {
		if strings.TrimSpace(model.Provider) == "" && strings.TrimSpace(model.ModelID) == "" {
			return fmt.Errorf("model must include provider or model id")
		}
		if model.Provider != "" && strings.TrimSpace(model.Provider) == "" {
			return fmt.Errorf("model provider must be non-empty when present")
		}
		if model.ModelID != "" && strings.TrimSpace(model.ModelID) == "" {
			return fmt.Errorf("model id must be non-empty when present")
		}
	}
	if compute == nil {
		return nil
	}
	if compute.Runtime != "" && strings.TrimSpace(compute.Runtime) == "" {
		return fmt.Errorf("compute attestation runtime must be non-empty when present")
	}
	if !hasComputeAttestation(compute) {
		return fmt.Errorf("compute attestation must include a digest or runtime")
	}
	for _, field := range []struct {
		name   string
		digest string
	}{
		{name: "agent input", digest: compute.AgentInputDigest},
		{name: "agent output", digest: compute.AgentOutputDigest},
	} {
		if field.digest != "" && !hexDigestPattern.MatchString(field.digest) {
			return fmt.Errorf("compute attestation %s digest must be 64 lowercase hex characters", field.name)
		}
	}
	for _, field := range []struct{ name, mark, digest string }{
		{"agent input", compute.AgentInputCommitment, compute.AgentInputDigest},
		{"agent output", compute.AgentOutputCommitment, compute.AgentOutputDigest},
	} {
		if field.mark != "" && (field.mark != CommitmentSaltedPair || field.digest == "") {
			return fmt.Errorf("compute attestation %s commitment must be %q beside its digest", field.name, CommitmentSaltedPair)
		}
	}
	return nil
}

func hasComputeAttestation(compute *ComputeAttestation) bool {
	return compute != nil && (compute.AgentInputDigest != "" || compute.AgentOutputDigest != "" || compute.Runtime != "")
}

func hasAuthoredDigests(compute *ComputeAttestation) bool {
	return compute != nil && (compute.AgentInputDigest != "" || compute.AgentOutputDigest != "")
}

func validateDisposition(disposition Disposition) error {
	if disposition.Decision == "" {
		return fmt.Errorf("disposition decision is required")
	}
	if disposition.Approver != ApproverHuman && disposition.Approver != ApproverPolicy && disposition.Approver != ApproverCounterparty {
		return fmt.Errorf("disposition approver must be %q, %q, or %q", ApproverHuman, ApproverPolicy, ApproverCounterparty)
	}
	if disposition.HumanDisposed && disposition.Approver != ApproverHuman {
		return fmt.Errorf("human-disposed decision requires human approver")
	}
	if disposition.ReasonDigest != "" && !hexDigestPattern.MatchString(disposition.ReasonDigest) {
		return fmt.Errorf("disposition reason digest must be 64 lowercase hex characters")
	}
	return nil
}

func validateEffect(effect Effect) error {
	if strings.TrimSpace(effect.Type) == "" {
		return fmt.Errorf("effect type is required")
	}
	switch effect.Status {
	case EffectPlanned, EffectDispatched, EffectConfirmed, EffectFailed, EffectReverted:
	default:
		return fmt.Errorf("unsupported effect status %q", effect.Status)
	}
	if effect.IrreversibilityClass == "" {
		return fmt.Errorf("effect irreversibility class is required")
	}
	if effect.RequestDigest != "" && !hexDigestPattern.MatchString(effect.RequestDigest) {
		return fmt.Errorf("effect request digest must be 64 lowercase hex characters")
	}
	if effect.ResponseDigest != "" && !hexDigestPattern.MatchString(effect.ResponseDigest) {
		return fmt.Errorf("effect response digest must be 64 lowercase hex characters")
	}
	switch effect.Status {
	case EffectPlanned:
		if effect.RequestDigest != "" || effect.ResponseDigest != "" {
			return fmt.Errorf("planned effect must not carry request or response digests")
		}
		if effect.EffectAttestation != "" {
			return fmt.Errorf("planned effect must not carry effect attestation")
		}
	case EffectDispatched:
		if effect.ResponseDigest != "" {
			return fmt.Errorf("dispatched effect must not carry a response digest")
		}
		if effect.EffectAttestation == "" {
			return fmt.Errorf("dispatched effect requires effect attestation")
		}
	case EffectConfirmed:
		if effect.ResponseDigest == "" {
			return fmt.Errorf("confirmed effect requires a response digest")
		}
		if effect.EffectAttestation == "" {
			return fmt.Errorf("confirmed effect requires effect attestation")
		}
	case EffectFailed, EffectReverted:
		if effect.EffectAttestation == "" {
			return fmt.Errorf("%s effect requires effect attestation", effect.Status)
		}
	}
	return nil
}

func validatePayloadText(value any, path string) error {
	kind, rev := findInvalidPayloadUTF8(value)
	if kind == "" {
		return nil
	}
	var builder strings.Builder
	builder.WriteString(path)
	for i := len(rev) - 1; i >= 0; i-- {
		builder.WriteString(rev[i])
	}
	return fmt.Errorf("payload %s at %s must be valid UTF-8", kind, builder.String())
}

func findInvalidPayloadUTF8(value any) (string, []string) {
	switch typed := value.(type) { //nolint:antislop // walks open JSON values in payload (including Extensions, ComputeMembers, and LogCoordinates) to reject invalid UTF-8
	case string:
		if !utf8.ValidString(typed) {
			return "text", nil
		}
	case map[string]any:
		for key, item := range typed {
			if !utf8.ValidString(key) {
				return "key", nil
			}
			if kind, rev := findInvalidPayloadUTF8(item); kind != "" {
				return kind, append(rev, "."+key)
			}
		}
	case []any:
		for index, item := range typed {
			if kind, rev := findInvalidPayloadUTF8(item); kind != "" {
				return kind, append(rev, fmt.Sprintf("[%d]", index))
			}
		}
	}
	return "", nil
}

func dispositionMap(disposition Disposition) map[string]any { //nolint:antislop // populates exported BuiltPayload.Value["disposition"] and feeds canonical.ComputeCapsuleID
	result := map[string]any{
		"decision":       string(disposition.Decision),
		"approver":       string(disposition.Approver),
		"human_disposed": disposition.HumanDisposed,
	}
	if disposition.VerdictClass != "" {
		result["verdict_class"] = string(disposition.VerdictClass)
	}
	if disposition.ReasonDigest != "" {
		result["reason_digest"] = disposition.ReasonDigest
	}
	return result
}

func effectMap(effect Effect) map[string]any { //nolint:antislop // populates exported BuiltPayload.Value["effect"] and feeds canonical.ComputeCapsuleID
	result := map[string]any{
		"type":   effect.Type,
		"status": string(effect.Status),
	}
	if effect.IrreversibilityClass != IrreversibilityNotStated {
		result["irreversibility_class"] = string(effect.IrreversibilityClass)
	}
	if effect.EffectAttestation != "" {
		result["effect_attestation"] = string(effect.EffectAttestation)
	}
	if effect.RequestDigest != "" {
		result["request_digest"] = effect.RequestDigest
	}
	if effect.ResponseDigest != "" {
		result["response_digest"] = effect.ResponseDigest
	}
	if effect.ExternalRef != "" {
		result["external_ref"] = effect.ExternalRef
	}
	return result
}

func assuranceMap(effect *Effect, chain *Chain) map[string]any { //nolint:antislop // populates exported BuiltPayload.Value["assurance"] and feeds canonical.ComputeCapsuleID
	effectMode := EffectModeNotApplicable
	if effect != nil && effect.Status != EffectPlanned {
		effectMode = EffectModeDispatchedUnconfirmed
		if effect.Status == EffectConfirmed {
			effectMode = EffectModeConfirmed
		}
	}
	ledgerMode := LedgerModeStandalone
	if chain != nil {
		ledgerMode = LedgerModeChained
	}
	return map[string]any{
		"effect_mode":      string(effectMode),
		"attestation_mode": string(AttestationModeSelfAttested),
		"ledger_mode":      string(ledgerMode),
	}
}

// DecodePayload decodes payload bytes with json.Number preservation and JCS
// negative-zero normalization.
func DecodePayload(payload []byte) (map[string]any, error) { //nolint:antislop // exported function DecodePayload decodes an open Capsule JSON object into map[string]any for AAC verification
	decoded, err := decodeStrictJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("decode capsule payload: %w", err)
	}
	result, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("capsule payload is not an object")
	}
	return result, nil
}

func decodeStrictJSON(payload []byte) (any, error) { //nolint:antislop // decodes arbitrary strict JSON values for exported DecodePayload, DigestJSON, and BuiltPayload.Value
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("JSON must be UTF-8")
	}
	// AllowInvalidUTF8 after the upfront utf8.Valid check matches encoding/json v1's
	// read path, where lone surrogate escapes decode to U+FFFD (producer paths still
	// reject them via CheckJSONText/jsonv2.Marshal). AllowDuplicateNames lets the
	// explicit check below return the pinned "duplicate object key %q" error.
	decoder := jsontext.NewDecoder(bytes.NewReader(payload),
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true),
	)
	decoded, err := decodeJSONValue(decoder, 1)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.ReadToken(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing JSON value")
		}
		return nil, fmt.Errorf("trailing data: %w", err)
	}
	return decoded, nil
}

func decodeJSONValue(decoder *jsontext.Decoder, depth int) (any, error) { //nolint:antislop // recursive JSON token decoder returning the plain Go value tree for exported DecodePayload, canonical.JCS, and BuiltPayload.Value
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("JSON exceeds maximum depth of %d", maxJSONDepth)
	}
	token, err := decoder.ReadToken()
	if err != nil {
		return nil, err
	}
	switch token.Kind() {
	case 'n':
		return nil, nil
	case 't':
		return true, nil
	case 'f':
		return false, nil
	case '"':
		return token.String(), nil
	case '0':
		raw := token.String()
		// RFC 8785 serializes negative zero as 0, while the pinned canonical package emits -0 verbatim.
		if raw == "-0" {
			return json.Number("0"), nil
		}
		return json.Number(raw), nil
	case '{':
		result := make(map[string]any)
		for decoder.PeekKind() != '}' {
			keyToken, err := decoder.ReadToken()
			if err != nil {
				return nil, err
			}
			if keyToken.Kind() != '"' {
				return nil, fmt.Errorf("object key is not a string")
			}
			key := keyToken.String()
			if _, exists := result[key]; exists {
				return nil, fmt.Errorf("duplicate object key %q", key)
			}
			value, err := decodeJSONValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		if _, err := decoder.ReadToken(); err != nil {
			return nil, err
		}
		return result, nil
	case '[':
		var result []any
		for decoder.PeekKind() != ']' {
			value, err := decodeJSONValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if _, err := decoder.ReadToken(); err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unexpected JSON token kind %q", token.Kind())
	}
}
