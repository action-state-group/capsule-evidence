// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// memberRule holds the naming, base-member, and JSON path rules for one
// open extension slot (top-level Capsule extensions or compute_attestation
// members).
type memberRule struct {
	kind, pathPrefix, nameErr, baseErr string
	pattern                            *regexp.Regexp
	base                               map[string]bool
}

var extensionRule = memberRule{
	kind:       "extension",
	pathPrefix: "$.",
	pattern:    regexp.MustCompile(`^[a-z][a-z0-9_]*$`),
	nameErr:    "must be lowercase letters, digits and underscores, starting with a letter",
	// Base-profile top-level names, including ones this library never writes
	// and the local-only envelope fields that capsule_id derivation strips.
	base: map[string]bool{
		"spec_version": true, "format_version": true, "canonicalization_id": true,
		"capsule_id": true, "action_id": true, "action_type": true, "operator": true,
		"developer": true, "timestamp": true, "epoch_id": true, "domain": true,
		"provenance": true, "provenance_mode": true, "disposition": true,
		"effect": true, "chain": true, "assurance": true, "cross_party": true,
		"model_attestation": true, "references": true, "constraints": true,
		"compliance": true, "signature": true, "key_id": true,
	},
	baseErr: "is a base-profile member",
}

var computeMemberRule = memberRule{
	kind:       "compute member",
	pathPrefix: "$.model_attestation.compute_attestation.",
	// Dotted names like `org.agentactioncapsule.otel`, with hyphens only inside segments (`x-judgment-v1`).
	pattern: regexp.MustCompile(`^[a-z][a-z0-9_]*(-[a-z0-9_]+)*(\.[a-z][a-z0-9_]*(-[a-z0-9_]+)*)*$`),
	nameErr: "must be dot-separated lowercase segments of letters, digits and underscores, with single hyphens between them",
	base: map[string]bool{
		"agent_input_digest": true, "agent_output_digest": true, "runtime": true,
		"agent_input_commitment": true, "agent_output_commitment": true,
		"carried_artifact": true, "carried_input_digest": true, "composed_members": true,
	},
	baseErr: "is a base compute_attestation member",
}

// decode validates one member against r and returns its decoded JSON value:
// present, not null, float-free and within the interoperable integer range.
func (r memberRule) decode(member Extension, exists bool) (any, error) { //nolint:antislop // decodes the open Extension.Value JSON stored in exported BuiltPayload.Value
	if !r.pattern.MatchString(member.Name) {
		return nil, fmt.Errorf("%s name %q %s", r.kind, member.Name, r.nameErr)
	}
	if r.base[member.Name] {
		return nil, fmt.Errorf("%s %q %s", r.kind, member.Name, r.baseErr)
	}
	if exists {
		return nil, fmt.Errorf("%s %q is given more than once", r.kind, member.Name)
	}
	if len(member.Value) == 0 {
		return nil, fmt.Errorf("%s %q has no value", r.kind, member.Name)
	}
	// The reader below would replace a lone surrogate escape with U+FFFD,
	// sealing two different inputs to the same bytes.
	if err := canonical.CheckJSONText(member.Value); err != nil {
		return nil, fmt.Errorf("%s %q: %w", r.kind, member.Name, err)
	}
	value, err := decodeStrictJSON(member.Value)
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", r.kind, member.Name, err)
	}
	if value == nil {
		return nil, fmt.Errorf("%s %q must not be null", r.kind, member.Name)
	}
	if err := checkExtensionNumbers(value, r.pathPrefix+member.Name); err != nil {
		return nil, err
	}
	return value, nil
}

// checkExtensionNumbers refuses a float or an integer outside the
// interoperable range anywhere in an extension value (base profile §5.1).
func checkExtensionNumbers(value any, path string) error {
	switch typed := value.(type) { //nolint:antislop // walks any decoded JSON value of an Extension
	case json.Number:
		if canonical.IsFloat(typed) {
			return fmt.Errorf("float at %s: floating-point values are forbidden in a Capsule", path)
		}
		if canonical.IsUnsafeInt(typed) {
			return fmt.Errorf("integer at %s is outside the interoperable range", path)
		}
	case map[string]any:
		for key, item := range typed {
			if err := checkExtensionNumbers(item, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for index, item := range typed {
			if err := checkExtensionNumbers(item, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}
