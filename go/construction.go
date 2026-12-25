// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

const (
	digestAlgorithmSHA256 = "SHA-256"
	foreignArtifactType   = "foreign-artifact"
	capsuleReferenceType  = "capsule"
)

// Carry builds a Capsule that binds an opaque foreign artifact exactly as
// received, without reinterpreting or canonicalizing its bytes.
func Carry(input Input, artifact []byte) (BuiltPayload, error) {
	return Received(input, artifact, foreignArtifactType)
}

// Received builds a Capsule that binds an opaque foreign artifact and its
// caller-declared registered CPB type.
func Received(input Input, artifact []byte, artifactType string) (BuiltPayload, error) {
	if len(artifact) == 0 {
		return BuiltPayload{}, fmt.Errorf("received artifact must not be empty")
	}
	if strings.TrimSpace(artifactType) == "" {
		return BuiltPayload{}, fmt.Errorf("received artifact type must be a non-empty string")
	}
	digest := sha256.Sum256(artifact)
	digestText := hex.EncodeToString(digest[:])
	input.compute = &computeAttestation{
		CarriedArtifact: &digestReference{
			Type:      artifactType,
			DigestAlg: digestAlgorithmSHA256,
			Digest:    digestText,
		},
		CarriedInputDigest: digestText,
	}
	return Build(input)
}

type compositionCapsule struct {
	capsuleID string
	json      []byte
}

type compositionMember interface {
	BuiltPayload | Result
}

// Who assigns an existing built or sealed Capsule to the identity or pedigree slot.
func Who[T compositionMember](member T) SlotMember {
	return newSlotMember("who", member)
}

// Can assigns an existing built or sealed Capsule to the authority or mandate slot.
func Can[T compositionMember](member T) SlotMember {
	return newSlotMember("can", member)
}

// Did assigns an existing built or sealed Capsule to the performed-action slot.
func Did[T compositionMember](member T) SlotMember {
	return newSlotMember("did", member)
}

// Audit assigns an existing built or sealed Capsule to the independent-review slot.
func Audit[T compositionMember](member T) SlotMember {
	return newSlotMember("audit", member)
}

func newSlotMember[T compositionMember](slot string, member T) SlotMember {
	var id string
	var data []byte
	switch value := any(member).(type) {
	case BuiltPayload:
		id, data = value.CapsuleID, value.JSON
	case Result:
		id, data = value.CapsuleID, value.Payload
	}
	return SlotMember{slot: slot, member: compositionCapsule{capsuleID: id, json: append([]byte(nil), data...)}}
}

// BuildComposition builds a Capsule that binds existing signature-free
// Capsules into WHO, CAN, DID, and AUDIT roles. It emits members in canonical
// slot order regardless of argument order and asserts no new facts about the
// members' contents or signers.
func BuildComposition(input Input, members ...SlotMember) (BuiltPayload, error) {
	if len(members) == 0 {
		return BuiltPayload{}, fmt.Errorf("composition requires at least one slot member")
	}
	bySlot := make(map[string]compositionCapsule, len(members))
	seenIDs := make(map[string]string, len(members))
	slots := [4]string{"who", "can", "did", "audit"}
	for index, slotted := range members {
		if !slices.Contains(slots[:], slotted.slot) {
			return BuiltPayload{}, fmt.Errorf("composition member %d has invalid slot", index)
		}
		if _, exists := bySlot[slotted.slot]; exists {
			return BuiltPayload{}, fmt.Errorf("composition duplicates %s slot", slotted.slot)
		}
		member := slotted.member
		if !hexDigestPattern.MatchString(member.capsuleID) {
			return BuiltPayload{}, fmt.Errorf("composition %s member has malformed Capsule ID", slotted.slot)
		}
		if err := canonical.CheckJSONText(member.json); err != nil {
			return BuiltPayload{}, fmt.Errorf("composition %s member: %w", slotted.slot, err)
		}
		verified, err := VerifyCapsule(member.json)
		if err != nil || verified.CapsuleID == nil || *verified.CapsuleID != member.capsuleID {
			return BuiltPayload{}, fmt.Errorf("composition %s member is not a matching verified format-4 Capsule", slotted.slot)
		}
		if priorSlot, exists := seenIDs[member.capsuleID]; exists {
			return BuiltPayload{}, fmt.Errorf("composition %s slot duplicates Capsule ID %s from %s slot", slotted.slot, member.capsuleID, priorSlot)
		}
		seenIDs[member.capsuleID] = slotted.slot
		bySlot[slotted.slot] = member
	}

	references := make([]digestReference, 0, len(members))
	for _, slot := range slots {
		if member, exists := bySlot[slot]; exists {
			references = append(references, digestReference{
				Type:      capsuleReferenceType,
				DigestAlg: digestAlgorithmSHA256,
				Digest:    member.capsuleID,
				Slot:      slot,
			})
		}
	}
	input.compute = &computeAttestation{ComposedMembers: references}
	return Build(input)
}
