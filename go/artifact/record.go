// SPDX-License-Identifier: Apache-2.0

// Package artifact persists exact sealed Capsules, Producer Envelopes, and
// associated business originals. It neither seals nor appends to a CLL.
package artifact

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"

	"github.com/action-state-group/agent-action-capsule/go/canonical"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-evidence/go"
)

// DigestField is a supported AAC format-4 JSON-DIGEST location, not a free-form
// JSON pointer. Payload is the application name; the current wire field is
// model_attestation.compute_attestation.agent_input_digest (emit-go/model.go).
type DigestField string

// DigestField values for Artifact.Binding.
const (
	PayloadDigest        DigestField = "model_attestation.compute_attestation.agent_input_digest"
	AgentOutputDigest    DigestField = "model_attestation.compute_attestation.agent_output_digest"
	EffectRequestDigest  DigestField = "effect.request_digest"
	EffectResponseDigest DigestField = "effect.response_digest"
)

// RetentionState describes availability, not authenticity. Purged originals
// cannot be resurrected by retrying Put. NeverRetained must be explicit.
type RetentionState string

// RetentionState values for Artifact.State and ArtifactVerification.State.
const (
	Present       RetentionState = "present"
	Purged        RetentionState = "purged"
	NeverRetained RetentionState = "never_retained"
)

var (
	// ErrInvalid reports malformed configuration, arguments, IDs, or record structure,
	// exceeded record limits, or a record that fails Capsule or Producer Envelope verification.
	ErrInvalid = errors.New("invalid artifact record")
	// ErrConflict reports a write or index declaration that disagrees with an already stored record or declaration.
	ErrConflict = errors.New("immutable record conflict")
	// ErrNotFound reports that no record with the requested capsule ID exists in the store.
	ErrNotFound = errors.New("capsule not found")
	// ErrPurged reports a Put retry for a record whose originals were already purged,
	// or an attempt to prepare or write an artifact already in Purged state.
	ErrPurged = errors.New("originals were purged")
	// ErrDigestMismatch reports a bound original whose bytes cannot be digested or
	// whose digest does not match the committed Capsule digest.
	ErrDigestMismatch = errors.New("original does not match capsule digest")
	// ErrUntrustedSigner reports a record whose Producer Envelope signer is not in the trusted key set.
	ErrUntrustedSigner = errors.New("producer signer is not trusted")
	// ErrCorrupt reports a supplied or stored checksum mismatch or unreadable or
	// malformed stored record data. Capsule, Producer Envelope, and bound-original
	// verification failures on stored records return ErrInvalid, ErrUntrustedSigner,
	// or ErrDigestMismatch instead.
	ErrCorrupt = errors.New("stored record integrity failure")
	// ErrUnsupported reports a record class not admitted by the configuration, or an
	// operation that a store does not support.
	ErrUnsupported = errors.New("operation not supported by this store")
	// ErrKeyUnresolvable reports an ML-DSA record whose signature cannot be
	// checked because no key held or supplied is the one it names: with
	// ResolveStoredKeys, the stored producer_public_key was purged (or never
	// retained) and the caller supplied none, or only keys of other signers
	// (AAC -07 Key discovery: unresolved, distinct from an invalid signature).
	// It says nothing against the signature. The error also matches
	// ErrInvalid, as every refusal to verify does, so a reader that grades it
	// separately tests ErrKeyUnresolvable first; a wrong stored key is only
	// ErrInvalid.
	ErrKeyUnresolvable = errors.New("no key to check this signature with")
)

// UntrustedSignerError is the ErrUntrustedSigner of one record: which record it
// is, the key that signed it and that key's kind, so that a caller can name them
// and never has to look for the record itself. The signature holds under
// PublicKey; that says nothing of whose key it is.
type UntrustedSignerError struct {
	// CapsuleID is the record's.
	CapsuleID string
	// PublicKey is the signer's raw public key.
	PublicKey []byte
	// Alg is the kind of key: the COSE algorithm of the signature, Ed25519 (-8)
	// or ML-DSA (-49, -50).
	Alg int64
}

// Error is ErrUntrustedSigner's text: it repeats neither the record nor the key.
func (e *UntrustedSignerError) Error() string { return ErrUntrustedSigner.Error() }

// Is reports that the error is an ErrUntrustedSigner.
func (e *UntrustedSignerError) Is(target error) bool { return target == ErrUntrustedSigner }

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func isHexID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// producerKeyName is the unbound artifact a ledger keeps an ML-DSA producer's
// public key in (docs/artifact-store.md, "The producer key artifact").
const producerKeyName = "producer_public_key"

// Artifact holds an exact original, normally named payload or agent_output.
// Additional names support effect preimages and application attachments.
// Empty Binding explicitly means NOT authenticated by a Capsule digest.
// ContentSHA256 protects exact-byte storage integrity; it is not a signature
// claim and is different from the JCS digest referenced by Binding.
type Artifact struct {
	Name          string         `json:"name"`
	Binding       DigestField    `json:"binding,omitempty"`
	Content       []byte         `json:"content,omitzero"`
	State         RetentionState `json:"state"`
	ContentSHA256 string         `json:"content_sha256,omitempty"`
}

// Record groups a Capsule with one Producer Envelope and its originals.
// Content is copied, never resealed or reserialized. Records are immutable
// except for explicit purging of originals. An omitted artifact is undeclared,
// not evidence that it was never retained.
type Record struct {
	CapsuleID        string     `json:"capsule_id"`
	Class            Class      `json:"class,omitzero"`
	Capsule          []byte     `json:"capsule"`
	ProducerEnvelope []byte     `json:"producer_envelope"`
	Artifacts        []Artifact `json:"artifacts"`
}

// ArtifactVerification separates a verified preimage from an unbound attachment.
// Purged/never-retained content has a known commitment but cannot be rehashed.
type ArtifactVerification struct {
	State    RetentionState
	Bound    bool
	Verified bool
}

// Verify checks a record as its class requires and verifies every available
// bound original using emit's JCS. A capsule record is authenticated and its
// signer authorized against caller-owned trusted keys (any signer with
// AnySigner, which takes no keys). The other classes carry no signature and are
// ErrUnsupported unless named in Admit: an unsigned_capsule only has its content
// checked, and an entry is not checked at all. MaxRecordBytes is not applied.
// It does not verify CLL inclusion, external references, or business correctness.
func Verify(record Record, trusted []ed25519.PublicKey, opts ...Option) (map[string]ArtifactVerification, error) {
	o, err := newOptions(len(trusted), opts)
	if err != nil {
		return nil, err
	}
	return verify(record, trusted, o)
}

func verify(record Record, trusted []ed25519.PublicKey, o options) (map[string]ArtifactVerification, error) {
	if err := o.checkClass(record.Class); err != nil {
		return nil, err
	}
	if !isHexID(record.CapsuleID) {
		return nil, fmt.Errorf("%w: capsule id", ErrInvalid)
	}
	if !record.Class.IsZero() && len(record.ProducerEnvelope) > 0 {
		return nil, fmt.Errorf("%w: %s records have no producer envelope", ErrInvalid, record.Class)
	}
	if record.Class == ClassEntry {
		if len(record.Artifacts) > 0 {
			return nil, fmt.Errorf("%w: entry records have no artifacts", ErrInvalid)
		}
		return map[string]ArtifactVerification{}, nil
	}
	if err := verifyCapsuleBytes(record); err != nil {
		return nil, err
	}
	if o.storedKeys && !record.Class.IsZero() &&
		slices.ContainsFunc(record.Artifacts, func(a Artifact) bool { return a.Name == producerKeyName }) {
		return nil, fmt.Errorf("%w: %s records have no %s", ErrInvalid, record.Class, producerKeyName)
	}
	if record.Class.IsZero() {
		if err := verifySigner(record, trusted, o); err != nil {
			return nil, err
		}
	}
	results := make(map[string]ArtifactVerification, len(record.Artifacts))
	marks := map[DigestField]string{
		PayloadDigest:     commitmentAt(record.Capsule, PayloadDigest),
		AgentOutputDigest: commitmentAt(record.Capsule, AgentOutputDigest),
	}
	for _, a := range record.Artifacts {
		if !namePattern.MatchString(a.Name) {
			return nil, fmt.Errorf("%w: artifact name", ErrInvalid)
		}
		if _, exists := results[a.Name]; exists {
			return nil, fmt.Errorf("%w: duplicate artifact %s", ErrInvalid, a.Name)
		}
		var committed string
		if a.Binding != "" {
			var err error
			committed, err = digestAt(record.Capsule, a.Binding)
			if err != nil {
				return nil, err
			}
		}
		check := ArtifactVerification{State: a.State, Bound: a.Binding != ""}
		switch a.State {
		case Present:
			if a.Content == nil {
				return nil, fmt.Errorf("%w: missing content for %s", ErrInvalid, a.Name)
			}
			if a.ContentSHA256 != "" && a.ContentSHA256 != rawDigest(a.Content) {
				return nil, fmt.Errorf("%w: %s", ErrCorrupt, a.Name)
			}
			// The mark says how the digest was taken, so it is read first: under
			// one this reader does not know the content is not checked.
			mark := marks[a.Binding]
			if a.Binding != "" && (mark == "" || mark == emit.CommitmentSaltedPair) {
				digest, digestErr := emit.DigestJSON(json.RawMessage(a.Content))
				if digestErr != nil || digest != committed {
					return nil, fmt.Errorf("%w: %s (%s)", ErrDigestMismatch, a.Name, a.Binding)
				}
				if mark == emit.CommitmentSaltedPair && !isSaltedPair(a.Content) {
					return nil, fmt.Errorf("%w: %s (%s) is not a salted pair", ErrDigestMismatch, a.Name, a.Binding)
				}
				check.Verified = true
			}
		case Purged:
			if a.Content != nil || !isHexID(a.ContentSHA256) {
				return nil, fmt.Errorf("%w: invalid purge tombstone", ErrInvalid)
			}
		case NeverRetained:
			if a.Content != nil || a.ContentSHA256 != "" {
				return nil, fmt.Errorf("%w: never-retained content", ErrInvalid)
			}
		default:
			return nil, fmt.Errorf("%w: retention state", ErrInvalid)
		}
		results[a.Name] = check
	}
	return results, nil
}

// validTombstone reports a purged or never-retained artifact in the shape the
// retention checks of verify accept, so a malformed one is never taken for a
// key that merely is not held.
func validTombstone(a Artifact) bool {
	switch a.State {
	case Purged:
		return a.Content == nil && isHexID(a.ContentSHA256)
	case NeverRetained:
		return a.Content == nil && a.ContentSHA256 == ""
	}
	return false
}

func verifySigner(record Record, trusted []ed25519.PublicKey, o options) error {
	var stored [][]byte
	keyNotHeld := ""
	if o.storedKeys {
		named := 0
		var corrupt error
		for _, a := range record.Artifacts {
			if a.Name != producerKeyName {
				continue
			}
			// Refused before authorization, so a malformed record is never
			// reported as only an untrusted signer.
			if named++; named > 1 || a.Binding != "" {
				return fmt.Errorf("%w: %s is one unbound artifact", ErrInvalid, producerKeyName)
			}
			if a.State == Present && a.Content != nil {
				if a.ContentSHA256 != "" && a.ContentSHA256 != rawDigest(a.Content) {
					corrupt = fmt.Errorf("%w: %s", ErrCorrupt, a.Name)
					continue
				}
				stored = [][]byte{a.Content}
			} else if validTombstone(a) {
				keyNotHeld = string(a.State)
			} else {
				return fmt.Errorf("%w: %s has invalid retention state", ErrInvalid, producerKeyName)
			}
		}
		if corrupt != nil {
			return corrupt
		}
	}
	keys := stored
	if stored == nil {
		keys = append(append([][]byte{}, o.trustMLDSA...), o.resolveKeys...)
	}
	e, err := emit.VerifyEnvelopeWithKeys(record.CapsuleID, record.ProducerEnvelope, keys...)
	if err != nil {
		// Only the missing key: no candidate, stored or supplied, matches the
		// envelope's kid. A record that fails for another reason, such as a key
		// that matches but a signature that does not, is reported as before.
		unresolved := false
		for _, f := range e.Findings {
			unresolved = unresolved || f.Code == "envelope_key_unresolved"
		}
		if keyNotHeld != "" && unresolved {
			return fmt.Errorf("%w: %w: the stored %s is %s and no supplied key matches the signature's kid", ErrKeyUnresolvable, ErrInvalid, producerKeyName, keyNotHeld)
		}
		return fmt.Errorf("%w: envelope: %v", ErrInvalid, err)
	}
	if stored != nil && e.Alg != cosekey.AlgMLDSA65 && e.Alg != cosekey.AlgMLDSA87 {
		return fmt.Errorf("%w: the stored %s is not the key of this record's signature", ErrInvalid, producerKeyName)
	}
	if o.anySigner {
		return nil
	}
	for _, key := range o.trustMLDSA {
		if bytes.Equal(key, e.PublicKey) {
			return nil
		}
	}
	for _, key := range trusted {
		if len(key) == ed25519.PublicKeySize && bytes.Equal(key, e.PublicKey) {
			return nil
		}
	}
	return &UntrustedSignerError{CapsuleID: record.CapsuleID, PublicKey: e.PublicKey, Alg: e.Alg}
}

// PaddingRecordType is the record_type of a padding record (Evidence Layer -01,
// "What a Checkpoint Reveals"): a log leaf that is not a Capsule. A store admits
// it beside Capsules, so Get can return one; a caller that needs a Capsule
// checks record_type.
const PaddingRecordType = "padding"

// paddingMembers is the closed member set of a stored padding record, without
// the local-only signature and key_id, as AAC's padding vectors pin it.
var paddingMembers = map[string]bool{"capsule_id": true, "record_type": true, "epistemic_type": true, "store_nonce": true}

// verifyCapsuleBytes authenticates the stored Capsule bytes: an AAC format-4
// Capsule through Class 1, or, for a capsule record, a padding record through
// its closed shape. Either way the computed ID must equal the record's.
func verifyCapsuleBytes(record Record) error {
	if record.Class.IsZero() {
		var members map[string]json.RawMessage
		var recordType string
		if json.Unmarshal(record.Capsule, &members) == nil && json.Unmarshal(members["record_type"], &recordType) == nil && recordType == PaddingRecordType {
			if _, err := emit.DecodePayload(record.Capsule); err != nil {
				return fmt.Errorf("%w: capsule verification: %v", ErrInvalid, err)
			}
			return verifyPadding(record.CapsuleID, members)
		}
	}
	v, err := emit.VerifyCapsule(record.Capsule)
	if err != nil || !v.OK || v.CapsuleID == nil || *v.CapsuleID != record.CapsuleID {
		return fmt.Errorf("%w: capsule verification: %v", ErrInvalid, err)
	}
	return nil
}

// verifyPadding checks a padding record: exactly its four members,
// epistemic_type producer_claim, a 64-lowercase-hex store_nonce, and a
// capsule_id that is the JSON-DIGEST of the record without capsule_id.
func verifyPadding(id string, members map[string]json.RawMessage) error {
	for member := range members {
		if !paddingMembers[member] {
			return fmt.Errorf("%w: padding record carries %q", ErrInvalid, member)
		}
	}
	var epistemic, nonce string
	if json.Unmarshal(members["epistemic_type"], &epistemic) != nil || epistemic != "producer_claim" {
		return fmt.Errorf("%w: padding record epistemic_type", ErrInvalid)
	}
	if json.Unmarshal(members["store_nonce"], &nonce) != nil || !isHexID(nonce) {
		return fmt.Errorf("%w: padding record store_nonce", ErrInvalid)
	}
	var capsuleID *string
	body := json.RawMessage(fmt.Sprintf(`{"epistemic_type":%q,"record_type":%q,"store_nonce":%q}`, epistemic, PaddingRecordType, nonce))
	computed, err := emit.DigestJSON(body)
	if err != nil || json.Unmarshal(members["capsule_id"], &capsuleID) != nil || capsuleID == nil || *capsuleID != id || computed != id {
		return fmt.Errorf("%w: padding record capsule id", ErrInvalid)
	}
	return nil
}

// memberAt reads an exact-case nested JSON member from encoded bytes.
func memberAt(encoded json.RawMessage, keys ...string) (json.RawMessage, bool) {
	for _, key := range keys {
		var object map[string]json.RawMessage
		if json.Unmarshal(encoded, &object) != nil {
			return nil, false
		}
		var present bool
		if encoded, present = object[key]; !present {
			return nil, false
		}
	}
	return encoded, true
}

// commitmentAt is the commitment mark of an agent input or output digest in the
// verified capsule bytes, "" for none. A mark that is not a string is one no
// reader knows. Member names are read exactly, through maps.
func commitmentAt(encoded json.RawMessage, field DigestField) string {
	name := map[DigestField]string{PayloadDigest: "agent_input_commitment", AgentOutputDigest: "agent_output_commitment"}[field]
	member, ok := memberAt(encoded, "model_attestation", "compute_attestation", name)
	if !ok {
		return ""
	}
	var mark string
	if json.Unmarshal(member, &mark) == nil && mark != "" {
		return mark
	}
	return "?"
}

var saltPattern = regexp.MustCompile(`^(?:[0-9a-f]{2}){16,}$`)

func isSaltedPair(content []byte) bool {
	var pair map[string]any
	if json.Unmarshal(content, &pair) != nil || len(pair) != 2 {
		return false
	}
	salt, ok := pair["salt"].(string)
	_, hasValue := pair["value"]
	return ok && hasValue && saltPattern.MatchString(salt)
}

var digestPaths = map[DigestField][]string{
	PayloadDigest:        {"model_attestation", "compute_attestation", "agent_input_digest"},
	AgentOutputDigest:    {"model_attestation", "compute_attestation", "agent_output_digest"},
	EffectRequestDigest:  {"effect", "request_digest"},
	EffectResponseDigest: {"effect", "response_digest"},
}

func digestAt(encoded json.RawMessage, field DigestField) (string, error) {
	path, ok := digestPaths[field]
	if !ok {
		return "", fmt.Errorf("%w: unsupported digest field %s", ErrInvalid, field)
	}
	raw, exists := memberAt(encoded, path...)
	if !exists {
		return "", fmt.Errorf("%w: missing %s", ErrInvalid, field)
	}
	var digest *string
	if json.Unmarshal(raw, &digest) != nil || digest == nil || !isHexID(*digest) {
		return "", fmt.Errorf("%w: malformed %s", ErrInvalid, field)
	}
	return *digest, nil
}

func rawDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// StorageChecksum commits the exact envelope/Capsule and complete artifact
// inventory, including original byte hashes. It survives intentional purge
// while detecting missing rows, changed bindings, or accidental corruption.
// The class is included only when it is not the default. This storage checksum
// is NOT an additional producer authentication claim.
//
// It marshals with encoding/json/v2, matching the rest of this library's JSON
// handling. v2 encodes an empty inventory as [] rather than v1's null, so the
// checksum agrees with a JavaScript reader's JSON.stringify over the same shape;
// a shared database therefore stays portable across the Go and TypeScript stores.
func (record Record) StorageChecksum() (string, error) {
	record.Artifacts = append([]Artifact(nil), record.Artifacts...)
	for i := range record.Artifacts {
		record.Artifacts[i].Content = nil
		if record.Artifacts[i].State == Purged {
			record.Artifacts[i].State = Present
		}
	}
	sort.Slice(record.Artifacts, func(i, j int) bool { return record.Artifacts[i].Name < record.Artifacts[j].Name })
	data, err := jsonv2.Marshal(record)
	if err != nil {
		return "", err
	}
	return rawDigest(data), nil
}

// Prepare copies a caller record's mutable slices, fills exact-byte checksums,
// and enforces the admission limits, with the default size limit. It does not
// check the class or authenticate a producer; backends use Config.Prepare.
func Prepare(record Record) (Record, error) {
	return prepare(record, DefaultMaxRecordBytes)
}

func prepare(record Record, maxRecordBytes int) (Record, error) {
	if record.Class.IsZero() {
		record.Class = ""
	}
	// Non-nil copies, so SQL drivers store empty bytes rather than NULL.
	record.Capsule = append([]byte{}, record.Capsule...)
	record.ProducerEnvelope = append([]byte{}, record.ProducerEnvelope...)
	record.Artifacts = append([]Artifact(nil), record.Artifacts...)
	// Only what is being stored is checked: a reader would replace a lone
	// surrogate escape with U+FFFD. An entry's bytes are opaque.
	if record.Class != ClassEntry {
		if err := canonical.CheckJSONText(record.Capsule); err != nil {
			return Record{}, fmt.Errorf("%w: capsule: %v", ErrInvalid, err)
		}
	}
	size := len(record.Capsule) + len(record.ProducerEnvelope)
	if len(record.Artifacts) > 64 || len(record.ProducerEnvelope) > 65535 {
		return Record{}, fmt.Errorf("%w: record limits", ErrInvalid)
	}
	for i := range record.Artifacts {
		a := &record.Artifacts[i]
		if a.State == Purged {
			return Record{}, ErrPurged
		}
		size += len(a.Content)
		if a.Content != nil {
			a.Content = append([]byte{}, a.Content...)
		}
		if a.State == Present {
			digest := rawDigest(a.Content)
			if a.ContentSHA256 != "" && a.ContentSHA256 != digest {
				return Record{}, ErrCorrupt
			}
			a.ContentSHA256 = digest
		}
	}
	if size > maxRecordBytes {
		return Record{}, fmt.Errorf("%w: record exceeds %d bytes", ErrInvalid, maxRecordBytes)
	}
	return record, nil
}
