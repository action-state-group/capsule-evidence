// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// DefaultBundleURL: a program imports capsulectl/bundlecheck, the import for checking a bundle.
const DefaultBundleURL = bundlecore.DefaultBundleURL

type BundleArtifacts interface {
	Get(context.Context, string) (artifact.Record, error)
}

// BundleOptions declares the citation traversal and disclosure treatment.
type BundleOptions struct {
	Root         string
	ClosureDepth int
	Payloads     string
	Suppress     map[string]bool
	// Withhold names records (by capsule_id) whose originals are not
	// disclosed at all: they verify as WITHHELD. Suppress withholds a member
	// from every record; Withhold withholds every member of one record.
	Withhold map[string]bool
	// DiscloseRootOnly discloses the root alone: the records it cites travel
	// with their proofs, as digests.
	DiscloseRootOnly bool
	WithDisclosure   bool
	// ProducerKey, when set, is declared in the bundle's producer-key/v1
	// extension (ProducerKeyExtensionKind). Nil emits no extension.
	ProducerKey ed25519.PublicKey
	// CandidateKeys are the ML-DSA public keys that resolve a record
	// envelope's kid; a record signed with ML-DSA under no key here is
	// refused. Pass the profile's trusted_cose_keys: trust comes from the
	// profile's lists, never from a key a record or a bundle carries.
	CandidateKeys []cosekey.Key
	// cited is the records whose originals a disclosure may carry; nil is all.
	cited map[string]bool
}

// producerKeyExtensionKind is the Evidence Bundle extension the AAC viewer
// reads to learn the producer's own Ed25519 key, so that a countersignature
// made with that key renders "not independent". Its exact shape is the one the
// viewer parses (agent-action-capsule ts/src/evidence-graph-view.ts,
// producerPublicKeys): extensions["producer-key/v1"].public_key, one Ed25519
// public key as 64 lowercase hex characters. Extensions are covered by the
// bundle digest (draft-mih-zhang-agent-disclosure-bundle, "Typed
// Extensions"), so the declaration is fixed before any countersignature is
// made over that digest. It can only make a countersignature look less
// independent, never more: a viewer treats the declared key as the
// producer's own.
const ProducerKeyExtensionKind = "producer-key/v1"

// declaredProducerKey reads a bundle's producer-key/v1 public_key, accepting
// only the form the AAC viewer accepts (64 lowercase hex). Anything else is
// treated as no declaration.
func DeclaredProducerKey(bundle map[string]interface{}) (ed25519.PublicKey, bool) { //nolint:antislop // exported signature kept
	extensions, _ := bundle["extensions"].(map[string]interface{})
	block, _ := extensions[ProducerKeyExtensionKind].(map[string]interface{})
	value, _ := block["public_key"].(string)
	return producerKeyHex(value)
}

// producerKeyHex reads a declared key in the one form that is accepted.
func producerKeyHex(value string) (ed25519.PublicKey, bool) {
	if len(value) != 2*ed25519.PublicKeySize || !IsLowerHex(value) {
		return nil, false
	}
	key, err := hex.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return ed25519.PublicKey(key), true
}

// bundleProducerKey chooses the key a bundle declares as the producer's:
// --producer-key when given (an operator whose countersigning key differs
// from its ledger key declares the one a self-countersignature would carry),
// otherwise the public half of the profile's signing key -- the key that
// sealed the profile's records. A profile with no signing key declares none.
func bundleProducerKey(c *cobra.Command, profile Profile) (ed25519.PublicKey, error) {
	if c.Flags().Lookup("producer-key") != nil {
		if value, _ := c.Flags().GetString("producer-key"); value != "" {
			keys, err := ParseKeys([]string{value})
			if err != nil {
				return nil, InputError("--producer-key must be a 32-byte Ed25519 public key in hex")
			}
			return keys[0], nil
		}
	}
	if profile.Signing == (Secret{}) {
		return nil, nil
	}
	key, err := PrivateKey(profile.Signing)
	if err != nil {
		return nil, err
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, InputError("the profile's signing key is not an Ed25519 key")
	}
	return public, nil
}

func Integer(value uint64) json.Number { return json.Number(fmt.Sprintf("%d", value)) }

// AssembleBundle builds a self-verifying v2 Evidence Bundle with AAC's
// producer (bundle.BuildEvidenceBundle) over the log and the artifact store.
// The proof range deliberately spans the checkpointed log: the authoritative
// verifier requires a membership entry for every sequence in a claimed
// interval, not merely the graph-closure records. What stays here is the CLI's
// policy: which originals are disclosed, which records are withheld, and the
// payloads mode the command claims.
func AssembleBundle(ctx context.Context, artifacts BundleArtifacts, log cll.Backend, logID string, options BundleOptions) (map[string]interface{}, error) { //nolint:antislop // exported signature kept
	if len(options.Root) != 64 {
		return nil, InputError("--root is required: the Capsule ID (64 hex) the bundle is built around")
	}
	// A negative depth means "unset" (the default); an explicit 0 is honored as a
	// root-only bundle. The bundle command's flag default is 2.
	if options.ClosureDepth < 0 {
		options.ClosureDepth = 2
	}
	options.Payloads = cmp.Or(options.Payloads, "selected")
	if options.Payloads != "all" && options.Payloads != "selected" && options.Payloads != "none" {
		return nil, InputError("--payloads must be all, selected, or none")
	}
	// "none" is a digests-only bundle (no disclosures overlay at all), the
	// withheld form a countersign request submits; it is not a disclosure mode.
	// The draft's payloads_mode has no "none": such a bundle states selected.
	if options.Payloads == "none" && options.WithDisclosure {
		return nil, InputError("--payloads none cannot be combined with disclosure")
	}
	if options.Payloads == "all" && len(options.Withhold) != 0 {
		return nil, errWithholdWithAll()
	}
	if options.ProducerKey != nil && len(options.ProducerKey) != ed25519.PublicKeySize {
		return nil, InputError("producer key must be a 32-byte Ed25519 public key")
	}

	source := &bundleSource{ProofSource: aacbundle.ProofSourceFromCLL(log, bundleRecords{artifacts}), artifacts: artifacts}
	leaves, err := source.Leaves(ctx)
	if err != nil {
		return nil, err
	}
	payloads := options.Payloads
	if payloads == "none" {
		payloads = "selected"
	}
	var overlay map[string]map[string]interface{}
	if options.WithDisclosure {
		if options.cited, err = citationClosure(ctx, source, options); err != nil {
			return nil, err
		}
		if payloads, overlay, err = disclosures(ctx, artifacts, leaves, payloads, options); err != nil {
			return nil, err
		}
	}
	suppressed := slices.Sorted(maps.Keys(options.Suppress))
	depth := options.ClosureDepth
	bundle, err := aacbundle.BuildEvidenceBundle(ctx, source, aacbundle.BuildOptions{
		Root: options.Root, IntervalFrom: 1, ClosureDepth: &depth,
		// Without this the range cannot cover a padding leaf; a log with none
		// gives the same bundle.
		CarryNonRecordLeaves: true,
		Disclosures:          overlay, SuppressedFields: suppressed, PayloadsMode: payloads,
		ProducerKey: options.ProducerKey, CandidateKeys: options.CandidateKeys,
		Verification: map[string]interface{}{"producer": "capsulectl", "checks": []interface{}{"graph_closure", "interval_coverage", "per_record_membership"}},
	})
	if err != nil {
		return nil, err
	}
	if certificate, _ := bundle["completeness_certificate"].(map[string]interface{}); certificate["log_id"] != logID {
		return nil, fmt.Errorf("the log's checkpoint names log %v, not %s", certificate["log_id"], logID)
	}
	if err := verifyProducedBundle(bundleOf(bundle), options.WithDisclosure, options.CandidateKeys); err != nil {
		return nil, err
	}
	return bundle, nil
}

func errWithholdWithAll() error {
	return InputError("--payloads all carries the originals of every record the bundle opens, so it cannot withhold any: a shared copy uses --payloads selected")
}

// citationClosure is the root and the records it cites to the bundle's
// closure depth, by AAC's own walk: a producer-selected build carries exactly
// those records.
func citationClosure(ctx context.Context, source aacbundle.ProofSource, options BundleOptions) (map[string]bool, error) {
	depth := options.ClosureDepth
	selected, err := aacbundle.BuildEvidenceBundle(ctx, source, aacbundle.BuildOptions{
		Root: options.Root, NoRange: true, ClosureDepth: &depth, CandidateKeys: options.CandidateKeys,
	})
	if err != nil {
		return nil, err
	}
	records, _ := selected["records"].([]interface{})
	ids := make(map[string]bool, len(records))
	for _, r := range records {
		record, _ := r.(map[string]interface{})
		id, _ := record["capsule_id"].(string)
		ids[id] = true
	}
	return ids, nil
}

// citationView is what unfollowedCitations reads of a bundle.
type citationView struct {
	Records     []citedRecord              `json:"records"`
	Disclosures map[string]json.RawMessage `json:"disclosures"`
}

type citedRecord struct {
	CapsuleID string `json:"capsule_id"`
	Chain     struct {
		Parent string `json:"parent_capsule_id"`
	} `json:"chain"`
	References []citation `json:"references"`
}

type citation struct {
	Type      string `json:"type"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

// readCitationView reads a bundle for the warning. A warning stops nothing: a
// member of another type is left out, and the rest is still read.
func readCitationView(bundle []byte) citationView {
	var view citationView
	_ = json.Unmarshal(bundle, &view)
	return view
}

// unfollowedCitations names each record of this log that the root's closure
// cites with a digest_alg spelled other than SHA-256. The closure does not
// follow such a reference (AAC's walk), so the cited record's originals are not
// disclosed for it.
func unfollowedCitations(view citationView, root string, depth int) []string {
	if depth < 0 {
		depth = 2
	}
	closure, other := citationWalk(view, root, depth)
	// What was disclosed decides: a plugin's log may follow such a reference.
	var warnings []string
	for _, pair := range other {
		if _, ok := view.Disclosures[pair[1]]; !ok && !closure[pair[1]] {
			warnings = append(warnings, fmt.Sprintf("record %s cites %s with a digest_alg other than \"SHA-256\", which is not followed: the cited record's originals are not disclosed", pair[0], pair[1]))
		}
	}
	return warnings
}

// citationWalk is the root and what it cites to depth, among the records the
// bundle carries, and the references it did not follow (citing, cited).
func citationWalk(view citationView, root string, depth int) (closure map[string]bool, other [][2]string) {
	records := make(map[string]citedRecord, len(view.Records))
	for _, record := range view.Records {
		records[record.CapsuleID] = record
	}
	closure = map[string]bool{root: true}
	for level := []string{root}; depth > 0 && len(level) > 0; depth-- {
		var next []string
		follow := func(target string) {
			if _, held := records[target]; held && !closure[target] {
				closure[target] = true
				next = append(next, target)
			}
		}
		for _, id := range level {
			follow(records[id].Chain.Parent)
			for _, reference := range records[id].References {
				if reference.Type != "agent-action-capsule" {
					continue
				}
				if reference.DigestAlg == "SHA-256" {
					follow(reference.Digest)
				} else if _, held := records[reference.Digest]; held {
					other = append(other, [2]string{id, reference.Digest})
				}
			}
		}
		level = next
	}
	return closure, other
}

// disclosures is the overlay a disclosing bundle carries: the retained
// originals of the records in options.cited (AssembleBundle sets the root's
// citationClosure; nil is every leaf, as a plugin's Disclosures call asks).
// Every other record travels as digests only. It also returns the payloads
// mode the bundle can honestly claim.
func disclosures(ctx context.Context, artifacts BundleArtifacts, leaves [][]byte, payloads string, options BundleOptions) (string, map[string]map[string]interface{}, error) {
	if options.DiscloseRootOnly {
		options.cited = map[string]bool{options.Root: true}
	}
	ids := make([]string, len(leaves))
	records := make(map[string]typedCapsule, len(leaves))
	for i, leaf := range leaves {
		ids[i] = hex.EncodeToString(leaf)
		record, err := getCapsule(ctx, artifacts, ids[i], options.CandidateKeys)
		if errors.Is(err, artifact.ErrNotFound) {
			return "", nil, unheldEntry(uint64(i + 1))
		}
		if err != nil {
			return "", nil, fmt.Errorf("checkpointed record %s is unavailable: %w", ids[i], err)
		}
		records[ids[i]] = record
	}
	if payloads == "all" && len(options.Withhold) != 0 {
		// A plugin reaches this function without AssembleBundle's refusal.
		return "", nil, errWithholdWithAll()
	}
	requested := payloads
	// A disclosure capsule's input says what was disclosed to someone. A
	// later bundle proves its place in the log but withholds its input, so a
	// copy made for one party never shows what was disclosed to another; the
	// bundle then states payloads selected, which is what it is.
	withhold := make(map[string]bool, len(options.Withhold))
	for id, v := range options.Withhold {
		if _, ok := records[id]; !ok {
			return "", nil, InputError(fmt.Sprintf("--withhold-payload %s is not a checkpointed record of this log, so there is no payload to withhold", id))
		}
		withhold[id] = v
	}
	for id, record := range records {
		if record.actionID() == disclosureActionID && record.actionType() == "fyi" {
			withhold[id] = true
			if payloads == "all" {
				payloads = "selected"
			}
		}
	}
	// "all" is a claim about every record the bundle carries, so one outside
	// the closure with a member left out makes it "selected".
	var closureIDs []string
	for _, id := range ids {
		if options.cited == nil || options.cited[id] {
			closureIDs = append(closureIDs, id)
			continue
		}
		for _, member := range committedEligibleMembers(records[id]) {
			if !options.Suppress[member] {
				payloads = "selected"
			}
		}
	}
	overlay, err := DisclosureOverlay(ctx, artifacts, closureIDs, options.Suppress, withhold)
	if err != nil {
		return "", nil, err
	}
	// --payloads all asks for EVERY committed eligible member of the closure
	// that is not suppressed. If any such member's original is not retained it
	// would verify as WITHHELD -- refuse rather than emit it.
	if requested == "all" {
		for _, id := range closureIDs {
			if withhold[id] {
				continue
			}
			members, _ := overlay[id].(map[string]interface{})
			for _, member := range committedEligibleMembers(records[id]) {
				if options.Suppress[member] {
					continue
				}
				// Test presence, not nil value: a retained original that is JSON
				// null is present (DE-3 validates the value), so `== nil` would
				// wrongly reject it as not retained.
				if _, ok := members[member]; members == nil || !ok {
					return "", nil, InputError(fmt.Sprintf("payloads=all cannot be honored: the original for %s of %s is not retained", member, id))
				}
			}
		}
	}
	byID := make(map[string]map[string]interface{}, len(overlay))
	for id, members := range overlay {
		byID[id], _ = members.(map[string]interface{})
	}
	return payloads, byID, nil
}

// unheldEntry is the refusal for a checkpointed entry the store does not
// hold: before disclosures were sealed as capsules, disclose appended a
// disclosure record's bare digest, kept nowhere else; or a record was lost.
// The two cannot be told apart, and either way no bundle can supply it, since
// the verifier requires every entry.
func unheldEntry(seq uint64) error {
	return InputError(fmt.Sprintf("log entry %d is checkpointed but not in this profile's store: either a disclosure an earlier release appended as a bare digest, or a lost record; no bundle over this log can include it; start a new profile (or log id) for new reports", seq))
}

// bundleRecords is the artifact store as AAC's RecordSource.
type bundleRecords struct{ artifacts BundleArtifacts }

func (r bundleRecords) GetRecord(ctx context.Context, id string) ([]byte, []byte, error) {
	record, err := r.artifacts.Get(ctx, id)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, nil, fmt.Errorf("%w: %s", aacbundle.ErrRecordNotFound, id)
	}
	if err != nil {
		return nil, nil, err
	}
	// A padding record is a leaf of the log, not one of the bundle's records:
	// the builder reads it through bundleSource.LeafContent.
	if isPadding(record) {
		return nil, nil, fmt.Errorf("%w: %s is a padding record", aacbundle.ErrRecordNotFound, id)
	}
	return record.Capsule, record.ProducerEnvelope, nil
}

// isPadding reports whether a stored record is a padding record.
func isPadding(record artifact.Record) bool {
	content, err := aacbundle.Decode(record.Capsule)
	return err == nil && record.Class.IsZero() && content["record_type"] == artifact.PaddingRecordType
}

// bundleSource is AAC's CLL proof source with capsulectl's refusals, which
// name the command that fixes them. It keeps the leaves it read, so the
// producer and the disclosure overlay see the same scan.
type bundleSource struct {
	aacbundle.ProofSource
	artifacts BundleArtifacts
	leaves    [][]byte
	seqOf     map[string]uint64
}

// LeafFormat passes on the log's own leaf format. The embedded interface does
// not name this optional method, and without it the producer reads every log as
// one in the older format.
func (s *bundleSource) LeafFormat(ctx context.Context) (mmr.LeafFormat, error) {
	if source, ok := s.ProofSource.(aacbundle.LeafFormatSource); ok {
		return source.LeafFormat(ctx)
	}
	return mmr.LeafFormatCLL02, nil
}

func (s *bundleSource) Leaves(ctx context.Context) ([][]byte, error) {
	if s.seqOf != nil {
		return s.leaves, nil
	}
	leaves, err := s.ProofSource.Leaves(ctx)
	if _, ok := errors.AsType[*aacbundle.BuildError](err); ok {
		// The CLL source's only refusal here is a log with no checkpoint.
		return nil, InputError("the log has no checkpoint yet, so no bundle can prove its records: cut one with `capsulectl cll checkpoint create`")
	}
	if err != nil {
		return nil, err
	}
	if len(leaves) == 0 {
		return nil, InputError("the log's checkpoint covers no entries: append a record and cut a new checkpoint with `capsulectl cll checkpoint create`")
	}
	s.leaves, s.seqOf = leaves, make(map[string]uint64, len(leaves))
	for i, leaf := range leaves {
		if id := hex.EncodeToString(leaf); s.seqOf[id] == 0 {
			s.seqOf[id] = uint64(i + 1)
		}
	}
	return leaves, nil
}

// Record refuses a checkpointed entry the store does not hold, which no
// bundle over the whole log can carry. A citation outside the log stays
// missing, as the producer states it.
func (s *bundleSource) Record(ctx context.Context, id string) (aacbundle.StoredRecord, bool, error) {
	record, found, err := s.ProofSource.Record(ctx, id)
	if err == nil && !found && s.seqOf[id] != 0 {
		_, padding, err := s.padding(ctx, id)
		if err != nil {
			return record, false, err
		}
		if !padding {
			return record, false, unheldEntry(s.seqOf[id])
		}
	}
	return record, found, err
}

// LeafContent is the padding record at seq, which the bundle carries beside
// its records; nil when the store holds none there.
func (s *bundleSource) LeafContent(ctx context.Context, seq uint64) (map[string]interface{}, error) { //nolint:antislop // AAC's LeafContentSource fixes this signature
	leaves, err := s.Leaves(ctx)
	if err != nil || seq == 0 || seq > uint64(len(leaves)) {
		return nil, err
	}
	stored, padding, err := s.padding(ctx, hex.EncodeToString(leaves[seq-1]))
	if err != nil || !padding {
		return nil, err
	}
	return aacbundle.Decode(stored.Capsule)
}

// padding is the padding record stored under id, and whether there is one.
func (s *bundleSource) padding(ctx context.Context, id string) (artifact.Record, bool, error) {
	stored, err := s.artifacts.Get(ctx, id)
	if errors.Is(err, artifact.ErrNotFound) {
		return artifact.Record{}, false, nil
	}
	if err != nil {
		return artifact.Record{}, false, err
	}
	return stored, isPadding(stored), nil
}

// committedEligibleMembers returns the disclosure-eligible members whose digest
// the capsule actually commits (under model_attestation.compute_attestation), so
// payloads=all can require each of them to be disclosed.
func committedEligibleMembers(capsule typedCapsule) []string {
	attestation, _ := capsule.members["model_attestation"].(map[string]interface{})
	compute, _ := attestation["compute_attestation"].(map[string]interface{})
	var members []string
	for member, field := range map[string]string{"agent_input": "agent_input_digest", "agent_output": "agent_output_digest"} {
		if _, ok := compute[field].(string); ok {
			members = append(members, member)
		}
	}
	slices.Sort(members)
	return members
}

// GetCapsule reads the Capsule stored under id. A padding record, which a
// store holds beside Capsules, is refused.
func GetCapsule(ctx context.Context, artifacts BundleArtifacts, id string) (map[string]interface{}, error) { //nolint:antislop // exported signature kept
	return GetCapsuleWithKeys(ctx, artifacts, id, nil)
}

// GetCapsuleWithKeys is GetCapsule for a record that may be signed with
// ML-DSA: keys resolve the envelope's kid (see BundleOptions.CandidateKeys).
func GetCapsuleWithKeys(ctx context.Context, artifacts BundleArtifacts, id string, keys []cosekey.Key) (map[string]interface{}, error) { //nolint:antislop // exported signature kept
	capsule, err := getCapsule(ctx, artifacts, id, keys)
	if err != nil {
		return nil, err
	}
	if capsule.recordType() == artifact.PaddingRecordType {
		return nil, fmt.Errorf("record %s is a padding record, not a capsule", id)
	}
	return capsule.members, nil
}

// getCapsule reads any stored record, padding included: a log's leaves hold
// both, and a bundle reads every leaf.

func getCapsule(ctx context.Context, artifacts BundleArtifacts, id string, keys []cosekey.Key) (typedCapsule, error) {
	record, err := artifacts.Get(ctx, id)
	if err != nil {
		return typedCapsule{}, err
	}
	var capsule map[string]interface{}
	if err := unmarshalNumbers(record.Capsule, &capsule); err != nil {
		return typedCapsule{}, err
	}
	if capsule["capsule_id"] != id {
		return typedCapsule{}, errors.New("artifact capsule identity does not match requested id")
	}
	// The record carries its producer signature inline (signature: the hex
	// COSE_Sign1 producer envelope; key_id: the signer's raw public key), the
	// form bundle verifiers check. Both sit outside the capsule_id preimage.
	if len(record.ProducerEnvelope) != 0 {
		signed := envelope.VerifyWithKeys(id, record.ProducerEnvelope, keys)
		if !signed.OK {
			return typedCapsule{}, fmt.Errorf("stored producer envelope for %s does not verify", id)
		}
		capsule["signature"] = hex.EncodeToString(record.ProducerEnvelope)
		capsule["key_id"] = hex.EncodeToString(envelope.ProtectedKID(record.ProducerEnvelope))
	}
	return typedCapsule{capsule}, nil
}

func DisclosureOverlay(ctx context.Context, artifacts BundleArtifacts, ids []string, suppress, withhold map[string]bool) (map[string]interface{}, error) { //nolint:antislop // exported signature kept
	// Originals are looked up by the same names seal() persists. A missing or
	// purged original is intentionally absent, which the verifier reports as WITHHELD.
	result := make(map[string]interface{})
	for _, id := range ids {
		if withhold[id] {
			continue
		}
		record, err := artifacts.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		members := make(map[string]interface{})
		for _, original := range record.Artifacts {
			member := ""
			switch original.Binding {
			case artifact.PayloadDigest:
				member = "agent_input"
			case artifact.AgentOutputDigest:
				member = "agent_output"
			}
			if member == "" || suppress[member] || original.State != artifact.Present {
				continue
			}
			var value interface{}
			if err := unmarshalNumbers(original.Content, &value); err != nil {
				return nil, fmt.Errorf("decode stored %s original for %s: %w", member, id, err)
			}
			members[member] = value
		}
		if len(members) != 0 {
			result[id] = members
		}
	}
	return result, nil
}

func findingsSuffix(c aacbundle.ClaimResult) string {
	if len(c.Findings) == 0 {
		return ""
	}
	return "(" + strings.Join(c.Findings, ",") + ")"
}

func VerifyProducedBundle(value map[string]interface{}, disclosuresRequired bool) error { //nolint:antislop // exported signature kept
	return verifyProducedBundle(bundleOf(value), disclosuresRequired, nil)
}

func verifyProducedBundle(bundle typedBundle, disclosuresRequired bool, keys []cosekey.Key) error {
	value := bundle.members
	result := aacbundle.VerifyBundleWithOptions(value, aacbundle.Options{CandidateKeys: keys})
	// Coverage and membership must be a clean pass: an unsigned checkpoint
	// reads pass with checkpoint_unverified, and a signed one no key covers
	// reads withheld, so neither is produced evidence this tool would seal.
	if result.GraphClosure.Status == "fail" || !bundlecore.CleanPass(result.IntervalCoverage) || !bundlecore.CleanPass(result.PerRecordMembership) {
		return fmt.Errorf("authoritative bundle verification rejected produced evidence: graph=%s interval=%s%s membership=%s%s", result.GraphClosure.Status, result.IntervalCoverage.Status, findingsSuffix(result.IntervalCoverage), result.PerRecordMembership.Status, findingsSuffix(result.PerRecordMembership))
	}
	if disclosuresRequired {
		for _, result := range result.Disclosures {
			if result.Status == disclosure.Mismatch || result.Status == disclosure.Ineligible || result.Status == disclosure.NoCommittedDigest {
				return errors.New("authoritative bundle verification rejected disclosures")
			}
		}
	}
	return nil
}

// DisclosureRecord is what a disclose of bundle commits to, as a map.
func DisclosureRecord(bundle map[string]interface{}) (map[string]interface{}, error) { //nolint:antislop // exported signature kept
	record, err := bundleOf(bundle).disclosedRecord()
	if err != nil {
		return nil, err
	}
	return record.asMap(), nil
}

// sealDisclosure puts a disclose act on the log: the disclosure record (ids,
// digests and labels only) sealed as an fyi capsule with the profile's
// signing key, stored, and appended like any record. A later bundle supplies
// it as a record, so a checkpoint over it never stops another report.
func sealDisclosure(ctx context.Context, t *Target, p Profile, bundle typedBundle) (Publication, error) {
	record, err := bundle.disclosedRecord()
	if err != nil {
		return Publication{}, err
	}
	// The capsule commits to the record by an unsalted digest, which a later
	// bundle shows. The record's other fields have few possible values, so
	// without a nonce a party could confirm a guess at what was disclosed to
	// another; with one, two identical disclosures seal different digests.
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return Publication{}, err
	}
	record.Nonce = hex.EncodeToString(nonce)
	operator := p.Operator
	operator = cmp.Or(operator, "capsulectl")
	raw, err := json.Marshal(map[string]interface{}{
		"spec_version": "capsule-seal-request/v1",
		"capsule": map[string]interface{}{
			"ActionID": disclosureActionID, "ActionType": "fyi", "Operator": operator, "Developer": "capsulectl",
			"Timestamp": time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		},
		"payload": record,
	})
	if err != nil {
		return Publication{}, err
	}
	request, err := ParseRequest(raw)
	if err != nil {
		return Publication{}, err
	}
	private, err := publisherKey(p)
	if err != nil {
		return Publication{}, err
	}
	return t.Publish(ctx, request, private)
}

// appendRecordDigest appends a disclosure record's own digest as a log entry.
func AppendRecordDigest(ctx context.Context, log cll.Backend, record map[string]interface{}) (cll.Entry, error) { //nolint:antislop // exported signature kept
	digest, err := canonical.JSONDigest(record)
	if err != nil {
		return cll.Entry{}, err
	}
	value, err := hex.DecodeString(digest)
	if err != nil || len(value) != cll.EntryBytes {
		return cll.Entry{}, errors.New("disclosure record digest is not a valid log identity")
	}
	result, err := log.Append(ctx, cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
	if err != nil {
		return cll.Entry{}, ErrPending
	}
	return result.Entry, nil
}

// disclosureActionID is the action_id of the capsule a disclose seals to put
// the disclosure act on the log: an fyi capsule whose input is the
// disclosure record (ids, digests and labels, never a disclosed byte).
const disclosureActionID = "capsulectl-disclosure"

const producerKeyFlagUsage = "Ed25519 public key (hex) to declare in the producer-key/v1 extension (default: the profile's signing key)"

// bundleLog picks the log a bundle is read from: --log-id names any log,
// else the profile's log_id. A store a plugin owns is not bundled here: its
// logs have rules of their own about what a copy may carry, which only the
// owner applies (disclose would also append a disclosure record to the log it
// read).
func bundleLog(c *cobra.Command, p Profile, use, root string) (Profile, error) {
	if p.HasOwnedStore() {
		if p.LogOwner() == runningPlugin {
			return p, InputErrorActions("this profile's store is owned by this plugin: build its bundle with the plugin's own flags (see --help)", actionHelp)
		}
		return p, InputError("this profile's store is owned by the " + p.LogOwner() + " plugin: its bundles come from that plugin")
	}
	if m, err := storeOwnerMarker(c.Context(), p); err != nil {
		return p, err
	} else if m.found || m.legacy {
		return p, InputError("this store is owned by a plugin: its bundles come from that plugin")
	}
	logID, _ := c.Flags().GetString("log-id")
	switch {
	case logID != "":
		if !LogName.MatchString(logID) {
			return p, InputError("--log-id must be lowercase letters, digits and ._:/-, such as a profile's log_id")
		}
	case p.LogID == "":
		return p, InputError("the profile has no log_id: name the log with --log-id")
	default:
		return p, nil
	}
	if root == "" {
		return p, InputError("--root is required: the Capsule ID (64 hex) the bundle is built around")
	}
	p.LogID = logID
	return p, nil
}

var capsuleIDHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// withholdPayloadSet reads disclose's --withhold-payload (absent on bundle and
// permalink): each value a Capsule ID, and the flag only with --payloads
// selected, which the default "all" is not. It runs before anything is opened,
// so a refusal writes and records nothing.
func withholdPayloadSet(c *cobra.Command, payloads string) (map[string]bool, error) {
	ids, err := c.Flags().GetStringArray("withhold-payload")
	if err != nil {
		return nil, nil // not a disclose: the flag is not defined
	}
	if len(ids) == 0 {
		if c.Flags().Changed("withhold-payload") {
			// pflag reads a lone empty value back as no values.
			return nil, InputError("--withhold-payload takes a Capsule ID: 64 lowercase hex characters")
		}
		return nil, nil
	}
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !capsuleIDHex.MatchString(id) {
			return nil, InputError("--withhold-payload takes a Capsule ID: 64 lowercase hex characters")
		}
		set[id] = true
	}
	if payloads != "selected" {
		return nil, InputError("--withhold-payload leaves records out of the bundle, so it needs --payloads selected (disclose defaults to all, which carries the originals of every record it opens)")
	}
	return set, nil
}

func bundleCommands() []*cobra.Command {
	shortFor := map[string]string{
		"bundle":    "Assemble a self-verifying Evidence Bundle from the root's citation closure",
		"disclose":  "Assemble an Evidence Bundle with disclosed agent_input/agent_output originals",
		"permalink": "Mint a viewer permalink over a disclosed Evidence Bundle",
	}
	makeCommand := func(use string, disclosure bool, permalink bool) *cobra.Command {
		// extFlags[i] are the flags bundleExtensions[i] added to this command.
		extFlags := make([][]string, len(bundleExtensions))
		command := &cobra.Command{Use: use, Short: shortFor[use], Args: NoArgs, RunE: func(c *cobra.Command, _ []string) (err error) {
			payloads, _ := c.Flags().GetString("payloads")
			withholdSet, err := withholdPayloadSet(c, payloads)
			if err != nil {
				return err
			}
			// Refuse first, across every extension: one that takes the run
			// earlier in the list must not hide another's refused combination.
			if len(withholdSet) != 0 {
				for i, ext := range bundleExtensions {
					if ext.Run == nil || ext.Withholds || i >= len(extFlags) {
						continue
					}
					for _, name := range extFlags[i] {
						if c.Flags().Changed(name) {
							return InputError(fmt.Sprintf("--%s does not support --withhold-payload yet: it would disclose the payloads asked to be withheld; drop one of them", name))
						}
					}
				}
			}
			for _, ext := range bundleExtensions {
				if ext.Run == nil || len(withholdSet) != 0 && !ext.Withholds {
					continue
				}
				if handled, err := ext.Run(c, use); handled {
					return err
				}
			}
			htmlPath, _ := c.Flags().GetString("html")
			if htmlPath != "" && permalink {
				return InputError("--html writes a page holding the bundle; a permalink carries the bundle in its link. Use `bundle --html FILE` or `disclose --html FILE` for a page")
			}
			// An --out file that already exists is refused before anything is
			// built or put on record, so a repeat with another path records no
			// second disclosure. --html is checked once the page gate passes
			// (below): a refused page is never written, so its path does not
			// matter then.
			out, _ := c.Flags().GetString("out")
			if err := refuseExisting("--out", out); err != nil {
				return err
			}
			// Both flags naming one path can never both be written. Other
			// names for one file (a link, ./x and x) reach the --out write,
			// which says the page is there (existingOutput).
			if htmlPath != "" && out != "" && filepath.Clean(htmlPath) == filepath.Clean(out) {
				return Hint(ErrInput, fmt.Sprintf("--out and --html both name %s; nothing was written or recorded; give them different paths", shownPath(out)))
			}
			profile, err := Selected(c)
			if err != nil {
				return err
			}
			if done, err := delegateLog(c, profile, nil); done {
				return err
			}
			if htmlPath != "" && profile.HasPluginLog() && use == "disclose" {
				return errJSONLPage // before anything is opened or put on record
			}
			if htmlPath != "" && !profile.HasPluginLog() && !profile.HasOwnedStore() && pageBuilder() == nil {
				// routeToPresentation sends every such line to the plugin; this
				// holds if a raw reading and the parsed flags ever disagree.
				return InputError("no page written: this process has no page builder; run it through capsulectl with the presentation plugin installed")
			}
			root, _ := c.Flags().GetString("root")
			closureDepth, _ := c.Flags().GetInt("closure-depth")
			// Opening what the root cites is asked for by giving a depth.
			rootOnly := (disclosure || permalink) && !c.Flags().Changed("closure-depth")
			// A negative depth means the default inside the library, which
			// would open what the root cites.
			if (disclosure || permalink) && closureDepth < 0 {
				return InputError("--closure-depth must not be negative")
			}
			if profile, err = bundleLog(c, profile, use, root); err != nil {
				return err
			}
			suppressNames, _ := c.Flags().GetStringSlice("suppress")
			suppressSet := make(map[string]bool, len(suppressNames))
			for _, name := range suppressNames {
				if name != "agent_input" && name != "agent_output" {
					return InputError("--suppress must name agent_input or agent_output")
				}
				suppressSet[name] = true
			}
			producerKey, err := bundleProducerKey(c, profile)
			if err != nil {
				return err
			}
			_, cose, err := profileTrust(profile)
			if err != nil {
				return err
			}
			target, err := OpenTarget(c.Context(), profile, UsePublication)
			if err != nil {
				return err
			}
			// What stdout says next to an --out file, once the store is closed:
			// a failed command prints no result.
			var result map[string]any
			defer func() {
				if err = errors.Join(err, target.Close()); err == nil && result != nil {
					err = Output(c, result)
				}
			}()
			var value map[string]interface{}
			var encoded []byte
			if target.Owned != nil {
				if len(withholdSet) != 0 {
					if w, ok := target.Owned.(LogWithholder); !ok || !w.WithholdsPayloads() {
						return InputError("this profile's log is kept by a plugin that does not support --withhold-payload yet; nothing was written or recorded")
					}
				}
				// A jsonl profile's bundle comes from its book, which puts every
				// bundle it builds on record as a disclosure record.
				attach := false
				if disclosure || permalink {
					attach, _ = c.Flags().GetBool("attach-input-originals")
				}
				bundle, err := target.Owned.Bundle(c.Context(), LogBundleRequest{Root: root, ClosureDepth: closureDepth, Payloads: payloads, Suppress: suppressSet, Withhold: withholdSet, Disclose: disclosure || permalink, AttachOriginals: attach, ProducerKey: producerKey, DiscloseRootOnly: rootOnly})
				if err != nil {
					return err
				}
				if value, err = DecodeBundleJSON(bundle); err != nil {
					return err
				}
				encoded = bundle
			} else if value, err = AssembleBundle(c.Context(), target.Artifacts, target.Log, profile.LogID, BundleOptions{Root: root, ClosureDepth: closureDepth, Payloads: payloads, Suppress: suppressSet, Withhold: withholdSet, WithDisclosure: disclosure || permalink, DiscloseRootOnly: rootOnly, ProducerKey: producerKey, CandidateKeys: cose}); err != nil {
				if unresolvedKey(err) {
					// The words verify uses for one record (capsule-evidence#1358).
					message := "nothing written: " + causeUnresolvedKey + "; add the producer's key with capsulectl profile update --profile " + profile.Name + " --trusted-cose-key <hex COSE_Key>"
					if len(profile.TrustedCOSEKeys) > 0 {
						message += " (the flag sets the whole list: repeat it for each key already listed)"
					}
					return Hint(ErrPartial, message)
				}
				return err
			}
			// The page's verdict (PageGate), before anything is put on record. A
			// refused page is never written. disclose then stops, so no disclosure
			// goes on record without its page; bundle still writes the JSON
			// (verify --bundle states its verdict) and exits with the refusal.
			var pageErr error
			if htmlPath != "" {
				if profile.HasPluginLog() {
					pageErr = errJSONLPage
				} else {
					pageErr = bundlePageGate(value)
					// A bundle that passes only with ML-DSA keys is sound,
					// but the page cannot check those signatures and would
					// call them failed (capsule-viewer#1066).
					if pageErr != nil && len(cose) > 0 && PageGateWithKeys(value, cose, nil) == nil {
						pageErr = errMLDSAPage
					}
				}
				if pageErr != nil && use == "disclose" {
					return pageErr
				}
				// A plugin's log (target.Owned) always refuses the page, so
				// nothing is on record yet when this runs.
				if pageErr == nil {
					if err := refuseExisting("--html", htmlPath); err != nil {
						return err
					}
				}
			}
			// A permalink opens the same page, hosted.
			if permalink && hasMLDSARecord(bundleOf(value), cose) {
				return errMLDSAPage
			}
			if disclosure || permalink {
				raw, err := json.Marshal(value)
				if err != nil {
					return err
				}
				for _, warning := range unfollowedCitations(readCitationView(raw), root, closureDepth) {
					fmt.Fprintln(c.ErrOrStderr(), "warning: "+warning)
				}
			}
			// A disclose, and any bundle a plugin's log builds, is on record
			// before its files are written.
			recorded := use == "disclose" || target.Owned != nil
			if use == "disclose" && target.Owned == nil {
				// Every disclose act goes on record: sealed as a capsule and
				// appended before the bundle is emitted, not merely alongside it.
				if _, err := sealDisclosure(c.Context(), target, profile, bundleOf(value)); err != nil {
					return err
				}
			}
			// Who else's contents went out, or stayed closed, said once
			// something is written.
			var opened []string
			var openedLine string
			if disclosure || permalink {
				if opened, err = alsoOpened(value, rootOnly); err != nil {
					return err
				}
				var said []string
				if len(opened) != 0 {
					said = append(said, openedNotice(opened, rootOnly, permalink))
				}
				closedSaid, err := closedNotices(value, opened, closureDepth, rootOnly, permalink)
				if err != nil {
					return err
				}
				said = append(said, closedSaid...)
				openedLine = strings.Join(said, " ")
			}
			openedSaid := openedLine == ""
			sayOpened := func() {
				if !openedSaid {
					openedSaid = true
					fmt.Fprintln(c.ErrOrStderr(), openedLine)
				}
			}
			if permalink {
				fragment, err := aacbundle.EncodeFragment(value)
				if err != nil {
					return err
				}
				decoded, err := aacbundle.DecodeFragment(fragment)
				if err != nil {
					return err
				}
				if _, ok := decoded.(map[string]interface{}); !ok {
					return errors.New("permalink fragment did not round-trip")
				}
				base, _ := c.Flags().GetString("base-url")
				if _, err = fmt.Fprintln(c.OutOrStdout(), strings.TrimRight(cmp.Or(base, DefaultBundleURL), "#")+"#"+fragment); err == nil {
					sayOpened()
				}
				return err
			}
			if htmlPath != "" && pageErr == nil {
				// One self-contained page: the bundle embedded and
				// capsule-viewer's page runtime (pageruntime), with
				// agent-action-capsule's verifier, which checks it with no
				// network when the page is opened.
				// The page names the command that re-checks this file offline
				// (its "For checkers" section); the viewer core names none.
				page, err := pageBuilder()(value, htmlPath)
				if err != nil {
					return err
				}
				var placed bool
				placed, err = placeFile(htmlPath, []byte(page), false)
				if placed {
					sayWrote(c, htmlPath)
					sayOpened()
				}
				if err != nil {
					return existingOutput("--html", htmlPath, "", recorded, err)
				}
			}
			if encoded == nil {
				if encoded, err = json.Marshal(value); err != nil {
					return err
				}
			}
			if out != "" {
				// The page, when one was written, is named if it took --out's file.
				page := ""
				if htmlPath != "" && pageErr == nil {
					page = htmlPath
				}
				var placed bool
				placed, err = placeFile(out, encoded, false)
				if placed {
					sayWrote(c, out)
					sayOpened()
				}
				// A person at a terminal reads the next step from a result,
				// empty when there is nothing else to say.
				if len(opened) > 0 {
					result = map[string]any{"also_opened": opened}
				} else if personReads(c, c.OutOrStdout()) && !wantsJSON(c) {
					result = map[string]any{}
				}
				return errors.Join(existingOutput("--out", out, page, recorded, err), pageErr)
			}
			if _, err = c.OutOrStdout().Write(append(encoded, '\n')); err == nil {
				sayOpened()
			}
			return errors.Join(err, pageErr)
		}}
		command.Flags().String("root", "", "Root Capsule ID")
		command.Flags().String("log-id", "", "Read this log instead of the profile's log_id")
		depthUsage := "Citation closure traversal depth from the root"
		if disclosure || permalink {
			depthUsage += ". The records within it travel with their proofs; their contents are opened only when this flag is given (the default opens this record alone)"
		}
		command.Flags().Int("closure-depth", 2, depthUsage)
		command.Flags().String("producer-key", "", producerKeyFlagUsage)
		if !permalink {
			command.Flags().String("html", "", "Also write the bundle as one self-contained page that checks itself offline (the bundle and the page runtime with its verifier) to this new file, built by the presentation plugin (capsulectl plugin install)")
		} else {
			command.Flags().String("html", "", "Not for permalink: a link carries the bundle; use bundle or disclose --html")
		}
		if disclosure || permalink {
			command.Flags().String("payloads", "all", "Disclosure mode: all or selected")
			command.Flags().StringSlice("suppress", nil, "Disclosed member to withhold (agent_input or agent_output)")
			if disclosure && !permalink {
				command.Flags().StringArray("withhold-payload", nil, "Capsule ID (64 hex) of a record whose originals are not carried, so it verifies WITHHELD; repeat for more records. Needs --payloads selected")
			}
			command.Flags().Bool("attach-input-originals", false, "Book profiles: also carry each published capsule's retained agent_input original in the bundle (extension "+InputOriginalsExtension+"), read from the artifact store and checked against its agent_input_digest")
		}
		if !permalink {
			command.Flags().String("out", "", "Write the Evidence Bundle JSON to a new file")
		} else {
			command.Flags().String("base-url", DefaultBundleURL, "Bundle viewer base URL")
		}
		core := map[string]bool{}
		command.Flags().VisitAll(func(f *pflag.Flag) { core[f.Name] = true })
		for i, ext := range bundleExtensions {
			if ext.Flags != nil {
				before := map[string]bool{}
				command.Flags().VisitAll(func(f *pflag.Flag) { before[f.Name] = true })
				ext.Flags(command.Flags(), use)
				command.Flags().VisitAll(func(f *pflag.Flag) {
					if !before[f.Name] && i < len(extFlags) {
						extFlags[i] = append(extFlags[i], f.Name)
					}
				})
			}
		}
		var added []string
		command.Flags().VisitAll(func(f *pflag.Flag) {
			if !core[f.Name] && !f.Hidden {
				added = append(added, f.Name)
			}
		})
		if len(added) > 0 {
			command.Annotations = map[string]string{pluginFlagsAnnotation: strings.Join(added, " ")}
		}
		if permalink {
			return ownerRouted(command)
		}
		return ownerRouted(command, routeToPresentation)
	}
	return []*cobra.Command{makeCommand("bundle", false, false), makeCommand("disclose", true, false), makeCommand("permalink", true, true)}
}

// openedHeader is what alsoOpened reads of a record's header.
type openedHeader struct {
	RecordType         string   `json:"record_type"`
	SubjectRef         string   `json:"subject_ref"`
	PayloadCommitments []string `json:"payload_commitments"`
}

// openedView is what alsoOpened reads of a written bundle.
type openedView struct {
	Root    string `json:"root"`
	Records []struct {
		CapsuleID string       `json:"capsule_id"`
		Header    openedHeader `json:"evidence_record_header"`
	} `json:"records"`
	Disclosures map[string]json.RawMessage `json:"disclosures"`
	Extensions  map[string]json.RawMessage `json:"extensions"`
}

// rootHeader is the root's header: the one its capsule carries, else the one
// disclosed beside the record.
func (v openedView) rootHeader() (openedHeader, error) {
	for _, record := range v.Records {
		if record.CapsuleID == v.Root && record.Header.RecordType != "" {
			return record.Header, nil
		}
	}
	var header openedHeader
	if entry, ok := v.Disclosures[v.Root]; ok {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(entry, &members); err != nil {
			return header, fmt.Errorf("read the bundle built: disclosures of the root: %w", err)
		}
		if body, ok := members[evidencestore.HeaderMember]; ok {
			// A capsule's own agent_input is any JSON; it is no header.
			if json.Unmarshal(body, &header) != nil {
				return openedHeader{}, nil
			}
		}
	}
	return header, nil
}

// alsoOpened names, in order, each record other than the root whose contents
// the bundle carries: a disclosures entry (on a --log store profile a header
// alone, which names the counterparty, counts), an attached input original, or
// a carried payload that a record its caller sealed commits to in its own
// header.
func alsoOpened(value map[string]interface{}, rootOnly bool) ([]string, error) { //nolint:antislop // a bundle keeps every member, read or not
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var view openedView
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, fmt.Errorf("read the bundle built: %w", err)
	}
	opened := make(map[string]bool)
	for id := range view.Disclosures {
		opened[id] = true
	}
	carried := make(map[string]map[string]string, 2)
	for _, name := range []string{evidencestore.ExtensionPayloads, InputOriginalsExtension} {
		if member, ok := view.Extensions[name]; ok {
			var entries map[string]string
			if err := json.Unmarshal(member, &entries); err != nil {
				return nil, fmt.Errorf("read the bundle built: extension %s: %w", name, err)
			}
			carried[name] = entries
		}
	}
	// A root that wraps a capsule has its original attached under that
	// capsule's id.
	root, err := view.rootHeader()
	if err != nil {
		return nil, err
	}
	wrapped := ""
	if root.RecordType == recordPublishedCapsule || root.RecordType == "backfilled_entry" {
		wrapped = root.SubjectRef
	}
	for id := range carried[InputOriginalsExtension] {
		if id != wrapped {
			opened[id] = true
		}
	}
	// Where the root alone was to be opened, bytes the root commits to travel
	// for the root: another record committing the same bytes was not opened.
	asked := make(map[string]bool)
	if rootOnly {
		for _, digest := range root.PayloadCommitments {
			asked[digest] = true
		}
	}
	for _, record := range view.Records {
		for _, digest := range record.Header.PayloadCommitments {
			if _, ok := carried[evidencestore.ExtensionPayloads][digest]; ok && !asked[digest] {
				opened[record.CapsuleID] = true
			}
		}
	}
	delete(opened, view.Root)
	return slices.Sorted(maps.Keys(opened)), nil
}

// openedNotice names the other records whose contents went out. asked is
// false where no depth was given and the profile's log opened them anyway.
func openedNotice(opened []string, rootOnly, link bool) string {
	said := "Also opened the contents of records other than the one you asked for: " + terminalSafe(strings.Join(opened, ", ")) + ". "
	if rootOnly {
		return said + "This profile's log does not open only one record yet. Read what it opened before you send it."
	}
	return said + "To open only the one you asked for, run it again without --closure-depth" + sendAgain(link)
}

// closedNotices says what of another record still travels though it was not
// opened and, where the root alone was to be opened, what stayed closed. opened
// are the records already named as opened.
func closedNotices(value map[string]interface{}, opened []string, depth int, rootOnly, link bool) ([]string, error) { //nolint:antislop // a bundle keeps every member, read or not
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	// A --log store profile's root can be the record that publishes the one
	// asked for.
	root, _ := value["root"].(string)
	closure, _ := citationWalk(readCitationView(raw), root, depth)
	delete(closure, root)
	var said []string
	if rootOnly && len(closure) != 0 && len(opened) == 0 {
		said = append(said, closedNotice(len(closure), link))
	}
	// Every record the bundle carries, cited or not: the recipient's copy
	// says nothing about which headers travel.
	inline, err := inlineHeaders(raw, root)
	if err != nil {
		return nil, err
	}
	inline = slices.DeleteFunc(inline, func(id string) bool { return slices.Contains(opened, id) })
	if len(inline) != 0 {
		said = append(said, headerNotice(inline, link))
	}
	return said, nil
}

func sentAs(link bool) string {
	if link {
		return "link"
	}
	return "file"
}

// closedNotice says that only the record named is open, how to open the cited
// ones, and what of them travels all the same.
func closedNotice(cited int, link bool) string {
	what, them := "1 record it cites: its contents are closed, but its", "it"
	if cited != 1 {
		what, them = fmt.Sprintf("%d records it cites: their contents are closed, but their", cited), "them"
	}
	return "Only the record you named is open. The " + sentAs(link) + " also holds proofs of " + what + " type and time can be seen. To open " + them + " too, run it again with --closure-depth 2." +
		" Fields a record carries inside itself still show, as does a file the open record also holds."
}

// headerNotice names the records whose header travels inside them, which no
// disclosure choice can withhold.
func headerNotice(ids []string, link bool) string {
	return "The header of " + terminalSafe(strings.Join(ids, ", ")) + " is inside the record itself and cannot be closed: read it before you send the " + sentAs(link) + "."
}

// inlineHeaders names the records other than root whose capsule carries its
// header.
func inlineHeaders(bundle []byte, root string) ([]string, error) {
	var view openedView
	if err := json.Unmarshal(bundle, &view); err != nil {
		return nil, fmt.Errorf("read the bundle built: %w", err)
	}
	var inline []string
	for _, record := range view.Records {
		if record.Header.RecordType != "" && record.CapsuleID != root {
			inline = append(inline, record.CapsuleID)
		}
	}
	slices.Sort(inline)
	return inline, nil
}

func sendAgain(link bool) string {
	if link {
		return " and send that link instead."
	}
	return " (with a new --out or --html path) and send that file instead."
}

// InputOriginalsExtension is the bundle extension that carries, on opt-in at
// disclose time (--attach-input-originals), the agent_input original of each
// published capsule in a book profile's bundle: a JSON object from
// capsule_id to the original's exact bytes, base64url without padding, read
// from the artifact store. It is part of the bundle the disclosure record
// commits to. A reader checks each original's JSON-DIGEST against the
// agent_input_digest of the capsule it names: the bundle record itself (a
// book profile's own capsule is its record), or, for a capsule an older
// capsulectl wrapped, the capsule the record's first payload carries.
const InputOriginalsExtension = "capsulectl/agent-input-originals/v1"

// bundlePageGate is PageGate, as bundle and disclose call it; a test makes
// it refuse to reach the paths that follow a refused page.
var bundlePageGate = PageGate

// refuseExisting refuses a create-only output path that already exists,
// naming it and the fix. The path is shown escaped when it holds a character
// a terminal would act on.
func refuseExisting(flag, path string) error {
	if _, err := os.Lstat(path); path != "" && err == nil {
		return Hint(ErrInput, fmt.Sprintf("%s %s already exists; nothing was written or recorded; move it or pass another path", flag, shownPath(path)))
	}
	return nil
}

// existingOutput names a create-only output file that appeared after the
// check before the build, for the link that refused it: another process
// made it, or this command's own page (page, the --html path it wrote) under
// the same name. Any other error, such as one making the file's directory,
// is returned as it is. recorded says the disclosure is already on record.
func existingOutput(flag, path, page string, recorded bool, err error) error {
	if link, ok := errors.AsType[*os.LinkError](err); !ok || link.New != path || !errors.Is(err, os.ErrExist) {
		return err
	}
	onRecord := ""
	if recorded {
		onRecord = ", but this disclosure is already on record; running it again records a second one"
	}
	if page != "" && sameFile(page, path) {
		return Hint(ErrInput, fmt.Sprintf("%s %s is where --html just wrote the page; the bundle JSON was not written%s; pass another path for %s", flag, shownPath(path), onRecord, flag))
	}
	if recorded {
		return Hint(ErrInput, fmt.Sprintf("%s %s appeared while this command ran; nothing was overwritten%s", flag, shownPath(path), onRecord))
	}
	return Hint(ErrInput, fmt.Sprintf("%s %s appeared while this command ran; nothing was overwritten; pass another path", flag, shownPath(path)))
}

// sayWrote names on stderr a file the command wrote; stdout is the result.
func sayWrote(c *cobra.Command, path string) {
	fmt.Fprintf(c.ErrOrStderr(), "Wrote %s.\n", shownPath(path))
}

// sameFile reports whether a and b name one existing file, through any alias.
func sameFile(a, b string) bool {
	x, errA := os.Stat(a)
	y, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(x, y)
}

// shownPath is a caller's path as an output refusal shows it: as typed, or
// Go-quoted when it is not UTF-8 (which JSON would change) or holds a control
// or non-printable character, so a file name cannot forge a second
// diagnostic line or drive the terminal, and stderr and JSON agree.
func shownPath(path string) string {
	if !utf8.ValidString(path) {
		return strconv.Quote(path)
	}
	for _, r := range path {
		if !unicode.IsPrint(r) {
			return strconv.Quote(path)
		}
	}
	return path
}
