// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	aacverify "github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/spf13/cobra"
)

// The two shapes `verify --capsule` reads.
const (
	// capsuleShapeRecord is the artifact.Record wrapper `seal --output` and
	// `get --raw` write: capsule_id, capsule (its bytes), producer_envelope
	// and artifacts.
	capsuleShapeRecord = "artifact-record"
	// capsuleShapeBare is a bare Agent Action Capsule, as capsule-evidence seals
	// it: the capsule's own fields with an inline signature (the hex
	// COSE_Sign1 producer envelope over capsule_id) and key_id.
	capsuleShapeBare = "capsule"
	// capsuleShapeSent is the sent pair `{record, agent_input}` a profile's
	// plugin writes when a record leaves the shelf whole (the deal profile's
	// offer, decline and cancellation files). The core reads no profile's
	// records, so it never checks one itself (verifySentPair).
	capsuleShapeSent = "sent-pair"
)

const capsuleShapesAccepted = "an artifact.Record (capsule_id, capsule, producer_envelope, artifacts: what `seal --output` and `get --raw` write) or a bare Agent Action Capsule (spec_version, format_version, capsule_id and the capsule's other fields, with an inline signature and key_id: what capsule-evidence seals)"

// capsuleFileShape reads which of the two shapes a --capsule file is from the
// members it has, and never guesses: a file with the members of both, or of
// neither, is refused with both shapes named.
func capsuleFileShape(path string, raw []byte) (string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return "", InputError("--capsule " + path + " is not a JSON object; it must be " + capsuleShapesAccepted)
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if _, ok := members[n]; !ok {
				return false
			}
		}
		return true
	}
	hasAny := func(names ...string) bool {
		for _, n := range names {
			if _, ok := members[n]; ok {
				return true
			}
		}
		return false
	}
	if len(members) == 2 && has("record", "agent_input") {
		return capsuleShapeSent, nil
	}
	record := has("capsule_id", "capsule", "producer_envelope")
	bare := has("capsule_id", "spec_version", "format_version")
	switch {
	case record && !hasAny("spec_version", "format_version", "signature", "key_id"):
		return capsuleShapeRecord, nil
	case bare && !hasAny("capsule", "producer_envelope", "artifacts"):
		return capsuleShapeBare, nil
	case record || bare:
		return "", InputError("--capsule " + path + " has the members of both shapes; it must be exactly one: " + capsuleShapesAccepted)
	}
	return "", InputError("--capsule " + path + " is neither shape: it must be " + capsuleShapesAccepted)
}

// verifyBareCapsule checks a bare capsule as the wrapper is checked: its
// capsule_id recomputed (with every Class 1 check of the capsule), its inline
// producer signature under its key_id, and that key held to the profile's
// trusted keys. A bare capsule carries no retained originals, so its
// committed digests are not rehashed, and the output says so.
func verifyBareCapsule(c *cobra.Command, p Profile, path string, raw []byte) error {
	capsule, err := DecodeBundleJSON(raw)
	if err != nil {
		return InputError("--capsule " + path + ": " + err.Error())
	}
	id, _ := capsule["capsule_id"].(string)
	key, _ := capsule["key_id"].(string)
	out := map[string]any{
		"shape": capsuleShapeBare, "capsule_id": id,
		"originals":     "not carried by a bare capsule: its committed digests are not rehashed here",
		"cll_inclusion": "not_performed", "business_truth": "not_performed",
	}
	if key != "" {
		out["key_id"] = key
	}
	fail := func(field, why string) error {
		out[field] = "failed: " + why
		if outErr := Output(c, out); outErr != nil {
			return outErr
		}
		return errors.New("capsule verification failed: " + why)
	}

	// A member that is present but not a string is malformed, not absent. It is
	// graded before identity, which would refuse a number for its own reason.
	for _, name := range []string{"signature", "key_id"} {
		if value, present := capsule[name]; present {
			if _, text := value.(string); !text {
				return fail("producer_signature", name+" is not a string")
			}
		}
	}

	identity := aacverify.Verify(capsule, nil, nil)
	if !identity.OK {
		var codes []string
		for _, f := range identity.Findings {
			if f.Severity == "error" {
				codes = append(codes, f.Code)
			}
		}
		return fail("capsule_identity", strings.Join(codes, ", "))
	}
	out["capsule_identity"] = "passed"

	_, hasSig := capsule["signature"].(string)
	_, hasKey := capsule["key_id"].(string)
	switch {
	case !hasSig && !hasKey:
		out["producer_signature"] = "absent: the capsule carries no signature and key_id"
		if outErr := Output(c, out); outErr != nil {
			return outErr
		}
		return Hint(ErrPartial, causeNoSignature)
	case hasSig != hasKey:
		return fail("producer_signature", "the capsule carries one of signature and key_id without the other")
	}
	// The signature itself is AAC's record check, which recomputes the
	// Capsule ID from the record's own content; only trust is the CLI's. An
	// ML-DSA envelope is checked only under the profile's trusted COSE_Keys,
	// never under a key the file carries.
	candidates, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	if err != nil {
		return err
	}
	signer, authored := envelope.RecordSigner(capsule, candidates)
	if !authored {
		// AAC -07 Key discovery: unresolved is not an invalid signature.
		if verdict, _ := envelope.VerifyRecordSignatureWithKeys(capsule, candidates); verdict != envelope.Unchecked {
			return fail("producer_signature", "the signature does not verify under the capsule's key_id")
		}
		out["producer_signature"] = "not_performed: " + unresolvedKeyReport(p, capsule)
		out["producer_trust"] = "not_performed"
		if outErr := Output(c, out); outErr != nil {
			return outErr
		}
		return Hint(ErrPartial, causeUnresolvedKey)
	}
	// A signature authored with ML-DSA was checked under a listed key, so its
	// signer is trusted.
	if signer.Alg == envelope.COSEAlgorithmMLDSA65 || signer.Alg == envelope.COSEAlgorithmMLDSA87 {
		out["producer_signature_and_trust"] = "passed"
		return Output(c, out)
	}
	keyBytes, _ := hex.DecodeString(key)

	keys, err := ParseKeys(p.TrustedKeys)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		out["producer_signature"], out["producer_trust"] = "passed", "not_performed: no trusted key"
		if outErr := Output(c, out); outErr != nil {
			return outErr
		}
		return Hint(ErrPartial, causeNoTrustedKey)
	}
	for _, trusted := range keys {
		if bytes.Equal(trusted, keyBytes) {
			out["producer_signature_and_trust"] = "passed"
			return Output(c, out)
		}
	}
	return fail("producer_signature_and_trust", "the signature verifies, but its key_id is not among the profile's trusted keys")
}

// verifyRecordCapsule checks an artifact.Record file: its capsule, artifacts
// and producer envelope under the profile's trusted keys.
func verifyRecordCapsule(c *cobra.Command, p Profile, r artifact.Record) error {
	keys, cose, err := profileTrust(p)
	if err != nil {
		return err
	}
	checks, verr := artifact.Verify(r, keys, trustMLDSA(cose))
	if unresolvedKey(verr) {
		if err := Output(c, map[string]string{
			"shape": capsuleShapeRecord, "capsule_identity": "passed",
			"producer_signature": "not_performed: " + unresolvedSignatureReport(p, hex.EncodeToString(r.ProducerEnvelope)),
			"producer_trust":     "not_performed", "artifacts": "not_performed",
			"cll_inclusion": "not_performed", "business_truth": "not_performed",
		}); err != nil {
			return err
		}
		return Hint(ErrPartial, causeUnresolvedKey)
	}
	// With no Ed25519 key listed, a good Ed25519 signature has nothing to be
	// held to (artifact.Verify stops there, before the artifacts). A bad
	// capsule or envelope fails whatever is listed.
	if len(keys) == 0 && errors.Is(verr, artifact.ErrUntrustedSigner) {
		if err := Output(c, map[string]string{"shape": capsuleShapeRecord, "producer_trust": "not_performed: no trusted key", "cll_inclusion": "not_performed", "business_truth": "not_performed"}); err != nil {
			return err
		}
		return Hint(ErrPartial, causeNoTrustedKey)
	}
	if verr != nil {
		if outErr := Output(c, map[string]string{"shape": capsuleShapeRecord, "capsule_and_artifacts": "failed", "cll_inclusion": "not_performed"}); outErr != nil {
			return outErr
		}
		return verr
	}
	missing := MissingBindings(r)
	if err := Output(c, map[string]any{"shape": capsuleShapeRecord, "capsule_identity": "passed", "producer_signature_and_trust": "passed", "artifacts": checks, "missing_originals": missing, "cll_inclusion": "not_performed", "business_truth": "not_performed"}); err != nil {
		return err
	}
	if len(missing) > 0 {
		return Hint(ErrPartial, causeMissingOriginal)
	}
	for _, check := range checks {
		if check.Bound && !check.Verified {
			return Hint(ErrPartial, causeUnverifiedOriginal)
		}
	}
	return nil
}

// profileTrust reads the producer keys p trusts: its Ed25519 trusted_keys and
// its ML-DSA trusted_cose_keys. A store or a verification of a record takes
// both; no key a record carries is ever added to them.
func profileTrust(p Profile) ([]ed25519.PublicKey, []cosekey.Key, error) {
	keys, err := ParseKeys(p.TrustedKeys)
	if err != nil {
		return nil, nil, err
	}
	cose, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	if err != nil {
		return nil, nil, err
	}
	return keys, cose, nil
}

// trustMLDSA authorizes the profile's ML-DSA keys in the artifact library.
func trustMLDSA(keys []cosekey.Key) artifact.Option {
	public := make([][]byte, len(keys))
	for i, key := range keys {
		public[i] = key.Pub
	}
	return artifact.TrustMLDSA(public...)
}

// unresolvedKey reports that artifact.Verify stopped at an ML-DSA envelope
// whose key no listed COSE_Key matches. It reaches the envelope only after the
// record's class and Capsule identity hold.
func unresolvedKey(err error) bool {
	return errors.Is(err, artifact.ErrInvalid) &&
		strings.HasPrefix(err.Error(), artifact.ErrInvalid.Error()+": envelope: ") &&
		strings.Contains(err.Error(), "envelope_key_unresolved")
}

// unresolvedKeyReport says why a signature under an unresolved key was not
// checked, and the command that adds the key.
func unresolvedKeyReport(p Profile, capsule map[string]any) string {
	signature, _ := capsule["signature"].(string)
	return unresolvedSignatureReport(p, signature)
}

func unresolvedSignatureReport(p Profile, signature string) string {
	report := "no trusted COSE_Key matches the signature's kid " + envelopeKID(signature) +
		", so the signature was not checked; add the producer's key with capsulectl profile update --profile " + p.Name + " --trusted-cose-key <hex COSE_Key>"
	if len(p.TrustedCOSEKeys) > 0 {
		report += " (the flag sets the whole list: repeat it for each key already listed)"
	}
	return report
}

// envelopeKID is the hex of the key the capsule's envelope names, for the
// report of a signature whose key was not resolved.
func envelopeKID(signature string) string {
	data, _ := hex.DecodeString(signature)
	return hex.EncodeToString(envelope.ProtectedKID(data))
}

// verifySentPair never checks a sent pair here: what the pair means (which
// record it carries, who may have signed it) belongs to the profile's plugin.
// A profile whose log a plugin keeps hands the file to that plugin's own
// verify, the one verifier of the pair, so the two cannot disagree; any other
// profile, and the plugin's own process when it reaches this path, reports the
// pair as not checked here and names the command that checks it, never as
// passed.
func verifySentPair(c *cobra.Command, p Profile, path string) error {
	if owner := p.LogPlugin(); owner != "" && owner != runningPlugin {
		return forwardToPluginAs(c, owner, CommandLine(c, nil), p.Name)
	}
	if err := Output(c, map[string]string{
		"shape":          capsuleShapeSent,
		"sent_pair":      "not_performed: checked by capsulectl deal verify --capsule " + path + ", not here",
		"business_truth": "not_performed",
	}); err != nil {
		return err
	}
	return Hint(ErrPartial, causeSentPair)
}
