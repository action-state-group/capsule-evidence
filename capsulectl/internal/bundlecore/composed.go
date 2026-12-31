// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// The carried signature forms this CLI checks are agent-action-capsule's
// composed/v1 carried signature profiles (draft-mih-zhang-agent-disclosure-bundle-05,
// "Carried Signature Profiles"): the forms, their signing inputs and strict
// Ed25519 (a small-order key or R never verifies) are AAC's, and the CLI only
// names them in its report.
const (
	// WholeRefusalProfile signs the whole refusal without `signature`.
	WholeRefusalProfile = aacbundle.WholeRefusalProfile
	// ThreeMemberRefusalProfile signs a refusal's issued_at, reason and
	// request_digest with `sig`.
	ThreeMemberRefusalProfile = aacbundle.ThreeMemberRefusalProfile
	// DigestBoundResponseProfile signs an artifact response without its
	// artifact bytes, naming the artifact by artifact_digest.
	DigestBoundResponseProfile = aacbundle.DigestBoundArtifactResponseProfile
)

// interopSigRE is the form of an interop envelope's `sig`: an Ed25519
// signature as 128 lowercase hex.
var interopSigRE = regexp.MustCompile(`^[0-9a-f]{128}$`)

// verifyRefusalSignature checks a carried refusal in the profile AAC reads it
// in (aacbundle.VerifyCarriedRefusal).
func VerifyRefusalSignature(refusal map[string]interface{}) string { //nolint:antislop // matches aacbundle.Options.RefusalSignature on an open carried refusal object
	return aacbundle.VerifyCarriedRefusal(refusal)
}

// refusalProfile is the profile a carried refusal is read in, "" for one AAC
// reads in none of its profiles (a three-member refusal that also carries
// policy_digest), whose signature stays unverified.
func RefusalProfile(refusal map[string]interface{}) string { //nolint:antislop // forwards open carried refusal object to aacbundle.CarriedRefusalProfile
	return aacbundle.CarriedRefusalProfile(refusal)
}

// InteropResponseProfile names the second form: an evidence-interop envelope
// (interop profile §6.2) as received, minus its
// `artifact`. It carries `responder` and `sig` over the envelope's signing
// body, which names the artifact by artifact_digest only. Its `anchor` is
// bound to the member bundle's checkpoint in composedOutput.
const InteropResponseProfile = "evidence-interop-envelope"

// responseProfile is the form a carried response is checked in: one
// carrying `responder` is an interop envelope.
func ResponseProfile(response map[string]interface{}) string { //nolint:antislop // checks open carried response object for responder before dispatch
	if _, ok := response["responder"]; ok {
		return InteropResponseProfile
	}
	return DigestBoundResponseProfile
}

// verifyResponseSignature checks a carried response in its form: an interop
// envelope by the interop profile's reader, any other in AAC's
// DigestBoundResponseProfile (aacbundle.VerifyDigestBoundArtifactResponse,
// strict Ed25519). A carried `artifact` or `key_id` is not an interop envelope
// minus its artifact, so it is invalid.
func VerifyResponseSignature(response map[string]interface{}) string { //nolint:antislop // matches aacbundle.Options.ResponseSignature on an open carried response object
	if ResponseProfile(response) != InteropResponseProfile {
		return aacbundle.VerifyDigestBoundArtifactResponse(response)
	}
	_, hasArtifact := response["artifact"]
	_, hasKeyID := response["key_id"]
	if hasArtifact || hasKeyID {
		return aacbundle.RefusalSignatureInvalid
	}
	envelope, ok := InteropEnvelope(response)
	if !ok {
		return aacbundle.RefusalSignatureInvalid
	}
	return verifyInteropEnvelope(envelope)
}

// verifyInteropEnvelope checks a parsed interop response envelope's profile,
// signature and verification items.
func verifyInteropEnvelope(envelope evidencerequest.Envelope) string {
	if !slices.Contains(evidencerequest.Profiles, envelope.Profile) || !interopSigRE.MatchString(envelope.Sig) {
		return aacbundle.RefusalSignatureInvalid
	}
	body, err := envelope.SigningBody()
	if err != nil {
		return aacbundle.RefusalSignatureInvalid
	}
	sig, _ := hex.DecodeString(envelope.Sig)
	if evidencerequest.VerifySignature(envelope.Responder, body, sig) != nil {
		return aacbundle.RefusalSignatureInvalid
	}
	// The verification items travel beside the signed members, as the
	// artifact does; each must hash to the digest signed at its position,
	// as Envelope.Verify requires, or it is unbound bytes.
	if len(envelope.VerificationContent) != len(envelope.Verification) {
		return aacbundle.RefusalSignatureInvalid
	}
	for i, item := range envelope.VerificationContent {
		if evidencerequest.Digest(item) != envelope.Verification[i].Digest {
			return aacbundle.RefusalSignatureInvalid
		}
	}
	return aacbundle.RefusalSignatureVerified
}

// interopEnvelope reads a carried interop response as an Envelope with no
// artifact bytes.
func InteropEnvelope(response map[string]interface{}) (evidencerequest.Envelope, bool) { //nolint:antislop // clones all members of an open carried response object for evidencerequest.ParseReply
	withArtifact := make(map[string]interface{}, len(response)+1)
	for name, member := range response {
		withArtifact[name] = member
	}
	withArtifact["artifact"] = ""
	octets, err := json.Marshal(withArtifact)
	if err != nil {
		return evidencerequest.Envelope{}, false
	}
	reply, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: octets, MediaType: evidencerequest.MediaTypeJSON})
	if err != nil || reply.Envelope == nil {
		return evidencerequest.Envelope{}, false
	}
	return *reply.Envelope, true
}

// interopAnchorBound reports whether an interop response's anchor.digest is
// the SHA-256 of the member bundle's checkpoint COSE octets as carried
// (interop profile §6.2.1): the anchor is that checkpoint.
func interopAnchorBound(envelope evidencerequest.Envelope, encoded string) bool {
	cose, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(cose) == 0 {
		return false
	}
	return envelope.Anchor.Digest == evidencerequest.Digest(cose)
}

// composedOutput renders a verified composed/v1 block for `verify --bundle`:
// the recomputed composed digest, each member (with a carried member bundle
// assessed as its own Evidence Bundle), composition closure, each join's
// declared and derived state, and per join whether a derived agreement is
// redundant or corroborating on declared custody. It also returns each
// carried member bundle's verdict, and INCOMPLETE for each refusal member:
// what was asked for was not served, so capsulectl reads the composition as
// incomplete. A refusal is still no failed claim (Bundle -05), so it alone
// never makes the verdict INVALID. A refusal whose signature verifies also
// reports served_answer and is counted in the third result instead of the
// verdicts: the caller still reads it INCOMPLETE, but PageGate draws it as a
// refused case. A carried response signed by a key other
// than its member's observer fails (INVALID), as does an interop response
// whose anchor.digest is not the member bundle's checkpoint
// (response_anchor_not_checkpoint).
func composedOutput(container map[string]interface{}, result *aacbundle.ComposedResult, env *AssessEnv) (map[string]any, []string, int) { //nolint:antislop // reads open bundle object and builds entry["composed"] for the report exported bundlecheck.AssessBundleWithKeys and cli.AssessBundleWithKeys return, where callers assert map[string]any
	out := map[string]any{
		"status":   result.Status,
		"findings": nonNilStrings(result.Findings),
		"scope":    "composition closure covers the declared members only; it is not completeness of participation",
	}
	if result.Malformed {
		return out, nil, 0
	}
	out["composed_digest"] = map[string]any{
		"declared":   result.ComposedDigest.Declared,
		"recomputed": result.ComposedDigest.Recomputed,
		"matches":    result.ComposedDigest.Matches,
	}

	extensions, _ := container["extensions"].(map[string]interface{})
	block, _ := extensions[aacbundle.ComposedKind].(map[string]interface{})
	rawMembers, _ := block["members"].([]interface{})
	memberByID := make(map[string]map[string]interface{}, len(rawMembers))
	for _, raw := range rawMembers {
		member, _ := raw.(map[string]interface{})
		if id, ok := member["id"].(string); ok && memberByID[id] == nil {
			memberByID[id] = member
		}
	}
	var verdicts []string
	served := 0
	members := make([]map[string]any, 0, len(result.Members))
	for _, m := range result.Members {
		member := map[string]any{
			"id":       m.ID,
			"observer": m.Observer,
			"outcome":  m.Outcome,
			"body":     m.Body,
			"digest":   m.Digest,
			"findings": nonNilStrings(m.Findings),
		}
		if m.Bundle != nil {
			raw, _ := memberByID[m.ID]["bundle"].(map[string]interface{})
			report, verdict, _ := assessBundle(raw, *m.Bundle, env)
			member["bundle"] = report
			verdicts = append(verdicts, verdict)
		}
		if m.ResponseSignature != "" {
			response, _ := memberByID[m.ID]["response"].(map[string]interface{})
			profile := ResponseProfile(response)
			member["response_signature"] = map[string]any{"status": m.ResponseSignature, "profile": profile}
			findings := nonNilStrings(m.Findings)
			keyField := "key_id"
			if profile == InteropResponseProfile {
				keyField = "responder"
			}
			if key, ok := response[keyField].(string); ok && key != m.Observer {
				findings = append(findings, "response_key_not_observer")
				verdicts = append(verdicts, "INVALID")
			}
			if profile == InteropResponseProfile {
				raw, _ := memberByID[m.ID]["bundle"].(map[string]interface{})
				checkpoint, _ := raw["checkpoint"].(map[string]interface{})
				encoded, ok := checkpoint["cose"].(string)
				envelope, envOK := InteropEnvelope(response)
				if !ok || !envOK || !interopAnchorBound(envelope, encoded) {
					findings = append(findings, "response_anchor_not_checkpoint")
					verdicts = append(verdicts, "INVALID")
				}
			}
			member["findings"] = findings
		}
		if m.Outcome == "refusal" {
			// What was asked for was not served, so the member reads
			// INCOMPLETE, whatever the refusal's signature.
			// A refusal whose signature verifies under the observer's own key
			// is also the observer's answer: served_answer lets the deal page
			// draw the refused case (PageGate). The signature check binds the
			// refusal to the key it carries, so, as for a carried response,
			// any other key fails the member (INVALID). Under the
			// three-member profile key_id is outside the signed body, so the
			// attribution rests on the composed block as carried (as every
			// observer comparison here does), not on the signature alone;
			// trusted keys are deployment policy and are not pinned here.
			member["reads_as"] = "INCOMPLETE"
			refusal, _ := memberByID[m.ID]["refusal"].(map[string]interface{})
			key, _ := refusal["key_id"].(string)
			switch {
			case m.RefusalSignature == aacbundle.RefusalSignatureVerified && key != m.Observer:
				member["findings"] = append(nonNilStrings(m.Findings), "refusal_key_not_observer")
				verdicts = append(verdicts, "INVALID")
			case m.RefusalSignature == aacbundle.RefusalSignatureVerified:
				member["served_answer"] = true
				served++
			default:
				verdicts = append(verdicts, "INCOMPLETE")
			}
		}
		if m.RefusalSignature != "" {
			// The profile AAC read the refusal in; a refusal in none of its
			// profiles stays unverified and names none.
			entry := map[string]any{"status": m.RefusalSignature}
			profile := WholeRefusalProfile
			if refusal, ok := memberByID[m.ID]["refusal"].(map[string]interface{}); ok {
				profile = RefusalProfile(refusal)
			}
			if profile != "" {
				entry["profile"] = profile
			}
			member["refusal_signature"] = entry
		}
		members = append(members, member)
	}
	out["members"] = members
	out["composition_closure"] = map[string]any{
		"status":   result.CompositionClosure.Status,
		"findings": nonNilStrings(result.CompositionClosure.Findings),
		"missing":  nonNilStrings(result.CompositionClosure.Missing),
	}

	joins := make([]map[string]any, 0, len(result.Joins))
	for _, j := range result.Joins {
		var derived any
		if j.Derived != "" {
			derived = j.Derived
		}
		join := map[string]any{
			"members":  j.Members,
			"basis":    j.Basis,
			"declared": j.Declared,
			"derived":  derived,
			"result":   j.Result,
		}
		if len(j.Differences) != 0 {
			differences := make([]map[string]any, 0, len(j.Differences))
			for _, d := range j.Differences {
				values := make([]map[string]any, 0, len(d.Values))
				for _, v := range d.Values {
					value := map[string]any{"member": v.Member, "resolved": v.Resolved}
					if v.Resolved {
						value["value"] = v.Value
					}
					values = append(values, value)
				}
				differences = append(differences, map[string]any{"pointer": d.Pointer, "values": values})
			}
			join["differences"] = differences
		}
		joins = append(joins, join)
	}
	out["joins"] = joins

	corroboration := make([]map[string]any, 0, len(result.Corroboration))
	for _, c := range result.Corroboration {
		pair := map[string]any{"members": c.Members, "result": c.Result}
		if c.Result == "redundant" {
			pair["reason"] = c.Reason
			pair["reasons"] = c.Reasons
			pair["report"] = c.Report
		}
		if c.Qualifier != "" {
			pair["qualifier"] = c.Qualifier
		}
		corroboration = append(corroboration, pair)
	}
	out["corroboration"] = corroboration
	return out, verdicts, served
}
