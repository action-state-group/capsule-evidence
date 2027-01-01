// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// CheckpointClaim is AAC strict's checkpoint claim (bundle.VerifyCheckpoint):
// checkpoint.cose must verify, and the JSON copy, and the completeness
// certificate's log_id when stated, must equal the signed statement. A bundle
// with no checkpoint.cose is not shown ("withheld"). The verified statement's
// bytes are returned when the claim passes, else nil, for the witness check against it.
func CheckpointClaim(value map[string]interface{}) (aacbundle.ClaimResult, []byte) { //nolint:antislop // wraps aacbundle.VerifyCheckpoint for exported cli.CheckpointClaim
	claim, _, statement := aacbundle.VerifyCheckpoint(value)
	return claim, statement
}

// signaturesClaim is AAC strict's producer-signature claim and each record's
// verdict (authored, unclaimed or invalid) by capsule id. A value strict
// refuses before reading its records (not an evidence-bundle/v2 object)
// carries its refusal here too.
func SignaturesClaim(strict aacbundle.StrictResult) (aacbundle.ClaimResult, map[string]string) {
	states := map[string]string{}
	for _, record := range strict.Records {
		states[record.CapsuleID] = record.Signature
	}
	if signatures := strict.Claim("signatures"); signatures != nil {
		return *signatures, states
	}
	// Strict always reports records first; a refused value has only that.
	return *strict.Claim("records"), states
}

// ErrBundleInvalid is a failed Evidence Bundle check: the result was printed,
// and at least one claim failed.
var ErrBundleInvalid = errors.New("evidence bundle verification failed")

// claimOutput is one claim's status, as printed by `verify --bundle`.
type claimOutput struct {
	Status   string   `json:"status"`
	Findings []string `json:"findings"`
}

func claim(result aacbundle.ClaimResult) claimOutput {
	findings := result.Findings
	if findings == nil {
		findings = []string{}
	}
	return claimOutput{Status: result.Status, Findings: findings}
}

// onlyReceiptKind reports whether every receipt that failed did so for its
// alg, and no entry was malformed.
func OnlyReceiptKind(findings []string, receipts []map[string]any) bool {
	failed := 0
	for _, r := range receipts {
		if r["status"] != witness.StatusFail {
			continue
		}
		// AAC's words for the alg rule, the only mark of it in its result: a
		// Rekor entry's reason quotes the entry, so it is never read as that.
		reason, _ := r["reason"].(string)
		reason = strings.TrimPrefix(reason, "receipt does not verify for this checkpoint under the pinned key: ")
		if r["binding"] == witness.BindingRekor || !strings.HasPrefix(reason, "receipt alg is not ") {
			return false
		}
		failed++
	}
	return failed > 0 && !slices.ContainsFunc(findings, func(f string) bool { return strings.HasPrefix(f, "witness_receipt_malformed") })
}

// ErrNoHistory is ErrPartial for a well-formed empty-history Bundle that is
// INCOMPLETE for nothing but having no records (and, when its checkpoint is
// unsigned, no signed time): the reader is told "no history", not that
// evidence is missing (draft-mih-zhang-agent-disclosure-bundle-05 §3.1,
// capsule-cli#821). It reads and exits as ErrPartial, so a script that takes
// only exit 0 as clean still refuses the file.
type ErrNoHistory struct {
	Since string `json:"-"`
}

func (ErrNoHistory) Error() string { return ErrPartial.Error() }

func (ErrNoHistory) Unwrap() error { return ErrPartial }

// CleanPass reports whether c passed with nothing held against it. The label
// for a checkpoint in the draft -01 claims form is not: its signature was
// verified, and AAC's strict verdict stays VALID with it. The report prints
// the label and the say line words it.
func CleanPass(c aacbundle.ClaimResult) bool {
	return c.Status == "pass" && !slices.ContainsFunc(c.Findings, func(f string) bool { return f != EarlierForm })
}

// onlyEmptyHistoryShortfalls reports whether every claim is a clean pass or
// withheld for the two findings an empty history always has: no_records and
// checkpoint_signature_absent (an absent or cose-less checkpoint).
func onlyEmptyHistoryShortfalls(claims []aacbundle.ClaimResult) bool {
	for _, c := range claims {
		if CleanPass(c) {
			continue
		}
		// A withheld claim with no finding is some other member's (a composed
		// member, a served refusal, an extension reader) not shown.
		if c.Status != "withheld" || len(c.Findings) == 0 {
			return false
		}
		for _, f := range c.Findings {
			if f != "no_records" && f != "checkpoint_signature_absent" {
				return false
			}
		}
	}
	return true
}

// BundleAssessment is BundleVerdict plus pageVerdict: the verdict with every
// composed/v1 refusal member whose signature verifies read as the observer's
// served answer instead of INCOMPLETE. It is VALID exactly when the only
// thing keeping the bundle from VALID is such refusals, which a deal page
// draws as refused cases (PageGate); otherwise it equals verdict. It reads
// served refusals of the top-level composed block only: a composed member's
// own bundle is assessed for its verdict alone.
func BundleAssessment(value map[string]interface{}, env *AssessEnv, receiptKindAlone ...*bool) (verdict, pageVerdict string, report map[string]any) { //nolint:antislop // backs exported bundlecheck.AssessBundleWithKeys, cli.AssessBundleWithKeys, cli.BundleVerdict, and cli.VerifyBundleFileWith
	result := aacbundle.VerifyBundleWithOptions(value, env.options(value))
	report, verdict, pageVerdict = assessBundle(value, result, env, receiptKindAlone...)
	// Here, so every caller's report carries it. A report that cannot be
	// read back cannot be printed either, and printing says why.
	if unread, err := NotRead(report, env.Path); err == nil && len(unread) > 0 {
		report["not_read"] = unread
	}
	return verdict, pageVerdict, report
}

// The reading a bundle verdict names in checked_against: parts of AAC's strict
// reading, which goes beyond Disclosure Bundle -01 (capsule-cli#456). The
// values are a closed set the README lists.
const (
	CheckedAgainstChecks = "aac-strict"
	CheckedAgainstDraft  = "draft-mih-zhang-agent-disclosure-bundle-03"
	// LeafFormatDraft is named instead for a bundle that states the leaf format
	// of its log or of the parent log, or carries record-keys/v1, which the
	// earlier drafts do not define.
	LeafFormatDraft = "draft-mih-zhang-agent-disclosure-bundle-05"
)

func CoreCheckedAgainstDraft(bundle map[string]interface{}) string { //nolint:antislop // reads members of the open bundle object its callers hold
	extensions, _ := bundle["extensions"].(map[string]interface{})
	if _, carried := extensions[aacbundle.RecordKeysKind]; carried || len(StatedLeaves(bundle)) != 0 {
		return LeafFormatDraft
	}
	return CheckedAgainstDraft
}

// StatedLeaves are the leaf formats a bundle states, of its log and of the
// parent log. A log whose format is not stated is in the older one.
func StatedLeaves(bundle map[string]interface{}) (leaves []any) { //nolint:antislop // reads members of the open bundle object its callers hold
	certificate, _ := bundle["completeness_certificate"].(map[string]interface{})
	extensions, _ := bundle["extensions"].(map[string]interface{})
	witness, _ := extensions["parent-log-witness/v1"].(map[string]interface{})
	parent, _ := witness["parent"].(map[string]interface{})
	for _, log := range []map[string]interface{}{certificate, parent} {
		if leaf, stated := log["leaf"]; stated {
			leaves = append(leaves, leaf)
		}
	}
	return leaves
}

// bundleOptions are the AAC verifier options verify --bundle uses, before the
// caller's keys (AssessEnv.options).
var CoreBundleOptions = aacbundle.Options{RefusalSignature: VerifyRefusalSignature, ResponseSignature: VerifyResponseSignature}

// withSelection takes a producer-selected bundle's interval coverage and
// per-record membership from AAC's strict reading (capsule-cli#301): its
// certificate binds the producer's pick, not an interval, so coverage is
// withheld (selection_not_checkable) and each record's own inclusion proof
// is checked against the signed checkpoint. Every other bundle keeps the
// plain verifier's reading, so no other verdict moves.
func withSelection(selection string, result aacbundle.VerificationResult, strict aacbundle.StrictResult) aacbundle.VerificationResult {
	if selection != aacbundle.SelectionProducerSelected {
		return result
	}
	result.IntervalCoverage, result.PerRecordMembership = strict.IntervalCoverage, strict.PerRecordMembership
	return result
}

// assessBundle reports one Evidence Bundle's claims and its verdict. A
// composed/v1 block's member bundles are assessed the same way and reported
// on their member; their claims are never merged into the containing
// Bundle's, but a failed member or block fails the verdict, and one with
// something not shown makes it INCOMPLETE.
func assessBundle(value map[string]interface{}, result aacbundle.VerificationResult, env *AssessEnv, receiptKindAlone ...*bool) (map[string]any, string, string) { //nolint:antislop // assesses open bundle object and builds the report exported bundlecheck.AssessBundleWithKeys, cli.AssessBundleWithKeys, and cli.BundleVerdict return
	directory := env.Directory
	options := env.options(value)
	strict := aacbundle.VerifyStrict(value, aacbundle.StrictOptions{Options: options, WitnessDirectory: directory})
	completeness, _ := value["completeness"].(map[string]interface{})
	selection, _ := completeness["selection"].(string)
	result = withSelection(selection, result, strict)
	records := map[string]string{}
	ids := make([]string, 0, len(result.CapsuleResults))
	for id := range result.CapsuleResults {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// A well-formed empty-history Bundle has no record by design (-05 §3.1):
	// AAC reports it as History, so no record is not a failed identity.
	identityOK := len(ids) > 0 || result.History != nil
	for _, id := range ids {
		if result.CapsuleResults[id].OK {
			records[id] = "passed"
		} else {
			records[id] = "failed"
			identityOK = false
		}
	}
	// A disclosed member either matches what its record sealed or is
	// withheld; any other result (a mismatch, a member that cannot be
	// disclosed, one with no sealed digest, or an unknown status) means the
	// bundle carries content its records do not vouch for.
	//
	// They are listed by capsule id, then member, then status. The
	// verifier lists a record's withheld members in map order, so without
	// this the same bundle could print differently on each run.
	disclosures := make([]map[string]string, 0, len(result.Disclosures))
	disclosuresOK := true
	for _, d := range result.Disclosures {
		disclosures = append(disclosures, map[string]string{"capsule_id": d.CapsuleID, "member": d.Member, "status": d.Status})
		if d.Status != disclosure.Match && d.Status != "withheld" {
			disclosuresOK = false
		}
	}
	sort.SliceStable(disclosures, func(i, j int) bool {
		a, b := disclosures[i], disclosures[j]
		if a["capsule_id"] != b["capsule_id"] {
			return a["capsule_id"] < b["capsule_id"]
		}
		if a["member"] != b["member"] {
			return a["member"] < b["member"]
		}
		return a["status"] < b["status"]
	})
	countersignatures := make([]string, 0, len(result.Countersignatures))
	for _, s := range result.Countersignatures {
		countersignatures = append(countersignatures, s.Status)
	}

	signatures, signatureStates := SignaturesClaim(strict)
	env.noteUnchecked(value, signatureStates)
	signers := env.NoteKeySources(value, strict)
	signedCheckpoint, parsedCheckpoint, statement := aacbundle.VerifyCheckpointWithKeys(value, options.CheckpointKeys)
	if statement == nil {
		parsedCheckpoint = nil
	}
	statedCheckpoint, _ := value["checkpoint"].(map[string]interface{})
	wStatus, wFindings, wResults := witness.VerifyReceipts(statedCheckpoint["witnesses"], parsedCheckpoint, statement, trustedDirectory(directory))
	witnesses, witnessReceipts, witnessReceiptMaps := witnessClaim(signedCheckpoint, statement, wStatus, wFindings, wResults)
	categoryCoverage, coverageClaim := CategoryCoverageClaim(strict)
	servedRefusals := 0
	claims := []aacbundle.ClaimResult{result.GraphClosure, signedCheckpoint, result.IntervalCoverage, result.PerRecordMembership, signatures}
	// A key the bundle carries is never a trusted key (Bundle -05, "No claim
	// beyond the signature"): a signature verified only under one passed, and
	// the producer's trust was not checked.
	var trust aacbundle.ClaimResult
	if slices.ContainsFunc(slices.Collect(maps.Values(signers)), func(s RecordSigner) bool { return s.KeySource == aacbundle.KeyFromBundle }) {
		trust = aacbundle.ClaimResult{Status: "withheld", Findings: []string{"record_signer_untrusted"}}
		claims = append(claims, trust)
	}
	// The bundle draft defines no witness member: only a failing receipt
	// changes the verdict, and a file without one is judged as before.
	coreWitness := -1
	if witnesses.Status == "fail" {
		coreWitness = len(claims)
		claims = append(claims, witnesses)
	}
	if coverageClaim.Status == "fail" {
		claims = append(claims, coverageClaim)
	}
	extensions := make([]map[string]any, 0, len(result.Extensions))
	for _, x := range result.Extensions {
		entry := map[string]any{"kind": x.Kind, "status": x.Status}
		if x.Kind == aacbundle.ParentLogWitnessKind && strict.ParentWitness != nil {
			// The neutral witness chain (Evidence Bundle -05), as AAC's strict
			// reading computed it against the witness directory this run was
			// given: its claim and the extent it covers, never read from the
			// block (capsule-cli#608).
			parent := *strict.ParentWitness
			entry["status"] = parent.Status
			entry["parent_witness"] = parentWitnessReport(parent)
			// As for the checkpoint's own receipts, only a failing chain
			// changes the verdict (a withheld one is shown, not gating).
			// A checkpoint no key covers is something not shown, as AAC's strict
			// verdict reads it (strict.go): INCOMPLETE, never VALID
			// (capsule-cli#813). The other withheld readings (no directory, no
			// receipts) stay not gating.
			switch {
			case parent.Status == "fail":
				claims = append(claims, aacbundle.ClaimResult{Status: parent.Status, Findings: parent.Findings})
			case slices.Contains(parent.Findings, "checkpoint_unverified"):
				claims = append(claims, aacbundle.ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}})
			}
		}
		if x.Composed != nil {
			composed, memberVerdicts, served := composedOutput(value, x.Composed, env)
			entry["composed"] = composed
			claims = append(claims, aacbundle.ClaimResult{Status: x.Composed.Status, Findings: x.Composed.Findings})
			for _, memberVerdict := range memberVerdicts {
				claims = append(claims, verdictClaim(memberVerdict))
			}
			servedRefusals += served
		}
		extensions = append(extensions, entry)
	}
	// An optional reader of the extensions the core does not read runs once
	// the core has finished its own reading, so nothing it does can change
	// what the core found (see ExtensionReader).
	var readerWitnesses map[string]any
	var readerReport []map[string]any
	if reader := env.reader(); reader != nil {
		ctx := &ExtensionContext{Value: value, Result: result, SignatureStates: signatureStates, Directory: directory, Statement: statement, Witnesses: witnesses, Receipts: witnessReceipts}
		extensions, claims, readerWitnesses, readerReport = applyReader(env, reader, ctx, result.Extensions, extensions, claims)
	}
	// The page verdict leaves out the served refusals: each is a withheld
	// claim for the verdict (what was asked for was not served) that PageGate
	// does not hold a page back for.
	pageVerdict := claimsVerdict(claims)
	for range servedRefusals {
		claims = append(claims, aacbundle.ClaimResult{Status: "withheld"})
	}
	verdict := claimsVerdict(claims)
	if !identityOK || !disclosuresOK {
		verdict, pageVerdict = "INVALID", "INVALID"
	}
	// Whether the file fails for its receipts' kind alone: nothing else, a
	// reader's claims included, would make it INVALID.
	// Claims are only ever appended, so the core witness claim stays where it
	// went; a parent chain or a reader may state the same findings.
	if len(receiptKindAlone) > 0 && coreWitness >= 0 && OnlyReceiptKind(witnesses.Findings, witnessReceiptMaps) && identityOK && disclosuresOK {
		others := slices.Delete(slices.Clone(claims), coreWitness, coreWitness+1)
		*receiptKindAlone[0] = claimsVerdict(others) != "INVALID"
	}
	// AAC reads a checkpoint that is present but not an object as an absent
	// one; it is malformed, so the Bundle is not shown as no history.
	_, stated := value["checkpoint"]
	_, object := value["checkpoint"].(map[string]interface{})
	noHistoryReading := result.History != nil && (!stated || object)
	if env != nil {
		// Assigned last, so the containing bundle's reading wins over a
		// composed member's.
		env.NoHistory = noHistoryReading && verdict == "INCOMPLETE" && onlyEmptyHistoryShortfalls(claims)
	}

	digest := ""
	if result.BundleDigest != nil {
		digest = *result.BundleDigest
	}
	report := map[string]any{
		"verdict":               verdict,
		"checked_against":       map[string]string{"checks": CheckedAgainstChecks, "bundle_draft": CoreCheckedAgainstDraft(value)},
		"bundle_digest":         digest,
		"record_identity":       records,
		"graph_closure":         claim(result.GraphClosure),
		"interval_coverage":     claim(result.IntervalCoverage),
		"per_record_membership": claim(result.PerRecordMembership),
		"disclosures":           disclosures,
		"extensions":            extensions,
		"countersignatures":     countersignatures,
		"checkpoint":            claim(signedCheckpoint),
		"producer_signatures":   claim(signatures),
		"record_signatures":     signatureStates,
		"witnesses":             map[string]any{"status": witnesses.Status, "findings": nonNilStrings(witnesses.Findings), "receipts": witnessReceiptMaps},
	}
	// Printed only when they apply, so no other bundle's output changes.
	// The checks that pass but rest on a checkpoint in the earlier form
	// (capsule-evidence#1492).
	var earlier []string
	for _, check := range []struct {
		name  string
		claim aacbundle.ClaimResult
	}{
		{"graph_closure", result.GraphClosure},
		{"checkpoint", signedCheckpoint},
		{"interval_coverage", result.IntervalCoverage},
		{"per_record_membership", result.PerRecordMembership},
		{"producer_signatures", signatures},
		{"witnesses", witnesses},
	} {
		if check.claim.Status == "pass" && slices.Contains(check.claim.Findings, EarlierForm) {
			earlier = append(earlier, check.name)
		}
	}
	if len(earlier) > 0 {
		report["not_independently_verified"] = earlier
	}
	// With a key the caller gave for the records checking the checkpoint too,
	// the log vouches for itself: the report says so.
	if signedCheckpoint.Status == "pass" && len(options.CheckpointKeys) > 0 && signsARecord(value, env.Keys) {
		report["checkpoint_key"] = "same_as_record_signer"
	}
	if trust.Status != "" {
		report["producer_trust"] = claim(trust)
	}
	if len(signers) > 0 {
		report["record_signers"] = signers
	}
	if keys := strict.RecordKeys; keys != nil && (keys.MalformedBlock || len(keys.Ignored) > 0) {
		ignored := make([]map[string]any, 0, len(keys.Ignored))
		for _, key := range keys.Ignored {
			ignored = append(ignored, map[string]any{"index": key.Index, "reason": key.Reason})
		}
		report["record_keys"] = map[string]any{"malformed_block": keys.MalformedBlock, "ignored": ignored}
	}
	// Printed only for a well-formed empty-history Bundle, so no other
	// bundle's output changes. since is AAC's: the checkpoint's own time only
	// when its signature verifies.
	// A failed Bundle (a broken checkpoint signature, say) shows no history.
	if noHistoryReading && verdict != "INVALID" {
		history := map[string]any{"state": result.History.State}
		if result.History.Since != nil {
			history["since"] = *result.History.Since
		}
		report["history"] = history
	}
	// Printed only for a bundle that carries the member, so no other
	// bundle's output changes.
	if categoryCoverage != nil {
		report["category_coverage"] = categoryCoverage
	}
	if readerWitnesses != nil {
		report["reader_witnesses"] = readerWitnesses
	}
	if len(readerReport) > 0 {
		report["reader_claims"] = readerReport
	}
	return report, verdict, pageVerdict
}

// CategoryCoverageClaim is AAC strict's category_coverage reading
// (capsule-cli#556): the five properties as printed (nil when the bundle has
// no such member), and a claim that fails when a property is FAIL and strict's
// verdict is INVALID. AAC does not export its gating set, so the CLI keeps no
// copy that could drift from it (capsule-cli#558). The claim only ever adds
// the INVALID strict already reached, so it can never make the verdict
// stricter than AAC's; it is needed because the CLI keeps its own claim list
// and a failure strict reached through the member must not depend on the others matching.
func CategoryCoverageClaim(strict aacbundle.StrictResult) (map[string]string, aacbundle.ClaimResult) {
	if strict.CategoryCoverage == nil {
		return nil, aacbundle.ClaimResult{Status: "pass"}
	}
	properties := map[string]string{}
	var findings []string
	for _, property := range strict.CategoryCoverage {
		properties[property.Name] = property.Value
		if property.Value == aacbundle.CoverageFail {
			findings = append(findings, property.Name+" is FAIL")
		}
	}
	if findings == nil || strict.Verdict != aacbundle.VerdictInvalid {
		return properties, aacbundle.ClaimResult{Status: "pass"}
	}
	return properties, aacbundle.ClaimResult{Status: "fail", Findings: findings}
}

// ClaimsVerdict is the verdict of a set of claims: INVALID if any fails,
// INCOMPLETE if any is not a clean pass, else VALID.
func claimsVerdict(claims []aacbundle.ClaimResult) string {
	verdict := "VALID"
	for _, r := range claims {
		if r.Status == "fail" {
			return "INVALID"
		}
		if !CleanPass(r) {
			verdict = "INCOMPLETE"
		}
	}
	return verdict
}

// verdictClaim folds a member bundle's verdict into the containing verdict.
func verdictClaim(verdict string) aacbundle.ClaimResult {
	switch verdict {
	case "VALID":
		return aacbundle.ClaimResult{Status: "pass"}
	case "INCOMPLETE":
		return aacbundle.ClaimResult{Status: "withheld"}
	default:
		return aacbundle.ClaimResult{Status: "fail"}
	}
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// parentWitnessReport is a parent-log-witness/v1 result in the report's
// shape: its status, findings and receipts, and the covered extent when it
// passed (whole when entries equals of).
func parentWitnessReport(r aacbundle.ParentWitnessResult) map[string]any { //nolint:antislop // builds entry["parent_witness"] for the report exported bundlecheck.AssessBundleWithKeys and cli.AssessBundleWithKeys return, where callers assert map[string]any
	out := map[string]any{"status": r.Status, "findings": nonNilStrings(r.Findings), "receipts": receiptEntries(r.Receipts)}
	if r.Extent != nil {
		out["extent"] = map[string]any{"entries": r.Extent.Entries, "of": r.Extent.Of, "whole": r.Extent.Entries == r.Extent.Of}
	}
	return out
}

// signsARecord reports whether the key that verifies value's checkpoint, one
// of keys, also verifies one of its records.
func signsARecord(value map[string]interface{}, keys []cosekey.Key) bool { //nolint:antislop // reads members of the open decoded bundle object; []any would be no type
	stated, _ := value["checkpoint"].(map[string]interface{})
	logID, _ := stated["log_id"].(string)
	for _, key := range keys {
		signer, err := checkpointSigner(logID, key)
		if err != nil {
			continue
		}
		claim, _, _ := aacbundle.VerifyCheckpointWithKeys(value, []checkpoint.TrustedSigner{signer})
		if claim.Status != "pass" {
			continue
		}
		options := aacbundle.Options{CandidateKeys: []cosekey.Key{key}}
		records := aacbundle.VerifyStrict(value, aacbundle.StrictOptions{Options: options}).Records
		return slices.ContainsFunc(records, func(r aacbundle.RecordResult) bool { return r.KeySource == aacbundle.KeyFromCaller })
	}
	return false
}
