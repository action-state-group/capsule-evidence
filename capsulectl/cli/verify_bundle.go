// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/spf13/cobra"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// CheckpointClaim is AAC strict's checkpoint claim (bundle.VerifyCheckpoint):
// checkpoint.cose must verify, and the JSON copy, and the completeness
// certificate's log_id when stated, must equal the signed statement. A bundle
// with no checkpoint.cose is not shown ("withheld"). The verified statement's
// bytes are returned when the claim passes, else nil, for the witness check against it.
func CheckpointClaim(value map[string]interface{}) (aacbundle.ClaimResult, []byte) {
	claim, _, statement := aacbundle.VerifyCheckpoint(value)
	return claim, statement
}

// signaturesClaim is AAC strict's producer-signature claim and each record's
// verdict (authored, unclaimed or invalid) by capsule id. A value strict
// refuses before reading its records (not an evidence-bundle/v2 object)
// carries its refusal here too.
func signaturesClaim(strict aacbundle.StrictResult) (aacbundle.ClaimResult, map[string]string) {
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

// verifyBundleFile checks an Evidence Bundle (evidence-bundle/v2) offline, from
// the file alone: every record's identity, citation closure, interval
// coverage and per-record membership under the checkpoint (authenticated
// when the bundle carries checkpoint.cose), disclosures, a composed/v1
// extension (bundle -03 §8.2, with each member bundle assessed as its own
// Evidence Bundle), and which other extensions and countersignatures were
// carried but not verified here. No network, and
// no profile unless one is named for its ML-DSA keys. Exit 0 when every claim passes, 3 (ErrPartial) when nothing failed
// but something is not shown, 1 (ErrBundleInvalid) when a claim failed.
func verifyBundleFile(c *cobra.Command, path string) error {
	return VerifyBundleFileWith(c, path, nil)
}

// VerifyBundleFileWith is verifyBundleFile with an optional factory of readers
// for the extensions the core does not read (see ExtensionReader): a caller's
// own verb reuses the page-file extraction, the exit codes and the report.
// The core's verb passes nil. The ML-DSA keys are c's --trusted-cose-key
// values and the trusted_cose_keys of the profile c selects, added together.
func VerifyBundleFileWith(c *cobra.Command, path string, newReader ExtensionReaderFactory) error {
	var directory *witness.Directory
	if directoryPath, _ := c.Flags().GetString("witness-directory"); directoryPath != "" {
		rows, err := LoadWitnessDirectory(directoryPath)
		if err != nil {
			return err
		}
		directory = &rows
	}
	keys, profile, err := bundleKeys(c)
	if err != nil {
		return err
	}
	raw, err := ReadBundleInput(path)
	if err != nil {
		return err
	}
	embedded, ok, err := receiptBundleJSON(raw)
	if err != nil {
		return err
	}
	if ok {
		raw = embedded
	}
	value, err := DecodeBundleJSON(raw)
	if err != nil {
		return err
	}
	if value["bundle_kind"] != "evidence-bundle/v2" || value["bundle_version"] != "2" {
		return InputError("--bundle is not an evidence-bundle/v2 file (bundle_kind \"evidence-bundle/v2\", bundle_version \"2\")")
	}
	env := &assessEnv{directory: directory, keys: keys, newReader: newReader, path: path}
	var receiptKindAlone bool
	verdict, pageVerdict, report := bundleAssessment(value, env, &receiptKindAlone)
	if env.readerError != nil {
		return env.readerError
	}
	if err := Output(c, report); err != nil {
		return err
	}
	if env.noHistory {
		since, _ := report["history"].(map[string]any)["since"].(string)
		return errNoHistory{since: sinceDate(since)}
	}
	if verdict == "INCOMPLETE" && pageVerdict == "VALID" {
		return errServedRefusalsOnly{}
	}
	if verdict == "INCOMPLETE" && len(env.unchecked)+len(env.untrusted) > 0 {
		var hints []string
		if len(env.unchecked) > 0 {
			hints = append(hints, uncheckedSignaturesHint(len(env.unchecked), profile))
		}
		if len(env.untrusted) > 0 {
			hints = append(hints, untrustedSignersHint(profile))
		}
		return Hint(ErrPartial, strings.Join(hints, ". "))
	}
	if receiptKindAlone {
		return errReceiptKind{verdictError(verdict)}
	}
	return verdictError(verdict)
}

// errReceiptKind is a Bundle that fails only for witness receipts of a kind
// the format does not allow, so its report line says that and not that the
// file was changed (#1323). The verdict, exit and report are a failure's.
type errReceiptKind struct{ error }

func (e errReceiptKind) Unwrap() error { return e.error }

// onlyReceiptKind reports whether every receipt that failed did so for its
// alg, and no entry was malformed.
func onlyReceiptKind(findings []string, receipts []map[string]any) bool {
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

// bundleKeys are the ML-DSA public keys the command line gives for a bundle:
// the --trusted-cose-key values and the trusted_cose_keys of the profile it
// selects, when it selects one. Only the profile file is read: no store is
// opened and its log's owner is not asked for. The profile returned is the
// zero value when none is selected.
func bundleKeys(c *cobra.Command) ([]cosekey.Key, Profile, error) {
	var values []string
	if c.Flags().Lookup(trustedCOSEKeyFlag) != nil {
		given, err := c.Flags().GetStringSlice(trustedCOSEKeyFlag)
		if err != nil {
			return nil, Profile{}, err
		}
		values = given
	}
	var profile Profile
	if name, _ := c.Flags().GetString("profile"); name != "" || inheritedProfile() != "" {
		selected, err := selectedProfile(c)
		if err != nil {
			return nil, Profile{}, err
		}
		profile = selected
		values = append(values, profile.TrustedCOSEKeys...)
	}
	keys, err := ParseCOSEKeys(values)
	return keys, profile, err
}

// uncheckedSignaturesHint says that n record signatures were not checked for
// want of a key, and how to give it.
func uncheckedSignaturesHint(n int, profile Profile) string {
	given := "no key given with --" + trustedCOSEKeyFlag + " or the profile matches "
	hint := "1 record signature was not checked: " + given + "it"
	if n > 1 {
		hint = fmt.Sprintf("%d record signatures were not checked: %sthem", n, given)
	}
	return hint + "; give the producer's key with --" + trustedCOSEKeyFlag + " <hex COSE_Key>" + profileKeyHint(profile)
}

// untrustedSignersHint says that signatures verified only under keys the bundle
// carries, and how to give a key the reader trusts.
func untrustedSignersHint(profile Profile) string {
	return "the signatures match the key the bundle carries; that key is not one you trust yet; get the producer's key from the producer, not from this file, and give it with --" + trustedCOSEKeyFlag + " <hex COSE_Key>" + profileKeyHint(profile)
}

// profileKeyHint is how to add the key to the selected profile; empty when none
// is selected.
func profileKeyHint(profile Profile) string {
	if profile.Name == "" {
		return ""
	}
	hint := ", or add it to the profile with capsulectl profile update --profile " + profile.Name + " --" + trustedCOSEKeyFlag + " <hex COSE_Key>"
	if len(profile.TrustedCOSEKeys) > 0 {
		hint += " (there the flag sets the whole list: repeat it for each key already listed)"
	}
	return hint
}

const trustedCOSEKeyFlag = "trusted-cose-key"

// errNoHistory is ErrPartial for a well-formed empty-history Bundle that is
// INCOMPLETE for nothing but having no records (and, when its checkpoint is
// unsigned, no signed time): the reader is told "no history", not that
// evidence is missing (draft-mih-zhang-agent-disclosure-bundle-05 §3.1,
// capsule-cli#821). It reads and exits as ErrPartial, so a script that takes
// only exit 0 as clean still refuses the file.
type errNoHistory struct{ since string }

func (errNoHistory) Error() string { return ErrPartial.Error() }
func (errNoHistory) Unwrap() error { return ErrPartial }

// sinceDate is the date a reader sees for a checkpoint's timestamp: its UTC
// calendar date, or the text as it is when it does not parse.
func sinceDate(timestamp string) string {
	if t, err := time.Parse(time.RFC3339, timestamp); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return timestamp
}

// onlyEmptyHistoryShortfalls reports whether every claim is a clean pass or
// withheld for the two findings an empty history always has: no_records and
// checkpoint_signature_absent (an absent or cose-less checkpoint).
func onlyEmptyHistoryShortfalls(claims []aacbundle.ClaimResult) bool {
	for _, c := range claims {
		if c.Status == "pass" && len(c.Findings) == 0 {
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

// errServedRefusalsOnly is ErrPartial for a bundle that is INCOMPLETE only
// because composed/v1 refusal members are served answers (pageVerdict VALID,
// capsule-cli#513): everything else checked, so the say line can tell it from
// a file that could not be checked. It reads and exits as ErrPartial.
type errServedRefusalsOnly struct{}

func (errServedRefusalsOnly) Error() string { return ErrPartial.Error() }
func (errServedRefusalsOnly) Unwrap() error { return ErrPartial }

// verdictError is the exit for a verdict: none for VALID, ErrPartial for
// INCOMPLETE, ErrBundleInvalid otherwise.
func verdictError(verdict string) error {
	switch verdict {
	case "VALID":
		return nil
	case "INCOMPLETE":
		return ErrPartial
	default:
		return ErrBundleInvalid
	}
}

// bundleVerdict is `verify --bundle`'s verdict on an Evidence Bundle (VALID,
// INCOMPLETE or INVALID) and the result it prints, from the bundle's value
// and an optional witness directory. A page that checks itself is written
// only when pageVerdict (bundleAssessment) is VALID, which differs from this
// verdict only for composed/v1 refusals served by the observer's own key (a
// refused case the page draws), so a page claims no more than verify
// --bundle does about the bundle it carries.
func BundleVerdict(value map[string]interface{}, directory *witness.Directory) (string, map[string]any) {
	verdict, _, report := bundleAssessment(value, &assessEnv{directory: directory})
	return verdict, report
}

// bundleAssessment is BundleVerdict plus pageVerdict: the verdict with every
// composed/v1 refusal member whose signature verifies read as the observer's
// served answer instead of INCOMPLETE. It is VALID exactly when the only
// thing keeping the bundle from VALID is such refusals, which a deal page
// draws as refused cases (PageGate); otherwise it equals verdict. It reads
// served refusals of the top-level composed block only: a composed member's
// own bundle is assessed for its verdict alone.
func bundleAssessment(value map[string]interface{}, env *assessEnv, receiptKindAlone ...*bool) (verdict, pageVerdict string, report map[string]any) {
	result := aacbundle.VerifyBundleWithOptions(value, env.options())
	report, verdict, pageVerdict = assessBundle(value, result, env, receiptKindAlone...)
	// Here, so every caller's report carries it. A report that cannot be
	// read back cannot be printed either, and printing says why.
	if unread, err := notRead(report, env.path); err == nil && len(unread) > 0 {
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

func checkedAgainstDraft(bundle map[string]interface{}) string {
	extensions, _ := bundle["extensions"].(map[string]interface{})
	if _, carried := extensions[aacbundle.RecordKeysKind]; carried || len(statedLeaves(bundle)) != 0 {
		return LeafFormatDraft
	}
	return CheckedAgainstDraft
}

// statedLeaves are the leaf formats a bundle states, of its log and of the
// parent log. A log whose format is not stated is in the older one.
func statedLeaves(bundle map[string]interface{}) (leaves []any) {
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

// OlderReaderNotice is what a command that writes bundle, or a page with it,
// for someone else tells its user: earlier releases call a file from a log in
// the newer format invalid. It is empty for a bundle they read.
func OlderReaderNotice(bundle map[string]interface{}) string {
	if !slices.Contains(statedLeaves(bundle), any(string(mmr.LeafFormatMMR01))) {
		return ""
	}
	return "Readers older than capsulectl v0.1.27 or actionstate v0.47.0 will call this file invalid. It is not: they need to update."
}

// bundleOptions are the AAC verifier options verify --bundle uses, before the
// caller's keys (assessEnv.options).
var bundleOptions = aacbundle.Options{RefusalSignature: verifyRefusalSignature, ResponseSignature: verifyResponseSignature}

// withSelection takes a producer-selected bundle's interval coverage and
// per-record membership from AAC's strict reading (capsule-cli#301): its
// certificate binds the producer's pick, not an interval, so coverage is
// withheld (selection_not_checkable) and each record's own inclusion proof
// is checked against the signed checkpoint. Every other bundle keeps the
// plain verifier's reading, so no other verdict moves.
func withSelection(value map[string]interface{}, result aacbundle.VerificationResult, strict aacbundle.StrictResult) aacbundle.VerificationResult {
	if completeness, _ := value["completeness"].(map[string]interface{}); completeness["selection"] != aacbundle.SelectionProducerSelected {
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
func assessBundle(value map[string]interface{}, result aacbundle.VerificationResult, env *assessEnv, receiptKindAlone ...*bool) (map[string]any, string, string) {
	directory := env.directory
	strict := aacbundle.VerifyStrict(value, aacbundle.StrictOptions{Options: env.options(), WitnessDirectory: directory})
	result = withSelection(value, result, strict)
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

	signatures, signatureStates := signaturesClaim(strict)
	env.noteUnchecked(value, signatureStates)
	signers := env.noteKeySources(value, strict)
	signedCheckpoint, statement := CheckpointClaim(value)
	witnesses, witnessReceipts := witnessClaim(value, statement, directory)
	categoryCoverage, coverageClaim := categoryCoverageClaim(strict)
	servedRefusals := 0
	claims := []aacbundle.ClaimResult{result.GraphClosure, signedCheckpoint, result.IntervalCoverage, result.PerRecordMembership, signatures}
	// A key the bundle carries is never a trusted key (Bundle -05, "No claim
	// beyond the signature"): a signature verified only under one passed, and
	// the producer's trust was not checked.
	var trust aacbundle.ClaimResult
	if slices.ContainsFunc(slices.Collect(maps.Values(signers)), func(s recordSigner) bool { return s.KeySource == aacbundle.KeyFromBundle }) {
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
	if len(receiptKindAlone) > 0 && coreWitness >= 0 && onlyReceiptKind(witnesses.Findings, witnessReceipts) && identityOK && disclosuresOK {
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
		env.noHistory = noHistoryReading && verdict == "INCOMPLETE" && onlyEmptyHistoryShortfalls(claims)
	}

	digest := ""
	if result.BundleDigest != nil {
		digest = *result.BundleDigest
	}
	report := map[string]any{
		"verdict":               verdict,
		"checked_against":       map[string]string{"checks": CheckedAgainstChecks, "bundle_draft": checkedAgainstDraft(value)},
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
		"witnesses":             map[string]any{"status": witnesses.Status, "findings": nonNilStrings(witnesses.Findings), "receipts": witnessReceipts},
	}
	// Printed only when they apply, so no other bundle's output changes.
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

// categoryCoverageClaim is AAC strict's category_coverage reading
// (capsule-cli#556): the five properties as printed (nil when the bundle has
// no such member), and a claim that fails when a property is FAIL and strict's
// verdict is INVALID. AAC does not export its gating set, so the CLI keeps no
// copy that could drift from it (capsule-cli#558). The claim only ever adds
// the INVALID strict already reached, so it can never make the verdict
// stricter than AAC's; it is needed because the CLI keeps its own claim list
// and a failure strict reached through the member must not depend on the others matching.
func categoryCoverageClaim(strict aacbundle.StrictResult) (map[string]string, aacbundle.ClaimResult) {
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

// claimsVerdict is the verdict of a set of claims: INVALID if any fails,
// INCOMPLETE if any is not a clean pass, else VALID.
func claimsVerdict(claims []aacbundle.ClaimResult) string {
	verdict := "VALID"
	for _, r := range claims {
		if r.Status == "fail" {
			return "INVALID"
		}
		if r.Status != "pass" || len(r.Findings) != 0 {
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

// bundleElementType is the type of the JSON data element a page built by
// capsule-viewer 0.4.0 or later carries its bundle in (capsule-viewer#109):
// the JSON is data, parsed by a fixed script, so a "__proto__" member stays a
// member. A packed page carries it in a packedElementType element instead.
const bundleElementType = "application/json"

// oldBundleScript is where a page built before capsule-viewer 0.4.0 carried
// its bundle: a script assigning an object literal to window.__BUNDLE__.
const oldBundleScript = "window.__BUNDLE__ = "

// receiptBundleJSON returns the Evidence Bundle a self-contained report page
// (a deal receipt.html) embeds, so the page itself can be handed to
// `verify --bundle`. The page is parsed as a browser parses it, so a comment
// or a differently written tag cannot make this read one bundle while the
// page shows another. It reads the page's one data element, plain or packed,
// and refuses rather than guess: a page with two such elements, or one that
// has none but carries the old window.__BUNDLE__ script (which this no longer
// reads), is an error that says which. A file that is not an HTML page is not
// one of these, and returns (nil, false, nil).
func receiptBundleJSON(raw []byte) ([]byte, bool, error) {
	// A byte order mark may precede the page, as a browser reads it.
	if !bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\ufeff"))), []byte("<!")) {
		return nil, false, nil
	}
	// endMarker, a name the file cannot hold in advance, follows the file, so that a page the parser does not read
	// to its end is refused: an unclosed element takes the marker into its
	// text, and markup the parser gives up on leaves it out of the page.
	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // never fails: it crashes the program instead
	endMarker := "data-capsulectl-page-end-" + hex.EncodeToString(nonce[:])
	page, err := html.Parse(io.MultiReader(bytes.NewReader(raw), strings.NewReader("<br "+endMarker+">")))
	if err != nil {
		return nil, false, InputError("--bundle is a page that cannot be read as HTML")
	}
	elements := bundleElements(page)
	for _, element := range elements {
		if strings.Contains(scriptText(element), endMarker) {
			return nil, false, InputError("--bundle is a page whose bundle element is never closed")
		}
	}
	switch {
	case !hasAttribute(page, endMarker):
		return nil, false, InputError("--bundle is a page that cannot be read to its end: it is cut short or its markup is broken")
	case len(elements) == 0:
		if bytes.Contains(raw, []byte(oldBundleScript)) {
			return nil, false, InputError("--bundle is a page in the old format, with its bundle in a window.__BUNDLE__ script, " +
				"written by capsulectl v0.1.0-rc24 or earlier, or capsule-viewer 0.3.0 or earlier; " +
				"this capsulectl reads the bundle from the page's JSON element: " +
				"verify the bundle file the page was made from, or build the page again")
		}
		return nil, false, nil
	case len(elements) > 1:
		return nil, false, InputError("--bundle is a page with more than one bundle element: not guessing which one is the bundle")
	}
	text := scriptText(elements[0])
	if strings.EqualFold(scriptType(elements[0]), packedElementType) {
		inflated, err := inflatePackedBundle(text)
		return inflated, err == nil, err
	}
	return []byte(text), true, nil
}

// hasAttribute reports whether an element under n has the attribute key.
func hasAttribute(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if hasAttribute(c, key) {
			return true
		}
	}
	return false
}

// scriptText is a script element's text, which the parser keeps as raw text.
func scriptText(n *html.Node) string {
	var text strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		text.WriteString(c.Data)
	}
	return text.String()
}

// bundleElements are the page's data elements: HTML scripts, outside any
// template (whose content is not part of the page), of a bundle's two types.
func bundleElements(n *html.Node) []*html.Node {
	if n.Type == html.ElementNode && n.DataAtom == atom.Template && n.Namespace == "" {
		return nil
	}
	var found []*html.Node
	if n.Type == html.ElementNode && n.DataAtom == atom.Script && n.Namespace == "" {
		if t := scriptType(n); strings.EqualFold(t, bundleElementType) || strings.EqualFold(t, packedElementType) {
			found = append(found, n)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		found = append(found, bundleElements(c)...)
	}
	return found
}

func scriptType(n *html.Node) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == "type" {
			return a.Val
		}
	}
	return ""
}

// sameJSONValue is JSON equality with the type kept, as Python's == on the
// decoded values: a string never equals a number ("5" is not 5); two numbers
// are equal when their values are (5 equals 5.0); strings compare exactly.
// Values come from decoders using UseNumber, so numbers are json.Number.
func sameJSONValue(a, b interface{}) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		if xi, err := x.Int64(); err == nil {
			if yi, err := y.Int64(); err == nil {
				return xi == yi
			}
		}
		xf, errX := x.Float64()
		yf, errY := y.Float64()
		return errX == nil && errY == nil && xf == yf
	case string:
		y, ok := b.(string)
		return ok && x == y
	default:
		return fmt.Sprintf("%T:%v", a, a) == fmt.Sprintf("%T:%v", b, b)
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
func parentWitnessReport(r aacbundle.ParentWitnessResult) map[string]any {
	out := map[string]any{"status": r.Status, "findings": nonNilStrings(r.Findings), "receipts": receiptEntries(r.Receipts)}
	if r.Extent != nil {
		out["extent"] = map[string]any{"entries": r.Extent.Entries, "of": r.Extent.Of, "whole": r.Extent.Entries == r.Extent.Of}
	}
	return out
}
