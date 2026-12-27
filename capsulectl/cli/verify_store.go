// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	aacverify "github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/spf13/cobra"
)

// storeScanPage is the CLL page size verify --profile reads with; tests
// shrink it to put a parent and its child on different pages.
var storeScanPage = cll.MaxScanLimit

// noCheckpoint is verify --profile's checkpoint member for a log that has
// none, which narrows what its report line may claim (#1146).
const noCheckpoint = "none: this log has no checkpoint"

// partCheckpoint is that member when the last checkpoint stops short of the
// last entry: the entries after it are not locked.
const partCheckpoint = "partial: entries were added after the last checkpoint"

// storedTimeNote says what the time a log stores beside an entry is: no leaf
// commits it, and verify does not check it (#1156).
const storedTimeNote = "This is the time the record was stored. It is not checked."

// storeCheck is one check of `verify --profile` that failed or could not be
// made, named by the CLL entry it concerns.
type storeCheck struct {
	Sequence  uint64 `json:"sequence"`
	CapsuleID string `json:"capsule_id"`
	Check     string `json:"check"`
	Reason    string `json:"reason"`
}

// verifyStore verifies what a profile's store holds: every CLL entry in
// sequence order, the artifact record each names, and then every capsule
// together with AAC's VerifyStore. VerifyStore treats its list as the complete
// store, so it is called once on the whole log: called per page, a parent on an
// earlier page would read as missing.
//
// A check that failed (exit 1) and one that could not be made (exit 3) are
// kept in separate lists, so a missing original never reads as a forgery.
func verifyStore(c *cobra.Command, p Profile) (err error) {
	if p.Type == LedgerProfileType {
		return verifyLedger(c, p)
	}
	if p.LogOwner() == LogStore {
		return InputError("verify --profile does not read a --log store profile yet; use `bundle` and `verify --bundle`")
	}
	if p.HasPluginLog() {
		return InputError("verify --profile reads a log capsulectl keeps; profile " + p.Name + "'s log is kept by the capsulectl-" + p.LogOwner() + " plugin")
	}
	t, err := OpenTarget(c.Context(), p, UseRead)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()
	keys, cose, err := profileTrust(p)
	if err != nil {
		return err
	}
	failed, unchecked := []storeCheck{}, []storeCheck{}
	// capsules is the store VerifyStore checks, in CLL order. An entry whose
	// record could not be read joins it as its bare capsule_id, which
	// VerifyStore counts as present, so its children do not read as orphans;
	// only the entries with a read record (read) have results to report.
	var capsules []any
	var owners []storeCheck
	var read []bool
	entries, passed, unread := 0, 0, 0
	for after := uint64(0); ; {
		page, err := t.Log.ScanEntries(c.Context(), after, storeScanPage)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, entry := range page {
			after = entry.Seq
			entries++
			at := storeCheck{Sequence: entry.Seq, CapsuleID: hex.EncodeToString(entry.Value)}
			fail := func(check, reason string) {
				at.Check, at.Reason = check, reason
				failed = append(failed, at)
				capsules, owners, read = append(capsules, at.CapsuleID), append(owners, at), append(read, false)
				unread++
			}
			// The store authenticates a record as it reads it (artifact.Verify
			// with the profile's trusted keys, the record's capsule_id against
			// the one asked for), so a record it refuses is this entry's failure.
			r, err := t.Artifacts.Get(c.Context(), at.CapsuleID)
			switch {
			case errors.Is(err, artifact.ErrNotFound):
				fail("record", "the artifact store holds no record for this entry")
				continue
			case errors.Is(err, artifact.ErrInvalid), errors.Is(err, artifact.ErrUntrustedSigner), errors.Is(err, artifact.ErrCorrupt), errors.Is(err, artifact.ErrDigestMismatch):
				fail("record", err.Error())
				continue
			case err != nil:
				return err
			}
			// Verify again for its per-original results, which Get does not
			// return; it fails only if the store did not verify on read.
			checks, err := artifact.Verify(r, keys, trustMLDSA(cose))
			if err != nil {
				fail("record", err.Error())
				continue
			}
			capsule, err := aacbundle.Decode(r.Capsule)
			if err != nil {
				fail("record", "the capsule is not valid JSON: "+err.Error())
				continue
			}
			capsules, owners, read = append(capsules, capsule), append(owners, at), append(read, true)
			ok := true
			for _, name := range MissingBindings(r) {
				at.Check, at.Reason = "originals", "original not retained: "+name
				unchecked = append(unchecked, at)
				ok = false
			}
			for _, name := range slices.Sorted(maps.Keys(checks)) {
				if check := checks[name]; check.Bound && !check.Verified {
					at.Check, at.Reason = "originals", "bound original not verified: "+name
					unchecked = append(unchecked, at)
					ok = false
				}
			}
			if ok {
				passed++
			}
		}
	}
	state, err := t.Log.LoadCLL(c.Context())
	if err != nil {
		return err
	}
	checkpoint := "not_performed: see `capsulectl cll verify`"
	if state.Checkpoint == nil {
		checkpoint = noCheckpoint
	} else if state.Checkpoint.IndexedSeq < uint64(entries) {
		checkpoint = partCheckpoint
	}
	return reportStore(c, map[string]any{
		"log_id": p.LogID, "entries": entries, "records_passed": passed,
		"checkpoint": checkpoint, "business_truth": "not_performed",
	}, storeFindingsInput{failed: failed, unchecked: unchecked, capsules: capsules, owners: owners, read: read, incomplete: unread > 0})
}

// storeFindingsInput is what a verifier collected: capsules is the store
// AAC's VerifyStore checks, in log order, owners names the entry of each, and
// read says which are capsules rather than bare ids.
type storeFindingsInput struct {
	failed, unchecked []storeCheck
	capsules          []any
	owners            []storeCheck
	read              []bool
	incomplete        bool
	// settle, when set, sees every finding before the report is written.
	settle func(failed, unchecked []storeCheck)
}

// reportStore runs the whole-store checks, writes out and returns the exit
// class of the findings.
func reportStore(c *cobra.Command, out map[string]any, in storeFindingsInput) error {
	failed, unchecked := in.failed, in.unchecked
	storeChecks := "passed"
	if in.incomplete {
		storeChecks = "incomplete"
	}
	storeFailed := false
	for i, result := range aacverify.VerifyStore(in.capsules, nil) {
		if !in.read[i] || result.OK {
			continue
		}
		reason, internal := storeFindings(result)
		at := in.owners[i]
		at.Check, at.Reason = "store_checks", reason
		// The verifier itself could not run: nothing was checked, so
		// nothing failed.
		if internal {
			unchecked = append(unchecked, at)
			storeChecks = "incomplete"
			continue
		}
		failed = append(failed, at)
		storeFailed = true
	}
	if storeFailed {
		storeChecks = "failed"
	}
	if in.settle != nil {
		in.settle(failed, unchecked)
	}
	out["store_checks"], out["failed"], out["could_not_check"] = storeChecks, failed, unchecked
	out["appended_at_note"] = storedTimeNote
	if err := Output(c, out); err != nil {
		return err
	}
	switch {
	case len(failed) > 0:
		return errors.New("store verification failed: " + failed[0].Check + " at sequence " + strconv.FormatUint(failed[0].Sequence, 10))
	case slices.ContainsFunc(unchecked, func(c storeCheck) bool { return c.Check == "originals" }):
		return Hint(ErrPartial, causeStoreOriginals)
	case slices.ContainsFunc(unchecked, func(c storeCheck) bool { return c.Check == "store_checks" }):
		return Hint(ErrPartial, causeVerifierDidNotRun)
	case len(unchecked) > 0:
		return ErrPartial
	}
	return nil
}

// storeFindings joins a failed VerifyStore result's error codes, and reports
// whether every one is verifier_internal_error: the verifier could not run,
// so the capsule was not checked rather than found wanting.
func storeFindings(result aacverify.VerificationResult) (string, bool) {
	var codes []string
	internal := true
	for _, f := range result.Findings {
		if f.Severity == "error" {
			codes = append(codes, f.Code)
			internal = internal && f.Code == "verifier_internal_error"
		}
	}
	return strings.Join(codes, ", "), internal && len(codes) > 0
}
