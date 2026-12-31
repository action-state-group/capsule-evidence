// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	aacverify "github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/spf13/cobra"
)

// storeScanPage is the CLL page size verify --profile reads with; tests
// shrink it to put a parent and its child on different pages.
var storeScanPage = cll.MaxScanLimit

// verify --profile's checkpoint member, which says what its report line may
// claim (#1146, #1332): a log with no checkpoint locks nothing, and entries
// after the last one are not locked yet.
const (
	noCheckpoint       = "none: this log has no checkpoint"
	wholeCheckpoint    = "compared: it commits to every entry"
	partCheckpoint     = "compared: entries were added after it"
	lateCheckpoint     = "compared: every failed record was added after it"
	mismatchCheckpoint = "failed: the records do not match it"
	failedCheckpoint   = "failed: see failed"
	unreadCheckpoint   = "not_compared: see could_not_check"
)

// errStoreFailure is a failed verify --profile, with what its report line needs
// to know beyond the checkpoint member.
type errStoreFailure struct {
	error
	// mismatch: a record does not match the store. signerOnly: every failed
	// record failed for its producer's key alone, and compared says each was
	// read in full and matched.
	mismatch, signerOnly, compared bool
}

func (e errStoreFailure) Unwrap() error { return e.error }

// errUnlistedKey is a check in which nothing failed, but which left the signature of
// a record unchecked: it is under an ML-DSA key the profile does not list.
type errUnlistedKey struct{ error }

func (e errUnlistedKey) Unwrap() error { return e.error }

// matchesUnderAnySigner reads a record refused for its signer from a store
// without that requirement: a read verifies the record and its originals, so
// compared says every bound original was there to verify, and mismatch that the
// record is wrong beyond its signer. capsule is the record's, when it was read.
// A record that cannot be read here was not compared, and the refusal already
// reported stands.
func matchesUnderAnySigner(ctx context.Context, store ArtifactStore, id string) (capsule *typedCapsule, compared, mismatch bool) {
	r, err := store.Get(ctx, id)
	switch {
	case unresolvedKey(err):
		return nil, false, false
	case errors.Is(err, artifact.ErrInvalid), errors.Is(err, artifact.ErrCorrupt), errors.Is(err, artifact.ErrDigestMismatch):
		return nil, false, true
	case err != nil:
		return nil, false, false
	}
	members, err := aacbundle.Decode(r.Capsule)
	if err != nil {
		return nil, false, true
	}
	decoded := capsuleOf(members)
	return &decoded, len(MissingBindings(r)) == 0, false
}

// recoveredMatch runs the whole-log check again with the refused records that
// could be read in place of their ids, for the wording alone: mismatch is a
// failure this finds, and compared stays false if the check could not run.
func recoveredMatch(capsules []any, read []bool, recovered map[int]*typedCapsule) (compared, mismatch bool) {
	full := slices.Clone(capsules)
	for i, capsule := range recovered {
		full[i] = capsule.members
	}
	compared = true
	for i, result := range aacverify.VerifyStore(full, nil) {
		if _, ok := recovered[i]; result.OK || !ok && !read[i] {
			continue
		}
		if _, internal := storeFindings(result); internal {
			compared = false
		} else {
			mismatch = true
		}
	}
	return compared, mismatch
}

// anySignerStore is p's artifact store with no signer requirement, for reading
// a record already refused for its signer. cose only resolves ML-DSA
// signatures, and no jsonl index is written.
func anySignerStore(p Profile, db *sql.DB, cose []cosekey.Key) (ArtifactStore, error) {
	resolve := make([][]byte, len(cose))
	for i, key := range cose {
		resolve[i] = key.Pub
	}
	p.TrustedCOSEKeys = nil
	return newArtifactStore(p, db, nil, false, artifact.AnySigner(), artifact.ResolveKeys(resolve...))
}

// errCheckpointMismatch is a signed checkpoint the log's entries do not give.
var errCheckpointMismatch = errors.New("the records do not match the last checkpoint")

// compareCheckpoint recomputes the root of state's checkpoint from the log's
// first entries and compares it with the signed one, and reports how many
// entries the signature covers. untrusted says the comparison was not made; a
// non-nil error says it failed.
func compareCheckpoint(p Profile, state cll.State, values [][]byte) (covered uint64, untrusted bool, err error) {
	hash, err := mmr.ParseHash(string(state.LogHash()))
	if err != nil {
		return 0, false, err
	}
	r, err := checkpoint.ParseRecordWith(hash, state.Checkpoint.Bytes)
	if err != nil {
		return 0, false, err
	}
	// Trust first: a signer the profile does not list, such as an ML-DSA one,
	// leaves the comparison not made, never failed.
	if !CheckpointSignerTrusted(p, r.KeyID) {
		return 0, true, nil
	}
	if err := evidencestore.VerifyCheckpointSignature(state.Checkpoint.Bytes); err != nil {
		return 0, false, err
	}
	if r.LogID != p.LogID {
		return 0, false, errors.New("the checkpoint is of another log: " + r.LogID)
	}
	// From the signed size, not the store's own note of it.
	covered, ok := mmr.LeafCount(r.MMRSize)
	if !ok {
		return 0, false, fmt.Errorf("the checkpoint's size %d is not a whole log", r.MMRSize)
	}
	if covered > uint64(len(values)) {
		return covered, false, fmt.Errorf("%w: it covers %d entries and the log holds %d", errCheckpointMismatch, covered, len(values))
	}
	// A SHA-256 log may hold either leaf format.
	formats := []mmr.LeafFormat{mmr.LeafFormatMMR01}
	if hash == mmr.SHA256 {
		formats = append(formats, mmr.LeafFormatCLL02)
	}
	for _, format := range formats {
		var tree *mmr.Tree
		if hash == mmr.SHA256 {
			tree, err = mmr.NewWithLeafFormat(nil, format)
		} else {
			tree, err = mmr.NewWithHash(hash, nil)
		}
		if err != nil {
			return covered, false, err
		}
		for _, value := range values[:covered] {
			if _, err := tree.Append(value); err != nil {
				return covered, false, err
			}
		}
		root, err := tree.Root()
		if err != nil {
			return covered, false, err
		}
		if tree.Size() == r.MMRSize && hex.EncodeToString(root) == r.Root {
			return covered, false, nil
		}
	}
	return covered, false, errCheckpointMismatch
}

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
func verifyStore(c *cobra.Command, p Profile, pageSize int, boundTaken func()) (err error) {
	if p.Type == LedgerProfileType {
		return verifyLedger(c, p, pageSize, boundTaken)
	}
	if p.LogOwner() == LogStore {
		return verifyLogStore(c, p)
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
	// The checkpoint is read before the entries: they only grow, so an append
	// or checkpoint made during the scan cannot outrun what is scanned.
	state, err := t.Log.LoadCLL(c.Context())
	if err != nil {
		return err
	}
	// capsules is the store VerifyStore checks, in CLL order. An entry whose
	// record could not be read joins it as its bare capsule_id, which
	// VerifyStore counts as present, so its children do not read as orphans;
	// only the entries with a read record (read) have results to report.
	var capsules []any
	var owners []storeCheck
	var read []bool
	entries, passed, unread := 0, 0, 0
	// The entries that failed for the producer's key alone, and the store that
	// reads them to say whether they match.
	signerOnly := map[uint64]bool{}
	recovered := map[int]*typedCapsule{}
	compared := true
	var anySigner ArtifactStore
	var values [][]byte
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
			values = append(values, entry.Value)
			at := storeCheck{Sequence: entry.Seq, CapsuleID: hex.EncodeToString(entry.Value)}
			unreadable := func(check, reason string, to *[]storeCheck) {
				at.Check, at.Reason = check, reason
				*to = append(*to, at)
				capsules, owners, read = append(capsules, at.CapsuleID), append(owners, at), append(read, false)
				unread++
			}
			fail := func(check, reason string) { unreadable(check, reason, &failed) }
			// The store authenticates a record as it reads it (artifact.Verify
			// with the profile's trusted keys, the record's capsule_id against
			// the one asked for), so a record it refuses is this entry's failure.
			r, err := t.Artifacts.Get(c.Context(), at.CapsuleID)
			switch {
			case errors.Is(err, artifact.ErrNotFound):
				fail("record", "the artifact store holds no record for this entry")
				continue
			case unresolvedKey(err):
				// No signature was checked, so this is neither a known signer
				// nor a record found different.
				unreadable("record", err.Error(), &unchecked)
				continue
			case errors.Is(err, artifact.ErrUntrustedSigner):
				fail("record", err.Error())
				if anySigner == nil {
					if opened, openErr := anySignerStore(p, t.db, cose); openErr == nil {
						anySigner = opened
					}
				}
				// A store that will not open here leaves the record uncompared.
				var capsule *typedCapsule
				var full, mismatch bool
				if anySigner != nil {
					capsule, full, mismatch = matchesUnderAnySigner(c.Context(), anySigner, at.CapsuleID)
				}
				if !mismatch {
					signerOnly[entry.Seq], compared = true, compared && full
					if capsule != nil {
						recovered[len(capsules)-1] = capsule
					}
				}
				continue
			case errors.Is(err, artifact.ErrInvalid), errors.Is(err, artifact.ErrCorrupt), errors.Is(err, artifact.ErrDigestMismatch):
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
	held := noCheckpoint
	var covered uint64
	if state.Checkpoint != nil {
		var untrusted bool
		covered, untrusted, err = compareCheckpoint(p, state, values)
		at := storeCheck{Sequence: covered, Check: "checkpoint"}
		switch {
		case err != nil:
			held, at.Reason = failedCheckpoint, err.Error()
			if errors.Is(err, errCheckpointMismatch) {
				held = mismatchCheckpoint
			}
			failed = append(failed, at)
		case untrusted:
			held, at.Reason = unreadCheckpoint, "the profile does not trust the checkpoint's signer"
			unchecked = append(unchecked, at)
		case covered < uint64(entries):
			held = partCheckpoint
		default:
			held = wholeCheckpoint
		}
	}
	out := &storeReport{
		LogID: p.LogID, Entries: uint64(entries), RecordsPassed: passed,
		Checkpoint: held, BusinessTruth: "not_performed",
	}
	// The store checks add their findings last, so where the failures sit
	// is read once all are in.
	var found errStoreFailure
	var unlisted bool
	settle := func(failed, unchecked []storeCheck) {
		bySigner := func(f storeCheck) bool { return f.Check == "record" && signerOnly[f.Sequence] }
		byRecord := func(f storeCheck) bool { return f.Check != "checkpoint" && !bySigner(f) }
		// Only an unlisted key leaves a record itself unchecked.
		unlisted = slices.ContainsFunc(unchecked, func(f storeCheck) bool { return f.Check == "record" })
		found.mismatch = slices.ContainsFunc(failed, byRecord)
		found.signerOnly = !found.mismatch && slices.ContainsFunc(failed, bySigner)
		if found.signerOnly {
			ran, mismatch := recoveredMatch(capsules, read, recovered)
			found.compared = compared && ran
			found.mismatch, found.signerOnly = mismatch, !mismatch
		}
		early := func(f storeCheck) bool { return f.Sequence <= covered }
		if held == partCheckpoint && len(failed) > 0 && !slices.ContainsFunc(failed, early) {
			out.Checkpoint = lateCheckpoint
		}
	}
	err = reportStore(c, out, storeFindingsInput{failed: failed, unchecked: unchecked, capsules: capsules, owners: owners, read: read, incomplete: unread > 0, settle: settle})
	switch {
	case err != nil && (found.mismatch || found.signerOnly):
		found.error = err
		return found
	case errors.Is(err, ErrPartial) && unlisted:
		return errUnlistedKey{err}
	}
	return err
}

// verifyLogStore is verify --profile on a --log store profile: the check
// `store verify` makes, reported with what the last checkpoint covers.
func verifyLogStore(c *cobra.Command, p Profile) error {
	var entries uint64
	covered := noCheckpoint
	err := verifyWholeStore(c, p, func(log evidencestore.Substrate) (err error) {
		if entries, err = log.Size(c.Context()); err != nil {
			return err
		}
		latest, err := log.Latest(c.Context())
		switch {
		case errors.Is(err, evidencestore.ErrNotFound):
			return nil
		case err != nil:
			return err
		case latest.Entries == entries:
			covered = wholeCheckpoint
		default:
			covered = partCheckpoint
		}
		return nil
	})
	if errors.Is(err, ErrConflict) {
		// The result names the first failure, as for the other stores.
		if e := Output(c, map[string]any{"log_id": p.LogID, "status": "failed", "failed": []map[string]string{{"check": "store", "reason": SafeError(err)}}}); e != nil {
			return e
		}
		return errStoreFailure{error: errors.New("store verification failed"), mismatch: true}
	}
	if err != nil {
		return err
	}
	return Output(c, map[string]any{"log_id": p.LogID, "entries": entries, "checkpoint": covered, "status": "verified"})
}

// storeReport is what verifying a store, a ledger included, prints.
type storeReport struct {
	LogID         string `json:"log_id"`
	Entries       uint64 `json:"entries"`
	RecordsPassed int    `json:"records_passed"`
	Checkpoint    string `json:"checkpoint"`
	BusinessTruth string `json:"business_truth"`
	// NotVerifiedEvidence counts a ledger's records that are not verified
	// evidence, by class.
	NotVerifiedEvidence map[string]*classCount `json:"not_verified_evidence,omitempty"`
	StoreChecks         string                 `json:"store_checks"`
	Failed              []storeCheck           `json:"failed"`
	CouldNotCheck       []storeCheck           `json:"could_not_check"`
	AppendedAtNote      string                 `json:"appended_at_note"`
	*Narration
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
func reportStore(c *cobra.Command, out *storeReport, in storeFindingsInput) error {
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
	out.StoreChecks, out.Failed, out.CouldNotCheck = storeChecks, failed, unchecked
	out.AppendedAtNote = storedTimeNote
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
