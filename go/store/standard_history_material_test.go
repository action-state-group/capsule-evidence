// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

func addDeal(t *testing.T, book *Book, amount string) {
	t.Helper()
	mustAppend(t, book, Entry{RecordType: "deal_terms", EpistemicType: ProducerClaim, Statement: json.RawMessage(
		`{"role":"provided","amount":{"value":"` + amount + `","assetCode":"USD","assetScale":0},"outcome":"held","happened":"no_record","disputes":[]}`)})
}

type material struct {
	book *Book
	cp   Checkpoint
	m    HandedMaterial
}

func newMaterial(t *testing.T, disclose func(Record) bool) material {
	t.Helper()
	return newMaterialWith(t, disclose, nil)
}

func newMaterialWith(t *testing.T, disclose func(Record) bool, prepare func(*Book)) material {
	t.Helper()
	book := standardHistoryBook(t, "person", nil, nil)
	if prepare != nil {
		prepare(book)
	}
	cp, err := book.Checkpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := book.StandardHistoryBundle(context.Background(), cp, StandardHistoryBundleRequest{Disclose: disclose})
	if err != nil {
		t.Fatal(err)
	}
	return material{book: book, cp: cp, m: HandedMaterial{
		Anchor: anchorDigest(cp), AnchorTime: evidencerequest.ProfileTime(cp.IssuedAt), Keys: responderKeys(book, 9),
		Committed: map[string]CommittedLog{cp.LogID: {Checkpoint: anchorDigest(cp), Leaves: cp.Entries}},
		Bundles:   [][]byte{bundle.JSON},
	}}
}

// shown verifies the handed material and requires that coverage is shown:
// the records of every committed log, and no reason.
func shown(t *testing.T, m HandedMaterial) []MaterialRecord {
	t.Helper()
	records, why := VerifyHandedMaterial(m)
	if why != "" || len(records) == 0 {
		t.Fatalf("coverage not shown: %q (%d records)", why, len(records))
	}
	return records
}

// notShown requires that the material shows no coverage, with a reason, and
// returns that reason.
func notShown(t *testing.T, m HandedMaterial) string {
	t.Helper()
	records, why := VerifyHandedMaterial(m)
	if records != nil || why == "" {
		t.Fatalf("coverage shown, or no reason: %d records, %q", len(records), why)
	}
	return why
}

func TestHandedMaterialShowsCoverageOverEveryRecord(t *testing.T) {
	h := newMaterial(t, nil)
	records := shown(t, h.m)
	if uint64(len(records)) != h.cp.Entries {
		t.Fatalf("%d records for a log of %d", len(records), h.cp.Entries)
	}
	for _, r := range records {
		if r.LogID != h.cp.LogID || r.Header == nil || !r.HeaderVerified {
			t.Fatalf("record %s of %s: header %v verified %v", r.RecordID, r.LogID, r.Header, r.HeaderVerified)
		}
	}
}

func TestPartialMaterialShowsNoCoverage(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *material){
		"a record's header withheld": func(t *testing.T, h *material) {
			*h = newMaterial(t, func(r Record) bool { return r.Header.RecordType != "observation" })
		},
		"no committed form (SH-10)": func(_ *testing.T, h *material) { h.m.Committed = nil },
		"the extent is shorter than the log": func(_ *testing.T, h *material) {
			h.m.Committed = map[string]CommittedLog{h.cp.LogID: {Checkpoint: anchorDigest(h.cp), Leaves: h.cp.Entries - 1}}
		},
		"the anchor is no committed log's checkpoint": func(_ *testing.T, h *material) {
			h.m.Committed = map[string]CommittedLog{h.cp.LogID: {Checkpoint: "00", Leaves: h.cp.Entries}}
		},
		"another committed log is not handed": func(_ *testing.T, h *material) {
			h.m.Committed["other"] = CommittedLog{Checkpoint: "22", Leaves: 3}
		},
		"no bundle at all":         func(_ *testing.T, h *material) { h.m.Bundles = nil },
		"a bundle that is no JSON": func(_ *testing.T, h *material) { h.m.Bundles = [][]byte{[]byte("{")} },
		"another holder's key": func(_ *testing.T, h *material) {
			h.m.Keys.Checkpoint = responderKeys(h.book, 10).Checkpoint
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMaterial(t, nil)
			mutate(t, &h)
			notShown(t, h.m)
		})
	}
}

// Every other log the anchor commits must be handed in full too (SH-3 (b)).
func TestEveryCommittedLogMustBeHanded(t *testing.T) {
	h := newMaterial(t, nil)
	f := newFixture(t, "book-b", 9)
	other, err := Open(context.Background(), f.config(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Release() })
	addDeal(t, other, "7")
	cpB, err := other.Checkpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bundleB, err := other.StandardHistoryBundle(context.Background(), cpB, StandardHistoryBundleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	h.m.Committed[cpB.LogID] = CommittedLog{Checkpoint: anchorDigest(cpB), Leaves: cpB.Entries}
	notShown(t, h.m) // one of two committed logs handed
	h.m.Bundles = append(h.m.Bundles, bundleB.JSON)
	h.m.Committed[cpB.LogID] = CommittedLog{Checkpoint: "00", Leaves: cpB.Entries}
	notShown(t, h.m) // a bundle for another checkpoint of the second log
	h.m.Committed[cpB.LogID] = CommittedLog{Checkpoint: anchorDigest(cpB), Leaves: cpB.Entries}
	records := shown(t, h.m) // both handed
	if uint64(len(records)) != h.cp.Entries+cpB.Entries {
		t.Fatalf("%d records for two logs of %d and %d", len(records), h.cp.Entries, cpB.Entries)
	}
}

func TestTheHolderHandsNothingItMayNotShowOrNeverIssued(t *testing.T) {
	ctx := context.Background()
	book := standardHistoryBook(t, "", nil, nil)
	cp, err := book.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := book.StandardHistoryBundle(ctx, cp, StandardHistoryBundleRequest{Disclose: func(Record) bool { return false }}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a share gate that shows nothing: %v", err)
	}
	if _, err := book.StandardHistoryBundle(ctx, Checkpoint{LogID: cp.LogID, ID: "unknown"}, StandardHistoryBundleRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a checkpoint the book never issued: %v", err)
	}
}

// A record the share gate withholds still travels as a digest-only capsule:
// the recipient sees coverage, and none of the record.
func TestAWithheldRecordTravelsAsADigestOnly(t *testing.T) {
	h := newMaterial(t, func(r Record) bool { return r.Header.RecordType != "observation" })
	verified, err := VerifyBundleAnswer(h.m.Bundles[0], h.m.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if uint64(len(verified.Records)) != h.cp.Entries || verified.IntervalFirst != 1 || verified.IntervalLast != h.cp.Entries {
		t.Fatalf("%d records over %d..%d", len(verified.Records), verified.IntervalFirst, verified.IntervalLast)
	}
	withheld := 0
	for _, r := range verified.Records {
		if r.Header == nil {
			withheld++
		}
	}
	if withheld != 1 {
		t.Fatalf("%d records without a header, want the one observation", withheld)
	}
}

// A tick's anchor commits its logs through the cadence tree, so the bundles
// of the logs it committed cover each log's extent but show no coverage of
// the anchor (SH-10): the card stays the holder's statement.
func TestACadenceHoldsOneBundlePerCommittedLog(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	b := mustOpenBook(t, shelf, "deal/b")
	mustAppend(t, a, observation("a", "1"))
	mustAppend(t, b, observation("b", "1"))
	first := mustTick(t, c, tickTime)
	mustAppend(t, a, observation("a", "2"))
	mustTick(t, c, first.DueNext)
	mustAppend(t, a, observation("a", "3"))
	anchor, err := c.StandardHistoryAnchor(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	bundles, err := c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundles) != len(anchor.Extents) || len(bundles) != 2 {
		t.Fatalf("%d bundles for extents %v", len(bundles), anchor.Extents)
	}
	for id, extent := range anchor.Extents {
		verified, err := VerifyBundle(bundles[id].JSON)
		if err != nil {
			t.Fatal(err)
		}
		if verified.IntervalFirst != 1 || verified.IntervalLast != extent || verified.Claims.IntervalCoverage != "pass" || verified.Claims.PerRecordMembership != "pass" {
			t.Fatalf("%s: seq %d to %d (extent %d), claims %+v", id, verified.IntervalFirst, verified.IntervalLast, extent, verified.Claims)
		}
	}
	// A log the tick committed that the shelf cannot hand is no bundle.
	anchor.Extents["deal/none"] = 1
	delete(anchor.Extents, "deal/a")
	delete(anchor.Extents, "deal/b")
	if _, err := c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{}); err == nil {
		t.Fatal("a log with no record was handed")
	}
}

// The interval starts at seq 1 even when the share gate refuses the first
// records: they ride along digest-only, which is what coverage needs.
func TestTheIntervalStartsAtSeq1WhateverTheGateRefuses(t *testing.T) {
	h := newMaterial(t, func(r Record) bool { return r.Seq > 2 })
	verified, err := VerifyBundleAnswer(h.m.Bundles[0], h.m.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if verified.IntervalFirst != 1 || verified.IntervalLast != h.cp.Entries || uint64(len(verified.Records)) != h.cp.Entries {
		t.Fatalf("seq %d to %d with %d records", verified.IntervalFirst, verified.IntervalLast, len(verified.Records))
	}
	for _, r := range verified.Records {
		if (r.Seq <= 2) != (r.Header == nil) {
			t.Fatalf("record at seq %d: header %v", r.Seq, r.Header)
		}
	}
	// Withheld headers show no coverage to a recipient that must read them.
	if why := notShown(t, h.m); !strings.Contains(why, "withheld") {
		t.Fatalf("reason %q", why)
	}
}

// A record that cites a record outside the log leaves the bundle's citation
// closure incomplete, which SH-3 does not read: coverage still shows.
func TestACitationOutsideTheLogDoesNotHoldBackCoverage(t *testing.T) {
	h := newMaterialWith(t, nil, func(book *Book) {
		mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent,
			Links: []Link{{Type: Cites, Target: digestBytes([]byte("a record of another log"))}}})
	})
	if verified, err := VerifyBundle(h.m.Bundles[0]); err != nil || verified.Claims.GraphClosure != "pass" {
		t.Fatalf("a handover's graph closure is %q (%v)", verified.Claims.GraphClosure, err)
	}
	shown(t, h.m)
}

// The anchor's time is not bound by the card's as_of, but the window is
// read against it: material handed with another time shows no coverage.
func TestTheAnchorTimeIsTheCheckpointsOwn(t *testing.T) {
	h := newMaterial(t, nil)
	h.m.AnchorTime = "2025-01-01T00:00:00Z"
	if why := notShown(t, h.m); why == "" {
		t.Fatal("no reason")
	}
}

func TestTwoBundlesForOneLogAreNotCoverage(t *testing.T) {
	h := newMaterial(t, nil)
	h.m.Bundles = append(h.m.Bundles, h.m.Bundles[0])
	notShown(t, h.m)
}

// Another committed log with no record has nothing to show (SH-3 (b)).
func TestAnEmptyCommittedLogNeedsNoBundle(t *testing.T) {
	h := newMaterial(t, nil)
	h.m.Committed["empty"] = CommittedLog{Checkpoint: "33"}
	shown(t, h.m)
}

// A caller-sealed record holds its header in its capsule, which travels
// with the interval, so a share gate cannot refuse it; and a bundle another
// producer declares incomplete for a citation outside the log (graph closure
// "withheld") still shows coverage.
func TestACapsuleSealedLog(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "book-sealed", 1).open(t)
	absent := strings.Repeat("ab", 32)
	payload := `{"order":17}`
	mustAppend(t, book, observation("first", `{"n":1}`))
	sealed, err := book.AppendCapsule(ctx, Entry{RecordType: "published_capsule", EpistemicType: ProducerClaim, SubjectRef: "p", Links: []Link{{Type: Cites, Target: absent}}}, boundPayload(payload), citingSealer(t, payload, absent))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := book.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := book.StandardHistoryBundle(ctx, cp, StandardHistoryBundleRequest{Disclose: func(r Record) bool { return r.RecordID != sealed.RecordID }}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("refusing a capsule-sealed record: %v", err)
	}
	// The same log, handed as a bundle rooted at the record citing outside.
	var all []string
	for _, r := range book.log[:cp.Entries] {
		all = append(all, r.RecordID)
	}
	foreign, err := book.Bundle(ctx, BundleRequest{Root: sealed.RecordID, Include: all, At: &cp})
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := VerifyBundle(foreign.JSON); err != nil || verified.Claims.GraphClosure == "pass" {
		t.Fatalf("the foreign bundle's graph closure is %q (%v), want a closure that is not pass", verified.Claims.GraphClosure, err)
	}
	shown(t, HandedMaterial{
		Anchor: anchorDigest(cp), AnchorTime: evidencerequest.ProfileTime(cp.IssuedAt), Keys: responderKeys(book, 1),
		Committed: map[string]CommittedLog{cp.LogID: {Checkpoint: anchorDigest(cp), Leaves: cp.Entries}},
		Bundles:   [][]byte{foreign.JSON},
	})
}

// The root of a handover brings no link targets with it: a refused record
// a disclosed one cites stays digest-only.
func TestTheRootOfAHandoverDisclosesNoLinkTarget(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "book-root", 1).open(t)
	hidden := mustAppend(t, book, observation("hidden", `{"n":1}`))
	mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent, Links: []Link{{Type: Cites, Target: hidden.RecordID}}})
	cp, err := book.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := book.StandardHistoryBundle(ctx, cp, StandardHistoryBundleRequest{Disclose: func(r Record) bool { return r.RecordID != hidden.RecordID }})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyBundle(bundle.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range verified.Records {
		if (r.RecordID == hidden.RecordID) != (r.Header == nil) {
			t.Fatalf("record %s: header %v", r.RecordID, r.Header)
		}
	}
}

// A set that cannot be handed in full builds no bundle: none of its books
// gets a disclosure record for it.
func TestAFailedSetAppendsNothing(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("a", "1"))
	mustTick(t, c, tickTime)
	anchor, err := c.StandardHistoryAnchor(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := len(a.log)
	anchor.Extents["deal/none"] = 1
	if _, err := c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{}); err == nil {
		t.Fatal("a log the shelf does not hold was handed")
	}
	if len(a.log) != before {
		t.Fatalf("deal/a grew from %d to %d records for a set that failed", before, len(a.log))
	}
}

// A carried record the bundle also lists as missing is no coverage, and a
// checkpoint whose statement is gone is no authenticated anchor. Each is
// reported for its own reason.
func TestAHandedBundleTamperedAtTheEdges(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(map[string]any, string)
		why  string
	}{
		"a carried record listed as missing": {func(b map[string]any, id string) {
			b["completeness"].(map[string]any)["missing"] = []any{id}
			b["completeness"].(map[string]any)["records_mode"] = "declared_incomplete"
		}, "as missing"},
		"a leaf listed as missing": {func(b map[string]any, _ string) {
			digests := b["completeness_certificate"].(map[string]any)["body_digests"].([]any)
			b["completeness"].(map[string]any)["missing"] = []any{digests[len(digests)-1]}
			b["completeness"].(map[string]any)["records_mode"] = "declared_incomplete"
		}, "as missing"},
		"a non-padding leaf in place of a record": {func(b map[string]any, id string) {
			records := b["records"].([]any)
			var kept []any
			for _, r := range records {
				if r.(map[string]any)["capsule_id"] != id {
					kept = append(kept, r)
				}
			}
			b["records"] = kept
			certificate := b["completeness_certificate"].(map[string]any)
			seq := certificate["memberships"].(map[string]any)[id].(map[string]any)["log_coordinates"].(map[string]any)["seq"]
			delete(certificate["memberships"].(map[string]any), id)
			delete(b["disclosures"].(map[string]any), id)
			certificate["non_record_leaves"] = []any{map[string]any{"seq": seq, "content": map[string]any{"record_type": "deal_terms"}}}
		}, "not established"},
		"no checkpoint statement": {func(b map[string]any, _ string) { delete(b["checkpoint"].(map[string]any), "cose") }, "does not verify"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMaterial(t, nil)
			var bundle map[string]any
			if err := json.Unmarshal(h.m.Bundles[0], &bundle); err != nil {
				t.Fatal(err)
			}
			tc.edit(bundle, h.book.log[0].RecordID)
			edited, err := json.Marshal(bundle)
			if err != nil {
				t.Fatal(err)
			}
			h.m.Bundles = [][]byte{edited}
			if why := notShown(t, h.m); !strings.Contains(why, tc.why) {
				t.Fatalf("%s: reason %q, want it to contain %q", name, why, tc.why)
			}
		})
	}
}

// One refused book in a set leaves every other book as it was, whichever
// order the books are built in and whatever the refusal is.
func TestAShareGateThatRefusesOneBookAppendsNothingToTheOthers(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	good := []*Book{mustOpenBook(t, shelf, "deal/a"), mustOpenBook(t, shelf, "deal/c"), mustOpenBook(t, shelf, "deal/d")}
	for _, book := range good {
		mustAppend(t, book, observation("x", "1"))
	}
	bad := mustOpenBook(t, shelf, "deal/b")
	sealed, err := bad.AppendCapsule(ctx, Entry{RecordType: "published_capsule", EpistemicType: ProducerClaim, SubjectRef: "p"}, boundPayload(`{"o":1}`), citingSealerAs(t, 7, `{"o":1}`))
	if err != nil {
		t.Fatal(err)
	}
	mustTick(t, c, tickTime)
	anchor, err := c.StandardHistoryAnchor(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, gate := range map[string]func(Record) bool{
		"a sealed record refused":          func(r Record) bool { return r.RecordID != sealed.RecordID },
		"every record of one book refused": func(r Record) bool { return r.Header.BookID != "deal/a" },
	} {
		t.Run(name, func(t *testing.T) {
			var before []int
			for _, book := range append(slices.Clone(good), bad) {
				before = append(before, len(book.log))
			}
			if _, err := c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{Disclose: gate}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err %v", err)
			}
			for i, book := range append(slices.Clone(good), bad) {
				if len(book.log) != before[i] {
					t.Fatalf("%s went from %d to %d records for a set that failed", book.id, before[i], len(book.log))
				}
			}
		})
	}
}
