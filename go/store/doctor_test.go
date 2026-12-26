// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/require"
)

// strangerTransport is a node's own public path: Respond with no
// authenticated requester.
func strangerTransport(book *Book, policy SharePolicy) DoctorTransport {
	return func(ctx context.Context, request Message) (Message, error) {
		reply, record, err := book.Respond(ctx, request, RespondOptions{Policy: policy})
		if err != nil {
			return Message{}, err
		}
		if record.RecordID != "" {
			return Message{}, errors.New("a stranger's request was sealed")
		}
		return reply.Message, nil
	}
}

func findingOf(t *testing.T, findings []DoctorFinding, check string) DoctorFinding {
	t.Helper()
	for _, f := range findings {
		if f.Check == check {
			return f
		}
	}
	t.Fatalf("no %s finding in %+v", check, findings)
	return DoctorFinding{}
}

func checkpointedBook(t *testing.T, id string, seed byte) *Book {
	t.Helper()
	book := newFixture(t, id, seed).open(t)
	mustAppend(t, book, observation("deal-1", "a"))
	mustAppend(t, book, observation("deal-2", "b"))
	if _, err := book.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	return book
}

func TestDoctorHealthyNodeSealsNothing(t *testing.T) {
	ctx := context.Background()
	book := checkpointedBook(t, "healthy", 1)
	policy := DefaultSharePolicy()
	before, err := book.Checkpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	size := book.Size()

	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	if err != nil {
		t.Fatal(err)
	}
	after, err := book.Checkpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if book.Size() != size || len(after) != len(before) {
		t.Fatalf("doctor --probe grew the book: records %d -> %d, checkpoints %d -> %d", size, book.Size(), len(before), len(after))
	}

	var checks []string
	for _, f := range findings {
		checks = append(checks, f.Check)
	}
	want := []string{DoctorSelfAttested, DoctorControllerBinding, DoctorCheckpoint, DoctorWitnessed, DoctorNotChecked, DoctorUnsupported, DoctorSharing, DoctorPolicyCommitment, DoctorStrangerView, DoctorIdentifiedView, DoctorProbeCheckpoints, DoctorProbeHistoryCard}
	if !slices.Equal(checks, want) {
		t.Fatalf("checks = %v, want %v", checks, want)
	}
	anchor := anchorDigest(before[len(before)-1])
	for _, check := range []string{DoctorProbeCheckpoints, DoctorProbeHistoryCard} {
		if f := findingOf(t, findings, check); f.State != DoctorStateMatch || !slices.Equal(f.Records, []string{anchor}) {
			t.Errorf("%s = %+v, want a match at the latest checkpoint", check, f)
		}
	}
	expect := map[string]string{
		DoctorSelfAttested: DoctorStateSelfAttested, DoctorControllerBinding: DoctorStateUnbound,
		DoctorCheckpoint: DoctorStatePresent, DoctorWitnessed: DoctorStateUnwitnessed,
		DoctorSharing: DoctorStateOn, DoctorPolicyCommitment: DoctorStateNotChecked,
	}
	for check, state := range expect {
		if f := findingOf(t, findings, check); f.State != state {
			t.Errorf("%s = %+v, want state %s", check, f, state)
		}
	}
	if f := findingOf(t, findings, DoctorIdentifiedView); !strings.Contains(f.Detail, "names it as counterparty") {
		t.Errorf("identified view under the default policy = %q", f.Detail)
	}

	// A list, never a score: every finding has exactly these members.
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, f := range decoded {
		for member := range f {
			if !slices.Contains([]string{"check", "state", "detail", "records", "card"}, member) {
				t.Errorf("finding member %q", member)
			}
		}
	}
}

func TestDoctorSharingOff(t *testing.T) {
	ctx := context.Background()
	book := checkpointedBook(t, "off", 2)
	policy := SharePolicy{RecordAtCompletion: "off", HistorySegments: "off", Adjudications: "off"}
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorSharing); f.State != DoctorStateOff || !strings.Contains(f.Detail, "history_segments=off") {
		t.Errorf("sharing = %+v", f)
	}
	if f := findingOf(t, findings, DoctorIdentifiedView); !strings.Contains(f.Detail, "history_segments=off") {
		t.Errorf("identified view = %+v", f)
	}
	// Commitments stay public with sharing off.
	if f := findingOf(t, findings, DoctorProbeCheckpoints); f.State != DoctorStateMatch {
		t.Errorf("probe = %+v", f)
	}

	// history_segments=peers alone turns sharing on, and doctor says it was
	// narrowed to counterparties.
	peers := policy
	peers.HistorySegments = "peers"
	findings, err = book.Doctor(ctx, DoctorOptions{Policy: peers})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorSharing); f.State != DoctorStateOn || !strings.Contains(f.Detail, "history_segments=peers was narrowed to counterparties") || !strings.Contains(f.Detail, "set history_segments to counterparties") {
		t.Errorf("sharing = %+v", f)
	}
	if f := findingOf(t, findings, DoctorIdentifiedView); !strings.Contains(f.Detail, "until a record names it as counterparty") {
		t.Errorf("identified view = %+v", f)
	}
}

func TestDoctorServedAnswerDisagreesWithPolicy(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()

	t.Run("another node answers", func(t *testing.T) {
		book := checkpointedBook(t, "mine", 3)
		other := checkpointedBook(t, "other", 4)
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(other, policy)})
		if err != nil {
			t.Fatal(err)
		}
		f := findingOf(t, findings, DoctorProbeCheckpoints)
		if f.State != DoctorStateMismatch || !strings.Contains(f.Detail, "advertised responder key") {
			t.Errorf("probe = %+v", f)
		}
	})

	t.Run("the responder declines", func(t *testing.T) {
		f := newFixture(t, "declines", 5)
		cfg := f.config(t)
		cfg.Responder = ResponderPolicy{RefusalPolicy: RefusalPolicySpecific, Limiter: NewWindowLimiter(0, time.Hour)}
		book, err := Open(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = book.Release() })
		mustAppend(t, book, observation("deal-1", "a"))
		if _, err := book.Checkpoint(ctx); err != nil {
			t.Fatal(err)
		}
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range []string{DoctorProbeCheckpoints, DoctorProbeHistoryCard} {
			if got := findingOf(t, findings, check); got.State != DoctorStateMismatch || !strings.Contains(got.Detail, "refused capacity_exceeded") {
				t.Errorf("%s = %+v", check, got)
			}
		}
	})

	// With no checkpoint the refusal is what the stranger view predicts:
	// the probe checked nothing, which is not a mismatch.
	t.Run("no checkpoint", func(t *testing.T) {
		book := newFixture(t, "unanchored", 6).open(t)
		mustAppend(t, book, observation("deal-1", "a"))
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
		if err != nil {
			t.Fatal(err)
		}
		if got := findingOf(t, findings, DoctorCheckpoint); got.State != DoctorStateMissing {
			t.Errorf("checkpoint = %+v", got)
		}
		if got := findingOf(t, findings, DoctorProbeCheckpoints); got.State != DoctorStateNotChecked || !strings.Contains(got.Detail, "refused coverage_unsatisfiable: there is no checkpoint") {
			t.Errorf("probe = %+v", got)
		}
		if cps, _ := book.Checkpoints(ctx); len(cps) != 0 {
			t.Errorf("the probe issued %d checkpoints", len(cps))
		}
	})

	t.Run("a nonconforming refusal with no checkpoint", func(t *testing.T) {
		book := newFixture(t, "nonconforming", 13).open(t)
		mustAppend(t, book, observation("deal-1", "a"))
		made := func(ctx context.Context, request Message) (Message, error) {
			refusal, err := Refusal{RequestDigest: digestBytes(request.Octets), Reason: "made_up", IssuedAt: "2026-10-27T00:00:00Z", KeyID: KeyID(book.signer)}.Sign(ctx, book.signer)
			if err != nil {
				return Message{}, err
			}
			reply, err := evidencerequest.EncodeReply(request.MediaType, nil, &refusal)
			return reply.Message, err
		}
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: made})
		if err != nil {
			t.Fatal(err)
		}
		if got := findingOf(t, findings, DoctorProbeCheckpoints); got.State != DoctorStateMismatch || !strings.Contains(got.Detail, "made_up") {
			t.Errorf("probe = %+v", got)
		}
	})

	t.Run("the transport fails", func(t *testing.T) {
		book := checkpointedBook(t, "down", 7)
		down := func(context.Context, Message) (Message, error) { return Message{}, errors.New("connection refused") }
		findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: down})
		if err != nil {
			t.Fatal(err)
		}
		if got := findingOf(t, findings, DoctorProbeHistoryCard); got.State != DoctorStateMismatch || !strings.Contains(got.Detail, "connection refused") {
			t.Errorf("probe = %+v", got)
		}
	})
}

func TestDoctorControllerBindingAndWitness(t *testing.T) {
	ctx := context.Background()
	book := checkpointedBook(t, "bound", 8)
	signer := KeyID(book.signer)
	binding := json.RawMessage(`{"binding_version":"controller-binding/0","claim":"same_controller_asserted","keys":["` + signer + `","ff"],"nonce":"n","sigs":[]}`)
	unrelated := json.RawMessage(`{"binding_version":"controller-binding/0","keys":["aa","bb"]}`)
	cps, err := book.Checkpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	latest := cps[len(cps)-1]

	findings, err := book.Doctor(ctx, DoctorOptions{
		Policy: DefaultSharePolicy(), ControllerBindings: []json.RawMessage{unrelated, binding, json.RawMessage(`not json`)},
		Witnesses: []DoctorWitness{{Witness: "w1", TreeSize: latest.TreeSize, Receipt: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := findingOf(t, findings, DoctorControllerBinding)
	if f.State != DoctorStateNotChecked || len(f.Records) != 1 || len(f.Records[0]) != 64 {
		t.Errorf("controller binding = %+v", f)
	}
	for _, word := range []string{"registry", "KYB", "Authority", "vouch"} {
		if strings.Contains(f.Detail, word) {
			t.Errorf("controller binding says who vouched: %q", f.Detail)
		}
	}
	if w := findingOf(t, findings, DoctorWitnessed); w.State != DoctorStateWitnessed || !strings.Contains(w.Detail, "w1") {
		t.Errorf("witness = %+v", w)
	}

	// A receipt for an older checkpoint leaves the latest unwitnessed.
	findings, err = book.Doctor(ctx, DoctorOptions{Policy: DefaultSharePolicy(), Witnesses: []DoctorWitness{{Witness: "w1", TreeSize: latest.TreeSize - 1, Receipt: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if w := findingOf(t, findings, DoctorWitnessed); w.State != DoctorStateUnwitnessed {
		t.Errorf("witness = %+v", w)
	}
}

func TestDoctorRejectsAnInvalidPolicy(t *testing.T) {
	book := checkpointedBook(t, "invalid", 9)
	if _, err := book.Doctor(context.Background(), DoctorOptions{Policy: SharePolicy{HistorySegments: "everyone"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestDoctorListsReceivedNotChecked(t *testing.T) {
	ctx := context.Background()
	book := checkpointedBook(t, "asker", 10)
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: DefaultSharePolicy()})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorNotChecked); f.State != DoctorStateNone || len(f.Records) != 0 {
		t.Errorf("not_checked with no answers = %+v", f)
	}
	statement, _ := json.Marshal(ResponseStatement{RequestDigest: strings.Repeat("a", 64), Outcome: OutcomeArtifact, NotChecked: []string{"anchor_inclusion"}})
	response := mustAppend(t, book, Entry{RecordType: RecordTypeResponse, EpistemicType: ObservedEvent, Statement: statement})
	if findings, err = book.Doctor(ctx, DoctorOptions{Policy: DefaultSharePolicy()}); err != nil {
		t.Fatal(err)
	}
	f := findingOf(t, findings, DoctorNotChecked)
	if f.State != DoctorStateNotChecked || !slices.Equal(f.Records, []string{response.RecordID}) || !strings.Contains(f.Detail, "anchor_inclusion") {
		t.Errorf("not_checked = %+v", f)
	}
	if c := findingOf(t, findings, DoctorCheckpoint); !strings.Contains(c.Detail, "rest are under no checkpoint") {
		t.Errorf("checkpoint = %+v", c)
	}
}

// A checkpoint cut between doctor's snapshot and the responder's answer is
// still this book's own: the probe matches.
func TestDoctorProbeAcceptsACheckpointCutMeanwhile(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	for name, book := range map[string]*Book{
		"after a checkpoint": checkpointedBook(t, "busy", 11),
		// The book's first checkpoint, cut after doctor's snapshot.
		"the first checkpoint": newFixture(t, "first", 12).open(t),
	} {
		t.Run(name, func(t *testing.T) {
			answer := strangerTransport(book, policy)
			busy := func(ctx context.Context, request Message) (Message, error) {
				mustAppend(t, book, observation("deal-3", "c"))
				if _, err := book.Checkpoint(ctx); err != nil {
					return Message{}, err
				}
				return answer(ctx, request)
			}
			findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: busy})
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range []string{DoctorProbeCheckpoints, DoctorProbeHistoryCard} {
				if f := findingOf(t, findings, check); f.State != DoctorStateMatch {
					t.Errorf("%s = %+v", check, f)
				}
			}
		})
	}
}

// A book on a substrate that serves no anchors answers no one, so neither
// view promises records, whatever the policy.
func TestDoctorUnanchoredSubstrate(t *testing.T) {
	book := scittBook(t)
	mustAppend(t, book, observation("deal-1", "a"))
	findings, err := book.Doctor(context.Background(), DoctorOptions{Policy: policyWith("peers")})
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []string{DoctorStrangerView, DoctorIdentifiedView} {
		if f := findingOf(t, findings, check); !strings.HasPrefix(f.Detail, "refusals only") {
			t.Errorf("%s = %+v", check, f)
		}
	}
	if f := findingOf(t, findings, DoctorCheckpoint); f.State != DoctorStateMissing || !strings.Contains(f.Detail, "not a Checkpointed Local Log") {
		t.Errorf("checkpoint = %+v", f)
	}
	if f := findingOf(t, findings, DoctorUnsupported); !strings.Contains(f.Detail, "serves no anchors") {
		t.Errorf("unsupported = %+v", f)
	}
}

// A book serving standard_history/1 says so in what an authenticated
// requester receives, whatever the tier, and in what is not refused
// derivation_unsupported.
func TestDoctorReportsStandardHistory(t *testing.T) {
	ctx := context.Background()
	book := standardHistoryBook(t, "person", nil, nil)
	anchorPin(t, book)
	off := SharePolicy{RecordAtCompletion: "off", HistorySegments: "off", Adjudications: "off"}
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: off})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorIdentifiedView); !strings.Contains(f.Detail, "whatever the tier, standard_history/1") {
		t.Errorf("identified view = %+v", f)
	}
	if f := findingOf(t, findings, DoctorUnsupported); !strings.Contains(f.Detail, "other than history_card/1, history_card/2 and standard_history/1 is refused") {
		t.Errorf("unsupported = %+v", f)
	}
	if _, err := book.RegisterDerivation(DerivationDefinition{Document: []byte(`{"for":"carol"}`), Recipient: "carol", Forms: []SubjectKind{SubjectRecord}, Fields: []string{"record_type"}}); err != nil {
		t.Fatal(err)
	}
	if findings, err = book.Doctor(ctx, DoctorOptions{Policy: off}); err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorUnsupported); !strings.Contains(f.Detail, "other than history_card/1, history_card/2, standard_history/1 and the 1 registered here is refused") {
		t.Errorf("unsupported = %+v", f)
	}
	plain := checkpointedBook(t, "plain", 3)
	if findings, err = plain.Doctor(ctx, DoctorOptions{Policy: off}); err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorIdentifiedView); strings.Contains(f.Detail, "standard_history") {
		t.Errorf("identified view = %+v", f)
	}
	if f := findingOf(t, findings, DoctorUnsupported); !strings.Contains(f.Detail, "other than history_card/1 and history_card/2 is refused") {
		t.Errorf("unsupported = %+v", f)
	}
}

// The probe reports the standard_history/1 card a signed requester is
// served, byte for byte what Respond answers, and seals nothing.
func TestDoctorProbeRendersTheStandardCard(t *testing.T) {
	ctx := context.Background()
	book := standardHistoryBook(t, "person", nil, nil)
	pin := anchorPin(t, book)
	policy := DefaultSharePolicy()
	size := book.Size()

	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	if err != nil {
		t.Fatal(err)
	}
	if book.Size() != size {
		t.Fatalf("doctor --probe sealed records: %d -> %d", size, book.Size())
	}
	f := findingOf(t, findings, DoctorProbeStandardCard)
	if f.State != DoctorStateMatch || !strings.Contains(f.Detail, "window 3 months, 2 deals counted") {
		t.Fatalf("finding = %+v", f)
	}
	for _, tier := range []string{"off", "counterparties", "peers"} {
		served := mustEnvelope(t, askStandardHistory(t, book, "carol", tier, pin))
		if !bytes.Equal(f.Card, served.Artifact) {
			t.Fatalf("the probe's card differs from the one served under %s:\n%s\n%s", tier, f.Card, served.Artifact)
		}
	}
	if !slices.Equal(f.Records, []string{pin}) {
		t.Errorf("records = %v, want the latest checkpoint %s", f.Records, pin)
	}
	// The unsigned probe still reports the history card alongside it.
	if g := findingOf(t, findings, DoctorProbeHistoryCard); g.State != DoctorStateMatch {
		t.Errorf("history card = %+v", g)
	}
}

// Without a checkpoint doctor builds nothing and issues none; a book that
// does not serve the card reports no such finding.
func TestDoctorProbeStandardCardEdges(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	book := standardHistoryBook(t, "person", nil, nil)
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorProbeStandardCard); f.State != DoctorStateNotChecked || f.Card != nil {
		t.Errorf("no checkpoint: %+v", f)
	}
	if cps, err := book.Checkpoints(ctx); err != nil || len(cps) != 0 {
		t.Fatalf("doctor issued a checkpoint: %v %v", cps, err)
	}
	plain := checkpointedBook(t, "plain-card", 4)
	if findings, err = plain.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(plain, policy)}); err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Check == DoctorProbeStandardCard {
			t.Errorf("a book that does not serve the card reports %+v", f)
		}
	}
	// Without Probe the card is not built.
	book2 := standardHistoryBook(t, "person", nil, nil)
	anchorPin(t, book2)
	if findings, err = book2.Doctor(ctx, DoctorOptions{Policy: policy}); err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Check == DoctorProbeStandardCard {
			t.Errorf("no Probe, yet %+v", f)
		}
	}
}

// On a substrate that serves no anchors the card finding says so, not that
// a checkpoint is missing.
func TestDoctorProbeStandardCardUnanchoredSubstrate(t *testing.T) {
	cfg := newFixture(t, "book-sh-scitt", 1).config(t)
	if err := cfg.Substrate.Release(); err != nil {
		t.Fatal(err)
	}
	substrate, err := NewSCITTReceiptSubstrate("ts.example", &fakeTransparencyService{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Substrate = substrate
	cfg.CardDerivations = map[string]CardDerivation{DerivationStandardHistory: testDerivation("person", nil)}
	book, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = book.Release() })
	policy := DefaultSharePolicy()
	findings, err := book.Doctor(context.Background(), DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorProbeStandardCard); f.State != DoctorStateNotChecked || !strings.Contains(f.Detail, "not a Checkpointed Local Log") {
		t.Errorf("finding = %+v", f)
	}
}

// The probe asks history_card/2, never the retired history_card/1 (Steven's
// simplification ruling, Q3), and verifies the sampled card a stranger is
// served, on a book with more checkpoints than a non-default window under
// the probe's size-one freshness floor.
func TestDoctorProbeAsksHistoryCard2(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	book := cardBook(t, 2, 6)
	cps, err := book.Checkpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	served := strangerTransport(book, policy)
	recording := func(ctx context.Context, request Message) (Message, error) {
		read := readRequest(request)
		if read.reason != "" {
			t.Fatalf("the probe sent an unreadable request: %s", read.reason)
		}
		asked = append(asked, string(read.request.Subject.Kind)+"/"+read.request.Derivation)
		return served(ctx, request)
	}
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: recording})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"checkpoints/", "checkpoints/" + DerivationHistoryCard2}; !slices.Equal(asked, want) {
		t.Fatalf("the probe asked %v, want %v", asked, want)
	}
	f := findingOf(t, findings, DoctorProbeHistoryCard)
	if f.State != DoctorStateMatch || !slices.Equal(f.Records, []string{anchorDigest(cps[len(cps)-1])}) || !strings.Contains(f.Detail, "history_card/2 is answered") {
		t.Fatalf("probe = %+v, want a history_card/2 match at the latest of %d checkpoints", f, len(cps))
	}
}

// A history_card/2 answer that is signed and digested correctly but drops a
// sampled entry is caught by the card check, not the envelope check.
func TestDoctorProbeCatchesABrokenHistoryCard2(t *testing.T) {
	ctx := context.Background()
	policy := DefaultSharePolicy()
	book := cardBook(t, 2, 6)
	served := strangerTransport(book, policy)
	tampering := func(ctx context.Context, request Message) (Message, error) {
		reply, err := served(ctx, request)
		if err != nil || readRequest(request).request.Derivation != DerivationHistoryCard2 {
			return reply, err
		}
		return reply2Tampered(t, book, Staple{Reply: Reply{Message: reply}}).Message, nil
	}
	findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: tampering})
	if err != nil {
		t.Fatal(err)
	}
	if f := findingOf(t, findings, DoctorProbeCheckpoints); f.State != DoctorStateMatch {
		t.Errorf("checkpoints probe = %+v", f)
	}
	f := findingOf(t, findings, DoctorProbeHistoryCard)
	if f.State != DoctorStateMismatch || !strings.Contains(f.Detail, "history_card/2 fails verification") || !strings.Contains(f.Detail, "position_missing") {
		t.Fatalf("probe of a broken card = %+v, want a card-check mismatch", f)
	}
}

// The cases the Rust doctor gives the same findings for
// (testdata/doctor/README.md).
func TestDoctorSharedCases(t *testing.T) {
	type delivery struct {
		Witness string `json:"witness"`
		Older   bool   `json:"older"`
		Receipt bool   `json:"receipt"`
	}
	type finding struct {
		Check   string   `json:"check"`
		State   string   `json:"state"`
		Detail  string   `json:"detail"`
		Records []string `json:"records,omitempty"`
	}
	type scenario struct {
		Name         string `json:"name"`
		Observations int    `json:"observations"`
		// CheckpointCovers is how many records the checkpoint covers, which
		// includes any a checkpoint commits itself; zero is no checkpoint.
		CheckpointCovers uint64       `json:"checkpoint_covers,omitempty"`
		Unchecked        [][]string   `json:"unchecked,omitempty"`
		Policy           *SharePolicy `json:"policy,omitempty"`
		Bindings         []string     `json:"bindings,omitempty"`
		Witnesses        []delivery   `json:"witnesses,omitempty"`
		Probe            bool         `json:"probe,omitempty"`
		Findings         []finding    `json:"findings"`
	}
	const path = "testdata/doctor/cases.json"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A probe case compares the probe's findings alone: its book answers
	// under a disclosure pack, whose other rows are Go's only.
	type probeCase struct {
		Name            string    `json:"name"`
		Checkpoints     int       `json:"checkpoints"`
		StrangerAnswers []string  `json:"stranger_answers"`
		Findings        []finding `json:"findings"`
	}
	var file struct {
		Cases      []scenario  `json:"cases"`
		ProbeCases []probeCase `json:"probe_cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 || len(file.ProbeCases) == 0 {
		t.Fatal("no cases")
	}
	write := os.Getenv("EB_WRITE_DOCTOR_VECTORS") == "1"
	ctx := context.Background()
	for i, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			book := newFixture(t, fmt.Sprintf("shared-%d", i), byte(20+i)).open(t)
			for n := range c.Observations {
				mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: fmt.Sprintf("deal-%d", n)})
			}
			signer := KeyID(book.signer)
			names := []string{signer, "{signer}"}
			var opts DoctorOptions
			if c.CheckpointCovers > 0 {
				if _, err := book.Checkpoint(ctx); err != nil {
					t.Fatal(err)
				}
				cps, err := book.Checkpoints(ctx)
				if err != nil {
					t.Fatal(err)
				}
				latest := cps[len(cps)-1]
				if latest.Entries != c.CheckpointCovers {
					t.Fatalf("the checkpoint covers %d records, the case says %d", latest.Entries, c.CheckpointCovers)
				}
				names = append(names, anchorDigest(latest), "{anchor}")
				for _, w := range c.Witnesses {
					size := latest.TreeSize
					if w.Older {
						size--
					}
					opts.Witnesses = append(opts.Witnesses, DoctorWitness{Witness: w.Witness, TreeSize: size, Receipt: w.Receipt})
				}
			}
			for n, properties := range c.Unchecked {
				statement, err := json.Marshal(ResponseStatement{RequestDigest: strings.Repeat("a", 64), Outcome: OutcomeArtifact, NotChecked: properties})
				if err != nil {
					t.Fatal(err)
				}
				record := mustAppend(t, book, Entry{RecordType: RecordTypeResponse, EpistemicType: ObservedEvent, Statement: statement})
				names = append(names, record.RecordID, fmt.Sprintf("{answer %d}", n+1))
			}
			opts.Policy = DefaultSharePolicy()
			if c.Policy != nil {
				opts.Policy = *c.Policy
			}
			for _, b := range c.Bindings {
				text := strings.ReplaceAll(b, "{signer}", signer)
				opts.ControllerBindings = append(opts.ControllerBindings, json.RawMessage(text))
				if !strings.Contains(b, "{signer}") {
					continue
				}
				var fields map[string]any
				if err := json.Unmarshal([]byte(text), &fields); err != nil {
					t.Fatal(err)
				}
				delete(fields, "sigs")
				body, err := canonical.JCS(fields)
				if err != nil {
					t.Fatal(err)
				}
				names = append(names, digestBytes(body), "{binding}")
			}
			if c.Probe {
				opts.Probe = strangerTransport(book, opts.Policy)
			}
			findings, err := book.Doctor(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			replace := strings.NewReplacer(names...)
			got := []finding{}
			for _, f := range findings {
				g := finding{Check: f.Check, State: f.State, Detail: replace.Replace(f.Detail)}
				for _, r := range f.Records {
					g.Records = append(g.Records, replace.Replace(r))
				}
				got = append(got, g)
			}
			if write {
				file.Cases[i].Findings = got
				return
			}
			if !reflect.DeepEqual(got, c.Findings) {
				t.Errorf("findings differ\n got %+v\nwant %+v", got, c.Findings)
			}
		})
	}
	for i, c := range file.ProbeCases {
		t.Run(c.Name, func(t *testing.T) {
			cfg := newFixture(t, fmt.Sprintf("probe-%d", i), byte(60+i)).config(t)
			cfg.Responder = ResponderPolicy{Pack: hostPack(t, func(p *DisclosurePack) { p.Tiers.Stranger.Answers = slices.Clone(c.StrangerAnswers) })}
			book, err := Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = book.Release() })
			var anchor string
			for n := range c.Checkpoints {
				mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: fmt.Sprintf("deal-%d", n)})
				cp, err := book.Checkpoint(ctx)
				if err != nil {
					t.Fatal(err)
				}
				anchor = anchorDigest(cp)
			}
			policy := DefaultSharePolicy()
			findings, err := book.Doctor(ctx, DoctorOptions{Policy: policy, Probe: strangerTransport(book, policy)})
			if err != nil {
				t.Fatal(err)
			}
			got := []finding{}
			for _, f := range findings {
				if f.Check != DoctorProbeCheckpoints && f.Check != DoctorProbeHistoryCard {
					continue
				}
				g := finding{Check: f.Check, State: f.State, Detail: f.Detail}
				for _, r := range f.Records {
					g.Records = append(g.Records, strings.ReplaceAll(r, anchor, "{anchor}"))
				}
				got = append(got, g)
			}
			if write {
				file.ProbeCases[i].Findings = got
				return
			}
			if !reflect.DeepEqual(got, c.Findings) {
				t.Errorf("findings differ\n got %+v\nwant %+v", got, c.Findings)
			}
		})
	}
	if write {
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A probe sends a nonce of its own, over one the request already carries.
func TestDoctorProbeSendsItsOwnNonce(t *testing.T) {
	book, _ := linkedBook(t)
	const carried = "00112233445566778899aabbccddeeff"
	var sent struct {
		Nonce string `json:"nonce"`
	}
	_, err := probeTarget{book: book}.probe(context.Background(), func(_ context.Context, request Message) (Message, error) {
		require.NoError(t, json.Unmarshal(request.Octets, &sent))
		return Message{}, errors.New("not answered")
	}, DoctorProbeCheckpoints, EvidenceRequest{
		Subject: Subject{Kind: SubjectCheckpoints}, Nonce: carried,
		Coverage: Coverage{ExpectedPin: digestBytes(nil)},
	})
	require.NoError(t, err)
	require.NotEmpty(t, sent.Nonce)
	require.NotEqual(t, carried, sent.Nonce)
}
