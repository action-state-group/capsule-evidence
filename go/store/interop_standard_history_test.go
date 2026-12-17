// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// standard_history/1 (evidencebook#157): a stranger gets history_card/1, a
// signed asker gets the card a host registered. What the card says and how it
// checks belongs to the host that registers its derivation; these tests keep
// the store's part: the gate, the anchor, the records a derivation is given,
// the reply envelope and the seal.

var testPolicyDigest = digestBytes([]byte("policy v1"))

// testCard is the fake derivation's card: a JCS object that depends only on
// the derivation's input, as a host's card must.
func testCard(kind string, in DeriveInput) ([]byte, error) {
	deals := 0
	for _, r := range in.Records {
		if r.Header.RecordType == "deal_terms" {
			deals++
		}
	}
	return evidencerequest.EncodeJCS(map[string]any{
		"anchor": in.Anchor, "anchor_time": in.AnchorTime, "first_checkpoint_time": in.FirstCheckpointTime,
		"derivation": DerivationStandardHistory, "holder_kind": kind, "policy": testPolicyDigest,
		"deals": strconv.Itoa(deals), "records": strconv.Itoa(len(in.Records)),
	})
}

// testDerivation is a host's registration over testCard. What the host was
// given is kept in seen.
func testDerivation(kind string, seen *[][]Record) CardDerivation {
	return CardDerivation{
		Derive: func(_ context.Context, in DeriveInput) ([]byte, error) {
			if seen != nil {
				*seen = append(*seen, in.Records)
			}
			return testCard(kind, in)
		},
		Compare: func(card, policy []byte) (CompareResult, error) {
			return CompareResult{Window: "3 months", Counted: 2}, nil
		},
	}
}

// standardHistoryBook opens a book that serves standard_history/1 through
// the fake derivation for holder kind, or serves none when kind is empty.
func standardHistoryBook(t *testing.T, kind string, seen *[][]Record, cfg func(*Config)) *Book {
	t.Helper()
	return standardHistoryBookWith(t, map[string]CardDerivation{DerivationStandardHistory: testDerivation(kind, seen)}, kind != "", cfg)
}

// standardHistoryBookWith is standardHistoryBook with the registration given.
func standardHistoryBookWith(t *testing.T, regs map[string]CardDerivation, register bool, cfg func(*Config)) *Book {
	t.Helper()
	f := newFixture(t, "book-sh", 9)
	c := f.config(t)
	if register {
		c.CardDerivations = regs
	}
	if cfg != nil {
		cfg(&c)
	}
	book, err := Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = book.Release() })
	for _, statement := range []string{
		`{"role":"provided","amount":{"value":"2500","assetCode":"USD","assetScale":2},"outcome":"held","happened":"stamped_by_both","disputes":[]}`,
		`{"role":"bought","amount":{"value":"999","assetCode":"USD","assetScale":2},"outcome":"undecided","happened":"receipt_only","disputes":[{"side":"raised","outcome":"open","forum":"rail"}]}`,
		`{"counterparty_class":"shop_preauth","role":"bought","amount":{"value":"120","assetCode":"EUR","assetScale":0},"outcome":"held","happened":"no_record","disputes":[]}`,
	} {
		mustAppend(t, book, Entry{RecordType: "deal_terms", EpistemicType: ProducerClaim, CounterpartyRef: "carol", Statement: json.RawMessage(statement)})
	}
	mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	return book
}

func askStandardHistory(t *testing.T, book *Book, requester, tier, pin string) Reply {
	t.Helper()
	reply, _ := respondWith(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: pin}}),
		RespondOptions{AuthenticatedRequester: requester, Policy: policyWith(tier)})
	return reply
}

func TestStandardHistoryIsAnsweredToSignedRequestersOnly(t *testing.T) {
	var seen [][]Record
	book := standardHistoryBook(t, "person", &seen, nil)
	pin := anchorPin(t, book)
	// A stranger has the public questions answered and nothing else.
	mustRefusal(t, askStandardHistory(t, book, "", "peers", pin), ReasonNotAuthorized)
	mustEnvelope(t, respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Derivation: DerivationHistoryCard, Coverage: Coverage{ExpectedPin: pin}}), ""))
	if len(seen) != 0 {
		t.Fatal("the host's inputs were read for a stranger")
	}
	// A signed asker gets the card whatever the tier, and every asker gets
	// the same bytes.
	var card []byte
	for _, tier := range []string{"off", "counterparties", "prospective", "peers"} {
		for _, requester := range []string{"carol", "mallory"} {
			e := mustEnvelope(t, askStandardHistory(t, book, requester, tier, pin))
			if len(e.Verification) != 0 || len(e.VerificationContent) != 0 {
				t.Fatal("a card carries verification material")
			}
			if e.Derivation != DerivationStandardHistory {
				t.Fatal("the envelope signs another derivation")
			}
			if card == nil {
				card = e.Artifact
			} else if !bytes.Equal(card, e.Artifact) {
				t.Fatalf("%s under %s got another card", requester, tier)
			}
		}
	}
	var got map[string]any
	if err := json.Unmarshal(card, &got); err != nil {
		t.Fatal(err)
	}
	if got["holder_kind"] != "person" || got["anchor"] != pin || got["derivation"] != DerivationStandardHistory {
		t.Fatalf("card head %v", got)
	}
	// The host read the servable records the anchor covers, and only those.
	kinds := map[string]int{}
	for _, r := range seen[0] {
		kinds[r.Header.RecordType]++
	}
	if kinds["deal_terms"] != 3 || kinds["observation"] != 1 {
		t.Fatalf("the host was given %v", kinds)
	}
	for _, records := range seen {
		for _, r := range records {
			if r.Header.RecordType == RecordTypeRequestAnswered {
				t.Fatal("the host was given the responder's own bookkeeping")
			}
		}
	}
}

// Without a registration the token is not served; a registration the card
// cannot be derived from is an error, never an answer; one that returns bytes
// that are not one JCS object is refused; and the item cap, which bounds
// record lists, does not decline a card.
func TestStandardHistoryConfiguration(t *testing.T) {
	t.Run("not served", func(t *testing.T) {
		book := standardHistoryBook(t, "", nil, nil)
		mustRefusal(t, askStandardHistory(t, book, "carol", "peers", anchorPin(t, book)), ReasonDerivationUnsupported)
		manifest, err := book.Manifest(ManifestOptions{Bindings: []string{BindingStream}})
		if err != nil || bytes.Contains(manifest, []byte(DerivationStandardHistory)) {
			t.Fatalf("the manifest lists a derivation the book does not serve: %s %v", manifest, err)
		}
	})
	t.Run("served", func(t *testing.T) {
		book := standardHistoryBook(t, "person", nil, func(c *Config) { c.Responder.MaxAnswerItems = 1 })
		mustEnvelope(t, askStandardHistory(t, book, "carol", "peers", anchorPin(t, book)))
		manifest, err := book.Manifest(ManifestOptions{Bindings: []string{BindingStream}})
		if err != nil || !bytes.Contains(manifest, []byte(`"derivations":["history_card/1","history_card/2","standard_history/1"]`)) {
			t.Fatalf("manifest %s %v", manifest, err)
		}
		// Only over full_history.
		mustRefusal(t, respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectRange, Range: [2]uint64{0, 1}}, Derivation: DerivationStandardHistory, Coverage: fresh()}), "carol"), ReasonNoSuchSubject)
	})
	t.Run("bad derivations", func(t *testing.T) {
		broken := errors.New("policy store unavailable")
		for name, derive := range map[string]func(context.Context, DeriveInput) ([]byte, error){
			"host error":    func(context.Context, DeriveInput) ([]byte, error) { return nil, broken },
			"not JSON":      func(context.Context, DeriveInput) ([]byte, error) { return []byte("card"), nil },
			"not an object": func(context.Context, DeriveInput) ([]byte, error) { return []byte(`[]`), nil },
			"not JCS":       func(context.Context, DeriveInput) ([]byte, error) { return []byte(`{"b":1, "a":2}`), nil },
		} {
			t.Run(name, func(t *testing.T) {
				reg := testDerivation("person", nil)
				reg.Derive = derive
				book := standardHistoryBookWith(t, map[string]CardDerivation{DerivationStandardHistory: reg}, true, nil)
				pin := anchorPin(t, book)
				_, _, err := book.Respond(context.Background(), jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: pin}}),
					RespondOptions{AuthenticatedRequester: "carol", Policy: DefaultSharePolicy()})
				if err == nil || name == "host error" && !errors.Is(err, broken) {
					t.Fatalf("got %v", err)
				}
			})
		}
	})
}

// A requester records the card as an answer whose inclusion it could not
// check (IP P-13).
func TestStandardHistoryIsRecordedByTheRequester(t *testing.T) {
	ctx := context.Background()
	responder := standardHistoryBook(t, "person", nil, nil)
	pin := anchorPin(t, responder)
	requester := newFixture(t, "requester", 31).open(t)
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: pin}}, "book-sh")
	if err != nil {
		t.Fatal(err)
	}
	reply := respondAs(t, responder, sent.Message(), "requester")
	recorded, err := requester.RecordResponse(ctx, sent.RecordID, reply.Message, responderKeys(responder, 9))
	if err != nil {
		t.Fatal(err)
	}
	statement := string(recorded.Header.Statement)
	if !strings.Contains(statement, `"not_checked":["anchor_inclusion"]`) || !strings.Contains(statement, `"outcome":"artifact"`) {
		t.Fatalf("recorded %s", statement)
	}
}

// The card is as of its anchor: the host is given the records the anchor
// covers, never the responder's own bookkeeping even once an anchor covers
// it, and a deal after the anchor changes only a later card.
func TestStandardHistoryIsAsOfItsAnchor(t *testing.T) {
	var seen [][]Record
	book := standardHistoryBook(t, "person", &seen, nil)
	first := anchorPin(t, book)
	before := mustEnvelope(t, askStandardHistory(t, book, "carol", "peers", first)).Artifact
	mustAppend(t, book, Entry{RecordType: "deal_terms", EpistemicType: ProducerClaim, Statement: json.RawMessage(
		`{"role":"provided","amount":{"value":"5","assetCode":"USD","assetScale":0},"outcome":"held","happened":"no_record","disputes":[]}`)})
	// The asking above sealed an evidence_request_answered record; the new
	// anchor covers it.
	second := anchorPin(t, book)
	covered := false
	for _, r := range book.log {
		covered = covered || r.Header.RecordType == RecordTypeRequestAnswered
	}
	if !covered {
		t.Fatal("the book holds no answered record for the new anchor to cover")
	}
	seen = nil
	after := mustEnvelope(t, askStandardHistory(t, book, "carol", "peers", second)).Artifact
	for _, r := range seen[0] {
		if r.Header.RecordType == RecordTypeRequestAnswered || r.Header.RecordType == RecordTypeDisclosure {
			t.Fatalf("the host was given a %s record", r.Header.RecordType)
		}
	}
	if again := mustEnvelope(t, askStandardHistory(t, book, "carol", "peers", first)).Artifact; !bytes.Equal(again, before) {
		t.Fatal("a deal after the anchor changed the card as of it")
	}
	var a, b map[string]any
	if json.Unmarshal(before, &a) != nil || json.Unmarshal(after, &b) != nil {
		t.Fatal("cards do not read")
	}
	if a["deals"] != "3" || b["deals"] != "4" {
		t.Fatalf("deals before %v, after %v", a["deals"], b["deals"])
	}
}
