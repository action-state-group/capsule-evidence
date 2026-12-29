// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/store"
	"github.com/btcsuite/btcd/btcec/v2"
)

// `commitment publish` is the seller's side of the carriers binding (ECC): it
// signs one evidence-commitment/1 under the profile's own key with the
// profile's History card stapled, and, only after the seller's yes, hands it
// to the carriers the seller names. The reader's rules (V0 to V6) are
// commitment_verify.go and commitment_find.go; the octets written here are
// checked by the same code before anything is written.

const (
	commitmentProfile = "evidence-commitment/1"
	policyProfile     = "disclosure-policy/0"
	ardDescription    = "Answers evidence requests about its own records; verify the commitment, not this entry"
	a2aDescription    = "Points to this agent's signed evidence commitment; verify the commitment, not this entry"
)

var (
	// durationForm is ISO 8601 in days, hours, minutes and seconds, the one
	// form the loop's commitment checker accepts.
	durationForm = regexp.MustCompile(`^P(?:\d+D)?(?:T(?:\d+H)?(?:\d+M)?(?:\d+S)?)?$`)
	tokenForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9_./:+-]*$`)
	classForm    = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z0-9][a-z0-9_./-]*$`)
	// publisherForm is a fully qualified domain name (ARD Appendix C).
	publisherForm = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
)

// publishInput is what `commitment publish` read, checked.
type publishInput struct {
	Staple []byte
	// Card, when set, is the history_card/2 reply the profile's own evidence
	// store made, in place of Staple.
	Card []byte
	// Seed is the profile's own signing key: it signs the commitment, and the
	// card's responder must be its public key.
	Seed ed25519.PrivateKey
	// CheckpointKey is the public key of the log the card's checkpoints are
	// signed by, 64 lowercase hex.
	CheckpointKey              string
	Community                  string
	NodeID                     string
	Endpoint                   string
	Bindings, Subjects, Derivs []string
	PredicateClasses           []string
	HumanGated                 bool
	AnswersWithin              string
	ShareDealHalf              string
	MailboxKey                 *btcec.PrivateKey
	Relays                     []string
	Now                        time.Time
	// CommitmentURI is where the seller serves the commitment octets (https:).
	CommitmentURI string
	ARDEntry      json.RawMessage
	WantA2A       bool
	WantAnnounce  bool
	// AnnounceURIOnly leaves the octets out of the Nostr event (ECC §5.3,
	// Size): the event then carries the r tag alone.
	AnnounceURIOnly bool
	// stapled is the stapled card's derivation, set from the staple itself.
	stapled string
}

// publishPlan is everything the verb builds before it writes or sends
// anything.
type publishPlan struct {
	Commitment []byte
	Policy     []byte
	NodeID     string
	KeyID      string
	Digest     string
	Stream     string
	ARDEntry   json.RawMessage
	A2AEntry   json.RawMessage
	Announce   *nostrEvent
}

// printedCardStaple is a staple as a plugin's staple command prints it: {derivation,
// staple: {request, reply}}.
type printedCardStaple struct {
	Derivation string `json:"derivation"`
	Staple     *struct {
		Request json.RawMessage `json:"request"`
		Reply   json.RawMessage `json:"reply"`
	} `json:"staple"`
}

// stapledReply reads the card's reply octets from a printed staple. They are
// the exact octets the responder signed over, with the printer's HTML escapes
// read back (printedOctets), and the card's derivation, history_card/1 or
// history_card/2. Nothing else of the staple is kept: the commitment has no
// member for the request (a verifier sees request_binding NOT_PRESENT, as for
// any commitment).
func stapledReply(raw []byte) (octets []byte, derivation string, err error) {
	var f printedCardStaple
	if err := json.Unmarshal(raw, &f); err != nil || f.Staple == nil || len(f.Staple.Reply) == 0 {
		return nil, "", InputError("--staple is a printed staple, {derivation, staple: {request, reply}}, of a history_card/1 or history_card/2")
	}
	if !isStapleCard(f.Derivation) {
		return nil, "", InputError("--staple holds a " + f.Derivation + " staple; a commitment staples history_card/1 or history_card/2")
	}
	text, ok := printedOctets(f.Staple.Reply)
	if !ok {
		return nil, "", InputError("--staple's reply is not JSON")
	}
	return []byte(text), f.Derivation, nil
}

// cardOf reads the stapled reply as a history_card/1 or history_card/2 envelope signed by key:
// the same key that signs the commitment, so one key stands behind both. It
// returns the card's stream, its newest checkpoint statement and the key that
// statement is signed by: the card's checkpoint key.
func cardOf(octets []byte, key string) (derivation, stream string, latest []byte, checkpointKey string, err error) {
	reply, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: octets, MediaType: evidencerequest.MediaTypeJSON})
	if err != nil || reply.Envelope == nil {
		return "", "", nil, "", InputError("--staple's reply is not an evidence envelope")
	}
	if reply.Envelope.Responder != key {
		return "", "", nil, "", InputError("the card is signed by " + reply.Envelope.Responder + ", not by this profile's signing key " + key + ": a commitment and its card are signed by one key")
	}
	if err := reply.Envelope.Verify(); err != nil {
		return "", "", nil, "", InputError("the card's envelope signature does not verify: " + err.Error())
	}
	chain, ok := chainOf(octets)
	if !ok || len(chain.Statements) == 0 {
		return "", "", nil, "", InputError("--staple's reply is not a well-formed history_card/1 or history_card/2")
	}
	last := len(chain.Statements) - 1
	return chain.Derivation, chain.Stream, chain.Statements[last], chain.Parsed[last].KeyID, nil
}

// card is the history card's reply octets and derivation: the store's own
// (in.Card), or the printed staple's.
func (in publishInput) card() ([]byte, string, error) {
	if in.Card != nil {
		return in.Card, store.DerivationHistoryCard2, nil
	}
	return stapledReply(in.Staple)
}

// ownHistoryCard is the reply octets of the history_card/2 the profile's
// evidence store answers its own request with.
func ownHistoryCard(ctx context.Context, p Profile) (card []byte, err error) {
	err = withStore(ctx, p, func(s *storeLog) error {
		if err := s.completeHistory(ctx); err != nil {
			return err
		}
		staple, err := s.book.Staple(ctx, store.DerivationHistoryCard2)
		card = staple.Reply.Octets
		return err
	})
	return card, err
}

// checkPublishInput refuses the members a loop checker would refuse of what
// the caller set.
func checkPublishInput(in publishInput) error {
	switch {
	case !tokenForm.MatchString(in.Community):
		return InputError("--community is a lowercase token, such as acme-loop")
	case !lowerHex64.MatchString(in.NodeID):
		return InputError("--node-id is 64 lowercase hex characters")
	case !durationForm.MatchString(in.AnswersWithin) || in.AnswersWithin == "P" || strings.HasSuffix(in.AnswersWithin, "T"):
		return InputError("--answers-within is an ISO 8601 duration in days, hours, minutes or seconds, such as PT24H")
	case strings.TrimSpace(in.Endpoint) == "":
		return InputError("--endpoint is not empty")
	case in.ShareDealHalf != "" && in.ShareDealHalf != "counterparty":
		return InputError("--share-deal-half is counterparty, or left out")
	case len(in.PredicateClasses) == 0:
		return InputError("--predicate-class is needed at least once: lcap.predicate_classes is a non-empty list")
	case !slices.Contains(in.Derivs, in.stapled):
		return InputError("--derivation must include " + in.stapled + ": the commitment staples that card")
	case !slices.ContainsFunc(in.Subjects, func(s string) bool { return subjectInScope(evidencerequest.SubjectKind(s)) }):
		return InputError("--subject must include checkpoints or full_history: the stapled history card is asked over one of them")
	case countLike(in.Endpoint):
		return InputError("--endpoint is not a number: a commitment carries no counts")
	}
	for name, values := range map[string][]string{"--binding": in.Bindings, "--subject": in.Subjects, "--derivation": in.Derivs} {
		if len(values) == 0 {
			return InputError(name + " needs at least one value" + bindingExample(name))
		}
		for _, v := range values {
			if !tokenForm.MatchString(v) || countLike(v) {
				return InputError(name + " values are lowercase names, such as acme/respond, and not numbers")
			}
		}
	}
	for _, class := range in.PredicateClasses {
		if !classForm.MatchString(class) {
			return InputError("--predicate-class is <class>:<name>, such as performed:counterparty_half")
		}
	}
	if (in.MailboxKey == nil) != (len(in.Relays) == 0) {
		return InputError("--mailbox-key and --nostr-relay go together: a mailbox key without relays cannot be reached, and relays without a key address nobody")
	}
	if len(in.Relays) > 0 {
		if err := checkRelayList(in.Relays); err != nil {
			return InputError("--nostr-relay: " + err.Error())
		}
	}
	return nil
}

// countLike is a value that reads as a decimal number: the commitment carries
// no counts, so the loop's checker refuses a number or a digit-only string in
// any member (a member name or a value).
func countLike(v string) bool {
	return v != "" && strings.Trim(v, "0123456789") == ""
}

// decodeObject reads a JSON object keeping every number exactly, so a file
// the seller owns is rewritten without changing a value that is not ours.
func decodeObject(raw []byte, dst any) error {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value, or text after the object")
	}
	return nil
}

// signedWith signs doc with Ed25519 over its JCS form without sig and returns
// the served octets with sig added.
func signedWith(doc any, key ed25519.PrivateKey) ([]byte, error) {
	m, ok := doc.(map[string]any)
	if !ok || m == nil {
		return nil, errors.New("not a JSON object")
	}
	body := maps.Clone(m)
	delete(body, "sig")
	signed, err := canonical.JCS(body)
	if err != nil {
		return nil, err
	}
	body["sig"] = map[string]any{"alg": "Ed25519", "canon": "jcs", "value": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, signed))}
	return dumped(body)
}

// dumped is the octets a document is served as: indented JSON with sorted
// members and a closing newline. A digest is taken over these exact bytes.
func dumped(doc any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// disclosureMember is the disclosure policy's `policy` member, a
// disclosure-pack/0: strangers are answered the stapled card, and a
// counterparty the deal half when shareDealHalf says so. capsule-evidence owns
// the mapping from these two switches (the profile's §7 table) and the refusals
// a signer applies.
func disclosureMember(stapled, shareDealHalf string) (json.RawMessage, error) {
	switches := map[string]any{"stranger_safe": []string{stapled}}
	if shareDealHalf != "" {
		switches["share_deal_half"] = shareDealHalf
	}
	raw, err := json.Marshal(switches)
	if err != nil {
		return nil, err
	}
	reading, err := store.ReadEarlierPolicy(raw, store.EarlierDefinitions{})
	if err != nil {
		return nil, err
	}
	pack, err := reading.Pack()
	if err != nil {
		return nil, err
	}
	if err := pack.Adoptable(nil); err != nil {
		return nil, err
	}
	return json.Marshal(pack)
}

// buildPublishPlan signs the commitment and its policy, then builds the
// carrier entries; nothing is written or sent. The signed octets are checked
// by the reader's own V2 and V3 before they are returned.
func buildPublishPlan(in publishInput) (publishPlan, error) {
	public, ok := in.Seed.Public().(ed25519.PublicKey)
	if !ok {
		return publishPlan{}, InputError("the signing key is not an Ed25519 key")
	}
	keyID := hex.EncodeToString(public)
	card, cardDerivation, err := in.card()
	if err != nil {
		return publishPlan{}, err
	}
	in.stapled = cardDerivation
	if len(in.Derivs) == 0 {
		in.Derivs = []string{cardDerivation}
	}
	cardOwn, stream, latest, cardCheckpointKey, err := cardOf(card, keyID)
	if err != nil {
		return publishPlan{}, err
	}
	// The printed label is the staple file's text; the card's own derivation
	// is what the commitment and its policy must name.
	if cardOwn != cardDerivation {
		return publishPlan{}, InputError("--staple is labelled " + cardDerivation + " but its card is " + cardOwn)
	}
	// The commitment names the key the card's checkpoints are signed by, so an
	// asker checks the card under it. A key given by the caller must be that
	// one: naming another would publish a commitment its own card fails under.
	if in.CheckpointKey != "" && in.CheckpointKey != cardCheckpointKey {
		return publishPlan{}, InputError("the checkpoint key " + in.CheckpointKey + " is not the key the card's checkpoints are signed by (" + cardCheckpointKey + "): leave --checkpoint-key out, and check the profile's checkpoint.signing")
	}
	in.CheckpointKey = cardCheckpointKey
	in.NodeID = cmp.Or(in.NodeID, keyID)
	in.Endpoint = cmp.Or(in.Endpoint, "book:"+stream)
	if err := checkPublishInput(in); err != nil {
		return publishPlan{}, err
	}
	checkpointKey, err := hex.DecodeString(in.CheckpointKey)
	if err != nil {
		return publishPlan{}, InputError("the card's checkpoint key is 64 lowercase hex characters")
	}
	checkpointSPKI, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(checkpointKey))
	if err != nil {
		return publishPlan{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return publishPlan{}, err
	}
	policyRaw, err := disclosureMember(cardDerivation, in.ShareDealHalf)
	if err != nil {
		return publishPlan{}, err
	}
	var policy map[string]any
	if err := decodeObject(policyRaw, &policy); err != nil {
		return publishPlan{}, err
	}
	policyOctets, err := signedWith(map[string]any{"profile": policyProfile, "key_id": keyID, "policy": policy}, in.Seed)
	if err != nil {
		return publishPlan{}, err
	}
	ask := map[string]any{"endpoint": in.Endpoint, "bindings": strs(in.Bindings)}
	if in.MailboxKey != nil {
		ask["nostr"] = map[string]any{"mailbox_key": nostrPublicKey(in.MailboxKey), "relays": strs(in.Relays)}
	}
	classes := in.PredicateClasses
	if classes == nil {
		classes = []string{}
	}
	doc := map[string]any{
		"profile":   commitmentProfile,
		"node_id":   in.NodeID,
		"key_id":    keyID,
		"spki":      base64.StdEncoding.EncodeToString(der),
		"issued_at": in.Now.UTC().Format("2006-01-02T15:04:05Z"),
		"ask":       ask,
		"answers":   map[string]any{"subjects": strs(in.Subjects), "derivations": strs(in.Derivs)},
		"lcap": map[string]any{
			"policy_digest":     BytesDigest(policyOctets),
			"policy_uri":        "policies/" + in.NodeID + ".json",
			"predicate_classes": strs(classes),
		},
		"checkpoint":     map[string]any{"sha256": BytesDigest(latest), "bytes": base64.StdEncoding.EncodeToString(latest)},
		"human_gated":    in.HumanGated,
		"answers_within": in.AnswersWithin,
		"history_cards": []any{map[string]any{
			"stream":         stream,
			"community":      in.Community,
			"checkpoint_key": base64.RawURLEncoding.EncodeToString(checkpointSPKI),
			"derivation":     cardDerivation,
			"sha256":         BytesDigest(card),
			"bytes":          base64.StdEncoding.EncodeToString(card),
		}},
	}
	octets, err := signedWith(doc, in.Seed)
	if err != nil {
		return publishPlan{}, err
	}
	// The reader's own V2 and V3: what is written is what `commitment find`
	// accepts.
	if checked := checkCommitmentOctets(octets); checked.Refused != "" {
		return publishPlan{}, fmt.Errorf("the commitment built does not pass the reader's %s: %s", checked.Refused, checked.Detail)
	}
	plan := publishPlan{Commitment: octets, Policy: policyOctets, NodeID: in.NodeID, KeyID: keyID, Digest: BytesDigest(octets), Stream: stream}
	if len(in.ARDEntry) > 0 {
		if plan.ARDEntry, err = ardEntryWith(in.ARDEntry, in.CommitmentURI, plan.Digest); err != nil {
			return publishPlan{}, err
		}
	}
	if in.WantA2A {
		if plan.A2AEntry, err = dumped(map[string]any{"uri": a2aCommitmentExtension, "description": a2aDescription, "required": false,
			"params": map[string]any{"commitment_uri": in.CommitmentURI, "commitment_digest": "sha256:" + plan.Digest}}); err != nil {
			return publishPlan{}, err
		}
	}
	if in.WantAnnounce {
		tags := [][]string{{"d", in.NodeID}, {"t", "evidence-commitment"}, {"x", plan.Digest}}
		content := base64.RawURLEncoding.EncodeToString(octets)
		if in.CommitmentURI != "" {
			tags = append(tags, []string{"r", in.CommitmentURI})
		}
		if in.AnnounceURIOnly {
			content = ""
		}
		ev, err := signNostrEvent(in.MailboxKey, nostrAnnounceKind, tags, content, in.Now.Unix())
		if err != nil {
			return publishPlan{}, err
		}
		plan.Announce = &ev
	}
	return plan, nil
}

func strs(v []string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}

// ardEntryWith is the seller's own listing entry with the commitment pointer
// added (ECC §5.1) and its identity aligned with its publisher (ARD §4.5.1).
// The seller's entry is otherwise left as it is: a listing is the seller's.
func ardEntryWith(listingRaw json.RawMessage, uri, digest string) (json.RawMessage, error) {
	var listing map[string]any
	if err := decodeObject(listingRaw, &listing); err != nil {
		return nil, err
	}
	ident, _ := listing["identifier"].(string)
	parts := strings.Split(ident, ":")
	if len(parts) < 4 || parts[0] != "urn" || parts[1] != "air" || !publisherForm.MatchString(parts[2]) {
		return nil, InputError("--ard-entry's identifier is urn:air:<publisher>:...: its publisher is a fully qualified domain name (ARD §4.5.1)")
	}
	publisher := parts[2]
	entry := maps.Clone(listing)
	manifest, _ := entry["trustManifest"].(map[string]any)
	if manifest == nil {
		manifest = map[string]any{}
	} else {
		manifest = maps.Clone(manifest)
	}
	if id, present := manifest["identity"]; present && id != publisher {
		return nil, InputError(fmt.Sprintf("--ard-entry's trustManifest.identity is %v but its publisher is %s: they must name the same domain (ARD §4.5.1)", id, publisher))
	}
	manifest["identity"] = publisher
	var attestations []any
	for _, a := range asList(manifest["attestations"]) {
		if o, ok := a.(map[string]any); ok && slices.Contains(commitmentProfiles, fmt.Sprint(o["type"])) {
			continue // the commitment's own entry is rewritten, not repeated
		}
		attestations = append(attestations, a)
	}
	manifest["attestations"] = append(attestations, map[string]any{
		"type": commitmentProfile, "uri": uri, "mediaType": "application/json", "digest": "sha256:" + digest, "description": ardDescription})
	entry["trustManifest"] = manifest
	tags := asList(entry["tags"])
	if !slices.Contains(tags, any("evidence-request")) {
		tags = append(tags, "evidence-request")
	}
	entry["tags"] = tags
	return dumped(entry)
}

// hasPointer is whether one of the pointers is the entry's attestation.
func hasPointer(pointers []commitmentPointer, entry jsonVal) bool {
	attestations, _ := entry.at("trustManifest").at("attestations").list()
	for _, a := range attestations {
		for _, p := range pointers {
			if a.strAt("uri") == p.URI && a.strAt("digest") == "sha256:"+p.Digest {
				return true
			}
		}
	}
	return false
}

func asList(v any) []any {
	list, _ := v.([]any)
	return list
}

// mergeARDFile writes the entry into the seller's own ard.json, replacing the
// entry with the same identifier or adding it. ARD §5.1 holds the entries
// under "entries"; a file that holds them under "resources" keeps that name.
func mergeARDFile(path string, entryRaw json.RawMessage) error {
	var entry map[string]any
	if err := decodeObject(entryRaw, &entry); err != nil {
		return err
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if err = decodeObject(raw, &doc); err != nil {
			return InputError(path + " is not a JSON object")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	member := "entries"
	if _, ok := doc["resources"]; ok {
		if _, ok := doc["entries"]; !ok {
			member = "resources"
		}
	}
	list := asList(doc[member])
	replaced := false
	for i, e := range list {
		if o, ok := e.(map[string]any); ok && o["identifier"] == entry["identifier"] {
			list[i], replaced = entry, true
		}
	}
	if !replaced {
		list = append(list, entry)
	}
	doc[member] = list
	out, err := dumped(doc)
	if err != nil {
		return err
	}
	// The entry written must read back as the pointer it was made to be. Only
	// the entry is judged: another entry of the seller's that the reader
	// refuses is the seller's to fix and does not stop this one.
	alone, err := dumped(map[string]any{"entries": []any{entry}})
	if err != nil {
		return err
	}
	if pointers, failures := directoryPointers(alone); len(failures) > 0 || !hasPointer(pointers, jsonVal{entry}) {
		return InputError(fmt.Sprintf("the entry would not read back as a commitment entry (%v): nothing is written", failures))
	}
	return writeFileAtomic(path, ".capsulectl-*", out, 0o644)
}

// mergeA2ACard writes the commitment extension entry into the card file's
// capabilities.extensions, replacing the commitment entry that is there. The
// evidence-request entry is never touched (ECC §5.2).
func mergeA2ACard(path string, entryRaw json.RawMessage) error {
	var entry map[string]any
	if err := decodeObject(entryRaw, &entry); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return InputError("--a2a-card: " + err.Error())
	}
	var card map[string]any
	if err := decodeObject(raw, &card); err != nil {
		return InputError(path + " is not a JSON object")
	}
	caps, _ := card["capabilities"].(map[string]any)
	if caps == nil {
		caps = map[string]any{}
	} else {
		caps = maps.Clone(caps)
	}
	var extensions []any
	for _, e := range asList(caps["extensions"]) {
		if o, ok := e.(map[string]any); ok && o["uri"] == a2aCommitmentExtension {
			continue
		}
		extensions = append(extensions, e)
	}
	caps["extensions"] = append(extensions, entry)
	card["capabilities"] = caps
	out, err := dumped(card)
	if err != nil {
		return err
	}
	// A card whose evidence-request entry carries a commitment member is
	// refused by the reader (ECC §6, V0), and so is not written.
	if pointers, failures := a2aPointers(out); len(failures) > 0 || len(pointers) != 1 {
		return InputError(fmt.Sprintf("%s would not read back as a commitment extension (%v): nothing is written", path, failures))
	}
	return writeFileAtomic(path, ".capsulectl-*", out, 0o644)
}

// writeFileAtomic writes beside the target and renames over it, so a reader
// never sees half a file.
func writeFileAtomic(path, pattern string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(f.Name(), mode); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// bindingExample says what a --binding value looks like, since the core has no
// default binding: a default would put one library's name into every signed
// commitment (capsule-cli#428).
func bindingExample(flag string) string {
	if flag == "--binding" {
		return ", such as acme/respond"
	}
	return ""
}
