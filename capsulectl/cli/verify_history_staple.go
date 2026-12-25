// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/ed25519strict"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/spf13/cobra"
)

// A stapled card is read as the derivation it is, history_card/1 (ER §8.1),
// never as a History frame instance and never as standard_history/1: it
// carries no record content and no counts (REGISTRY.md and
// history-frame-v0 §6). The file names it by its own id:
// an evidence-commitment/1 that staples cards, or {history, request, reply}
// with history "history_card/1".
const (
	stapleCommitment = "evidence-commitment/1"
	stapleCard       = "history_card/1"
	// stapleCard2 is the bounded card of ER -05 §8.1.2; its chain check is
	// AAC's (evidencerequest.CheckHistoryCard2), not ours.
	stapleCard2 = evidencerequest.DerivationHistoryCard2
)

// isStapleCard is whether id is a history card derivation this verifier reads.
func isStapleCard(id string) bool { return id == stapleCard || id == stapleCard2 }

// Property statuses are IP v1 §7.1's. A staple has no History properties
// and no counts; these are its own checks.
const (
	statusPass       = "PASS"
	statusFail       = "FAIL"
	statusNotChecked = "NOT_CHECKED"
	statusNotPresent = "NOT_PRESENT"
)

// stapleMustPass are the properties a staple needs before it is ACCEPTED.
// request_binding is NOT_PRESENT for a commitment, which staples the reply
// octets only, so a commitment is never ACCEPTED: it reports what it can and says why.
var stapleMustPass = []string{"envelope_signature", "responder_trust", "request_binding", "card_form", "subject_scope", "checkpoint_anchor", "checkpoint_signature", "checkpoint_key", "checkpoint_consistency"}

// StapleRow is one stapled card's checks, as the report prints them.
type StapleRow struct {
	Stream     string            `json:"stream,omitempty"`
	Properties map[string]string `json:"properties"`
	Findings   []string          `json:"findings"`
}

var lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// stapleKeys reads --counterparty-key and --checkpoint-key. The
// counterparty key is the reader's own input, never read from the staple.
func stapleKeys(c *cobra.Command) (counterparty string, checkpointKeys []string, err error) {
	counterparty, _ = c.Flags().GetString("counterparty-key")
	checkpointKeys, _ = c.Flags().GetStringArray("checkpoint-key")
	for _, k := range append([]string{counterparty}, checkpointKeys...) {
		if k != "" && !lowerHex64.MatchString(k) {
			return "", nil, InputError("--counterparty-key and --checkpoint-key are 64 lowercase hex characters")
		}
	}
	return counterparty, checkpointKeys, nil
}

// verifyStaple reads a stapled history_card/1 or history_card/2 file:
// `verify --history` reads the keys and witness inputs from its flags, then
// checks the staple as StapleVerdict does.
func verifyStaple(c *cobra.Command, raw []byte) (stapleChecked, error) {
	counterparty, ckKeys, err := stapleKeys(c)
	if err != nil {
		return stapleChecked{}, err
	}
	receipts, policy, err := loadWitnessInputs(c)
	if err != nil {
		return stapleChecked{}, err
	}
	given, _ := c.Flags().GetStringArray("also-served")
	return checkStaple(raw, stapleInput{
		counterparty: counterparty, checkpointKeys: ckKeys, receipts: receipts, policy: policy,
		alsoServedGiven: len(given) > 0, alsoServed: func() ([]evidencerequest.Exchange, error) { return alsoServed(c) },
	})
}

// stapleInput is what a staple is checked against, every key from the
// reader and none from the staple (attack F).
type stapleInput struct {
	counterparty   string
	checkpointKeys []string
	receipts       [][]byte
	policy         witness.AnchorWitnessPolicy
	// alsoServedGiven is whether other served copies were named;
	// alsoServed reads them, and is nil when there are none to read.
	alsoServedGiven bool
	alsoServed      func() ([]evidencerequest.Exchange, error)
}

// stapleReport is a staple's report before any check.
func stapleReport() FrameReport {
	return FrameReport{Kind: stapleCard, Findings: []string{}, NotRun: []string{
		"the staple's nonce and freshness (min_freshness) are the reader's policy",
		"no History property and no count: a history card carries neither",
	}}
}

// stapleChecked is a staple's report with its outcome applied
// (stapleOutcome), and each stapled card's derivation in report order.
type stapleChecked struct {
	report      FrameReport
	outcome     error
	derivations []string
}

// checkStaple checks a stapled history_card/1 or history_card/2 file
// against in, with no flag read, for `verify --history` and StapleVerdict:
// the report the verb prints and the outcome it exits with. Its input
// errors name `verify --history`'s flags.
func checkStaple(raw []byte, in stapleInput) (stapleChecked, error) {
	if older := olderProfileIn(raw); older != "" {
		return stapleChecked{}, errOlderProfile(older)
	}
	r, derivations, err := stapleChecks(raw, in)
	if err != nil {
		return stapleChecked{}, err
	}
	checked := stapleChecked{report: r, derivations: derivations}
	if r.Verdict != "ACCEPTED" {
		checked.outcome = stapleOutcome(&checked.report)
	}
	return checked, nil
}

// stapleChecks is checkStaple's report before its outcome.
func stapleChecks(raw []byte, in stapleInput) (r FrameReport, derivations []string, err error) {
	r = stapleReport()
	counterparty, ckKeys, receipts, policy := in.counterparty, in.checkpointKeys, in.receipts, in.policy
	var head struct {
		Profile string  `json:"profile"`
		History string  `json:"history"`
		Request carried `json:"request"`
		Reply   carried `json:"reply"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return r, nil, InputError("--history is not a stapled history card: " + err.Error())
	}
	var anchors []string
	switch {
	case head.Profile == stapleCommitment:
		if in.alsoServedGiven {
			return r, nil, InputError("--also-served goes with a {history, request, reply} staple; a commitment staples one answer with no request to compare")
		}
		rows, err := commitmentStapleRows(raw, counterparty, ckKeys)
		if err != nil {
			return r, nil, err
		}
		cards := len(rows)
		// Only the checkpoint is decoded; one that does not decode fails the
		// check and the report goes on.
		var commitment struct {
			Checkpoint any `json:"checkpoint"`
		}
		if err := json.Unmarshal(raw, &commitment); err != nil {
			commitment.Checkpoint = nil
		}
		// Set here, not on the shared rows: `commitment find` makes this
		// check as part of V3, before it judges the rows.
		digestStatus, digestWhy := statusPass, checkpointDigestFailure(map[string]any{"checkpoint": commitment.Checkpoint})
		if digestWhy != "" {
			digestStatus, digestWhy = statusFail, reasonStapleDigest+": "+digestWhy
		}
		// The report's kind is the card derivation every stapled envelope
		// names. Cards that differ, or do not name one, leave the default.
		if cards > 0 && isStapleCard(rows[0].derivation) && !slices.ContainsFunc(rows, func(row cardRow) bool { return row.derivation != rows[0].derivation }) {
			r.Kind = rows[0].derivation
		}
		for _, row := range rows {
			row.set("commitment_checkpoint_digest", digestStatus, digestWhy)
			r.Staples = append(r.Staples, row.StapleRow)
			anchors = append(anchors, row.anchor)
			derivations = append(derivations, row.derivation)
		}
		if cards == 0 {
			return r, nil, InputError("--history commitment staples no history_card/1 or history_card/2")
		}
		if cards > 1 && len(receipts) > 0 {
			return r, nil, InputError("--receipt witnesses one anchor; this commitment staples several cards, so give it a commitment with one")
		}
		r.NotRun = append(r.NotRun, "request_binding: a commitment staples the reply octets only, with no request or nonce")
	case isStapleCard(head.History):
		r.Kind = head.History
		req, err := head.Request.message()
		if err != nil {
			return r, nil, InputError("--history request: " + err.Error())
		}
		rep, err := head.Reply.message()
		if err != nil {
			return r, nil, InputError("--history reply: " + err.Error())
		}
		if req.MediaType != evidencerequest.MediaTypeJSON || rep.MediaType != evidencerequest.MediaTypeJSON {
			return r, nil, InputError("--history a stapled history card is JSON: its request and reply are media_type " + evidencerequest.MediaTypeJSON)
		}
		row := cardChecks(rep.Octets, &req, counterparty, ckKeys)
		var others []evidencerequest.Exchange
		if in.alsoServed != nil {
			if others, err = in.alsoServed(); err != nil {
				return r, nil, err
			}
		}
		callerInvariance(&row, counterparty, evidencerequest.Exchange{Request: req, Replies: []evidencerequest.Message{rep}}, others)
		r.Staples = append(r.Staples, row.StapleRow)
		anchors = append(anchors, row.anchor)
		derivations = append(derivations, row.derivation)
	default:
		return r, nil, InputError("--history is not a stapled history card: want an evidence-commitment/1 or {history: \"history_card/1\" or \"history_card/2\", request, reply}")
	}
	r.Verdict = "ACCEPTED"
	for _, row := range r.Staples {
		for p, status := range row.Properties {
			if status == statusFail || (status != statusPass && (slices.Contains(stapleMustPass, p) || slices.Contains(envelopeMustPass, p) || p == "commitment_signature")) {
				r.Verdict = "NOT_ACCEPTED"
			}
		}
		for _, p := range stapleMustPass {
			if _, ok := row.Properties[p]; !ok {
				r.Verdict = "NOT_ACCEPTED"
			}
		}
	}
	// One anchor per staple; the receipts sit beside the first card.
	w := anchorWitnessed(anchors[0], receipts, policy)
	r.AnchorWitnessed = &w
	if r.Verdict != "ACCEPTED" && w.Status == witness.AnchorFail {
		// A witness check the reader asked for is a finding, so the failure
		// line never points at an empty list.
		r.Findings = append(r.Findings, "anchor_witnessed FAIL: "+cmp.Or(w.Reason, "a --receipt does not witness the anchor"))
	}
	return r, derivations, nil
}

// cardRow is a StapleRow plus the anchor the card's envelope names.
type cardRow struct {
	StapleRow
	anchor string
	// stream is the card's own evidence_stream; derivation is the envelope's.
	stream     string
	derivation string
	// responder is the card envelope's responder key; octets are the card's
	// bytes as stapled (set for a commitment's staples).
	responder string
	octets    []byte
}

func (r *cardRow) set(property, status, finding string) {
	if r.Properties == nil {
		r.Properties = map[string]string{}
	}
	r.Properties[property] = status
	if status == statusFail && finding != "" {
		r.Findings = append(r.Findings, property+" FAIL: "+finding)
	}
}

// cardChecks checks one stapled history_card/1 or history_card/2 reply: the envelope under
// the counterparty key the reader holds, the card's form, and the
// checkpoints it names. request is nil when the staple carries none.
func cardChecks(octets []byte, request *evidencerequest.Message, counterparty string, ckKeys []string) cardRow {
	row := cardRow{StapleRow: StapleRow{Properties: map[string]string{}, Findings: []string{}}}
	reply, err := evidencerequest.ParseReply(evidencerequest.Message{Octets: octets, MediaType: evidencerequest.MediaTypeJSON})
	if err != nil || reply.Envelope == nil {
		row.set("envelope_signature", statusFail, "the staple is not a signed envelope")
		return row
	}
	e := reply.Envelope
	row.derivation = e.Derivation
	row.anchor = e.Anchor.Digest
	row.responder = e.Responder
	if err := e.Verify(); err != nil {
		row.set("envelope_signature", statusFail, err.Error())
	} else {
		row.set("envelope_signature", statusPass, "")
	}
	// Attack F: the key is the reader's own input, checked against the
	// envelope's responder; nothing is read from the staple to name it.
	switch {
	case counterparty == "":
		row.set("responder_trust", statusNotChecked, "")
	case e.Responder == counterparty:
		row.set("responder_trust", statusPass, "")
	default:
		row.set("responder_trust", statusFail, "the staple's responder is not the counterparty key you hold")
	}
	if request == nil {
		row.set("request_binding", statusNotPresent, "")
		// The verifier below checks the profile against the request's. With no
		// request, a history_card/2 is read as one of the profile this build knows.
		if e.Derivation == stapleCard2 && e.Profile != evidencerequest.ProfileID {
			row.set("profile_version", statusFail, "the card was made under "+e.Profile+", not "+evidencerequest.ProfileID)
		}
	} else {
		// AAC's verifier owns the binding to the request: its profile,
		// subject, derivation, anchor and artifact digest. The responder is
		// the counterparty key the reader holds, or none is accepted.
		trust := evidencerequest.TrustPolicy{}
		if counterparty != "" {
			trust.ResponderKeys = []string{counterparty}
		}
		v, err := evidencerequest.NewVerifier(trust, evidencerequest.VerificationPolicyFromPin(nil), evidencerequest.ProfileTime(Clock()), nil)
		var res evidencerequest.VerificationResult
		if err == nil {
			res, err = v.Verify([]evidencerequest.Exchange{{Request: *request, Replies: []evidencerequest.Message{reply.Message}}}, evidencerequest.VerifyOptions{})
		}
		if err != nil {
			row.set("request_binding", statusFail, "the request does not verify: "+err.Error())
		} else {
			got := res.Exchanges[0].Replies[0]
			for _, p := range envelopeMustPass {
				if p == "responder_trust" {
					continue
				}
				row.set(p, got.Status(p), p+" is "+got.Status(p))
			}
			// The signature check above is the envelope's own; the verifier's
			// agrees or this row already says FAIL.
		}
	}
	checkpoints, proofs, stream, form := cardForm(e)
	row.stream = stream
	// ER §8.1 defines history_card/1 "for the named evidence stream" and does
	// not restrict the subject, so a staple over checkpoints or full_history
	// (what the mesh plugin's probe and loop's reporter ask) is in scope;
	// any other subject is outside it (agent-action-capsule#430).
	if subjectInScope(e.Subject.Kind) {
		row.set("subject_scope", statusPass, "")
	} else {
		row.set("subject_scope", statusFail, "a history card answers the checkpoints or full_history subject, not "+string(e.Subject.Kind))
	}
	if form != "" {
		row.set("card_form", statusFail, form)
	} else {
		row.set("card_form", statusPass, "")
	}
	if e.Derivation == stapleCard2 && form == "" {
		card2Checks(&row, e, checkpoints, ckKeys)
		return row
	}
	checkpointChecks(&row, e.Anchor.Digest, checkpoints, proofs, ckKeys)
	return row
}

// subjectInScope is whether a history card answers the subject.
func subjectInScope(kind evidencerequest.SubjectKind) bool {
	return kind == evidencerequest.SubjectCheckpoints || kind == evidencerequest.SubjectFullHistory
}

func cardEnvelopeParts(e *evidencerequest.Envelope, derivation string, allowedKeys []string) ([]any, string, string) {
	decoded, err := evidencerequest.DecodeJSON(e.Artifact)
	card, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return nil, "", "the card is not a JSON object"
	}
	if !slices.Equal(slices.Sorted(maps.Keys(card)), allowedKeys) {
		return nil, "", "the card has members other than the card's"
	}
	subject, _ := card["subject"].(map[string]any)
	if len(subject) != 1 || !reflect.DeepEqual(subject, e.Subject.Value()) {
		return nil, "", "the card's subject is not the envelope's"
	}
	stream, _ := card["evidence_stream"].(string)
	if card["derivation"] != derivation || card["anchor"] != e.Anchor.Digest || stream == "" {
		return nil, "", "the card does not name its derivation, anchor and stream"
	}
	history, _ := card["history"].([]any)
	if len(history) == 0 {
		return nil, "", "the card has no history"
	}
	return history, stream, ""
}

// cardForm checks the history_card/1 artifact (ER §8.1) has the card's
// members and nothing else, as a producer builds it: anchor, derivation,
// evidence_stream, history and subject, each history entry a hex checkpoint
// and the consistency proof from the one before (null for the first). It
// returns the checkpoint statements, the card's stream and a reason when
// the form is wrong.
func cardForm(e *evidencerequest.Envelope) ([][]byte, [][]byte, string, string) {
	if !isStapleCard(e.Derivation) {
		return nil, nil, "", "the envelope's derivation is " + e.Derivation + ", not " + stapleCard + " or " + stapleCard2
	}
	if e.Derivation == stapleCard2 {
		return card2Form(e)
	}
	history, stream, reason := cardEnvelopeParts(e, stapleCard, []string{"anchor", "derivation", "evidence_stream", "history", "subject"})
	if reason != "" {
		return nil, nil, "", reason
	}
	var statements, proofs [][]byte
	for i, item := range history {
		entry, _ := item.(map[string]any)
		checkpoint, _ := entry["checkpoint"].(string)
		proof, isText := entry["consistency_from_previous"].(string)
		statement, derr := hex.DecodeString(checkpoint)
		if len(entry) != 2 || derr != nil || checkpoint == "" || strings.ToLower(checkpoint) != checkpoint || (i == 0) != (entry["consistency_from_previous"] == nil) || (i > 0 && !isText) {
			return nil, nil, "", fmt.Sprintf("history entry %d is not a hex checkpoint with its consistency proof", i)
		}
		raw, err := hex.DecodeString(proof)
		if err != nil || strings.ToLower(proof) != proof {
			return nil, nil, "", fmt.Sprintf("history entry %d's consistency proof is not hex", i)
		}
		statements = append(statements, statement)
		proofs = append(proofs, raw)
	}
	return statements, proofs, stream, ""
}

// checkpointChecks is IP v1 §6.2.1 for the card's checkpoints: the last is
// the envelope's anchor, each is signed by the key it names, and that key
// is one the reader accepts. The log key need not be the responder's, so
// it is never compared with the counterparty key (IP §6.2.1).
func checkpointChecks(row *cardRow, anchor string, statements, proofs [][]byte, accepted []string) {
	if len(statements) == 0 {
		row.set("checkpoint_anchor", statusNotChecked, "")
		row.set("checkpoint_signature", statusNotChecked, "")
		row.set("checkpoint_key", statusNotChecked, "")
		row.set("checkpoint_consistency", statusNotChecked, "")
		return
	}
	if sum := sha256.Sum256(statements[len(statements)-1]); hex.EncodeToString(sum[:]) != anchor {
		row.set("checkpoint_anchor", statusFail, "the card's last checkpoint is not the envelope's anchor")
	} else {
		row.set("checkpoint_anchor", statusPass, "")
	}
	signature, key := statusPass, statusPass
	if len(accepted) == 0 {
		key = statusNotChecked
	}
	parsed := make([]witness.SignedCheckpoint, len(statements))
	readable := true
	for i, s := range statements {
		signed, err := witness.ParseSignedCheckpoint(s)
		parsed[i] = signed
		if err != nil {
			readable = false
			signature = statusFail
			row.Findings = append(row.Findings, fmt.Sprintf("checkpoint_signature FAIL: checkpoint %d: %v", i, err))
			continue
		}
		if len(accepted) > 0 && !slices.Contains(accepted, signed.KeyID) {
			key = statusFail
			row.Findings = append(row.Findings, fmt.Sprintf("checkpoint_key FAIL: checkpoint %d is signed by %s, not a key you accept", i, signed.KeyID))
		}
	}
	row.set("checkpoint_signature", signature, "")
	row.set("checkpoint_key", key, "")
	// ER §8.1: the card is a chain, each checkpoint extending the one before,
	// which is all a D0 card claims. Unrelated checkpoints, each signed by an
	// accepted key, are not a history.
	if !readable {
		row.set("checkpoint_consistency", statusNotChecked, "")
		return
	}
	row.set("checkpoint_consistency", statusPass, "")
	for i := 1; i < len(parsed); i++ {
		if why := chainFailure(parsed[i-1], parsed[i], statements[i-1], statements[i], proofs[i]); why != "" {
			row.set("checkpoint_consistency", statusFail, fmt.Sprintf("checkpoint %d: %s", i, why))
			break
		}
	}
}

// commitmentChecks is the commitment's own signature: the sender's key_id
// must be the counterparty key the reader holds, and sig must verify under
// it over the JCS form without sig. A man in the middle who re-signs the
// commitment under his own key matches its own key_id, so the key comes from
// the reader and not from the commitment.
func commitmentChecks(raw []byte, counterparty string) cardRow {
	row := cardRow{StapleRow: StapleRow{Properties: map[string]string{}, Findings: []string{}}}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		row.set("commitment_signature", statusFail, err.Error())
		return row
	}
	sig, _ := doc["sig"].(map[string]any)
	value, _ := sig["value"].(string)
	delete(doc, "sig")
	keyID, _ := doc["key_id"].(string)
	switch {
	case counterparty == "":
		row.set("commitment_signature", statusNotChecked, "")
	case keyID != counterparty:
		row.set("commitment_signature", statusFail, "the commitment's key_id is not the counterparty key you hold")
	default:
		body, err := canonical.JCS(doc)
		public, perr := hex.DecodeString(counterparty)
		signature, serr := base64.RawURLEncoding.DecodeString(value)
		if err != nil || perr != nil || serr != nil || sig["alg"] != "Ed25519" || sig["canon"] != "jcs" ||
			len(signature) != ed25519.SignatureSize || !ed25519strict.Verify(public, body, signature) {
			row.set("commitment_signature", statusFail, "sig does not verify under the counterparty key")
		} else {
			row.set("commitment_signature", statusPass, "")
		}
	}
	return row
}

// alsoServed reads --also-served: each file is another served copy of the
// card, {history: "history_card/1" or "history_card/2", request, reply}.
func alsoServed(c *cobra.Command) ([]evidencerequest.Exchange, error) {
	paths, _ := c.Flags().GetStringArray("also-served")
	var out []evidencerequest.Exchange
	for _, path := range paths {
		raw, err := ReadInput(path)
		if err != nil {
			return nil, err
		}
		var f struct {
			History string  `json:"history"`
			Request carried `json:"request"`
			Reply   carried `json:"reply"`
		}
		if err := json.Unmarshal(raw, &f); err != nil || !isStapleCard(f.History) {
			return nil, InputError("--also-served " + path + " is not a {history: \"history_card/1\" or \"history_card/2\", request, reply} file")
		}
		req, err := f.Request.message()
		if err != nil {
			return nil, InputError("--also-served " + path + " request: " + err.Error())
		}
		rep, err := f.Reply.message()
		if err != nil {
			return nil, InputError("--also-served " + path + " reply: " + err.Error())
		}
		out = append(out, evidencerequest.Exchange{Request: req, Replies: []evidencerequest.Message{rep}})
	}
	return out, nil
}

// callerInvariance is ER §5 / IP v1 §7.2 for a staple: among the verified
// envelopes held for one (responder, subject, derivation, anchor), the
// artifact digests are identical, whoever asked. The comparison is AAC's
// verifier's, over the staple and every other copy given; only envelopes
// that verify under the counterparty key the reader holds count, so a forged
// copy cannot fail a staple. One staple alone, or copies under other anchors,
// compare nothing: NOT_CHECKED.
func callerInvariance(row *cardRow, counterparty string, staple evidencerequest.Exchange, others []evidencerequest.Exchange) {
	// AAC reports the property over every envelope it is given, so only
	// copies of the staple's own question (responder, subject, derivation,
	// anchor) go in, each pair once; otherwise another group's result, or the
	// staple's own file given twice, would pass for a comparison of the staple.
	pair := func(x evidencerequest.Exchange) string {
		return evidencerequest.Digest(x.Request.Octets) + "|" + evidencerequest.Digest(x.Replies[0].Octets)
	}
	same, seen := []evidencerequest.Exchange{}, map[string]bool{pair(staple): true}
	own := envelopeOf(staple)
	for _, o := range others {
		e, d := envelopeOf(o), pair(o)
		if own == nil || e == nil || seen[d] || e.Responder != own.Responder || e.Derivation != own.Derivation ||
			e.Anchor.Digest != own.Anchor.Digest || !reflect.DeepEqual(e.Subject.Value(), own.Subject.Value()) {
			continue
		}
		seen[d] = true
		same = append(same, o)
	}
	if len(same) == 0 {
		row.set("caller_invariance", statusNotChecked, "")
		if len(others) > 0 {
			row.Findings = append(row.Findings, "caller_invariance NOT_CHECKED: no --also-served answer is to the staple's question under its anchor")
		}
		return
	}
	trust := evidencerequest.TrustPolicy{}
	if counterparty != "" {
		trust.ResponderKeys = []string{counterparty}
	}
	v, err := evidencerequest.NewVerifier(trust, evidencerequest.VerificationPolicyFromPin(nil), evidencerequest.ProfileTime(Clock()), nil)
	var res evidencerequest.VerificationResult
	if err == nil {
		res, err = v.Verify(append([]evidencerequest.Exchange{staple}, same...), evidencerequest.VerifyOptions{})
	}
	if err != nil {
		row.set("caller_invariance", statusNotChecked, "")
		row.Findings = append(row.Findings, "caller_invariance NOT_CHECKED: the copies do not verify: "+err.Error())
		return
	}
	// The report is over every verified envelope given; the staple's row
	// takes it only when the staple is one of them.
	got := res.Exchanges[0].Replies[0]
	for _, p := range []string{"envelope_signature", "responder_trust", "artifact_digest"} {
		if got.Status(p) != statusPass {
			row.set("caller_invariance", statusNotChecked, "")
			row.Findings = append(row.Findings, "caller_invariance NOT_CHECKED: the staple's own "+p+" is "+got.Status(p))
			return
		}
	}
	status := res.CallerInvariance.Status
	if status == statusPass {
		// A second answer to the staple's own request is not another caller:
		// PASS needs a verified answer to a different request. (FAIL stands:
		// one request answered with two artifacts is the violation.)
		other := false
		for i, x := range res.Exchanges[1:] {
			r := x.Replies[0]
			if evidencerequest.Digest(same[i].Request.Octets) != evidencerequest.Digest(staple.Request.Octets) &&
				r.Status("envelope_signature") == statusPass && r.Status("responder_trust") == statusPass && r.Status("artifact_digest") == statusPass {
				other = true
			}
		}
		if !other {
			status = statusNotChecked
			row.Findings = append(row.Findings, "caller_invariance NOT_CHECKED: no verified --also-served answer is to a different request")
		}
	}
	row.set("caller_invariance", status, res.CallerInvariance.Detail)
	if status == statusNotChecked && res.CallerInvariance.Detail != "" {
		row.Findings = append(row.Findings, "caller_invariance NOT_CHECKED: "+res.CallerInvariance.Detail)
	}
}

// envelopeOf is the exchange's reply envelope, or nil if it has none.
func envelopeOf(x evidencerequest.Exchange) *evidencerequest.Envelope {
	reply, err := evidencerequest.ParseReply(x.Replies[0])
	if err != nil {
		return nil
	}
	return reply.Envelope
}

// commitmentStapleRows checks every history card a commitment staples: the
// card as a signed envelope, its stream and digest against the commitment's
// labels, and the commitment's own signature. `verify
// --history` and `commitment find` read a commitment's staples through it, so
// the two cannot disagree. An evidence-commitment/0 staples one card in
// history_card, read as a list of one that names no stream.
func commitmentStapleRows(raw []byte, counterparty string, ckKeys []string) ([]cardRow, error) {
	type staple struct {
		Stream     string `json:"stream"`
		Derivation string `json:"derivation"`
		Bytes      string `json:"bytes"`
		SHA256     string `json:"sha256"`
	}
	var head struct {
		HistoryCards []staple `json:"history_cards"`
		HistoryCard  *staple  `json:"history_card"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, InputError("--history is not a stapled history card: " + err.Error())
	}
	cards := head.HistoryCards
	if head.HistoryCard != nil {
		cards = append(cards, *head.HistoryCard)
	}
	commitment := commitmentChecks(raw, counterparty)
	var rows []cardRow
	for _, hc := range cards {
		// ECC §3 lists no derivation member for a staple, so one without it is
		// read as a card; one that names another derivation is not ours.
		if hc.Derivation != "" && !isStapleCard(hc.Derivation) {
			continue
		}
		octets, err := base64.StdEncoding.DecodeString(hc.Bytes)
		if err != nil {
			return nil, InputError("--history history_cards bytes: " + err.Error())
		}
		row := cardChecks(octets, nil, counterparty, ckKeys)
		row.octets = octets
		row.Stream = hc.Stream
		if hc.Stream == "" && head.HistoryCard != nil {
			// An evidence-commitment/0 names no stream; the card's own is read.
			row.Stream = row.stream
			row.set("stream_match", statusPass, "")
		} else if row.stream != hc.Stream {
			row.set("stream_match", statusFail, "the commitment labels the card "+hc.Stream+" but the card is of stream "+row.stream)
		} else {
			row.set("stream_match", statusPass, "")
		}
		if sum := sha256.Sum256(octets); hc.SHA256 != hex.EncodeToString(sum[:]) {
			row.set("card_digest", statusFail, "the commitment's sha256 for the card is not the card's digest")
		} else {
			row.set("card_digest", statusPass, "")
		}
		row.set("caller_invariance", statusNotChecked, "a commitment staples one answer; the other copies to compare are not in it")
		for k, v := range commitment.Properties {
			row.set(k, v, "")
		}
		row.Findings = append(row.Findings, commitment.Findings...)
		rows = append(rows, row)
	}
	return rows, nil
}

// errChecksNotRun is ErrPartial for a staple where nothing failed but some
// checks could not run here (a key was not given): exit 3, with the checks
// named for the report line.
type errChecksNotRun struct{ checks []string }

func (errChecksNotRun) Error() string          { return ErrPartial.Error() }
func (e errChecksNotRun) Is(target error) bool { return target == ErrPartial }

// stapleOutcome is the exit of a staple that is not ACCEPTED. A finding or a
// FAIL property is a failure (ErrHistoryNotAccepted), as is a check whose
// evidence the file lacks (NOT_PRESENT, listed as a finding), so its report
// line never points at an empty findings list. Otherwise nothing failed: the
// checks that could not run are named (errChecksNotRun), and when only the
// two a commitment cannot make are left, request_binding NOT_PRESENT (no
// request is stapled) and caller_invariance NOT_CHECKED (one answer, no
// copies to compare), the card checks out but answers no request of the
// reader's (ErrHistoryAnswersNoRequest).
func stapleOutcome(r *FrameReport) error {
	// The report line points at the top-level findings, so each staple's
	// are copied up, prefixed; staples[].findings stays as it is.
	for i, row := range r.Staples {
		for _, f := range row.Findings {
			r.Findings = append(r.Findings, fmt.Sprintf("staples[%d]: %s", i, f))
		}
	}
	if len(r.Findings) > 0 || len(r.Staples) == 0 {
		return ErrHistoryNotAccepted
	}
	unfinished := map[string]bool{}
	unbound, missing := false, false
	for _, row := range r.Staples {
		if len(row.Findings) > 0 {
			return ErrHistoryNotAccepted
		}
		for p, status := range row.Properties {
			switch {
			case status == statusFail:
				return ErrHistoryNotAccepted
			case status == statusPass:
			case p == "request_binding" && status == statusNotPresent:
				unbound = true
			case p == "caller_invariance" && status == statusNotChecked:
			case status == statusNotChecked:
				unfinished[p] = true
			default:
				// Evidence the file lacks, which no key supplies.
				r.Findings = append(r.Findings, p+" "+status)
				missing = true
			}
		}
		for _, p := range stapleMustPass {
			if _, ok := row.Properties[p]; !ok {
				unfinished[p] = true
			}
		}
	}
	if missing {
		return ErrHistoryNotAccepted
	}
	if len(unfinished) > 0 {
		return errChecksNotRun{checks: slices.Sorted(maps.Keys(unfinished))}
	}
	if unbound {
		return ErrHistoryAnswersNoRequest
	}
	return ErrHistoryNotAccepted
}

// StapleResult is what StapleVerdict found in a stapled card.
type StapleResult struct {
	// Report is the report `verify --history` prints for the staple. For a
	// commitment its kind is history_card/1 or history_card/2 when every
	// Report.Staples row's envelope names that one derivation, and
	// history_card/1 otherwise; Derivations names each row's.
	Report FrameReport
	// Outcome is what `verify --history` exits with: nil when the staple is
	// ACCEPTED; else ErrHistoryAnswersNoRequest when every check passed but
	// the card answers no request of the reader's (a commitment staples the
	// reply octets only, so request_binding is NOT_PRESENT); else ErrPartial
	// when nothing failed but a check could not run (NotRun names them);
	// else ErrHistoryNotAccepted (Report.Findings say why). Test
	// ErrHistoryAnswersNoRequest before ErrPartial, which it also matches.
	Outcome error
	// CounterpartyKey is the listed counterparty key the result is under
	// ("" when none was given). A caller that binds the staple to one party
	// checks it is that party's key: with several keys listed, an outcome
	// under one does not attribute the staple to another.
	CounterpartyKey string
	// NotRun names the checks that could not run when Outcome is that
	// ErrPartial, such as checkpoint_key when no checkpoint key was given.
	NotRun []string
	// Derivations is the derivation each stapled card's envelope names, in
	// Report.Staples order: history_card/1 or history_card/2 for a card
	// whose card_form passes, and "" for one that is not a signed envelope.
	Derivations []string
}

// StapleVerdict is `verify --history` for a stapled history_card/1 or
// history_card/2, without a command. raw is the file as received: an
// evidence-commitment/1, a {history, request, reply} file, or a staple as
// a plugin's staple command prints it. counterpartyKeys and checkpointKeys
// are the keys the reader's deployment policy accepts, never keys read
// from the staple (attack F). The error is an input error (ErrInput, its
// message naming the verb's flags) when raw is not a staple, as the verb
// reads its kind, or a key is not 64 lowercase hex characters; the staple's
// own outcome is in the result.
//
// A staple answers under one key, so with several counterparty keys it is
// checked under each and the result under the key it does best with is
// returned, in this order: ACCEPTED (Outcome nil), then
// ErrHistoryAnswersNoRequest, then ErrPartial, then ErrHistoryNotAccepted;
// the earlier listed key wins a tie. That result is exactly what `verify
// --history` gives with that one key, and CounterpartyKey names it. Witness receipts and other served copies are the verb's only
// (--receipt, --also-served): anchor_witnessed is NOT_PRESENT and
// caller_invariance NOT_CHECKED.
func StapleVerdict(raw []byte, counterpartyKeys, checkpointKeys []string) (StapleResult, error) {
	for _, k := range append(slices.Clone(counterpartyKeys), checkpointKeys...) {
		if !lowerHex64.MatchString(k) {
			return StapleResult{}, InputError("--counterparty-key and --checkpoint-key are 64 lowercase hex characters")
		}
	}
	raw = readPrintedStaple(raw)
	// The kind is chosen as the verb chooses it (history before profile), so
	// a file the verb reads as another History is never checked as a staple.
	if id, named := historyInstanceOf(raw); !named || !historyInstances[id].staple {
		return StapleResult{}, InputError("--history is not a stapled history card: want an evidence-commitment/1 or {history: \"history_card/1\" or \"history_card/2\", request, reply}")
	}
	keys := counterpartyKeys
	if len(keys) == 0 {
		keys = []string{""}
	}
	var best stapleChecked
	bestKey := ""
	for i, key := range keys {
		checked, err := checkStaple(raw, stapleInput{counterparty: key, checkpointKeys: checkpointKeys})
		if err != nil {
			return StapleResult{}, err
		}
		if i == 0 || stapleRank(checked.outcome) < stapleRank(best.outcome) {
			best, bestKey = checked, key
		}
	}
	result := StapleResult{Report: best.report, Outcome: best.outcome, CounterpartyKey: bestKey, Derivations: best.derivations}
	var notRun errChecksNotRun
	if errors.As(best.outcome, &notRun) {
		result.NotRun = notRun.checks
	}
	return result, nil
}

// stapleRank orders outcomes from best: ACCEPTED, answers no request, a
// check not run, not accepted.
func stapleRank(outcome error) int {
	switch {
	case outcome == nil:
		return 0
	case errors.Is(outcome, ErrHistoryAnswersNoRequest):
		return 1
	case errors.Is(outcome, ErrPartial):
		return 2
	}
	return 3
}
