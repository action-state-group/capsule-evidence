// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/spf13/cobra"
)

// ErrAnswerNotVerified is part of the bundle check.
var ErrAnswerNotVerified = bundlecore.ErrAnswerNotVerified

// coreRequestResult is what the core `request` prints: the shared members,
// and for a verified answer to a record request the record's capsule.
type coreRequestResult struct {
	EvidenceRequestResult
	// Capsule is the artifact of a record answer that passed every check: the
	// capsule preimage, whose SHA-256 is the record id that was asked for.
	Capsule json.RawMessage `json:"capsule,omitempty"`
	// Witness is witnessed or unwitnessed, for an artifact that verified.
	Witness string `json:"witness,omitempty"`
	// NotChecked names the checks a verified artifact's form left out, such as
	// anchor_inclusion for a part of a record set.
	NotChecked []string `json:"not_checked,omitempty"`
}

// coreRequestCommand is `request` on a profile whose log is an evidence store
// (LogStore). A plugin-kept profile's line is run in its plugin, which has its
// own `request`.
func coreRequestCommand() *cobra.Command {
	cmd := EvidenceRequestCommand(coreRequest)
	// The shared help describes what a plugin's request can also do.
	cmd.Flags().Lookup("request").Usage = "Evidence request JSON to ask with: the request map of draft-mih-agent-evidence-request-05, a one-member subject such as {\"record\":\"<record id>\"} or {\"full_history\":null}, and coverage with exactly one of expected_pin or min_freshness"
	cmd.Flags().Lookup("witness-directory").Usage = "With --response: a witness directory (witnesses.json format); the witness receipts an answer carries are counted only under it"
	cmd.Flags().Lookup("responder-checkpoint-key").Usage = "Required with --response: the responder's checkpoint public key in hex. Check it first: a signed answer anchored under any other key is recorded as artifact_verification_failed, and that can't be changed. To try again, send a new request"
	cmd.Flags().Lookup("responder-key").Usage = "Required with --response: the responder's signing public key in hex. An answer under any other key is refused, and the log notes once that one arrived; the request stays open"
	return ownerRouted(cmd)
}

func coreRequest(c *cobra.Command, p Profile, in EvidenceRequestInput) error {
	switch {
	case p.LogPlugin() != "":
		return InputErrorActions("profile "+p.Name+" keeps its log in the capsulectl-"+p.LogPlugin()+" plugin: ask with that plugin's request (`capsulectl "+p.LogPlugin()+" --help`)", actionHelp)
	case p.LogOwner() != LogStore:
		return InputError("profile " + p.Name + " cannot record a request: that needs a --log store profile. " + makeStoreProfile)
	}
	var witnesses []evidencestore.WitnessRow
	if in.WitnessDirectory != "" {
		raw, err := os.ReadFile(in.WitnessDirectory)
		if err != nil {
			return InputError("--witness-directory: " + err.Error())
		}
		if witnesses, err = evidencestore.ParseWitnessDirectory(raw); err != nil {
			return InputError("--witness-directory: " + err.Error())
		}
	}
	return withStore(c.Context(), p, func(s *storeLog) error {
		switch {
		case in.Request != nil:
			return askEvidence(c, s, in)
		case in.Response != nil:
			return checkAnswer(c, s, in, witnesses)
		}
		record, err := s.book.RecordAbsence(c.Context(), in.For, in.WindowEnd, in.Route)
		if err != nil {
			return storeRefusal("--absent-until", err)
		}
		var st evidencestore.AbsenceRecord
		if err = json.Unmarshal(record.Header.Statement, &st); err != nil {
			return err
		}
		// The record says how the wait ended: nothing came back, or a reply
		// came back and did not verify.
		return Output(c, EvidenceRequestResult{RecordID: record.RecordID, RequestDigest: st.RequestDigest, Outcome: st.Outcome})
	})
}

// askEvidence records the request and writes the bytes to send. The profile
// member and, when the file has none, a random nonce are added.
func askEvidence(c *cobra.Command, s *storeLog, in EvidenceRequestInput) error {
	if in.Responder == "" || in.Output == "" {
		return InputError("--request needs --responder and --output")
	}
	// Refused before anything is recorded.
	if err := outputNotTaken(in.Output); err != nil {
		return err
	}
	value, err := evidencerequest.DecodeJSON(in.Request)
	members, ok := value.(map[string]any)
	if err != nil || !ok {
		return InputError("--request is not one JSON object")
	}
	given, profileGiven := members["profile"]
	if !profileGiven {
		members["profile"] = evidencestore.ProfileID
	} else if profile, isText := given.(string); isText && profile != evidencestore.ProfileID {
		return InputError("--request is under " + profileOfFile(profile) + ", not the one this command asks under (" + evidencestore.ProfileID + "): leave profile out")
	}
	if _, ok = members["nonce"]; !ok {
		nonce := make([]byte, 16)
		if _, err = rand.Read(nonce); err != nil {
			return err
		}
		members["nonce"] = hex.EncodeToString(nonce)
	}
	octets, err := evidencerequest.EncodeJCS(members)
	if err != nil {
		return InputError("--request: " + err.Error())
	}
	check := evidencerequest.ParseRequest(evidencestore.Message{Octets: octets, MediaType: evidencestore.MediaTypeJSON})
	if check.Reason != "" {
		return InputError("--request is not a well-formed evidence request: " + check.Why)
	}
	// The store writes the request from the members it reads: refuse a file it
	// would send as something else.
	written, err := evidencestore.EncodeRequest(check.Request, evidencestore.MediaTypeJSON)
	if err != nil || !bytes.Equal(written, octets) {
		return InputError("--request has a member this command cannot send: keep subject, coverage, derivation, deadline, nonce, route and profile")
	}
	sent, err := s.book.Request(c.Context(), check.Request, in.Responder)
	if err != nil {
		return storeRefusal("--request", err)
	}
	result := EvidenceRequestResult{RecordID: sent.RecordID, RequestDigest: sent.Digest, Output: in.Output}
	if err = AtomicFile(in.Output, sent.Bytes, false); err != nil {
		// The request is on record already: print the bytes to send rather
		// than lose them with the file.
		result.Output, result.Request = "", sent.Bytes
		return errors.Join(err, Output(c, result))
	}
	return Output(c, result)
}

// checkAnswer verifies the answer to the request record --for names and
// records what it was.
func checkAnswer(c *cobra.Command, s *storeLog, in EvidenceRequestInput, witnesses []evidencestore.WitnessRow) error {
	reply := evidencestore.Message{Octets: in.Response, MediaType: evidencestore.MediaTypeJSON}
	record, err := s.book.RecordResponse(c.Context(), in.For, reply, evidencestore.ResponderKeys{Signer: in.ResponderSigner, Checkpoint: in.ResponderCheckpoint, Witnesses: witnesses})
	if errors.Is(err, evidencestore.ErrInvalid) {
		return Hint(ErrAnswerNotVerified, "--response: "+err.Error())
	}
	if err != nil {
		return err
	}
	var st evidencestore.ResponseStatement
	if err = json.Unmarshal(record.Header.Statement, &st); err != nil {
		return err
	}
	result := coreRequestResult{EvidenceRequestResult: EvidenceRequestResult{RecordID: record.RecordID, RequestDigest: st.RequestDigest, Outcome: st.Outcome, Reason: st.Reason}, Witness: st.Witness, NotChecked: st.NotChecked}
	if st.Outcome == evidencestore.OutcomeArtifact {
		parsed, err := evidencestore.ParseReply(reply)
		if err != nil {
			return err
		}
		if e := parsed.Envelope; e != nil && e.Subject.Kind == evidencestore.SubjectRecord && e.Derivation == "" && json.Valid(e.Artifact) {
			result.Capsule = e.Artifact
		}
	}
	// The store records a refusal whose unsigned detail it could not read, and
	// says so; the reply itself does not parse then.
	unread := slices.Contains(st.Unread, "detail")
	if st.Outcome == evidencestore.OutcomeRefusal && !unread {
		parsed, err := evidencestore.ParseReply(reply)
		if err != nil {
			return err
		}
		if parsed.Refusal != nil {
			result.Detail, result.Next = parsed.Refusal.Detail, NextAfterRefusal(st.Reason, parsed.Refusal.Detail)
		}
	}
	if err = Output(c, result); err != nil {
		return err
	}
	if unread {
		fmt.Fprintln(c.ErrOrStderr(), "warning: the refusal's detail is not text, so it is not shown; it is not part of what the responder signed")
	}
	if st.Outcome == evidencestore.OutcomeArtifactFailed || st.Outcome == evidencestore.OutcomeRefusalNonconforming {
		return Hint(ErrAnswerNotVerified, "--response: "+st.Outcome+" "+st.Failure)
	}
	return nil
}

// storeRefusal turns the store's refusal of what a flag named into an input
// error that says why.
func storeRefusal(flag string, err error) error {
	if errors.Is(err, evidencestore.ErrInvalid) {
		return Hint(ErrInput, flag+": "+err.Error())
	}
	return err
}
