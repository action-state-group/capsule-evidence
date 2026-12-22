package cli

import (
	"context"
	"encoding/json"
	"errors"

	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/spf13/cobra"
)

// coreRespondCommand is `respond` on a profile whose log is an evidence store
// (LogStore). A plugin-kept profile's line is run in its plugin, which has its
// own `respond`.
func coreRespondCommand() *cobra.Command {
	cmd := EvidenceRespondCommand(coreRespond)
	cmd.Long = cmd.Short + "\n\nA malformed or unauthenticated request is refused but not recorded, so no record_id is printed."
	return ownerRouted(cmd)
}

func coreRespond(c *cobra.Command, p Profile, in EvidenceRespondInput) (err error) {
	switch {
	case p.LogPlugin() != "":
		return InputErrorActions("profile "+p.Name+" keeps its log in the capsulectl-"+p.LogPlugin()+" plugin: answer with that plugin's respond (`capsulectl "+p.LogPlugin()+" --help`)", actionHelp)
	case p.LogOwner() != LogStore:
		return InputError(cannotAnswer(p))
	}
	if in.Requester != "" {
		if err := checkIdentity("--requester", in.Requester); err != nil {
			return err
		}
	}
	policy := evidencestore.DefaultSharePolicy()
	if in.PolicyPath != "" {
		raw, err := ReadInput(in.PolicyPath)
		if err != nil {
			return err
		}
		if err = DecodeJSONAs("--policy "+in.PolicyPath, raw, &policy); err != nil {
			return err
		}
	}
	if err = policy.Validate(); err != nil {
		return Hint(ErrInput, "--policy: "+err.Error())
	}
	return withStore(c.Context(), p, func(s *storeLog) error {
		if err := s.completeHistory(c.Context()); err != nil {
			return err
		}
		reply, record, err := s.book.Respond(c.Context(), evidencestore.Message{Octets: in.Request, MediaType: evidencestore.MediaTypeJSON},
			evidencestore.RespondOptions{AuthenticatedRequester: in.Requester, Policy: policy})
		if errors.Is(err, evidencestore.ErrInvalid) {
			return Hint(ErrInput, "--request: "+err.Error())
		}
		if err != nil {
			return err
		}
		result := EvidenceRespondResult{RecordID: record.RecordID, Output: in.Output}
		switch {
		case record.RecordID != "":
			var st evidencestore.AnsweredStatement
			if err = json.Unmarshal(record.Header.Statement, &st); err != nil {
				return err
			}
			result.RequestDigest, result.Outcome, result.Reason, result.Relationship = st.RequestDigest, st.Outcome, st.Reason, st.Relationship
		case reply.Refusal != nil:
			// Malformed or unauthenticated traffic is refused unrecorded.
			result.RequestDigest, result.Outcome, result.Reason = reply.Refusal.RequestDigest, evidencestore.OutcomeRefusal, reply.Refusal.Reason
		case reply.Envelope != nil:
			result.RequestDigest, result.Outcome = reply.Envelope.RequestDigest, evidencestore.OutcomeArtifact
		}
		if err = AtomicFile(in.Output, reply.Octets, false); err != nil {
			// The reply is signed, and may be on record: print it rather than
			// lose it with the file.
			result.Output, result.Response = "", reply.Octets
			return errors.Join(err, Output(c, result))
		}
		return Output(c, result)
	})
}

// checkIdentity holds a party's identity to one form wherever it is given:
// its Ed25519 public key, the keyid it signs an HTTP request with.
// `publish --counterparty` records it and `respond --requester` is compared
// with it byte for byte.
func checkIdentity(flag, identity string) error {
	if !lowerHex64.MatchString(identity) {
		return InputError(flag + " is the party's Ed25519 public key: 64 lowercase hex characters")
	}
	return nil
}

// makeStoreProfile is how to make a profile the core can ask and answer with.
const makeStoreProfile = "Make one: `capsulectl profile create --name NEW --type jsonl --jsonl-path DIR --log-id LOG --log store --operator NAME --signing-key-file KEY --trusted-key PUB --checkpoint-signing-key-file CHECKPOINT-KEY --checkpoint-trusted-key CHECKPOINT-PUB`, then `capsulectl store init --profile NEW`. This makes a new profile. Your existing log stays as it is, and its records aren't copied."

// cannotAnswer says why a profile whose log is not a store cannot answer.
func cannotAnswer(p Profile) string {
	return "profile " + p.Name + " cannot answer evidence requests: only a --log store profile keeps every checkpoint a history needs. " + makeStoreProfile
}

// withStore runs fn on the profile's open evidence store.
func withStore(ctx context.Context, p Profile, fn func(*storeLog) error) (err error) {
	t, err := OpenTarget(ctx, p, UsePublication)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()
	s, ok := t.Owned.(*storeLog)
	if !ok {
		return InputError("profile " + p.Name + " has no evidence store")
	}
	return fn(s)
}
