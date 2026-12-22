package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/go/httpsig"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/spf13/cobra"
)

// coreRespondCommand is `respond` on a profile whose log is an evidence store
// (LogStore). A plugin-kept profile's line is run in its plugin, which has its
// own `respond`.
func coreRespondCommand() *cobra.Command {
	cmd := EvidenceRespondCommand(coreRespond)
	cmd.Long = cmd.Short + "\n\nA malformed or unauthenticated request is refused but not recorded, so no record_id is printed."
	cmd.Flags().String("request-head", "", "The received request line and headers, to verify the requester's signature (an RFC 9421 HTTP Message Signature, as Evidence Request -04 requires, over @method, @target-uri and Content-Digest; this command accepts Ed25519 under the label sig1). The requester is then its keyid, and --requester can't be given. The request must carry a nonce, and the signature must be created within the last 5 minutes. The same bytes sent again within 24 hours get the same reply. A request that fails these checks gets a signed refusal that discloses nothing")
	cmd.Flags().String("target-uri", "", "With --request-head: the public URI the requester was given, which the signature covers")
	return ownerRouted(cmd)
}

func coreRespond(c *cobra.Command, p Profile, in EvidenceRespondInput) (err error) {
	switch {
	case p.LogPlugin() != "":
		return InputErrorActions("profile "+p.Name+" keeps its log in the capsulectl-"+p.LogPlugin()+" plugin: answer with that plugin's respond (`capsulectl "+p.LogPlugin()+" --help`)", actionHelp)
	case p.LogOwner() != LogStore:
		return InputError(cannotAnswer(p))
	}
	headPath, _ := c.Flags().GetString("request-head")
	targetURI, _ := c.Flags().GetString("target-uri")
	var head *http.Request
	switch {
	case headPath == "" && (targetURI != "" || c.Flags().Changed("request-head")):
		return InputError("--request-head and --target-uri go together")
	case headPath != "" && targetURI == "":
		return InputError("--request-head needs --target-uri: the public URI the requester was given")
	case headPath != "" && c.Flags().Changed("requester"):
		return InputError("--requester is not given with --request-head: the requester is the key that signed the request")
	case headPath != "":
		raw, err := ReadInput(headPath)
		if err != nil {
			return err
		}
		if head, err = receivedHead(raw); err != nil {
			return err
		}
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
		if head == nil {
			return answerRequest(c, s, in, in.Requester, policy, nil)
		}
		now := time.Now()
		refuse := func(reason string) error {
			reply, err := unauthenticatedRefusal(c.Context(), p, in.Request, reason, now)
			if err != nil {
				return err
			}
			return printReply(c, in.Output, reply.Octets, EvidenceRespondResult{RequestDigest: reply.Refusal.RequestDigest, Outcome: evidencestore.OutcomeRefusal, Reason: reason})
		}
		// The signature and digest are checked on every request, a retry too.
		signed, err := httpsig.Verify(head.Method, targetURI, head.Header, in.Request)
		if err != nil {
			return refuse(evidencerequest.ReasonRequestUnauthenticated)
		}
		check := evidencerequest.ParseRequest(evidencestore.Message{Octets: in.Request, MediaType: evidencestore.MediaTypeJSON})
		if check.Reason != "" {
			// The store refuses a malformed request itself.
			return answerRequest(c, s, in, signed.KeyID, policy, nil)
		}
		if check.Request.Nonce == "" {
			return refuse(evidencerequest.ReasonRequestMalformed)
		}
		path := replyPath(p, signed.KeyID, check.Request.Nonce)
		kept, found, err := readStoredReply(path, now)
		if err != nil {
			return err
		}
		if found {
			sum := sha256.Sum256(in.Request)
			if kept.RequestDigest != hex.EncodeToString(sum[:]) {
				return refuse(evidencerequest.ReasonRequestUnauthenticated)
			}
			return printReply(c, in.Output, kept.Reply, kept.Result)
		}
		if age := now.Sub(signed.Created); age > signedRequestWindow || age < -signedRequestWindow || (!signed.Expires.IsZero() && !now.Before(signed.Expires)) {
			return refuse(evidencerequest.ReasonRequestUnauthenticated)
		}
		return answerRequest(c, s, in, signed.KeyID, policy, func(reply []byte, result EvidenceRespondResult) error {
			result.Output = ""
			raw, err := json.Marshal(storedReply{RequestDigest: result.RequestDigest, Reply: reply, Result: result, StoredAt: now})
			if err != nil {
				return err
			}
			// An entry past its time is replaced.
			_, err = os.Stat(path)
			return AtomicFile(path, raw, err == nil)
		})
	})
}

// answerRequest has the store answer the request for requester, keeps the
// reply when keep is set, and writes and prints it.
func answerRequest(c *cobra.Command, s *storeLog, in EvidenceRespondInput, requester string, policy evidencestore.SharePolicy, keep func([]byte, EvidenceRespondResult) error) error {
	reply, record, err := s.book.Respond(c.Context(), evidencestore.Message{Octets: in.Request, MediaType: evidencestore.MediaTypeJSON},
		evidencestore.RespondOptions{AuthenticatedRequester: requester, Policy: policy})
	if errors.Is(err, evidencestore.ErrInvalid) {
		return Hint(ErrInput, "--request: "+err.Error())
	}
	if err != nil {
		return err
	}
	result := EvidenceRespondResult{RecordID: record.RecordID}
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
	if keep != nil {
		if err = keep(reply.Octets, result); err != nil {
			return err
		}
	}
	return printReply(c, in.Output, reply.Octets, result)
}

// printReply writes the signed reply to output and prints what it was.
func printReply(c *cobra.Command, output string, reply []byte, result EvidenceRespondResult) error {
	result.Output = output
	if err := AtomicFile(output, reply, false); err != nil {
		// The reply is signed, and may be on record: print it rather than
		// lose it with the file.
		result.Output, result.Response = "", reply
		return errors.Join(err, Output(c, result))
	}
	return Output(c, result)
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
