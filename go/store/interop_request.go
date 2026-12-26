// SPDX-License-Identifier: Apache-2.0

package store

import (
	"math"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/fxamacker/cbor/v2"
)

// The request draft's identifiers, subject forms, refusal reasons and
// request types are defined in go/evidencerequest
// (draft-mih-agent-evidence-request, profile evidence-interop/3); these
// names keep evidencebook's API.
const (
	ProfileID             = evidencerequest.ProfileID
	RequestDraft          = evidencerequest.RequestDraft
	DerivationHistoryCard = evidencerequest.DerivationHistoryCard
)

// The later request drafts whose request map the book also accepts, listed
// in its manifest beside RequestDraft (profile v1 §11.4.2): -01 adds only
// categories, which the book ignores (P-64), and -02 adds no member (P-65).
const (
	RequestDraft01 = "draft-mih-agent-evidence-request-01"
	RequestDraft02 = "draft-mih-agent-evidence-request-02"
	// RequestDraft03 adds history_card/2 (§8.1.2) and the
	// checkpoint_range subject (§8.1.3).
	RequestDraft03 = "draft-mih-agent-evidence-request-03"
)

// SubjectKind names one of the six subject forms (ER §3.1).
type SubjectKind = evidencerequest.SubjectKind

// SubjectKind values for Subject.Kind.
const (
	SubjectFullHistory = evidencerequest.SubjectFullHistory
	SubjectCheckpoints = evidencerequest.SubjectCheckpoints
	SubjectRecord      = evidencerequest.SubjectRecord
	SubjectRange       = evidencerequest.SubjectRange
	SubjectCorrelation = evidencerequest.SubjectCorrelation
	SubjectExchange    = evidencerequest.SubjectExchange

	// SubjectCheckpointRange (ER -03 §3.1, §8.1.3) is the checkpoints at
	// positions a through b. It is not one of the six forms: the unranged
	// checkpoints form is content-free again, as -02 posted it.
	SubjectCheckpointRange = evidencerequest.SubjectCheckpointRange
)

// SubjectForms lists the six forms in code-point order.
var SubjectForms = evidencerequest.SubjectForms

// The registered refusal reasons (ER §13).
const (
	ReasonNotAuthorized         = evidencerequest.ReasonNotAuthorized
	ReasonNoSuchSubject         = evidencerequest.ReasonNoSuchSubject
	ReasonCoverageUnsatisfiable = evidencerequest.ReasonCoverageUnsatisfiable
	ReasonDerivationUnsupported = evidencerequest.ReasonDerivationUnsupported
	ReasonPolicyDeclined        = evidencerequest.ReasonPolicyDeclined
	ReasonDeadlineUnmet         = evidencerequest.ReasonDeadlineUnmet
	ReasonRequestMalformed      = evidencerequest.ReasonRequestMalformed
	ReasonRetentionExpired      = evidencerequest.ReasonRetentionExpired
)

// RefusalReasons is the registry, in the draft's order.
var RefusalReasons = evidencerequest.RefusalReasons

type (
	// Subject is an alias for evidencerequest.Subject.
	Subject = evidencerequest.Subject
	// Freshness is an alias for evidencerequest.Freshness.
	Freshness = evidencerequest.Freshness
	// Coverage is an alias for evidencerequest.Coverage.
	Coverage = evidencerequest.Coverage
	// EvidenceRequest is an alias for evidencerequest.Request.
	EvidenceRequest = evidencerequest.Request
)

// EncodeRequest encodes r in the given media type: JCS for JSON, core
// deterministic CBOR for CBOR.
func EncodeRequest(r EvidenceRequest, mediaType string) ([]byte, error) {
	return evidencerequest.EncodeRequest(r, mediaType)
}

// requestCheck is evidencebook's view of evidencerequest.ParseRequest:
// the parsed request, the refusal reason when it is not well formed, and
// min_freshness as a time when the request gave one.
type requestCheck struct {
	request   EvidenceRequest
	floorTime time.Time
	reason    string
	why       string
	detail    string
}

// readRequest validates received request octets (profile §6.1 steps 1 to 5)
// and refuses a request that names no profile the book answers (§3.3).
func readRequest(m Message) requestCheck {
	return checkedOf(evidencerequest.ParseProfileRequest(m))
}

// readRecordedRequest reads a request this book recorded, whatever profile
// it names: one sent under an earlier profile stays readable, so its outcome
// can still be recorded and its nonce is never used again.
func readRecordedRequest(m Message) requestCheck {
	check := evidencerequest.ParseRequest(m)
	if check.Reason == "" || m.MediaType != MediaTypeJSON {
		return checkedOf(check)
	}
	// The library refuses a request naming a profile it does not implement
	// before it returns one. Read it as one of ProfileID, whose members the
	// earlier profiles share, and give it back its name.
	value, err := evidencerequest.DecodeJSON(m.Octets)
	members, ok := value.(map[string]any)
	named, isText := members["profile"].(string)
	if err != nil || !ok || !isText || named == ProfileID {
		return checkedOf(check)
	}
	members["profile"] = ProfileID
	octets, err := evidencerequest.EncodeJCS(members)
	if err != nil {
		return checkedOf(check)
	}
	if as := evidencerequest.ParseRequest(Message{Octets: octets, MediaType: MediaTypeJSON}); as.Reason == "" {
		as.Request.Profile = named
		return checkedOf(as)
	}
	return checkedOf(check)
}

// namesNoProfile reports whether a well-formed request carries no profile
// member. An empty one is a named identifier nobody implements (§3.3 step 4).
func namesNoProfile(m Message) bool {
	var members map[string]any
	var err error
	if m.MediaType == MediaTypeCBOR {
		// The request parser's reader has no element limit, so this one must
		// not refuse what it accepted.
		err = unlimitedCBOR.Unmarshal(m.Octets, &members)
	} else {
		var value any
		value, err = evidencerequest.DecodeJSON(m.Octets)
		members, _ = value.(map[string]any)
	}
	_, named := members["profile"]
	return err == nil && members != nil && !named
}

var unlimitedCBOR, _ = cbor.DecOptions{MaxArrayElements: math.MaxInt32, MaxMapPairs: math.MaxInt32, MaxNestedLevels: math.MaxUint16}.DecMode()

func checkedOf(check evidencerequest.RequestCheck) requestCheck {
	out := requestCheck{request: check.Request, reason: check.Reason, why: check.Why, detail: check.Detail}
	if check.Reason == "" {
		if f := check.Request.Coverage.MinFreshness; f != nil && f.Time != "" {
			out.floorTime, _ = evidencerequest.ParseRequestTime(f.Time)
		}
	}
	return out
}
