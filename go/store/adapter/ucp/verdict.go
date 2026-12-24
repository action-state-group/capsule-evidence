// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// Verdict is Judge's answer about a checkout that is waiting for payment.
type Verdict string

const (
	// Valid: every check the checkout needs passed.
	Valid Verdict = "valid"
	// NotValid: a check failed, or the checkout expired.
	NotValid Verdict = "not_valid"
	// Unknown: nothing failed, but something needed is missing or was not
	// checked.
	Unknown Verdict = "could_not_tell"
)

// covers says what a valid verdict means, and what it does not.
const covers = "valid means: this checkout is signed with a key, and its records with record keys, of the profile you retained for this seller, and they match it. " +
	"It does not say that the seller is honest or will deliver."

const statusReady = "ready_for_complete"

// Judgement is Judge's answer with what it rests on.
type Judgement struct {
	Verdict   Verdict   `json:"verdict"`
	Covers    string    `json:"covers"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	// ExpiresAt is the checkout's expires_at as it states it; Expiry says so
	// when it states none.
	ExpiresAt string `json:"expires_at,omitempty"`
	Expiry    string `json:"expiry,omitempty"`
	// Reasons is empty exactly when the verdict is Valid.
	Reasons    []string                 `json:"reasons"`
	Properties []adapter.PropertyResult `json:"properties"`
}

type rowKey struct{ check, target string }

// requiredChecks is what a valid verdict needs, named here so that a check the
// adapter never reports counts against it.
var requiredChecks = []rowKey{
	{PropCheckoutSchema, ""},
	{PropMAPresent, ""},
	{PropMAForm, ""},
	{PropMAAlg, ""},
	{PropMAKey, ""},
	{PropMASignature, ""},
	{PropELProfile, ""},
	{PropELMember, ""},
	{PropELResolved, "terms"},
	{PropELCapsuleID, "terms"},
	{PropELSignature, "terms"},
	{PropELKeyID, "terms"},
	{PropELAttribution, "terms"},
	{PropELTermsRole, "terms"},
	{PropELTermsStanding, "terms"},
	{PropELTermsDocument, "terms"},
}

// Judge checks a UCP checkout before payment: the one JSON object raw, under
// policy, whose Now is the time it is judged at. It fails closed and fetches
// nothing. The seller's keys, for the checkout as for its records, are those of
// the retained profile (KeySets[KeyProfile]); a KeySetName key set is not read.
// A mandate is not judged: a policy that carries one cannot be Valid.
func Judge(raw []byte, policy adapter.TrustPolicy) Judgement {
	j := Judgement{Covers: covers, CheckedAt: policy.Now, Reasons: []string{}}
	var failed, open []string
	if _, ok := policy.Recorded[RecordedMandate]; ok {
		// Not judged, so the adapter does not see it either: a malformed one
		// must not make the checkout read as not valid.
		open = append(open, "a mandate was supplied, and this check does not judge one")
		policy.Recorded = maps.Clone(policy.Recorded)
		delete(policy.Recorded, RecordedMandate)
	}

	// Anything but one JSON object is refused here: the adapter also reads
	// HTTP messages, whose body would skip the status and expiry checks below.
	v, err := ijson.Parse(raw)
	co, _ := v.(map[string]any)
	if _, isOrder := co["checkout_id"]; err != nil || co == nil || isOrder {
		open = append(open, "the input is not a UCP checkout")
	} else {
		policy.KeySets = maps.Clone(policy.KeySets)
		delete(policy.KeySets, KeySetName)
		switch profile := policy.KeySets[KeyProfile]; {
		case listsNoKeys(profile):
			// Nothing to check with is not a failed check.
			open = append(open, "the seller profile lists no keys")
			delete(policy.KeySets, KeyProfile)
		case len(profile) > 0:
			policy.KeySets[KeySetName] = profile
		}
		j.Properties = Adapter{}.Check(raw, policy)
		if status, _ := co["status"].(string); status != statusReady {
			open = append(open, fmt.Sprintf("the checkout's status is %q: only one that is %q can be valid, since this checks before payment", status, statusReady))
		}
		if failedOperation(co) {
			open = append(open, `the response's ucp.status is not "success": the seller reports that the operation failed`)
		}
		j.expiry(co, &failed, &open)
	}

	reported := map[rowKey]bool{}
	for _, r := range j.Properties {
		c := rowKey{adapter.CheckName(r), r.DetailFields["target"]}
		reported[c] = true
		switch {
		case r.Status == adapter.Fail:
			failed = append(failed, reason(c, r))
		case r.Status != adapter.Pass && slices.Contains(requiredChecks, c):
			open = append(open, reason(c, r))
			if c.check == PropMAPresent {
				open = append(open, noAuthorization(co))
			}
		}
	}
	for _, c := range requiredChecks {
		if !reported[c] {
			open = append(open, c.name()+": not reported")
		}
	}

	switch {
	case len(failed) > 0:
		j.Verdict = NotValid
	case len(open) > 0:
		j.Verdict = Unknown
	default:
		j.Verdict = Valid
	}
	j.Reasons = append(append(j.Reasons, failed...), open...)
	return j
}

// listsNoKeys reports a retained profile that is an object with no key at all.
func listsNoKeys(profile []byte) bool {
	v, err := ijson.Parse(profile)
	o, isObject := v.(map[string]any)
	if err != nil || !isObject {
		return false
	}
	keys, _ := o["keys"].([]any)
	return len(keys) == 0
}

// failedOperation reports a response whose ucp.status is there and is not
// "success", its default.
func failedOperation(co map[string]any) bool {
	u, _ := co["ucp"].(map[string]any)
	status, present := u["status"]
	return present && status != "success"
}

// rfc3339 is the form of an RFC 3339 time. time.Parse alone takes offsets such
// as -24:00, which would move an expiry.
var rfc3339 = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

// expiry holds the checkout to its expires_at, when it states one.
func (j *Judgement) expiry(co map[string]any, failed, open *[]string) {
	stated, present := co["expires_at"]
	if !present {
		j.Expiry = "no expiry was stated"
		return
	}
	j.ExpiresAt, _ = stated.(string)
	at, err := time.Parse(time.RFC3339, j.ExpiresAt)
	switch {
	case err != nil || !rfc3339.MatchString(j.ExpiresAt):
		*open = append(*open, "expires_at is not an RFC 3339 time")
	case j.CheckedAt.IsZero():
		*open = append(*open, "expires_at is stated and no time was given to judge it at")
	case !j.CheckedAt.Before(at):
		*failed = append(*failed, "expired: expires_at "+j.ExpiresAt+" has passed")
	}
}

// noAuthorization says which of the two ways a checkout came to carry no
// merchant authorization: AP2 is optional in UCP.
func noAuthorization(co map[string]any) string {
	if ap2Negotiated(co) {
		return "the checkout lists AP2 and carries no merchant_authorization"
	}
	return "the checkout does not list AP2, so nothing signs it; that is not a fault of the seller"
}

func (c rowKey) name() string {
	if c.target == "" {
		return c.check
	}
	return c.check + " (" + c.target + ")"
}

func reason(c rowKey, r adapter.PropertyResult) string {
	s := c.name() + ": " + string(r.Status)
	if r.Detail != "" {
		s += ": " + r.Detail
	}
	return s
}
