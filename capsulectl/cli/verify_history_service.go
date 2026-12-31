// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/inferencehistory"
	"github.com/action-state-group/agent-action-capsule/go/personalhistoryoutcome"
	"github.com/spf13/cobra"
)

// The History instances AAC evaluates for services: personal_history_outcome/1
// and the inference-service-history revisions (isInferenceInstance). The file holds the instance's own inputs, as the
// instance's vectors do: the definition the recipient holds and the
// request and reply octets as carried. Keys and policy are the reader's,
// given by flag, never read from the file.
const outcomeInstance = "personal_history_outcome/1"

// isInferenceInstance reports whether id is an inference-service-history
// revision AAC evaluates.
func isInferenceInstance(id string) bool {
	return id == inferencehistory.Profile || id == inferencehistory.Profile1 || id == inferencehistory.Profile2
}

// serviceVerifier is the verifier both readers run each exchange through:
// the responders the reader accepts (--holder-key), the default
// verification policy and the profile time.
func serviceVerifier(holderKeys []string) (*evidencerequest.Verifier, error) {
	return evidencerequest.NewVerifier(evidencerequest.TrustPolicy{ResponderKeys: holderKeys},
		evidencerequest.VerificationPolicyFromPin(nil), evidencerequest.ProfileTime(Clock()), nil)
}

func historyEvalError(err error) error {
	if errors.Is(err, evidencerequest.ErrInvalid) {
		return InputError("--history holds a request that is not an evidence request map")
	}
	return err
}

// verifyInferenceHistory evaluates an inference-service-history answer
// (ISH §8) of any revision: the exchange under the interop profile and the History
// properties of the answer against the definition. The log, witness and
// peer keys are the reader's pins (ISH §9). AAC picks the floor rule from the
// definition's `profile`, so a file naming one revision with a definition of
// another is refused: the report would name rules that were not applied.
func verifyInferenceHistory(c *cobra.Command, raw []byte, holderKeys []string) (FrameReport, error) {
	id, _ := historyInstanceOf(raw)
	r := FrameReport{Kind: id, Findings: []string{}}
	var f struct {
		Definition json.RawMessage `json:"definition"`
		Request    carried         `json:"request"`
		Reply      carried         `json:"reply"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return r, InputError("--history is not an " + id + " file {history, definition, request, reply}: " + err.Error())
	}
	if len(f.Definition) == 0 {
		return r, InputError("--history definition: the file holds no definition")
	}
	def, err := evidencerequest.DecodeJSON(f.Definition)
	if err != nil {
		return r, InputError("--history definition: " + err.Error())
	}
	// A definition with no profile string is AAC's to fail (definition_form).
	if m, ok := def.(map[string]any); ok {
		if profile, ok := m["profile"].(string); ok && profile != id {
			return r, InputError(fmt.Sprintf("--history names %s but its definition's profile is %q", id, profile))
		}
	}
	req, err1 := f.Request.message()
	rep, err2 := f.Reply.message()
	if err := errors.Join(err1, err2); err != nil {
		return r, InputError("--history request or reply: " + err.Error())
	}
	logKeys, _ := c.Flags().GetStringArray("log-key")
	witnessKeys, _ := c.Flags().GetStringArray("witness-key")
	peerKeys, _ := c.Flags().GetStringArray("peer-key")
	v, err := serviceVerifier(holderKeys)
	if err != nil {
		return r, err
	}
	res, err := inferencehistory.Evaluate(v, inferencehistory.Pins{LogKeys: logKeys, WitnessKeys: witnessKeys, PeerKeys: peerKeys}, def,
		inferencehistory.Exchange{Request: req, Reply: rep}, nil)
	if err := historyEvalError(err); err != nil {
		return r, err
	}
	r.Properties = res.Properties
	r.Envelope = envelopeStatuses(res.Exchange.Reply)
	if res.Exchange.Reply == nil || res.Exchange.Reply.MessageType != "envelope" {
		r.Reason = "the reply is not an envelope"
		if res.Exchange.Reason != nil {
			r.Reason += fmt.Sprintf(" (a refusal: %v)", res.Exchange.Reason)
		}
	} else {
		setSnakeDetail(&r, map[string]any{"coverage": res.Coverage, "witness": res.Witness, "exchanges": res.Exchanges})
		// The definition is the file's, not the reader's: nothing ties it to the
		// one the reader holds, so its digest is shown to compare.
		var plain any
		if unmarshalNumbers(f.Definition, &plain) == nil {
			if digest, err := canonical.JSONDigest(plain); err == nil {
				r.Detail["definition_digest"] = digest
			} else {
				r.Findings = append(r.Findings, "the definition has no JCS digest: "+err.Error())
			}
		}
		r.Findings = append(r.Findings, notPassing("envelope", r.Envelope)...)
		// AAC can accept an exchange whose envelope has a FAIL it reports
		// (verification_content without verification fails verification_binding),
		// and a report that shows a FAIL is never ACCEPTED.
		if anyFail(r.Envelope) {
			res.Accepted = false
		}
		r.Findings = append(r.Findings, notPassing("history", res.Properties)...)
		if !res.Accepted && len(r.Findings) == 0 {
			r.Findings = append(r.Findings, "the exchange is not accepted under the interop profile")
		}
	}
	r.Verdict = acceptedVerdict(res.Accepted)
	return r, nil
}

// anyFail reports whether any of the status maps holds a FAIL.
func anyFail(statuses ...map[string]string) bool {
	for _, m := range statuses {
		for _, status := range m {
			if status == evidencerequest.StatusFail {
				return true
			}
		}
	}
	return false
}

// outcomePolicy is the reader's own Outcome policy (PO §8.4): the
// predicate table whose digest the definition must name, the keys it
// trusts for each role, and the requirements it holds.
type outcomePolicy struct {
	PredicateTable json.RawMessage `json:"predicate_table"`
	Roles          struct {
		Counterparty []string `json:"counterparty"`
		Judge        []string `json:"judge"`
	} `json:"outcome_roles"`
	Requirements []struct {
		ID        string   `json:"id"`
		Predicate string   `json:"predicate"`
		Sources   []string `json:"sources"`
	} `json:"outcome_requirements"`
}

// verifyOutcomeHistory evaluates a personal_history_outcome/1 History (PO
// §8): each exchange, the History properties, each outcome claim and the
// requirements the reader holds, with no adapter: a native object's check
// is NOT_CHECKED.
func verifyOutcomeHistory(c *cobra.Command, raw []byte, holderKeys []string) (FrameReport, error) {
	r := FrameReport{Kind: outcomeInstance, Findings: []string{}, NotRun: []string{
		"native objects (adapter checks) are NOT_CHECKED: this verifier loads no adapter",
	}}
	in, err := personalhistoryoutcome.ParseFile(raw)
	if err != nil {
		return r, InputError("--history is not a personal_history_outcome/1 file {history, definition, exchanges, evidence, openings}: " + err.Error())
	}
	var policy outcomePolicy
	var table any
	if path, _ := c.Flags().GetString("outcome-policy"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return r, InputError("--outcome-policy: " + err.Error())
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&policy); err != nil {
			return r, InputError("--outcome-policy is not {predicate_table, outcome_roles, outcome_requirements}: " + err.Error())
		}
		for _, k := range append(append([]string{}, policy.Roles.Counterparty...), policy.Roles.Judge...) {
			if !evidencerequest.IsDigest(k) {
				return r, InputError("--outcome-policy outcome_roles are raw Ed25519 public keys as 64 lowercase hex characters")
			}
		}
		if len(policy.PredicateTable) > 0 {
			if table, err = evidencerequest.DecodeJSON(policy.PredicateTable); err != nil {
				return r, InputError("--outcome-policy predicate_table: " + err.Error())
			}
		}
	}
	cfg := personalhistoryoutcome.Config{PredicateTable: table,
		Roles: personalhistoryoutcome.Roles{Counterparty: policy.Roles.Counterparty, Judge: policy.Roles.Judge}}
	for _, q := range policy.Requirements {
		cfg.Requirements = append(cfg.Requirements, personalhistoryoutcome.Requirement{ID: q.ID, Predicate: q.Predicate, Sources: q.Sources})
	}
	v, err := serviceVerifier(holderKeys)
	if err != nil {
		return r, err
	}
	res, err := personalhistoryoutcome.Evaluate(v, cfg, in, nil)
	if err := historyEvalError(err); err != nil {
		return r, err
	}
	r.Properties = res.Properties
	exchanges := make([]map[string]any, len(res.Exchanges))
	for i, x := range res.Exchanges {
		statuses := envelopeStatuses(x.Reply)
		exchanges[i] = map[string]any{"accepted": x.Accepted, "envelope_properties": statuses}
		r.Findings = append(r.Findings, notPassing("exchange "+strconv.Itoa(i), statuses)...)
		if !x.Accepted && len(statuses) == 0 {
			r.Findings = append(r.Findings, "exchange "+strconv.Itoa(i)+" is not accepted")
		}
	}
	r.Findings = append(r.Findings, notPassing("history", res.Properties)...)
	setSnakeDetail(&r, map[string]any{"exchanges": exchanges, "claims": res.Claims, "requirements": res.Requirements, "deal_commitment_opening": res.Openings})
	r.Verdict = acceptedVerdict(res.Accepted)
	return r, nil
}

func acceptedVerdict(accepted bool) string {
	if accepted {
		return "ACCEPTED"
	}
	return "NOT_ACCEPTED"
}

// envelopeStatuses is an exchange's property statuses by name.
func envelopeStatuses(r *evidencerequest.ReplyResult) map[string]string {
	if r == nil {
		return nil
	}
	out := map[string]string{}
	for _, p := range r.Properties {
		out[p.Property] = p.Status
	}
	return out
}

// notPassing is one finding per property that is not PASS, in name order.
// NOT_CHECKED is a finding too: it is what the reader could not establish.
func notPassing(scope string, statuses map[string]string) []string {
	var names []string
	for name, status := range statuses {
		if status != evidencerequest.StatusPass {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = scope + " " + name + " " + statuses[name]
	}
	return out
}

var camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// setSnakeDetail round-trips a report fragment through JSON and writes its
// member names snake_case into r.Detail, as the rest of capsule-cli-result/v1
// does: AAC's result structs carry no json tags and their Go field names are
// not our contract.
func setSnakeDetail(r *FrameReport, v any) {
	var out any
	if data, err := json.Marshal(v); err == nil && json.Unmarshal(data, &out) == nil {
		r.Detail, _ = snake(out).(map[string]any)
		return
	}
	r.Detail, _ = v.(map[string]any)
}

func snake(v any) any { //nolint:antislop // renames the members of any decoded JSON value, returning its own type
	switch x := v.(type) { //nolint:antislop // walks any decoded JSON value
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[strings.ToLower(camelBoundary.ReplaceAllString(k, "${1}_${2}"))] = snake(e)
		}
		return out
	case []any:
		for i := range x {
			x[i] = snake(x[i])
		}
	}
	return v
}
