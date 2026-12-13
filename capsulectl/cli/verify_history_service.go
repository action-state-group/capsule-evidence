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

// outcomeExchange is one request and reply of an Outcome History.
type outcomeExchange struct {
	Request carried `json:"request"`
	Reply   carried `json:"reply"`
}

func (x outcomeExchange) messages() (evidencerequest.Message, evidencerequest.Message, error) {
	req, err := x.Request.message()
	if err != nil {
		return req, req, errors.New("request: " + err.Error())
	}
	rep, err := x.Reply.message()
	if err != nil {
		return req, rep, errors.New("reply: " + err.Error())
	}
	return req, rep, nil
}

// serviceVerifier is the verifier both readers run each exchange through:
// the responders the reader accepts (--holder-key), the default
// verification policy and the profile time.
func serviceVerifier(holderKeys []string) (*evidencerequest.Verifier, error) {
	return evidencerequest.NewVerifier(evidencerequest.TrustPolicy{ResponderKeys: holderKeys},
		evidencerequest.VerificationPolicyFromPin(nil), evidencerequest.ProfileTime(Clock()), nil)
}

func decodeDefinition(raw json.RawMessage) (any, error) {
	if len(raw) == 0 {
		return nil, errors.New("the file holds no definition")
	}
	return evidencerequest.DecodeJSON(raw)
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
	def, err := decodeDefinition(f.Definition)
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
	if errors.Is(err, evidencerequest.ErrInvalid) {
		return r, InputError("--history holds a request that is not an evidence request map")
	}
	if err != nil {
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
		r.Detail = snakeKeys(map[string]any{"coverage": res.Coverage, "witness": res.Witness, "exchanges": res.Exchanges}).(map[string]any)
		// The definition is the file's, not the reader's: nothing ties it to the
		// one the reader holds, so its digest is shown to compare.
		var plain any
		dec := json.NewDecoder(bytes.NewReader(f.Definition))
		dec.UseNumber()
		if dec.Decode(&plain) == nil {
			if digest, err := canonical.JSONDigest(plain); err == nil {
				r.Detail["definition_digest"] = digest
			} else {
				r.Findings = append(r.Findings, "the definition has no JCS digest: "+err.Error())
			}
		}
		r.Findings = append(r.Findings, notPassing("envelope", r.Envelope)...)
		if hasVerdictCounts(res.Exchange.Reply.Artifact) {
			// Exit 3 is "nothing failed": a FAIL anywhere in the report keeps exit 1.
			r.unchecked = res.Accepted && !anyFail(r.Envelope, res.Properties, res.Coverage.Properties)
			res.Accepted = false
			for _, p := range verdictCountsProperties {
				if res.Properties[p] == evidencerequest.StatusPass {
					res.Properties[p] = evidencerequest.StatusNotChecked
				}
			}
			r.Findings = append(r.Findings, strings.Join(verdictCountsProperties, ", ")+": not checked for verdict_counts (agent-action-capsule#723)")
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

// verdictCountsProperties are the History properties that also cover the
// verdict_counts member (the properties AAC's verdict counts vectors fail).
var verdictCountsProperties = []string{"artifact_form", "units", "labels", "period_alignment", "period_floor"}

// hasVerdictCounts reports whether the answer's Artifact publishes the
// verdict_counts member. AAC's Go evaluator does not read it under any revision
// (agent-action-capsule#723), so a PASS does not cover it. Remove with the AAC
// release that reads it.
func hasVerdictCounts(artifact []byte) bool {
	v, err := evidencerequest.DecodeJSON(artifact)
	if err != nil {
		return false
	}
	m, _ := v.(map[string]any)
	_, ok := m["verdict_counts"]
	return ok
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
	var f struct {
		Definition json.RawMessage   `json:"definition"`
		Exchanges  []outcomeExchange `json:"exchanges"`
		Evidence   []carried         `json:"evidence"`
		Openings   json.RawMessage   `json:"openings"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return r, InputError("--history is not a personal_history_outcome/1 file {history, definition, exchanges, evidence, openings}: " + err.Error())
	}
	def, err := decodeDefinition(f.Definition)
	if err != nil {
		return r, InputError("--history definition: " + err.Error())
	}
	in := personalhistoryoutcome.Inputs{Definition: def}
	for i, x := range f.Exchanges {
		req, rep, err := x.messages()
		if err != nil {
			return r, InputError("--history exchange " + strconv.Itoa(i) + " " + err.Error())
		}
		in.Exchanges = append(in.Exchanges, personalhistoryoutcome.Exchange{Request: req, Reply: rep})
	}
	for i, e := range f.Evidence {
		m, err := e.message()
		if err != nil {
			return r, InputError("--history evidence " + strconv.Itoa(i) + ": " + err.Error())
		}
		in.Evidence = append(in.Evidence, m.Octets)
	}
	if len(f.Openings) > 0 {
		o, err := evidencerequest.DecodeJSON(f.Openings)
		openings, ok := o.(map[string]any)
		if err != nil || !ok {
			return r, InputError("--history openings is not an object by deal")
		}
		in.Openings = openings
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
	if errors.Is(err, evidencerequest.ErrInvalid) {
		return r, InputError("--history holds a request that is not an evidence request map")
	}
	if err != nil {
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
	r.Detail = snakeKeys(map[string]any{"exchanges": exchanges, "claims": res.Claims, "requirements": res.Requirements, "deal_commitment_opening": res.Openings}).(map[string]any)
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

// snakeKeys round-trips a report fragment through JSON and writes its
// member names snake_case, as the rest of capsule-cli-result/v1 does: AAC's
// result structs carry no json tags and their Go field names are not our
// contract.
func snakeKeys(v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if json.Unmarshal(data, &out) != nil {
		return v
	}
	return snake(out)
}

func snake(v any) any {
	switch x := v.(type) {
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
