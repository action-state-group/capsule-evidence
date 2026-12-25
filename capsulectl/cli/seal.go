// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"reflect"
	"regexp"
	"strings"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// Request is an application-neutral v1 sealing request. Capsule metadata follows
// emit.Input's exported field names. Identity is always supplied by the profile.
// RawMessage retains originals exactly, separately from signed JCS digests.
//
// ProvenanceMode and Chain are the exception to the Go-named "capsule" object:
// a backfill producer builds these two AAC -05 §5.3(bis) blocks straight from
// the spec vocabulary (snake_case keys), so they are accepted here in that
// same shape and merged into Capsule before sealing -- see parseRequest.
type Request struct {
	Version        string                 `json:"spec_version"`
	Capsule        emit.Input             `json:"capsule"`
	Payload        json.RawMessage        `json:"payload,omitempty"`
	AgentOutput    json.RawMessage        `json:"agent_output,omitempty"`
	Model          *emit.Model            `json:"model,omitempty"`
	Runtime        string                 `json:"runtime,omitempty"`
	Artifacts      []artifact.Artifact    `json:"artifacts,omitempty"`
	ProvenanceMode *provenanceModeRequest `json:"provenance_mode,omitempty"`
	Chain          *chainRequest          `json:"chain,omitempty"`
	// DecisionID is the top-level decision_id (snake_case, like the two
	// blocks above); parseRequest moves it into Capsule.DecisionID. Its
	// presence is checked on the raw JSON (checkDecisionIDMember), because a
	// *string decodes an explicit null the same as an absent member.
	DecisionID *string `json:"decision_id,omitempty"`
}

// provenanceModeRequest is the -05 §5.3(bis) provenance_mode block. Fields
// are passed through untouched into emit.ProvenanceMode -- emit.Build renders
// the same key set back out, so a well-formed block round-trips byte-for-byte
// into the capsule_id preimage.
type provenanceModeRequest struct {
	Mode             string            `json:"mode"`
	SourceRef        *referenceRequest `json:"source_ref,omitempty"`
	SourceAssertedAt string            `json:"source_asserted_at,omitempty"`
	ImportBatch      string            `json:"import_batch,omitempty"`
	ImportedAt       string            `json:"imported_at,omitempty"`
	TimeRung         string            `json:"time_rung,omitempty"`
}

// referenceRequest is a typed digest reference (§5.5.5), scoped to what a
// provenance_mode source_ref may carry: CitationPurpose decodes here only so
// emit.Build's own invariant ("source ref must not carry citation purpose or
// log coordinates") can reject it with that existing error, rather than this
// package silently dropping the field. log_coordinates has no legal use here
// at all (same invariant), so it is left undeclared: a request carrying it
// fails the request's own DisallowUnknownFields, which is exactly as correct.
type referenceRequest struct {
	Type            string `json:"type"`
	DigestAlg       string `json:"digest_alg"`
	Digest          string `json:"digest"`
	CitationPurpose string `json:"citation_purpose,omitempty"`
}

// chainRequest is the AAC chain block (§5.5.4), including relation
// "duplicates" (-05 §5.3(bis)): a backfilled Capsule citing the
// contemporaneous twin it duplicates.
type chainRequest struct {
	ParentCapsuleID string `json:"parent_capsule_id"`
	Relation        string `json:"relation"`
}

func (p *provenanceModeRequest) toEmit() *emit.ProvenanceMode {
	if p == nil {
		return nil
	}
	mode := &emit.ProvenanceMode{
		Mode:             emit.ProvenanceModeValue(p.Mode),
		SourceAssertedAt: p.SourceAssertedAt,
		ImportBatch:      p.ImportBatch,
		ImportedAt:       p.ImportedAt,
		TimeRung:         emit.TimeRung(p.TimeRung),
	}
	if p.SourceRef != nil {
		mode.SourceRef = &emit.Reference{
			Type:            p.SourceRef.Type,
			DigestAlg:       p.SourceRef.DigestAlg,
			Digest:          p.SourceRef.Digest,
			CitationPurpose: p.SourceRef.CitationPurpose,
		}
	}
	return mode
}

func (c *chainRequest) toEmit() *emit.Chain {
	if c == nil {
		return nil
	}
	return &emit.Chain{ParentCapsuleID: c.ParentCapsuleID, Relation: emit.ChainRelation(c.Relation)}
}

const MaxInput = 12 << 20

func DecodeJSON(raw []byte, v any) error { return DecodeJSONAs("the JSON input", raw, v) }

// decodeJSONAs decodes one strict JSON value; label names the input in a
// refusal: the flag or file it came from.
func DecodeJSONAs(label string, raw []byte, v any) error {
	if len(raw) > MaxInput {
		return InputError("the input exceeds the 12 MiB size limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return jsonDecodeError(label, e)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return InputError(label + " must hold exactly one JSON value; more follows it")
	}
	return nil
}

var jsonUnknownField = regexp.MustCompile(`^json: unknown field "([^"]*)"$`)

// jsonDecodeReason says what is wrong with a JSON input: the unknown field's
// name, the mistyped field with the type it takes, or where the syntax breaks.
// It never repeats a value from the input, only field names and positions.
func jsonDecodeReason(in string, err error) string {
	reason, _ := jsonDecode(in, err)
	return reason
}

// jsonDecodeError is the input error for a JSON decode failure; it offers
// help only when the reason sends the reader to --help.
func jsonDecodeError(in string, err error) error {
	reason, help := jsonDecode(in, err)
	if help {
		return InputErrorActions(reason, actionHelp)
	}
	return InputError(reason)
}

// jsonDecode is jsonDecodeReason, and whether the reason names --help.
func jsonDecode(in string, err error) (string, bool) {
	var syntax *json.SyntaxError
	var typed *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Sprintf("%s is not valid JSON: the syntax breaks at byte %d", in, syntax.Offset), false
	case errors.As(err, &typed):
		field := typed.Field
		if field == "" {
			field = "(the top level)"
		}
		// typed.Value can carry the value itself ("number 4111..."): only
		// its first word, the JSON kind, is ever shown.
		kind := "another type"
		if words := strings.Fields(typed.Value); len(words) > 0 {
			kind = words[0]
		}
		return fmt.Sprintf("%s: field %s must be %s, not %s", in, field, jsonTypeName(typed.Type), kind), false
	case jsonUnknownField.MatchString(err.Error()):
		return fmt.Sprintf("%s has a field this command does not accept: %q (run the command with --help to see the fields it accepts)", in, jsonUnknownField.FindStringSubmatch(err.Error())[1]), true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return in + " is empty or ends before its JSON value is complete", false
	default:
		return in + " could not be read as this command's JSON format (see --help)", true
	}
}

// jsonTypeName names a Go destination type as the JSON type it accepts.
func jsonTypeName(t reflect.Type) string {
	if t == nil {
		return "a different JSON type"
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return "a base64 string"
		}
		return "an array"
	case reflect.Map, reflect.Struct:
		return "an object"
	default:
		return "a different JSON type"
	}
}

// inputFileError reports a user-provided input file (the value of --request,
// --proof, or --capsule) that could not be read. The path came from a flag the
// caller typed, so naming it in full discloses nothing sensitive — unlike the
// profile, driver, or config detail SafeError suppresses. It still carries
// ErrInput (exit code 2); only the SafeError message differs.
type InputFileError struct {
	Path     string
	NotFound bool
}

func (e *InputFileError) Error() string {
	if e.NotFound {
		return "input file not found: " + e.Path
	}
	return "cannot read input file: " + e.Path
}

// MaxBundleInput bounds an Evidence Bundle file read whole by the commands
// that verify or render one (verify --bundle, presentation build and list,
// book report build). It is larger than MaxInput because a book's bundle
// carries its transcripts: measured on the tau2 books, one week is 3-20 MB
// and one month 106-142 MB (the September run, 2026-10-20: outcomes
// 106,397,276 bytes, EU 141,641,817), against MaxInput's 12 MiB. 256 MiB
// holds the largest month measured nearly twice over. The bound is also a
// memory bound: rendering the 142 MB EU month with `report build` peaked at
// about 0.9 GB resident (about 6.5 times the file), so a 256 MiB bundle
// stays under about 2 GB, inside a 3 GiB job cap.
const MaxBundleInput = 256 << 20

func ReadInput(path string) ([]byte, error) { return readInputCapped(path, MaxInput) }

// ReadBundleInput reads an Evidence Bundle file, at most MaxBundleInput bytes.
func ReadBundleInput(path string) ([]byte, error) { return readInputCapped(path, MaxBundleInput) }

func readInputCapped(path string, limit int) ([]byte, error) {
	if path == "" {
		return nil, InputErrorActions("an input file is required: pass the command's file flag (see --help)", actionHelp)
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.Join(ErrInput, &InputFileError{Path: path, NotFound: errors.Is(e, fs.ErrNotExist)})
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	e = errors.Join(e, f.Close())
	if e != nil {
		// A read/close failure on the caller-supplied file (e.g. it is a
		// directory) is the same input-file class as an open failure: exit 2
		// and name the path, not the generic operational catch-all.
		return nil, errors.Join(ErrInput, &InputFileError{Path: path})
	}
	if len(b) > limit {
		return nil, InputError(fmt.Sprintf("the input exceeds the %d MiB size limit", limit>>20))
	}
	return b, nil
}
func ParseRequest(raw []byte) (Request, error) {
	var r Request
	e := DecodeJSONAs("--request", raw, &r)
	if e != nil {
		return r, e
	}
	if r.Version != "capsule-seal-request/v1" {
		return r, InputError("spec_version must be capsule-seal-request/v1")
	}
	if e := checkDecisionIDMember(raw); e != nil {
		return r, e
	}
	if e := mergeDecisionID(&r); e != nil {
		return r, e
	}
	if r.ProvenanceMode != nil {
		if r.Capsule.ProvenanceMode != nil {
			return r, InputError("provenance_mode must not be set on both the request and the capsule")
		}
		r.Capsule.ProvenanceMode = r.ProvenanceMode.toEmit()
	}
	if r.Chain != nil {
		if r.Capsule.Chain != nil {
			return r, InputError("chain must not be set on both the request and the capsule")
		}
		r.Capsule.Chain = r.Chain.toEmit()
	}
	return r, nil
}

// mergeDecisionID moves the request's top-level decision_id into the capsule,
// refusing an id set in both places. ParseRequest and SealWith both call it, so
// a Request built directly in Go seals with its id too.
func mergeDecisionID(r *Request) error {
	if r.DecisionID == nil {
		return nil
	}
	if r.Capsule.DecisionID != nil {
		return InputError("--request: decision_id is set at the top level and again as DecisionID inside capsule; set it in only one")
	}
	r.Capsule.DecisionID = r.DecisionID
	r.DecisionID = nil
	return nil
}

// checkDecisionIDMember refuses a top-level decision_id that is null, empty or
// not a string, a duplicate member, and a case variant of the name (Go's
// decoder matches member names case-insensitively, so a variant would reach
// the field unchecked). raw already decoded as one JSON object. A refusal
// names the field, never its value.
func checkDecisionIDMember(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, e := d.Token(); e != nil {
		return nil
	}
	seen := false
	for d.More() {
		keyToken, e := d.Token()
		key, isKey := keyToken.(string)
		if e != nil || !isKey {
			return nil
		}
		var value json.RawMessage
		if e := d.Decode(&value); e != nil {
			return nil
		}
		if !strings.EqualFold(key, "decision_id") {
			continue
		}
		if key != "decision_id" {
			return InputError("--request: the member must be named exactly decision_id (lowercase)")
		}
		if seen {
			return InputError("--request: decision_id appears more than once")
		}
		seen = true
		var text string
		if json.Unmarshal(value, &text) != nil || text == "" {
			return InputError("--request: decision_id must be a non-empty string")
		}
	}
	return nil
}
func Seal(r Request, key ed25519.PrivateKey) (artifact.Record, error) {
	identity, e := emit.NewEd25519SigningIdentity(key)
	if e != nil {
		return artifact.Record{}, e
	}
	return SealWith(r, identity)
}

// SealWith is Seal under any signing identity: Ed25519, ML-DSA-65 or
// ML-DSA-87.
func SealWith(r Request, identity emit.SigningIdentity) (artifact.Record, error) {
	// opening.* names an evidence book's field openings (salted
	// commitments' nonce and text), which a book refuses as a caller's
	// original and get never prints: reserved on every profile, so no
	// request's artifact is refused on one profile and hidden on another.
	for _, a := range r.Artifacts {
		if isOpening(a) {
			return artifact.Record{}, InputError("artifact name " + a.Name + " is reserved: " + openingOriginalPrefix + "* names an evidence book's field openings; rename the artifact in the capsule-seal-request/v1 request (--request)")
		}
	}
	if e := mergeDecisionID(&r); e != nil {
		return artifact.Record{}, e
	}
	input := emit.SealInput{Capsule: r.Capsule, Model: r.Model, Runtime: r.Runtime, Identity: identity}
	if r.Payload != nil {
		input.Payload = r.Payload
	}
	if r.AgentOutput != nil {
		input.AgentOutput = r.AgentOutput
	}
	result, e := emit.Seal(input)
	if e != nil {
		// emit's messages name the capsule field and the rule it breaks
		// ("decide action requires a disposition"), never a payload value.
		return artifact.Record{}, errors.Join(InputError("emit rejected sealing input: "+e.Error()+"; fix that field in the capsule-seal-request/v1 request (--request)"), e)
	}
	record := artifact.Record{CapsuleID: result.CapsuleID, Capsule: result.Payload, ProducerEnvelope: result.Envelope, Artifacts: append([]artifact.Artifact(nil), r.Artifacts...)}
	if r.Payload != nil {
		record.Artifacts = append(record.Artifacts, artifact.Artifact{Name: "payload", Binding: artifact.PayloadDigest, State: artifact.Present, Content: r.Payload})
	}
	if r.AgentOutput != nil {
		record.Artifacts = append(record.Artifacts, artifact.Artifact{Name: "agent_output", Binding: artifact.AgentOutputDigest, State: artifact.Present, Content: r.AgentOutput})
	}
	return record, nil
}
func readRecord(path string) (artifact.Record, error) {
	var r artifact.Record
	b, e := ReadInput(path)
	if e != nil {
		return r, e
	}
	e = DecodeJSONAs("--capsule "+path, b, &r)
	return r, e
}

// Missing originals are coverage gaps, not failed signatures. The SDK validates
// supplied bindings; the CLI additionally reports committed fields for which
// no retained preimage was supplied in an imported artifact file.
// TODO: this coverage check belongs in capsule-emit/go; move it there once an
// SDK release exposes it and bump the go.mod pin.
func MissingBindings(r artifact.Record) []string {
	payload, err := emit.DecodePayload(r.Capsule)
	if err != nil {
		return []string{"capsule could not be decoded"}
	}
	covered := map[string]bool{}
	for _, a := range r.Artifacts {
		if a.State == artifact.Present {
			covered[string(a.Binding)] = true
		}
	}
	var missing []string
	for _, field := range []artifact.DigestField{artifact.PayloadDigest, artifact.AgentOutputDigest, artifact.EffectRequestDigest, artifact.EffectResponseDigest} {
		var value any = payload
		for _, part := range strings.Split(string(field), ".") {
			object, ok := value.(map[string]any)
			if !ok {
				value = nil
				break
			}
			value = object[part]
		}
		if text, ok := value.(string); ok && text != "" && !covered[string(field)] {
			missing = append(missing, string(field))
		}
	}
	return missing
}
