// SPDX-License-Identifier: Apache-2.0

// Package cli: countersign verbs work against any countersigning service and
// carry no account logic -- the wire contract they speak (countersignAPI, the
// submission body, the directory shape) is documented here so a third party
// can interoperate without reading capsule-engine (or any other repository).
package cli

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/ed25519strict"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/spf13/cobra"
)

// DecodeBundleJSON: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func DecodeBundleJSON(raw []byte) (map[string]interface{}, error) {
	return bundlecore.DecodeBundleJSON(raw)
}

// countersignAPI names the wire type of the countersignatures[] entries this
// CLI requests and verifies: {type, signer, over, statement, signature,
// receipt?}, signed over UTF8(JCS({over, signer, statement, type})). Any entry of a
// different type (including "cose-sign1") is reported "unverified" here,
// never rejected: this core never claims authority over a type it does not
// define.
const CountersignAPI = "countersign/v1"

// There is no default countersigner directory: `countersign verify` takes
// --directory (an HTTPS URL or a local file) naming the list a verifier
// chooses to resolve signers against. No list is privileged by the CLI.

// CountersignSigner identifies the party that made a countersignature.
type CountersignSigner struct {
	ID    string `json:"id"`
	KeyID string `json:"key_id"`
}

// CountersignCheck is one named recomputation result. The countersigning
// service, not this CLI, is responsible for keeping result words to the
// five-word, non-rating vocabulary the spec item requires; this CLI carries
// whatever it is given and never invents or edits a result.
type CountersignCheck struct {
	Name   string `json:"name"`
	Result string `json:"result"`
}

// CountersignScope names what a countersignature attests over. Period is
// carried as raw JSON, not a fixed type: the spec item marks it optional
// (period?) without ratifying its shape, and a producer (capsule-anchor's
// countersign engine among them) may reasonably emit it as a
// {from,to} object rather than a label string. This core never asserts a
// shape it does not need -- Period is carried through, never inspected.
type CountersignScope struct {
	LedgerID     string          `json:"ledger_id"`
	Period       json.RawMessage `json:"period,omitempty"`
	ClosureDepth json.Number     `json:"closure_depth,omitempty"`
}

// CountersignStatement is the recomputation statement accompanying a
// countersignature: what was recomputed, and with what result.
type CountersignStatement struct {
	Checks       []CountersignCheck `json:"checks"`
	RecomputedAt string             `json:"recomputed_at"`
	Scope        CountersignScope   `json:"scope"`
}

// CountersignatureEntry is one element of bundle["countersignatures"]:
// {type, signer, over, statement, signature, receipt?}. The signature
// verifies over UTF8(JCS({"over": over, "signer": signer, "statement":
// statement, "type": type})) (see countersignSigningInput): it binds the
// bundle digest, the signer and every check result, so a rewritten result or
// signer.id fails verification. "independent" is never
// TRUSTED off the wire: a self-countersignature is well-formed and it is the
// verifier's job to render it as not independent by comparing the signer's
// key against the bundle producer's trusted keys, never the countersigner's
// own self-report -- but a producer's self-report is a decode-compatible,
// harmless passenger (some producers, e.g. capsule-anchor, include it for
// their own internal bookkeeping), so the field is accepted, never acted on.
type CountersignatureEntry struct {
	Type        string               `json:"type"`
	Signer      CountersignSigner    `json:"signer"`
	Over        string               `json:"over"`
	Independent *bool                `json:"independent,omitempty"`
	Statement   CountersignStatement `json:"statement"`
	Signature   string               `json:"signature"`
	Receipt     json.RawMessage      `json:"receipt,omitempty"`
}

// countersignSubmission is the request body countersign request POSTs to
// --service: the withheld bundle, the requested attestation window, and the
// requester's own signature over the bundle digest -- proof to the service of
// who is asking, distinct from (and never stored as) a countersignatures[]
// entry.
type countersignSubmission struct {
	Bundle             map[string]interface{} `json:"bundle"`
	Window             string                 `json:"window"`
	Requester          CountersignSigner      `json:"requester"`
	RequesterSignature string                 `json:"requester_signature"`
}

// countersignSubmissionResponse is the service's reply: the new
// countersignatures[] entry or entries to attach to the bundle file.
type countersignSubmissionResponse struct {
	Countersignatures []CountersignatureEntry `json:"countersignatures"`
}

// countersignerDirectoryRow is one entry of the countersigner directory's
// countersigners[] array (operator, endpoint, key ids,
// statement types issued, since, independent_of[]).
type countersignerDirectoryRow struct {
	Name           string   `json:"name"`
	KeyIDs         []string `json:"key_ids"`
	Endpoint       string   `json:"endpoint,omitempty"`
	StatementTypes []string `json:"statement_types_issued,omitempty"`
	Since          string   `json:"since,omitempty"`
	IndependentOf  []string `json:"independent_of,omitempty"`
}

type countersignerDirectory struct {
	Countersigners []countersignerDirectoryRow `json:"countersigners"`
}

// countersignSigningInput returns the bytes a countersign/v1 signature
// covers: UTF8(JCS({"over": over, "signer": signer, "statement": statement,
// "type": type})). signer and statement must be the entry's members as
// decoded from the wire (with json.Number for numbers), never re-encodings of
// the Go structs: every member of each is signed, including any the structs
// do not declare, and dropping one would change the bytes. An entry with no type (tolerated, see
// verifyCountersignatures) is verified as countersign/v1, the only type this
// path handles.
func CountersignSigningInput(over string, signer, statement interface{}, entryType string) ([]byte, error) {
	return canonical.JCS(map[string]interface{}{"over": over, "signer": signer, "statement": statement, "type": cmp.Or(entryType, CountersignAPI)})
}

// jsonValue re-decodes v as a generic JSON value with json.Number, the form
// canonical.JCS accepts.
func JSONValue(v any) (interface{}, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var value interface{}
	if err := unmarshalNumbers(encoded, &value); err != nil {
		return nil, err
	}
	return value, nil
}

// signBundleDigest signs the UTF-8 bytes of a bundle digest (a 64-lowercase-
// hex-character string) with an Ed25519 key. AGENTS.md asks that AAC
// digest/signature rules not be reimplemented; this is not one of those --
// bundle-digest signing has no existing implementation anywhere in this
// stack, so this plain Ed25519-over-the-hex-string scheme is this CLI's own,
// documented here pending the entry shape's ratification.
func signBundleDigest(key ed25519.PrivateKey, digestHex string) string {
	return hex.EncodeToString(ed25519.Sign(key, []byte(digestHex)))
}

// isLowerHex reports whether s holds only lowercase hexadecimal digits: the
// countersign/v1 wire spells signature and signer.key_id that way, and one
// spelling per value keeps key comparisons exact.
func IsLowerHex(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

// verifyCountersignSignature checks a countersign/v1 entry's Ed25519
// signature (hex) by its signer key (hex) over the signing input built from
// over, signer, statement and type, and returns the signer key. Every failure is
// reported distinctly so a caller can tell a malformed key from a malformed
// signature from a genuine verification failure.
func verifyCountersignSignature(signerKeyHex, over string, signer, statement interface{}, entryType, signatureHex string) (ed25519.PublicKey, error) {
	key, err := hex.DecodeString(signerKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize || !IsLowerHex(signerKeyHex) {
		return nil, errors.New("signer key_id is not a 32-byte Ed25519 public key in lowercase hex")
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize || !IsLowerHex(signatureHex) {
		return nil, errors.New("signature is not a 64-byte Ed25519 signature in lowercase hex")
	}
	message, err := CountersignSigningInput(over, signer, statement, entryType)
	if err != nil {
		return nil, fmt.Errorf("signing input cannot be canonicalized: %w", err)
	}
	if !ed25519strict.Verify(ed25519.PublicKey(key), message, signature) {
		return nil, errors.New("signature does not verify over the bundle digest, signer and statement")
	}
	return ed25519.PublicKey(key), nil
}

// validateServiceURL requires an absolute HTTPS URL without embedded
// credentials or a fragment, mirroring the same rule checkpoint.go's
// serviceID applies to the checkpoint witness endpoint: a countersign service
// is a sensitive remote submission and never takes plaintext or a URL a
// caller could confuse with a fragment-carried bundle.
func validateServiceURL(raw string) (string, error) {
	if raw == "" {
		return "", InputError("--service is required: the countersign service's HTTPS URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", InputError("--service must be an absolute HTTPS URL without embedded credentials or a fragment")
	}
	return raw, nil
}

// validateDirectory checks --directory: an absolute HTTPS URL, held to the
// same bar as --service (no embedded credentials, no fragment), or a path to
// a local file. It is required: no countersigner list is privileged.
func validateDirectory(raw string) (string, error) {
	if raw == "" {
		return "", Hint(ErrInput, "--directory is required: name the countersigner directory to resolve signers against, an HTTPS URL or a file ([{name, key_ids}] or {countersigners: [...]})")
	}
	if !strings.Contains(raw, "://") {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", Hint(ErrInput, "--directory must be an absolute HTTPS URL without embedded credentials or a fragment, or a file path")
	}
	return raw, nil
}

const maxCountersignResponse = 1 << 20

// refuseRedirects fails every 3xx before the client reads its Location, so a
// missing or unparsable one is refused with the same words as any redirect.
type refuseRedirects struct{ base http.RoundTripper }

func (r refuseRedirects) RoundTrip(req *http.Request) (*http.Response, error) {
	base := r.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp, err
	}
	// Nothing in a refused redirect's body is used.
	_ = resp.Body.Close()
	return nil, InputError(fmt.Sprintf("--service answered with an HTTP %d redirect, which was not followed: the --service URL received the signed submission, and it was sent nowhere else. Confirm the service's address with its operator, then pass that HTTPS URL as --service", resp.StatusCode))
}

// postJSON POSTs a JSON body and decodes a JSON response, rejecting unknown
// fields and any non-200 status the same way the rest of the CLI treats an
// untrusted network response: named failures, no pass-through.
//
// It follows no redirect, whatever client it is given: the body is signed and
// goes only to target, the address the person approved. A 307 or 308 would
// otherwise re-send it elsewhere, plain HTTP included. The answered Location is
// not shown, so the error never suggests an address the service chose.
func postJSON(ctx context.Context, client *http.Client, target string, body, out any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	direct := *client
	direct.Transport = refuseRedirects{client.Transport}
	return submitError(doJSON(&direct, req, target, out))
}

// errNotCountersigned is the class of a submission the service did not accept;
// it exits 1.
var errNotCountersigned = errors.New("no countersignature")

// httpStatusError is a response with a status other than 200. Its text names
// the address asked, never anything the response held.
type httpStatusError struct {
	target string
	code   int
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("%s returned status %d", e.target, e.code)
}

// submitError says why a submission to --service failed, in words the person
// can act on. Nothing the service sent is repeated: it could hold a secret.
func submitError(err error) error {
	var status httpStatusError
	var sent *url.Error
	var shown *bundlecore.HintError
	switch {
	case errors.As(err, &shown) && errors.As(err, &sent):
		// The transport's own refusal of a redirect, in the CLI's words.
		return err
	case errors.As(err, &shown):
		// A response that did not decode: its member names are the service's.
		return Hint(shown.Class, "--service answered with something that is not a countersignature response; confirm the --service URL with the service's operator")
	case errors.As(err, &status):
		next := "confirm the --service URL and the request with the service's operator"
		switch {
		case status.code == http.StatusUnauthorized || status.code == http.StatusForbidden:
			next = "the service did not authorize this submission: ask its operator what it requires, such as accepting your signing key"
		case status.code == http.StatusNotFound || status.code == http.StatusMethodNotAllowed:
			next = "nothing takes submissions at this address: check the --service URL"
		case status.code == http.StatusBadRequest || status.code == http.StatusUnprocessableEntity:
			next = "the service refused the submission: check the bundle and --window, and ask its operator whether it accepts your signing key"
		case status.code == http.StatusTooManyRequests:
			next = "wait, then send the request again"
		case status.code >= http.StatusInternalServerError:
			next = "the service failed: send the request again later"
		}
		return Hint(errNotCountersigned, fmt.Sprintf("--service answered HTTP %d; %s", status.code, next))
	case errors.As(err, &sent):
		return Hint(errNotCountersigned, "no answer came back from --service; check the --service URL and the network, then send the request again")
	}
	return err
}

// getJSON is postJSON's read-only counterpart, used for the directory fetch.
func getJSON(ctx context.Context, client *http.Client, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	return doJSON(client, req, target, out)
}

func doJSON(client *http.Client, req *http.Request, target string, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request to %s failed: %w", target, err) // err is a *url.Error
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCountersignResponse+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return httpStatusError{target, resp.StatusCode}
	}
	if len(raw) > maxCountersignResponse {
		return fmt.Errorf("%s response exceeds size limit", target)
	}
	return DecodeJSONAs("the response from "+target, raw, out)
}

// newCountersignClient is the HTTP client `countersign request` sends with;
// a test replaces it to reach a local TLS stub.
var newCountersignClient = func() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// refuseCallerTimedBundle refuses a bundle holding a record whose time the
// caller stated rather than a clock read, in three forms. Each marker sits in
// the digested evidence record header, so it cannot be stripped without
// changing the record's identity:
//
//   - `reproduction`: a reproduced scratch book stamps caller-given times, so
//     it can be compared but never vouched.
//   - `placement`: a backfilled record placed at a stated past time
//     (a backfill that stamps a past time the producer stated).
//   - `placed_records` above 0: a daily Close over placed records, refused even
//     when the placed records themselves are not in the bundle.
func refuseCallerTimedBundle(bundle map[string]interface{}, p Profile) error {
	_, err := checkCallerTimedBundle(bundle, p)
	return err
}

// checkCallerTimedBundle is refuseCallerTimedBundle's check. It also returns
// the ids of the capsules whose record header the bundle shows and the header
// refusals therefore examined (a records[] header object, or a disclosed
// header or input original that is an Evidence Record header held to the
// capsule's agent_input_digest).
func checkCallerTimedBundle(bundle map[string]interface{}, p Profile) (map[string]bool, error) {
	records, _ := bundle["records"].([]interface{})
	shown := map[string]bool{}
	// The signed marker member comes first: it is read only from a capsule
	// whose producer signature verifies, and it alone is visible on a
	// withheld bundle.
	markers, err := verifiedTimeMarkers(records, p)
	if err != nil {
		return nil, err
	}
	for _, raw := range records {
		record, _ := raw.(map[string]interface{})
		header, _ := record["evidence_record_header"].(map[string]interface{})
		if id, _ := record["capsule_id"].(string); header != nil {
			shown[id] = true
			if err := checkMarkerAgreesWithHeader(markers, id, header); err != nil {
				return nil, err
			}
		}
		if err := refuseCallerTimedHeader(header); err != nil {
			return nil, err
		}
	}
	// A book-sealed record's header is the capsule's agent input, which a
	// bundle carries outside records[]: as a disclosure, or as an opt-in
	// original in the input-originals extension (base64url JSON bytes). Each
	// is held to its capsule's agent_input_digest first, so a header whose
	// marker was stripped or swapped is refused rather than trusted.
	disclosures, _ := bundle["disclosures"].(map[string]interface{})
	for _, id := range slices.Sorted(maps.Keys(disclosures)) {
		disclosure, _ := disclosures[id].(map[string]interface{})
		input, has := disclosure["agent_input"]
		if !has {
			continue
		}
		if err := refuseDisclosedHeader(records, markers, shown, id, input); err != nil {
			return nil, err
		}
	}
	extensions, _ := bundle["extensions"].(map[string]interface{})
	originals, _ := extensions[InputOriginalsExtension].(map[string]interface{})
	for _, id := range slices.Sorted(maps.Keys(originals)) {
		encoded, _ := originals[id].(string)
		var value interface{}
		if decoded, err := base64.RawURLEncoding.DecodeString(encoded); err == nil {
			decoder := json.NewDecoder(bytes.NewReader(decoded))
			decoder.UseNumber()
			if err := decoder.Decode(&value); err != nil {
				value = unreadableOriginal{}
			} else if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
				// Bytes after the first value are not the original the
				// capsule's digest binds.
				value = unreadableOriginal{}
			}
		} else {
			value = unreadableOriginal{}
		}
		if err := refuseDisclosedHeader(records, markers, shown, id, value); err != nil {
			return nil, err
		}
	}
	return shown, nil
}

// refuseDisclosedHeader checks a value shown for the capsule id (a disclosed
// agent input or an input original), only judging it as a header when it is
// an Evidence Record header. When the bundle carries that capsule, the
// header must digest to the capsule's agent_input_digest; otherwise it is not
// the capsule's header and says nothing about it.
func refuseDisclosedHeader(records []interface{}, markers map[string]timeMarker, shown map[string]bool, id string, value interface{}) error {
	if want, found := capsuleInputDigest(records, id); found {
		got, err := canonical.JSONDigest(value)
		if err != nil || got != want {
			return InputError("countersign request refuses this bundle: the header shown for capsule " + strconv.Quote(id) + " does not match its agent_input_digest")
		}
	}
	header, _ := value.(map[string]interface{})
	if !looksLikeRecordHeader(header) {
		return nil
	}
	if _, found := capsuleInputDigest(records, id); found {
		shown[id] = true
	}
	if err := checkMarkerAgreesWithHeader(markers, id, header); err != nil {
		return err
	}
	return refuseCallerTimedHeader(header)
}

// timeMarkerMember is the top-level Capsule member through which
// a book sealer states a record's time markers
// (capsule-cli#728). The capsule_id covers
// every member, so the producer signature covers it.
const timeMarkerMember = "evidence_time_marker"

// timeMarker is what a verified timeMarkerMember says.
type timeMarker struct {
	placed        bool
	placedRecords uint64
	reproduced    bool
}

// parseTimeMarker reads a decoded timeMarkerMember value and refuses any
// shape the sealer does not write. It mirrors the book sealer's own reader of the member
// (timemarker.go): an object with the members rule (the integer 1),
// placement ("stated"), placed_records (an integer of at least 1) and
// reproduction ("caller") only, where placement never comes with the other
// two.
func parseTimeMarker(value interface{}) (timeMarker, error) {
	fields, ok := value.(map[string]interface{})
	if !ok {
		return timeMarker{}, errors.New("is not an object")
	}
	for key := range fields {
		switch key {
		case "rule", "placement", "placed_records", "reproduction":
		default:
			return timeMarker{}, fmt.Errorf("has the unknown member %s", strconv.Quote(key))
		}
	}
	if n, ok := markerCount(fields["rule"]); !ok || n != 1 {
		return timeMarker{}, errors.New("has a rule that is not 1")
	}
	var marker timeMarker
	if value, has := fields["placement"]; has {
		if s, _ := value.(string); s != "stated" {
			return timeMarker{}, errors.New(`has a placement that is not "stated"`)
		}
		marker.placed = true
	}
	if value, has := fields["reproduction"]; has {
		if s, _ := value.(string); s != "caller" {
			return timeMarker{}, errors.New(`has a reproduction that is not "caller"`)
		}
		marker.reproduced = true
	}
	if value, has := fields["placed_records"]; has {
		n, ok := markerCount(value)
		if !ok || n < 1 {
			return timeMarker{}, errors.New("has a placed_records that is not a count of at least 1")
		}
		marker.placedRecords = n
	}
	if marker.placed && (marker.reproduced || marker.placedRecords > 0) {
		return timeMarker{}, errors.New("names markers no record carries together")
	}
	return marker, nil
}

// markerCount reads a decoded JSON value as a non-negative integer: a
// json.Number written as digits only.
func markerCount(value interface{}) (uint64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	count, err := strconv.ParseUint(n.String(), 10, 63)
	return count, err == nil
}

// verifiedTimeMarkers returns, by capsule_id, the marker of every records[]
// capsule that carries timeMarkerMember, read only after the capsule is
// verified: its capsule_id equal to the id recomputed over every member and its inline
// producer signature valid under its key_id (the signature check
// `verify --capsule` makes). Any capsule that fails either check, or whose member is
// invalid, refuses the bundle before anything is signed, sent or written.
// Trust in the signing key is not decided here; a capsule without the member
// is not read at all, since its absence proves nothing.
func verifiedTimeMarkers(records []interface{}, p Profile) (map[string]timeMarker, error) {
	markers := map[string]timeMarker{}
	// An ML-DSA envelope is checked only under the profile's trusted
	// COSE_Keys, never under a key the bundle carries.
	candidates, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	if err != nil {
		return nil, err
	}
	for _, raw := range records {
		capsule, _ := raw.(map[string]interface{})
		member, has := capsule[timeMarkerMember]
		if !has {
			continue
		}
		id, _ := capsule["capsule_id"].(string)
		name := "capsule " + strconv.Quote(id)
		if computed, err := canonical.ComputeCapsuleID(capsule); err != nil || computed != id {
			return nil, InputError("countersign request refuses this bundle: " + name + " carries " + timeMarkerMember + " but its capsule_id does not match its content, so the member cannot be trusted")
		}
		switch verdict, _ := envelope.VerifyRecordSignatureWithKeys(capsule, candidates); verdict {
		case envelope.Authored:
		case envelope.Unchecked:
			// AAC -07 Key discovery: unresolved is not an invalid signature.
			return nil, InputError("countersign request refuses this bundle: " + name + " carries " + timeMarkerMember + " which cannot be trusted: " + unresolvedKeyReport(p, capsule))
		default:
			return nil, InputError("countersign request refuses this bundle: " + name + " carries " + timeMarkerMember + " but its producer signature does not verify under its key_id, so the member cannot be trusted")
		}
		marker, err := parseTimeMarker(member)
		if err != nil {
			return nil, InputError("countersign request refuses this bundle: " + name + " carries an invalid " + timeMarkerMember + " (it " + err.Error() + ")")
		}
		markers[id] = marker
		switch {
		case marker.reproduced:
			return nil, InputError("countersign request refuses this bundle: " + name + " comes from a reproduced scratch book (its signed " + timeMarkerMember + " carries reproduction), whose times were given by the caller")
		case marker.placed:
			return nil, InputError("countersign request refuses this bundle: " + name + " was placed at a time the caller stated (its signed " + timeMarkerMember + " carries placement), not read from a clock")
		case marker.placedRecords > 0:
			return nil, InputError("countersign request refuses this bundle: " + name + " closes " + strconv.FormatUint(marker.placedRecords, 10) + " records placed at times the caller stated (its signed " + timeMarkerMember + " carries placed_records)")
		}
	}
	return markers, nil
}

// timeMarkerNote is the plain fact the request output states when records
// carry no time marker (the product ruling recorded on capsule-cli#728):
// how many, and that this command did not check how they were timed. A
// capsule with no timeMarkerMember proves nothing about its time (records
// sealed before the sealer wrote the member, and any record the sealer does not
// mark), so the request still goes ahead, and the header refusals still apply
// to any header the bundle shows. A record whose header the bundle shows is
// checked by those refusals, so it is not counted. It returns "" when every
// record is covered.
func timeMarkerNote(bundle map[string]interface{}, p Profile) string {
	records, _ := bundle["records"].([]interface{})
	shown, err := checkCallerTimedBundle(bundle, p)
	if err != nil {
		return ""
	}
	unread := 0
	for _, raw := range records {
		record, _ := raw.(map[string]interface{})
		if _, has := record[timeMarkerMember]; has {
			continue
		}
		if id, _ := record["capsule_id"].(string); shown[id] {
			continue
		}
		unread++
	}
	if unread == 0 {
		return ""
	}
	return fmt.Sprintf("%d of %d records carry no time marker and show no record header; this command did not check how they were timed.", unread, len(records))
}

// checkMarkerAgreesWithHeader refuses a header shown for a capsule whose
// verified member says something else: the member and the header it
// summarises carry the same markers, none more, none fewer (the
// sealer's own header check). A capsule with no member is not compared.
func checkMarkerAgreesWithHeader(markers map[string]timeMarker, id string, header map[string]interface{}) error {
	marker, has := markers[id]
	if !has {
		return nil
	}
	_, placed := header["placement"]
	_, reproduced := header["reproduction"]
	var count uint64
	if value, present := header["placed_records"]; present && !isZeroCount(value) {
		// A header count that is not a count never equals a member's.
		count = math.MaxUint64
		if n, ok := markerCount(value); ok {
			count = n
		}
	}
	field := ""
	switch {
	case marker.placed != placed:
		field = "placement"
	case marker.placedRecords != count:
		field = "placed_records"
	case marker.reproduced != reproduced:
		field = "reproduction"
	default:
		return nil
	}
	return InputError("countersign request refuses this bundle: capsule " + strconv.Quote(id) + " has an " + timeMarkerMember + " that disagrees with its record header on " + field)
}

// unreadableOriginal stands for an input-originals entry that is not base64url
// JSON: it digests to nothing a capsule commits, so a capsule that names one
// is refused.
type unreadableOriginal struct{}

// capsuleInputDigest returns the agent_input_digest the capsule with this id
// commits, when records[] holds it and it commits one.
func capsuleInputDigest(records []interface{}, id string) (string, bool) {
	for _, raw := range records {
		record, _ := raw.(map[string]interface{})
		if record["capsule_id"] != id {
			continue
		}
		attestation, _ := record["model_attestation"].(map[string]interface{})
		compute, _ := attestation["compute_attestation"].(map[string]interface{})
		digest, ok := compute["agent_input_digest"].(string)
		return digest, ok
	}
	return "", false
}

func refuseCallerTimedHeader(header map[string]interface{}) error {
	if _, marked := header["reproduction"]; marked {
		return InputError("countersign request refuses this bundle: it comes from a reproduced scratch book (a record header carries reproduction), whose times were given by the caller")
	}
	if _, placed := header["placement"]; placed {
		return InputError("countersign request refuses this bundle: " + describeHeaderRecord(header) + " was placed at a time the caller stated (its header carries placement), not read from a clock")
	}
	if count, present := header["placed_records"]; present && !isZeroCount(count) {
		return InputError("countersign request refuses this bundle: " + describeHeaderRecord(header) + " closes records placed at times the caller stated (its header carries placed_records)")
	}
	return nil
}

// isZeroCount reports whether a decoded JSON value is the number 0. Anything
// else, a non-number included, counts as a placed-record claim and is refused.
func isZeroCount(value interface{}) bool {
	switch n := value.(type) {
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == 0
	case float64:
		return n == 0
	}
	return false
}

// looksLikeRecordHeader reports whether a disclosed agent input is an
// Evidence Record header (it carries every member the header schema
// requires), so an ordinary
// business input that happens to name a `placement` member is not mistaken for
// one.
func looksLikeRecordHeader(header map[string]interface{}) bool {
	// The members schemas/record-header.schema.json requires of a header.
	for _, member := range []string{"v", "book_id", "seq", "record_type", "epistemic_type", "committed_at", "links"} {
		if _, ok := header[member]; !ok {
			return false
		}
	}
	_, seq := header["seq"].(json.Number)
	return seq
}

// describeHeaderRecord names the record a header belongs to for a refusal,
// as "<record_type> record <book_id>#<seq>" with whatever of those it holds.
// The identifiers come from the bundle, so they are quoted, and seq shows only
// as a number.
func describeHeaderRecord(header map[string]interface{}) string {
	kind, _ := header["record_type"].(string)
	book, _ := header["book_id"].(string)
	name := "a record"
	if kind != "" {
		name = "a " + strconv.Quote(kind) + " record"
	}
	if seq, ok := header["seq"].(json.Number); ok && book != "" {
		name += fmt.Sprintf(" (%s#%s)", strconv.Quote(book), seq.String())
	}
	return name
}

// buildCountersignSubmission signs the bundle digest with the requester's own
// key and assembles the request body countersign request submits.
func buildCountersignSubmission(bundle map[string]interface{}, window, requesterID string, key ed25519.PrivateKey, p Profile) (countersignSubmission, string, error) {
	if err := refuseCallerTimedBundle(bundle, p); err != nil {
		return countersignSubmission{}, "", err
	}
	digest, err := aacbundle.BundleDigest(bundle)
	if err != nil {
		return countersignSubmission{}, "", err
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return countersignSubmission{}, "", InputError("the profile's signing key is not an Ed25519 key")
	}
	submission := countersignSubmission{
		Bundle:             bundle,
		Window:             window,
		Requester:          CountersignSigner{ID: requesterID, KeyID: hex.EncodeToString(public)},
		RequesterSignature: signBundleDigest(key, digest),
	}
	return submission, digest, nil
}

// requestCountersignatures submits a signed submission to a countersign
// service and returns its countersignatures[] entries, each already checked
// to verify over the submitted digest and its own statement -- a response
// entry that does not verify, or that names a different digest, is refused
// here rather than attached to the bundle file. The response was decoded
// strictly (no unknown fields), so the structs' signer and statement are the
// whole members the service sent.
func requestCountersignatures(ctx context.Context, client *http.Client, service string, submission countersignSubmission, digest string) ([]CountersignatureEntry, error) {
	var response countersignSubmissionResponse
	if err := postJSON(ctx, client, service, submission, &response); err != nil {
		return nil, err
	}
	if len(response.Countersignatures) == 0 {
		return nil, errors.New("countersign service returned no countersignatures[] entry")
	}
	for i, entry := range response.Countersignatures {
		if entry.Over != digest {
			return nil, fmt.Errorf("countersignatures[%d] signs a different bundle digest", i)
		}
		statement, err := JSONValue(entry.Statement)
		if err != nil {
			return nil, fmt.Errorf("countersignatures[%d] statement is malformed: %w", i, err)
		}
		signer, err := JSONValue(entry.Signer)
		if err != nil {
			return nil, fmt.Errorf("countersignatures[%d] signer is malformed: %w", i, err)
		}
		if _, err := verifyCountersignSignature(entry.Signer.KeyID, digest, signer, statement, entry.Type, entry.Signature); err != nil {
			return nil, fmt.Errorf("countersignatures[%d]: %w", i, err)
		}
	}
	return response.Countersignatures, nil
}

// attachCountersignatures appends entries to bundle["countersignatures"],
// preserving whatever was already there.
func AttachCountersignatures(bundle map[string]interface{}, entries []CountersignatureEntry) error {
	existing, _ := bundle["countersignatures"].([]interface{})
	for _, entry := range entries {
		value, err := JSONValue(entry)
		if err != nil {
			return err
		}
		existing = append(existing, value)
	}
	bundle["countersignatures"] = existing
	return nil
}

// fetchCountersignerDirectory reads the countersigner directory --directory
// names: fetched when it is an HTTPS URL, read when it is a file.
func fetchCountersignerDirectory(ctx context.Context, client *http.Client, source string) (countersignerDirectory, error) {
	var raw json.RawMessage
	if strings.Contains(source, "://") {
		if err := getJSON(ctx, client, source, &raw); err != nil {
			return countersignerDirectory{}, fmt.Errorf("fetching countersigner directory: %w", err)
		}
	} else {
		file, err := ReadInput(source)
		if err != nil {
			return countersignerDirectory{}, err
		}
		raw = file
	}
	dir, err := decodeCountersignerDirectory(raw)
	if err != nil {
		return countersignerDirectory{}, fmt.Errorf("reading countersigner directory: %w", err)
	}
	return dir, nil
}

// decodeCountersignerDirectory accepts both published shapes: a bare array
// of rows ([{name, key_ids}, ...]) and an object carrying a countersigners[]
// array beside whatever else the file publishes (e.g. witnesses[]). Every
// row is decoded strictly: a row with a field this CLI does not define is
// rejected, never read past.
func decodeCountersignerDirectory(raw []byte) (countersignerDirectory, error) {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	var rows json.RawMessage
	if len(trimmed) > 0 && trimmed[0] == '[' {
		rows = trimmed
	} else {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil {
			return countersignerDirectory{}, Hint(ErrInput, "the countersigner directory is not a JSON array or object")
		}
		var present bool
		if rows, present = object["countersigners"]; !present {
			return countersignerDirectory{}, Hint(ErrInput, "the countersigner directory object has no countersigners array")
		}
	}
	var dir countersignerDirectory
	if err := DecodeJSONAs("the countersigner directory", rows, &dir.Countersigners); err != nil {
		return countersignerDirectory{}, err
	}
	return dir, nil
}

// resolveSigner looks up a signer's key_id in the directory, as AAC's
// indexCountersigners does (ts/src/countersignature-stamp.ts): only a row
// with a name counts, a key id matches only as the wire spells it (64
// lowercase hex), and a key listed under two names resolves to neither rather
// than to an arbitrary one.
func resolveSigner(dir countersignerDirectory, keyHex string) (countersignerDirectoryRow, bool) {
	var match countersignerDirectoryRow
	if len(keyHex) != 2*ed25519.PublicKeySize || !IsLowerHex(keyHex) {
		return match, false
	}
	for _, row := range dir.Countersigners {
		if row.Name == "" || !slices.Contains(row.KeyIDs, keyHex) {
			continue
		}
		if match.Name == "" {
			match = row
		} else if row.Name != match.Name {
			return countersignerDirectoryRow{}, false
		}
	}
	return match, match.Name != ""
}

// notTiedDetail is the Detail of a countersignature whose signer key matches
// no record key of the Bundle: verification can only say the key is not tied
// to one, never that its holder is independent (AAC #929).
const notTiedDetail = "signed by a key not tied to any record key in this Bundle"

// countersignatureReport is one countersignatures[] entry's verify outcome:
// the three named states (not_independent / resolved / the hollow "none" case
// the caller renders when the list is empty), "invalid" for an entry whose
// "over" or signature fails (Detail says which; its checks are never
// reported), plus "unresolved_signer" for an
// entry whose signer verifies but is absent from the directory, and
// "unverified" for a wire type this CLI does not define (including the -00
// spec's own reserved "cose-sign1"). Receipt is verified / unverified /
// absent for a countersign/v1 entry (see verifyCountersignReceipt), with
// ReceiptDetail naming why an unverified receipt did not verify.
type CountersignatureReport struct {
	State         string            `json:"state"`
	Detail        string            `json:"detail,omitempty"`
	Receipt       string            `json:"receipt,omitempty"`
	ReceiptDetail string            `json:"receipt_detail,omitempty"`
	Signer        CountersignSigner `json:"signer"`
	// Independent is set only to false, for a signer whose key is a record key
	// of the Bundle. It is omitted, never true, for every other report; it
	// does not by itself say why: a resolved or unresolved_signer report
	// omits it because its key matched no record key (not tied, which says
	// nothing about independence), an invalid or unverified one because no
	// matching ran. A reader takes the verdict from State.
	Independent *bool  `json:"independent,omitempty"`
	SignerName  string `json:"signer_name,omitempty"`
	// SignerIndependentOf is, for a resolved entry, the independent_of list
	// of the directory row that names the signer, as the row states it: the
	// parties the directory says the signer is independent of. It is the
	// directory's statement, carried for a caller to render; this core does
	// not act on it.
	SignerIndependentOf []string           `json:"signer_independent_of,omitempty"`
	Checks              []CountersignCheck `json:"checks,omitempty"`
	RecomputedAt        string             `json:"recomputed_at,omitempty"`
}

// verifyCountersignatures is countersign verify's testable core: it verifies
// every countersignatures[] entry's signature over the bundle digest and its
// statement, checks the entry's receipt when one is present, flags a
// countersignature as not independent when its signer key is one of the
// bundle's record keys (a trusted producer key, the key the bundle's
// producer-key/v1 extension declares, or the key that signed any record in the
// bundle: countersign/v1 signers are Ed25519, so only Ed25519 record keys can
// match), and resolves every other signer
// against the countersigner directory. A tampered entry (bad signature, or an
// "over" that does not match the recomputed digest) is reported "invalid", with
// none of its checks, and the remaining entries are still verified; the verify
// command then exits non-zero (see hasInvalidCountersignature).
func VerifyCountersignatures(ctx context.Context, client *http.Client, directoryURL string, bundle map[string]interface{}, trustedProducerKeys []ed25519.PublicKey) (string, []CountersignatureReport, string, error) {
	digest, err := aacbundle.BundleDigest(bundle)
	if err != nil {
		return "", nil, "", err
	}
	var rawEntries []interface{}
	if member, present := bundle["countersignatures"]; present {
		entries, ok := member.([]interface{})
		if !ok {
			return "", nil, "", InputError("bundle countersignatures member is not an array")
		}
		rawEntries = entries
	}
	if len(rawEntries) == 0 {
		return digest, nil, "none", nil
	}
	// The bundle's own producer-key/v1 declaration is digest-covered and can
	// only mark a signer as the producer, so it joins the profile's trusted
	// producer keys: a countersignature by the declared key is never
	// reported independent, whoever verifies it.
	producerKeys := trustedProducerKeys
	if declared, ok := DeclaredProducerKey(bundle); ok {
		producerKeys = append(append([]ed25519.PublicKey(nil), trustedProducerKeys...), declared)
	}
	recordKeys := recordSignerKeys(bundle)
	var directory *countersignerDirectory
	var reports []CountersignatureReport
	summary := "none"
	rank := map[string]int{"none": 0, "invalid": 1, "unverified": 2, "unresolved_signer": 3, "not_independent": 4, "resolved": 5}
	for i, raw := range rawEntries {
		encoded, err := json.Marshal(raw)
		if err != nil {
			return "", nil, "", fmt.Errorf("countersignatures[%d] is malformed: %w", i, err)
		}
		var entry CountersignatureEntry
		if err := json.Unmarshal(encoded, &entry); err != nil {
			return "", nil, "", fmt.Errorf("countersignatures[%d] is malformed: %w", i, err)
		}
		// The signing input and the receipt are computed over the signer
		// and statement exactly as they appear on the wire, never over the
		// structs above.
		var wire struct {
			Signer    interface{} `json:"signer"`
			Statement interface{} `json:"statement"`
		}
		if err := unmarshalNumbers(encoded, &wire); err != nil {
			return "", nil, "", fmt.Errorf("countersignatures[%d] is malformed: %w", i, err)
		}
		if entry.Type != "" && entry.Type != CountersignAPI {
			// A reserved slot this core does not define: report it, verify
			// nothing about it, never fail the bundle for it (the -00 spec's
			// own rule for the "cose-sign1" type).
			reports = append(reports, CountersignatureReport{State: "unverified", Signer: entry.Signer})
			continue
		}
		// An entry with no "type" is tolerated and verified as
		// countersign/v1, with "countersign/v1" in its signing input.
		if entry.Over != digest {
			reports = append(reports, CountersignatureReport{State: "invalid", Detail: "signs a different bundle digest", Signer: entry.Signer})
			continue
		}
		signerKey, err := verifyCountersignSignature(entry.Signer.KeyID, digest, wire.Signer, wire.Statement, entry.Type, entry.Signature)
		if err != nil {
			reports = append(reports, CountersignatureReport{State: "invalid", Detail: err.Error(), Signer: entry.Signer})
			continue
		}
		receiptState, receiptErr := verifyCountersignReceipt(signerKey, wire.Statement, entry.Receipt)
		tied := recordKeys[strings.ToLower(entry.Signer.KeyID)] || slices.ContainsFunc(producerKeys, func(key ed25519.PublicKey) bool {
			return strings.EqualFold(hex.EncodeToString(key), entry.Signer.KeyID)
		})
		report := CountersignatureReport{Signer: entry.Signer, Detail: notTiedDetail, Checks: entry.Statement.Checks, RecomputedAt: entry.Statement.RecomputedAt, Receipt: receiptState}
		if receiptErr != nil {
			report.ReceiptDetail = receiptErr.Error()
		}
		if tied {
			notIndependent := false
			report.Independent = &notIndependent
			report.Detail = ""
			report.State = "not_independent"
			reports = append(reports, report)
			continue
		}
		if directory == nil {
			d, err := fetchCountersignerDirectory(ctx, client, directoryURL)
			if err != nil {
				return "", nil, "", err
			}
			directory = &d
		}
		row, found := resolveSigner(*directory, entry.Signer.KeyID)
		if !found {
			report.State = "unresolved_signer"
			reports = append(reports, report)
			continue
		}
		report.State = "resolved"
		report.SignerName = row.Name
		report.SignerIndependentOf = row.IndependentOf
		reports = append(reports, report)
	}
	for _, report := range reports {
		if rank[report.State] > rank[summary] {
			summary = report.State
		}
	}
	return digest, reports, summary, nil
}

// recordSignerKeys is the lowercase hex of every Ed25519 key that authored a
// record of the bundle: RecordSigner verifies the record's own signature, so a
// record that does not verify names no key. A countersign/v1 signer key is
// Ed25519, so a record signed with another algorithm can never match it; no
// trusted candidates are passed because the Ed25519 key is read from the
// record's own key_id.
func recordSignerKeys(bundle map[string]interface{}) map[string]bool {
	keys := map[string]bool{}
	records, _ := bundle["records"].([]interface{})
	for _, record := range records {
		if signer, ok := envelope.RecordSigner(record, nil); ok && signer.Alg == envelope.COSEAlgorithmEdDSA {
			keys[hex.EncodeToString(signer.PublicKey)] = true
		}
	}
	return keys
}

// hasInvalidCountersignature returns an error naming the first invalid entry,
// or nil when none is invalid.
func HasInvalidCountersignature(reports []CountersignatureReport) error {
	for i, report := range reports {
		if report.State == "invalid" {
			return fmt.Errorf("countersignatures[%d] is invalid: %s", i, report.Detail)
		}
	}
	return nil
}

func countersignCommands() *cobra.Command {
	group := &cobra.Command{Use: "countersign", Short: "Request and verify third-party countersignatures over an Evidence Bundle digest"}

	var rawService, window, bundlePath, outPath, root string
	var closureDepth int
	request := &cobra.Command{Use: "request", Short: "Request a countersignature and attach the returned entry to the bundle file", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		profile, err := Selected(c)
		if err != nil {
			return err
		}
		service, err := validateServiceURL(rawService)
		if err != nil {
			return err
		}
		if window == "" {
			return InputError("--window is required: the attestation window or period label to send")
		}

		var bundle map[string]interface{}
		writePath := outPath
		replace := false
		if bundlePath != "" {
			raw, err := ReadInput(bundlePath)
			if err != nil {
				return err
			}
			bundle, err = DecodeBundleJSON(raw)
			if err != nil {
				return err
			}
			if writePath == "" {
				writePath, replace = bundlePath, true
			}
		} else {
			if root == "" {
				return InputError("--root is required to build a bundle when --bundle is not given")
			}
			producerKey, err := bundleProducerKey(c, profile)
			if err != nil {
				return err
			}
			if profile.HasPluginLog() {
				// A plugin's bundle carries a disclosures member, which this
				// request refuses.
				return Hint(ErrPluginLogProfile, "build the bundle elsewhere and pass --bundle")
			}
			_, cose, err := profileTrust(profile)
			if err != nil {
				return err
			}
			target, err := OpenTarget(c.Context(), profile, UsePublication)
			if err != nil {
				return err
			}
			bundle, err = AssembleBundle(c.Context(), target.Artifacts, target.Log, profile.LogID, BundleOptions{Root: root, ClosureDepth: closureDepth, Payloads: "none", ProducerKey: producerKey, CandidateKeys: cose})
			if closeErr := target.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
			if err != nil {
				return err
			}
			if writePath == "" {
				return InputError("--out is required when building a fresh bundle (no existing --bundle file to update)")
			}
		}
		// Before the disclosures refusal below, so a bundle that discloses a
		// placed record names that reason, not only the disclosure.
		if err := refuseCallerTimedBundle(bundle, profile); err != nil {
			return err
		}
		if _, present := bundle["disclosures"]; present {
			return InputError("countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member")
		}

		key, err := PrivateKey(profile.Signing)
		if err != nil {
			return err
		}
		submission, digest, err := buildCountersignSubmission(bundle, window, profile.LogID, key, profile)
		if err != nil {
			return err
		}
		client := newCountersignClient()
		entries, err := requestCountersignatures(c.Context(), client, service, submission, digest)
		if err != nil {
			return err
		}
		if err := AttachCountersignatures(bundle, entries); err != nil {
			return err
		}
		encoded, err := json.Marshal(bundle)
		if err != nil {
			return err
		}
		if err := AtomicFile(writePath, encoded, replace); err != nil {
			return err
		}
		result := map[string]any{"bundle_digest": digest, "bundle": writePath, "countersignatures_added": len(entries)}
		if note := timeMarkerNote(bundle, profile); note != "" {
			result["time_marker_note"] = note
		}
		return Output(c, result)
	}}
	request.Flags().StringVar(&rawService, "service", "", "Countersign service URL (HTTPS; no default)")
	request.Flags().StringVar(&window, "window", "", "Attestation window/period label sent to the service")
	request.Flags().StringVar(&bundlePath, "bundle", "", "Existing Evidence Bundle JSON file to submit (built fresh from --root when omitted)")
	request.Flags().StringVar(&outPath, "out", "", "Where to write the updated bundle (defaults to --bundle, updated in place)")
	request.Flags().StringVar(&root, "root", "", "Root Capsule ID (when building a fresh bundle)")
	request.Flags().IntVar(&closureDepth, "closure-depth", 2, "Citation closure traversal depth from the root (when building a fresh bundle)")
	request.Flags().String("producer-key", "", producerKeyFlagUsage+" (when building a fresh bundle)")
	group.AddCommand(request)

	verify := &cobra.Command{Use: "verify BUNDLE", Short: "Verify every countersignatures[] entry's signature over the bundle digest and statement, check its receipt, and resolve its signer", Args: OneArg, RunE: func(c *cobra.Command, args []string) error {
		profile, err := Selected(c)
		if err != nil {
			return err
		}
		if err := requirePath("BUNDLE", args[0]); err != nil {
			return err
		}
		raw, err := ReadInput(args[0])
		if err != nil {
			return err
		}
		bundle, err := DecodeBundleJSON(raw)
		if err != nil {
			return err
		}
		rawDirectory, _ := c.Flags().GetString("directory")
		directoryURL, err := validateDirectory(rawDirectory)
		if err != nil {
			return err
		}
		trusted, err := ParseKeys(profile.TrustedKeys)
		if err != nil {
			return err
		}
		client := &http.Client{Timeout: 30 * time.Second}
		digest, reports, summary, err := VerifyCountersignatures(c.Context(), client, directoryURL, bundle, trusted)
		if err != nil {
			return err
		}
		if err := Output(c, map[string]any{"bundle_digest": digest, "countersignatures": reports, "summary": summary}); err != nil {
			return err
		}
		if err := HasInvalidCountersignature(reports); err != nil {
			return err
		}
		// Anything this CLI could not fully verify -- an entry of a type it
		// does not define, a signer absent from the directory, a receipt that
		// did not verify -- makes the command exit partial, never success.
		for _, report := range reports {
			if report.State == "unverified" || report.State == "unresolved_signer" || report.Receipt == receiptUnverified {
				return ErrPartial
			}
		}
		return nil
	}}
	verify.Flags().String("directory", "", "Countersigner directory to resolve signers against (required): an HTTPS URL or a file; a bare [{name, key_ids}] array or {countersigners: [...]}")
	group.AddCommand(verify)

	return group
}
