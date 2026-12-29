// SPDX-License-Identifier: Apache-2.0

package proofs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/fxamacker/cbor/v2"
)

// Status is the result of one entry (section 13.2, 13.3).
type Status string

const (
	// Verified: the entry's checks hold.
	Verified Status = "verified"
	// DoesNotVerify: a check failed.
	DoesNotVerify Status = "does not verify"
	// NotChecked: the reader's policy lists no key that could check it.
	NotChecked Status = "not checked"
)

// Outcome is the result for one record's proof link (section 13.4).
type Outcome string

const (
	// NoProofFile: the record's reference carries no proofs link.
	NoProofFile Outcome = "no proof file"
	// CouldNotFetch: the fetch failed.
	CouldNotFetch Outcome = "could not fetch it"
	// NotUsable: what was fetched is not JSON, repeats a member name, is
	// not of the form of section 13.1 or is about another record; Reason
	// says which.
	NotUsable Outcome = "proof file not usable"
	// Entries: the file is usable; Stamps and Countersignatures hold the
	// result of each entry, and may both be empty.
	Entries Outcome = "entries"
)

// Source is what the caller has for one record's proof link: it fetches
// nothing here and says which of the three cases it is in. Make one with
// NoLink, FetchFailed or Fetched.
type Source struct {
	state  int
	reason string
	data   []byte
}

// NoLink is the source of a reference that carries no proofs link.
func NoLink() Source { return Source{state: 1} }

// FetchFailed is the source of a link whose fetch failed; reason is the
// caller's account of why.
func FetchFailed(reason string) Source { return Source{state: 2, reason: reason} }

// Fetched is the source of the bytes the link served.
func Fetched(data []byte) Source { return Source{state: 3, data: data} }

// Verifier is the reader's own knowledge: who it accepts as a witness, which
// keys are the merchant's, and whom it knows by key.
type Verifier struct {
	// Witnesses is the reader's witness policy (interop-profile-v2 6.2.2).
	Witnesses witness.AnchorWitnessPolicy
	// RecordKeys are the merchant's record keys, raw Ed25519 keys as 64
	// lowercase hex digits. A checkpoint signed by one is attributed to the
	// merchant; a countersignature by one is the merchant's own.
	RecordKeys []string
	// Directory names the keys the reader knows, by raw key in 64 lowercase
	// hex digits. A countersigner not in it is reported with no name.
	Directory map[string]string
}

// ReceiptResult is one witness Receipt's result.
type ReceiptResult struct {
	Status Status
	// Witness is the policy's name for the witness when the Receipt
	// verified.
	Witness string
	// RegistrationTime is the Receipt's CWT iat when it verified with one;
	// a nil value is "witnessed, no time".
	RegistrationTime *time.Time
	Reason           string
}

// StampResult is one witness stamp's result.
type StampResult struct {
	Status Status
	// Reason says why a stamp does not verify, when it does so before its
	// Receipts are read.
	Reason string
	// Witness and WitnessedTime come from one passing Receipt: the earliest
	// timed one, or the first passing one when none is timed (then
	// WitnessedTime is nil: witnessed, no time). The checkpoint's own
	// issued_at is the merchant's claim and is never reported here.
	Witness       string
	WitnessedTime *time.Time
	// LogSignatureAttributed is true when the checkpoint is signed under
	// one of the merchant's record keys. A stamp's meaning does not depend
	// on it.
	LogSignatureAttributed bool
	Receipts               []ReceiptResult
}

// Attribution says whose key a verified countersignature is under.
type Attribution string

const (
	// Merchant: the receiver is one of the merchant's record keys, so the
	// countersignature is the merchant's own, not independent.
	Merchant Attribution = "the merchant's own key, not independent"
	// IndependenceNotShown: any other key; one operator can hold several.
	IndependenceNotShown Attribution = "independence not shown"
)

// CountersignatureResult is one countersignature's result. A verified one
// means only "saw this record", never "checked".
type CountersignatureResult struct {
	Status Status
	Reason string
	// Receiver is the countersigner's key, hex. Signer is the reader's name
	// for it, empty when the key is unknown. Attribution is set when
	// verified.
	Receiver    string
	Signer      string
	Attribution Attribution
	ReceivedAt  string
}

// Result is the section 13.4 result for one record.
type Result struct {
	Outcome Outcome
	// Reason is the cause of CouldNotFetch or NotUsable.
	Reason            string
	Stamps            []StampResult
	Countersignatures []CountersignatureResult
}

// Check reads the proof file of the record whose capsule_id is capsuleID
// from src and verifies each entry against the record. None of the
// results blocks, delays or fails the purchase; they are for the reader to
// show.
func (v Verifier) Check(src Source, capsuleID string) Result {
	switch src.state {
	case 1:
		return Result{Outcome: NoProofFile}
	case 2:
		return Result{Outcome: CouldNotFetch, Reason: src.reason}
	case 3:
	default:
		return Result{Outcome: NotUsable, Reason: "no source was given"}
	}
	if !hex64.MatchString(capsuleID) {
		return Result{Outcome: NotUsable, Reason: "the record's capsule_id is not 64 lowercase hexadecimal digits"}
	}
	p, why := parse(src.data, capsuleID)
	if why != "" {
		return Result{Outcome: NotUsable, Reason: why}
	}
	r := Result{Outcome: Entries, Stamps: []StampResult{}, Countersignatures: []CountersignatureResult{}}
	for _, s := range p.stamps {
		r.Stamps = append(r.Stamps, v.stampResult(s, capsuleID))
	}
	for _, c := range p.countersignatures {
		r.Countersignatures = append(r.Countersignatures, v.countersignatureResult(c, capsuleID))
	}
	return r
}

// --- parsing the file (section 13.1) ---------------------------------------

type parsedStamp struct {
	stampJSON // Checkpoint and InclusionProof; Receipts is left empty
	// receipts are each Receipt as the file has it: a string, or another
	// value, which does not verify on its own without taking the rest down.
	receipts  []any
	malformed string
}

type parsedCountersignature struct {
	Countersignature
	malformed string
}

type parsedFile struct {
	stamps            []parsedStamp
	countersignatures []parsedCountersignature
}

const notOfForm = "not of the record-proofs/1 form"

// parse reads data as a proof file about capsuleID. The second result is
// empty when the file is usable; entries not of their form are carried with
// malformed set.
func parse(data []byte, capsuleID string) (parsedFile, string) {
	v, err := evidencerequest.DecodeJSON(data)
	if err != nil {
		return parsedFile{}, "not JSON, or a member name repeats"
	}
	file := object{v}
	if kind, _ := file.text("type"); !file.proofFile("type", "record", "stamps", "countersignatures") || kind != Type {
		return parsedFile{}, notOfForm
	}
	rec := file.child("record")
	recType, ok1 := rec.text("type")
	digestAlg, ok2 := rec.text("digest_alg")
	digest, ok3 := rec.text("digest")
	if !rec.exactly("type", "digest_alg", "digest") || !ok1 || !ok2 || !ok3 {
		return parsedFile{}, notOfForm
	}
	m, _ := v.(map[string]any)
	var stamps, counters []any
	for _, name := range []string{"stamps", "countersignatures"} {
		if raw, present := m[name]; present {
			list, ok := raw.([]any)
			if !ok {
				return parsedFile{}, notOfForm
			}
			if name == "stamps" {
				stamps = list
			} else {
				counters = list
			}
		}
	}
	if recType != "agent-action-capsule" || digestAlg != "SHA-256" || digest != capsuleID {
		return parsedFile{}, "about another record"
	}
	var p parsedFile
	for _, e := range stamps {
		p.stamps = append(p.stamps, parseStamp(e))
	}
	for _, e := range counters {
		p.countersignatures = append(p.countersignatures, parseCountersignature(e))
	}
	return p, ""
}

func parseStamp(e any) parsedStamp {
	o := object{e}
	if !o.exactly("checkpoint", "inclusion_proof", "receipts") {
		return parsedStamp{malformed: "not of the stamp form"}
	}
	cp, ok1 := o.text("checkpoint")
	inc, ok2 := o.text("inclusion_proof")
	list, ok3 := o.child("receipts").value.([]any)
	if !ok1 || !ok2 || !ok3 || len(list) == 0 {
		return parsedStamp{malformed: "not of the stamp form, with one or more Receipts"}
	}
	return parsedStamp{stampJSON: stampJSON{Checkpoint: cp, InclusionProof: inc}, receipts: list}
}

func parseCountersignature(e any) parsedCountersignature {
	o := object{e}
	profile, ok1 := o.text("profile")
	digest, ok2 := o.text("acceptance_digest")
	receivedAt, ok3 := o.text("received_at")
	receiver, ok4 := o.text("receiver")
	sig, ok5 := o.text("sig")
	if !o.exactly("profile", "acceptance_digest", "received_at", "receiver", "sig") || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return parsedCountersignature{malformed: "not of the acceptance receipt form"}
	}
	return parsedCountersignature{Countersignature: Countersignature{
		Profile: profile, AcceptanceDigest: digest, ReceivedAt: receivedAt, Receiver: receiver, Sig: sig,
	}}
}

// object is a decoded JSON value read as an object, member by member. A value
// that is no object has no members.
type object struct{ value any }

func (o object) child(name string) object {
	m, _ := o.value.(map[string]any)
	return object{m[name]}
}

func (o object) text(name string) (string, bool) {
	s, ok := o.child(name).value.(string)
	return s, ok
}

// proofFile reports whether o has type and record and no member besides
// allowed.
func (o object) proofFile(allowed ...string) bool {
	m, _ := o.value.(map[string]any)
	for k := range m {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	_, hasType := m["type"]
	_, hasRecord := m["record"]
	return hasType && hasRecord
}

// exactly reports whether o is an object of these members and no other.
func (o object) exactly(names ...string) bool {
	m, ok := o.value.(map[string]any)
	if !ok || len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

// --- a countersignature (section 13.3) --------------------------------------

func (v Verifier) countersignatureResult(c parsedCountersignature, capsuleID string) CountersignatureResult {
	if c.malformed != "" {
		return CountersignatureResult{Status: DoesNotVerify, Reason: c.malformed}
	}
	r := CountersignatureResult{Receiver: c.Receiver, ReceivedAt: c.ReceivedAt}
	if why := c.check(capsuleID); why != "" {
		r.Status, r.Reason = DoesNotVerify, why
		return r
	}
	r.Status = Verified
	r.Attribution = IndependenceNotShown
	for _, k := range v.RecordKeys {
		if k == c.Receiver {
			r.Attribution = Merchant
		}
	}
	r.Signer = v.Directory[c.Receiver]
	return r
}

// --- a stamp (section 13.2) ---------------------------------------------------

var logName = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// Label numbers of the COSE headers a public file allows.
const (
	labelAlg = uint64(1)
	labelKid = uint64(4)
	labelCWT = uint64(15)
	labelVDS = uint64(395)
	cwtIss   = uint64(1)
	cwtSub   = uint64(2)
	cwtIat   = uint64(6)
)

// cllClaims are CLL's Table 1 claims, the only payload claims a public
// checkpoint carries.
var cllClaims = map[string]bool{"kind": true, "log_size": true, "prev_size": true, "issued_at": true, "cadence": true, "commitment": true, "prev_commitment": true}

// maxCOSEBytes matches the checker library's receipt octet limit so
// strictCBOR never rejects a valid receipt on the CBOR decoder's lower default
// array/map element caps and lets receiptPublicFailure fail open.
const maxCOSEBytes = 10 << 20

// strictCBOR rejects duplicate map keys and indefinite-length items when
// reading COSE_Sign1 structures, matching the checkpoint and receipt decoders.
var strictCBOR = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxArrayElements: maxCOSEBytes,
		MaxMapPairs:      maxCOSEBytes,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// coseSign1 splits a tagged COSE_Sign1 into its protected header map and
// payload map (the payload only when payload is non-nil).
func coseProtected(octets []byte) (protected map[any]any, payload map[any]any, err error) {
	if len(octets) > maxCOSEBytes {
		return nil, nil, fmt.Errorf("COSE_Sign1 exceeds %d octets", maxCOSEBytes)
	}
	var tag cbor.Tag
	if err := strictCBOR.Unmarshal(octets, &tag); err != nil || tag.Number != 18 {
		return nil, nil, fmt.Errorf("not a COSE_Sign1")
	}
	parts, ok := tag.Content.([]any)
	if !ok || len(parts) != 4 {
		return nil, nil, fmt.Errorf("not a COSE_Sign1")
	}
	pb, ok := parts[0].([]byte)
	if !ok {
		return nil, nil, fmt.Errorf("the protected header is not a byte string")
	}
	if _, ok := parts[1].(map[any]any); !ok {
		return nil, nil, fmt.Errorf("the unprotected header is not a map")
	}
	if _, ok := parts[3].([]byte); !ok {
		return nil, nil, fmt.Errorf("the signature is not a byte string")
	}
	if err := strictCBOR.Unmarshal(pb, &protected); err != nil || protected == nil {
		return nil, nil, fmt.Errorf("the protected header is not a map")
	}
	if parts[2] != nil {
		body, ok := parts[2].([]byte)
		if !ok {
			return nil, nil, fmt.Errorf("the payload is not a byte string or null")
		}
		if err := strictCBOR.Unmarshal(body, &payload); err != nil || payload == nil {
			return nil, nil, fmt.Errorf("the payload is not a map")
		}
	}
	return protected, payload, nil
}

// checkpointPublicFailure is why a checkpoint is not a public one (13.2):
// the 6.2.1 form, alg EdDSA, kid the 32 octets of a key, CWT_Claims with only
// iss and sub, and only CLL's claims. It returns the decoded checkpoint
// otherwise.
func checkpointPublicFailure(octets []byte) (*evidencerequest.CLLCheckpoint, string) {
	cp, err := evidencerequest.DecodeCLLCheckpoint(octets)
	if err != nil {
		return nil, "checkpoint: " + err.Error()
	}
	header, payload, err := coseProtected(octets)
	if err != nil {
		return nil, "checkpoint: " + err.Error()
	}
	if len(header) != 3 || header[labelAlg] != int64(-8) || header[labelKid] == nil || header[labelCWT] == nil {
		return nil, "checkpoint header carries more than alg EdDSA, kid and CWT_Claims"
	}
	if kid, ok := header[labelKid].([]byte); !ok || len(kid) != 32 {
		return nil, "checkpoint kid is not a key identifier"
	}
	claims, ok := header[labelCWT].(map[any]any)
	if !ok || len(claims) != 2 || claims[cwtIss] == nil || claims[cwtSub] == nil {
		return nil, "checkpoint CWT_Claims carry more than iss and sub"
	}
	iss, ok1 := claims[cwtIss].(string)
	sub, ok2 := claims[cwtSub].(string)
	if !ok1 || !ok2 || !isHTTPSOrigin(iss) || !logName.MatchString(sub) {
		return nil, "checkpoint iss is not the merchant's HTTPS origin, or sub is not a log name"
	}
	for k := range payload {
		name, ok := k.(string)
		if !ok || !cllClaims[name] {
			return nil, "checkpoint carries a claim outside CLL's Table 1"
		}
	}
	if _, ok := evidencerequest.ParseProfileTime(cp.IssuedAt); !ok {
		return nil, "checkpoint issued_at or cadence is not of its form"
	}
	if c, present := payload["cadence"]; present {
		if n, ok := c.(uint64); !ok || n == 0 {
			return nil, "checkpoint issued_at or cadence is not of its form"
		}
	}
	return cp, ""
}

var ldhLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

// isHTTPSOrigin reports whether s is the merchant's HTTPS origin: https:// and
// a plain DNS host name with an optional port, and no path, query, fragment or
// userinfo. Anything a WHATWG URL parser could read differently fails closed:
// a backslash, white space, percent-encoding, a non-ASCII host, a bracketed
// host, a host whose last label is a number (such as 127.1) and a port above
// 65535 (the reference checker's https_origin in agent-action-capsule's
// schemas/check_ucp_extension_examples.py).
func isHTTPSOrigin(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || strings.IndexByte("\\ \t\r\n", s[i]) >= 0 {
			return false
		}
	}
	if !strings.HasPrefix(s, "https://") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || s != "https://"+u.Host || strings.ContainsAny(u.Host, "@%[]") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !ldhLabel.MatchString(l) {
			return false
		}
	}
	last := labels[len(labels)-1]
	return last[0] >= 'a' && last[0] <= 'z'
}

// receiptPublicFailure is why a Receipt breaks the public-file restrictions
// of 13.2, or "". Its own form is left to the 6.2.2 check.
func receiptPublicFailure(octets []byte) string {
	protected, _, err := coseProtected(octets)
	if err != nil {
		return ""
	}
	for label := range protected {
		if label != labelAlg && label != labelKid && label != labelCWT && label != labelVDS {
			return "a protected label outside alg, kid, CWT_Claims and vds"
		}
	}
	if kid, present := protected[labelKid]; present {
		if b, ok := kid.([]byte); !ok || len(b) != 32 {
			return "kid is not a key identifier"
		}
	}
	if raw, present := protected[labelCWT]; present {
		claims, ok := raw.(map[any]any)
		if !ok || len(claims) != 1 || claims[cwtIat] == nil {
			return "CWT_Claims carry more than iat"
		}
		if n, ok := claims[cwtIat].(uint64); !ok || n > math.MaxInt64 {
			return "iat is not a time"
		}
	}
	return ""
}

// stampFormFailure is why s cannot be a stamp of the record capsuleID (its
// parts, without the Receipts' signatures), or "".
func stampFormFailure(s Stamp, capsuleID string) string {
	if len(s.Receipts) == 0 {
		return "a stamp needs one or more Receipts"
	}
	cp, why := checkpointPublicFailure(s.Checkpoint)
	if why != "" {
		return "stamp: " + why
	}
	entry, _ := hex.DecodeString(capsuleID)
	if err := evidencerequest.VerifyCLLInclusion(cp.Commitment, entry, s.InclusionProof); err != nil {
		return "stamp is not a stamp of this record: " + err.Error()
	}
	sum := sha256.Sum256(s.Checkpoint)
	anchor := hex.EncodeToString(sum[:])
	for i, r := range s.Receipts {
		if why := receiptPublicFailure(r); why != "" {
			return fmt.Sprintf("stamp receipt %d: %s", i, why)
		}
		// An empty policy lists no key, so a Receipt in its form is not
		// checked; one that is not in the form fails.
		if rep := witness.CheckAnchorReceipt(anchor, r, witness.AnchorWitnessPolicy{}); rep.Status == witness.AnchorFail {
			return fmt.Sprintf("stamp receipt %d: %s", i, rep.Detail)
		}
	}
	return ""
}

func (v Verifier) stampResult(s parsedStamp, capsuleID string) StampResult {
	if s.malformed != "" {
		return StampResult{Status: DoesNotVerify, Reason: s.malformed}
	}
	checkpoint, err1 := decodeB64(s.Checkpoint)
	inclusion, err2 := decodeB64(s.InclusionProof)
	if err1 != nil || err2 != nil {
		return StampResult{Status: DoesNotVerify, Reason: "not base64url"}
	}
	cp, why := checkpointPublicFailure(checkpoint)
	if why != "" {
		return StampResult{Status: DoesNotVerify, Reason: why}
	}
	entry, _ := hex.DecodeString(capsuleID)
	if err := evidencerequest.VerifyCLLInclusion(cp.Commitment, entry, inclusion); err != nil {
		return StampResult{Status: DoesNotVerify, Reason: "not a stamp of this record: " + err.Error()}
	}
	r := StampResult{}
	key := hex.EncodeToString(cp.Key)
	for _, k := range v.RecordKeys {
		if k == key && cp.VerifySignature() == nil {
			r.LogSignatureAttributed = true
		}
	}
	sum := sha256.Sum256(checkpoint)
	anchor := hex.EncodeToString(sum[:])
	var passed, failed bool
	for _, item := range s.receipts {
		// Each Receipt is judged on its own: one that fails, as one that is
		// not even a string, takes nothing from another.
		rr := ReceiptResult{Status: DoesNotVerify, Reason: "a Receipt is not a string"}
		if text, ok := item.(string); ok {
			rr = v.receiptResult(anchor, text)
		}
		r.Receipts = append(r.Receipts, rr)
		switch rr.Status {
		case Verified:
			passed = true
		case DoesNotVerify:
			failed = true
		}
	}
	switch {
	case passed:
		best := earliestPassing(r.Receipts)
		r.Status, r.Witness, r.WitnessedTime = Verified, best.Witness, best.RegistrationTime
	case failed:
		r.Status = DoesNotVerify
	default:
		r.Status = NotChecked
	}
	return r
}

// earliestPassing is the passing Receipt that names the stamp's witness and
// time (interop-profile-v2 6.2.2): the earliest registration time, the first
// of equal times, and with no timed passing Receipt the first that passes.
// It returns nil when none passes.
func earliestPassing(rs []ReceiptResult) *ReceiptResult {
	var best *ReceiptResult
	for i := range rs {
		cur := &rs[i]
		if cur.Status != Verified {
			continue
		}
		if best == nil || (cur.RegistrationTime != nil && (best.RegistrationTime == nil || cur.RegistrationTime.Before(*best.RegistrationTime))) {
			best = cur
		}
	}
	return best
}

func (v Verifier) receiptResult(anchor, text string) ReceiptResult {
	octets, err := decodeB64(text)
	if err != nil {
		return ReceiptResult{Status: DoesNotVerify, Reason: "not base64url"}
	}
	if why := receiptPublicFailure(octets); why != "" {
		return ReceiptResult{Status: DoesNotVerify, Reason: why}
	}
	rep := witness.CheckAnchorReceipt(anchor, octets, v.Witnesses)
	switch rep.Status {
	case witness.AnchorPass:
		out := ReceiptResult{Status: Verified}
		if rep.Witness != nil {
			out.Witness = *rep.Witness
		}
		if rep.RegistrationTime != nil {
			t := time.Unix(*rep.RegistrationTime, 0).UTC()
			out.RegistrationTime = &t
		}
		return out
	case witness.AnchorFail:
		return ReceiptResult{Status: DoesNotVerify, Reason: rep.Detail}
	}
	return ReceiptResult{Status: NotChecked, Reason: rep.Detail}
}
