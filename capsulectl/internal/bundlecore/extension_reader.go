// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect" //nolint:antislop // deepCopy isolates ExtensionContext fields (open bundle map and aacbundle structs) from ExtensionReader mutations
	"slices"
	"strconv"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// ExtensionField is one reader-defined JSON member on an ExtensionEntry or
// ReaderReceipt. Value must be a single valid JSON value (construct with
// StringField, BoolField, IntField, StringsField, or JSONField). When placed in
// the report map returned by AssessBundleWithKeys, Value is decoded with
// encoding/json (UseNumber), yielding string, bool, json.Number, []any,
// map[string]any, or nil.
type ExtensionField struct {
	Name  string
	Value json.RawMessage
}

func marshalPlainJSON[T any](value T) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// StringField returns an ExtensionField holding a JSON string value.
func StringField(name, value string) ExtensionField {
	raw, _ := marshalPlainJSON(value)
	return ExtensionField{Name: name, Value: raw}
}

// BoolField returns an ExtensionField holding a JSON boolean value.
func BoolField(name string, value bool) ExtensionField {
	if value {
		return ExtensionField{Name: name, Value: json.RawMessage("true")}
	}
	return ExtensionField{Name: name, Value: json.RawMessage("false")}
}

// IntField returns an ExtensionField holding a JSON integer value.
func IntField(name string, value int64) ExtensionField {
	return ExtensionField{Name: name, Value: json.RawMessage(strconv.FormatInt(value, 10))}
}

// StringsField returns an ExtensionField holding a JSON array of strings.
// A nil slice encodes as [].
func StringsField(name string, values []string) ExtensionField {
	raw, _ := marshalPlainJSON(nonNilStrings(values))
	return ExtensionField{Name: name, Value: raw}
}

// JSONField marshals value as JSON and returns it as an ExtensionField.
func JSONField[T any](name string, value T) (ExtensionField, error) {
	raw, err := marshalPlainJSON(value)
	if err != nil {
		return ExtensionField{}, err
	}
	return ExtensionField{Name: name, Value: raw}, nil
}

// ReaderReceipt is one witness receipt reported by ExtensionReader.Witnesses.
// When Witness is non-nil, its eight standard witness receipt fields are
// emitted alongside Via (when non-empty) and any Fields. Otherwise Status and
// Via (when non-empty) and Fields are emitted.
type ReaderReceipt struct {
	Status  string
	Via     string
	Witness *WitnessReceipt
	Fields  []ExtensionField
}

// ExtensionEntry is one extension report entry returned by an ExtensionReader.
// On Read, Kind is ignored (the core sets the bundle's extension kind) and
// returning a nil *ExtensionEntry with read true is reported as a reader bug.
// On Finish, Kind is required and may not name a core-owned extension kind.
// Status is emitted when non-empty. Fields carries reader-defined JSON object
// members; the core sets "kind", "read_by", and "claims" on Read entries, and
// "kind" and "read_by" on Finish entries.
type ExtensionEntry struct {
	Kind   string
	Status string
	Fields []ExtensionField
}

// ExtensionReader interprets, for a caller's own verb, the extensions this
// package leaves uninterpreted (capsule-cli#428 step 5): a plugin that defines
// an extension reads it here, with the core's assessor around it, instead of
// copying that assessor. The rule is that a reader can add to the core's
// result and never weaken it: a witness claim it supplies is reported beside
// the core's and gates only when it fails, its entries are for kinds the core
// does not read, and every entry and claim names the reader (read_by), so a
// plugin verb's output never looks core-checked.
//
// The core never picks a reader up on its own: `verify --bundle`,
// BundleVerdict, PageGate and page writing pass a nil factory. There is no
// registration, discovery or environment hook; a reader runs only inside a
// caller's own verb. The exported types carry agent-action-capsule Go types,
// so a caller's agent-action-capsule version must match this package's.
type ExtensionReader interface {
	// Name is the reader's own name, reported as read_by on what it supplies.
	Name() string
	// Witnesses runs once before the extensions are read. A true ok adds the
	// claim and receipts beside the core's witness claim (reader_witnesses):
	// the core's claim and its gating stay as they are, and the reader's gates
	// only when it fails. ExtensionContext.Anchored is true afterwards.
	Witnesses(ctx *ExtensionContext) (claim aacbundle.ClaimResult, receipts []ReaderReceipt, ok bool)
	// Read runs for each extension AAC lists uninterpreted that the core does
	// not read itself, in report order. read false leaves the core's
	// uninterpreted entry. read true needs a non-nil entry, which replaces it
	// (the core sets its kind and read_by); the claims join the verdict.
	Read(ctx *ExtensionContext, kind string) (entry *ExtensionEntry, claims []aacbundle.ClaimResult, read bool)
	// Finish runs once after the extensions, for what no extension triggers
	// (a section a copy lost). Its entries are appended and its claims join the
	// verdict; an entry may not use the kind of an extension the core reads.
	Finish(ctx *ExtensionContext) (entries []ExtensionEntry, claims []aacbundle.ClaimResult)
}

// ExtensionReaderFactory builds a reader for one assessed bundle: the
// top-level bundle and each composed member get their own, so a reader keeps
// its state per bundle and the core keeps none of it.
type ExtensionReaderFactory func() ExtensionReader

// ExtensionContext is what the core has computed when it calls a reader. The
// core has finished its own reading by then and hands over copies of the slices
// it reports; every field is read-only for the reader (Value is the caller's
// own bundle, which the reader must not edit).
type ExtensionContext struct {
	Value           map[string]interface{} //nolint:antislop // field of exported bundlecheck.ExtensionContext and cli.ExtensionContext holding the open bundle object
	Result          aacbundle.VerificationResult
	SignatureStates map[string]string
	Directory       *witness.Directory
	// Statement is the verified checkpoint statement, nil when it did not verify.
	Statement []byte
	// Witnesses and Receipts are the core's own witness claim and receipts.
	Witnesses aacbundle.ClaimResult
	Receipts  []WitnessReceipt
	// Anchored is true after the reader's Witnesses returned ok.
	Anchored bool
}

// coreReadKinds are extension kinds the core reads itself although AAC's plain
// verifier lists them uninterpreted; they never reach a reader.
var coreReadKinds = []string{aacbundle.ParentLogWitnessKind, aacbundle.RecordKeysKind}

// coreOwnedKinds are the kinds no reader may supply an entry for, whether or not
// the bundle carries them: the core's own (coreReadKinds) and the ones AAC's
// verifier interprets.
var coreOwnedKinds = []string{aacbundle.ParentLogWitnessKind, aacbundle.ComposedKind, aacbundle.RecordKeysKind}

// AssessEnv carries what one assessment needs through composed members: the
// witness directory, the verifier's own ML-DSA keys, the optional reader
// factory, and what the assessment found beside its report: the records whose
// signature no key resolved, those verified only under a key the bundle
// carries, and the reader bugs (a refused entry), which AssessBundle returns as
// its error.
type AssessEnv struct {
	Directory   *witness.Directory
	Keys        []cosekey.Key
	NewReader   ExtensionReaderFactory
	ReaderError error
	// Path is the --bundle file, empty when a value is assessed.
	Path      string
	Unchecked map[[2]string]bool
	Untrusted map[[2]string]bool
	// NoHistory: the assessed bundle is a well-formed empty-history Bundle
	// whose only shortfalls are the ones an empty history always has.
	NoHistory bool
	// LogKeys are the ML-DSA keys the reader names for a log, the only ones
	// that check an ML-DSA checkpoint. A key given for records is not one.
	LogKeys []LogKey
}

// options are the AAC verifier options of assessing value. The only ML-DSA
// keys it trusts are the caller's: AAC also verifies a record under a key the
// bundle carries, which signaturesClaim's caller reports and never trusts.
func (e *AssessEnv) options(value map[string]interface{}) aacbundle.Options { //nolint:antislop // reads members of the open decoded bundle object; []any would be no type
	options := CoreBundleOptions
	if e != nil {
		options.CandidateKeys = e.Keys
		options.CheckpointKeys = e.checkpointSigners(value)
	}
	return options
}

// LogKey is a key the reader names for the log LogID.
type LogKey struct {
	LogID string
	Key   cosekey.Key
}

// checkpointSigners are the signers of the checkpoints value states, its
// composed members' and parent log's included. It is nil, which leaves AAC's
// own reading, unless one of them is signed with ML-DSA and the reader named a
// key: each key is trusted for its own log only. A non-nil list is the only
// thing AAC accepts, so each Ed25519 checkpoint is listed under the key it
// names, which is how nil reads it.
func (e *AssessEnv) checkpointSigners(value map[string]interface{}) []checkpoint.TrustedSigner { //nolint:antislop // reads members of the open decoded bundle object; []any would be no type
	if len(e.LogKeys) == 0 {
		return nil
	}
	var signers []checkpoint.TrustedSigner
	needed := false
	for _, record := range statedCheckpoints(value) {
		if !isMLDSA(record) {
			public, err := hex.DecodeString(record.KeyID)
			if err != nil {
				continue
			}
			trusted, err := checkpoint.RawTrustedKey(public)
			if err != nil {
				continue
			}
			if signer, err := checkpoint.NewTrustedSigner(record.LogID, trusted, checkpoint.ProfileDefault); err == nil {
				signers = append(signers, signer)
			}
			continue
		}
		needed = true
	}
	if !needed {
		return nil
	}
	for _, named := range e.LogKeys {
		if signer, err := checkpointSigner(named.LogID, named.Key); err == nil {
			signers = append(signers, signer)
		}
	}
	return signers
}

func isMLDSA(record checkpoint.Record) bool {
	return record.Alg == checkpoint.AlgMLDSA65 || record.Alg == checkpoint.AlgMLDSA87
}

// statedCheckpoints are the checkpoints the verifier reads in the Bundle
// value: its own, its parent log's two (parent and earlier), and those of its composed members. A
// "cose" member anywhere else is not one.
func statedCheckpoints(value map[string]interface{}) (records []checkpoint.Record) { //nolint:antislop // reads members of the open decoded bundle object; []any would be no type
	records = checkpointAt(records, value["checkpoint"])
	extensions, _ := value["extensions"].(map[string]interface{})
	witnessed, _ := extensions[aacbundle.ParentLogWitnessKind].(map[string]interface{})
	parent, _ := witnessed["parent"].(map[string]interface{})
	records = checkpointAt(records, parent["checkpoint"])
	earlier, _ := witnessed["earlier"].(map[string]interface{})
	records = checkpointAt(records, earlier["checkpoint"])
	composed, _ := extensions[aacbundle.ComposedKind].(map[string]interface{})
	members, _ := composed["members"].([]interface{})
	for _, item := range members {
		member, _ := item.(map[string]interface{})
		if body, ok := member["bundle"].(map[string]interface{}); ok {
			records = append(records, statedCheckpoints(body)...)
		}
	}
	return records
}

func checkpointAt(records []checkpoint.Record, stated any) []checkpoint.Record {
	object, _ := stated.(map[string]interface{})
	text, _ := object["cose"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return records
	}
	record, err := checkpoint.ParseRecord(raw)
	if err != nil {
		return records
	}
	return append(records, record)
}

func checkpointSigner(logID string, key cosekey.Key) (checkpoint.TrustedSigner, error) {
	trusted := checkpoint.TrustedKey{Kty: key.Kty, Alg: key.Alg, Pub: key.Pub}
	return checkpoint.NewTrustedSigner(logID, trusted, checkpoint.ProfileDefault)
}

// noteUnchecked records the signatures of a bundle's records that AAC could
// not check for want of a key. Composed members may carry one record twice,
// counted once, or one capsule under two signatures, counted as two.
func (e *AssessEnv) noteUnchecked(value map[string]interface{}, states map[string]string) { //nolint:antislop // reads members of an open decoded bundle object; []any would be no type
	records, _ := value["records"].([]interface{})
	for _, raw := range records {
		record, _ := raw.(map[string]interface{})
		id, _ := record["capsule_id"].(string)
		if states[id] != envelope.Unchecked {
			continue
		}
		if e.Unchecked == nil {
			e.Unchecked = map[[2]string]bool{}
		}
		signature, _ := record["signature"].(string)
		e.Unchecked[[2]string{id, signature}] = true
	}
}

// noteKeySources returns what the report says of each record whose signature
// verified under an ML-DSA key, by capsule id: the key's source and whether the
// producer is trusted. It also records, counted as noteUnchecked counts, the
// signatures that verified only under a key the bundle itself carries.
func (e *AssessEnv) NoteKeySources(value map[string]interface{}, strict aacbundle.StrictResult) map[string]RecordSigner { //nolint:antislop // reads members of the open decoded bundle object assessBundle holds
	signers := map[string]RecordSigner{}
	untrusted := map[string]bool{}
	for _, record := range strict.Records {
		switch record.KeySource {
		case aacbundle.KeyFromCaller:
			signers[record.CapsuleID] = RecordSigner{KeySource: record.KeySource, ProducerTrust: "passed"}
		case aacbundle.KeyFromBundle:
			untrusted[record.CapsuleID] = true
		}
	}
	// A repeated capsule_id with one signature under each is reported untrusted.
	for id := range untrusted {
		signers[id] = RecordSigner{KeySource: aacbundle.KeyFromBundle, ProducerTrust: "not_performed: no trusted key"}
	}
	records, _ := value["records"].([]interface{})
	for _, raw := range records {
		record, _ := raw.(map[string]interface{})
		id, _ := record["capsule_id"].(string)
		if !untrusted[id] {
			continue
		}
		if e.Untrusted == nil {
			e.Untrusted = map[[2]string]bool{}
		}
		signature, _ := record["signature"].(string)
		e.Untrusted[[2]string{id, signature}] = true
	}
	return signers
}

// recordSigner is one entry of the report's record_signers: whose key verified
// a record's signature ("caller" or "bundle", as AAC reports it) and whether
// the producer is trusted.
type RecordSigner struct {
	KeySource     string `json:"key_source"`
	ProducerTrust string `json:"producer_trust"`
}

func (e *AssessEnv) reader() (reader ExtensionReader) {
	if e == nil || e.NewReader == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			e.fail("the factory panicked: %v", r)
			reader = nil
		}
	}()
	return e.NewReader()
}

// guard runs one reader call; a panic is a reader bug returned to the caller,
// not a crash of the verification.
func (e *AssessEnv) guard(what string, call func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			e.fail("%s panicked: %v", what, r)
			ok = false
		}
	}()
	call()
	return true
}

func (e *AssessEnv) fail(format string, args ...any) {
	e.ReaderError = errors.Join(e.ReaderError, fmt.Errorf("extension reader: "+format, args...))
}

// AssessBundleWithKeys is AssessBundle with the verifier's own ML-DSA public
// keys (see ParseCOSEKeys), for the bundle's records and those of its composed
// members. A record signed with ML-DSA whose key is not among them is not
// checked. With no keys and a nil factory the verdict and report are
// BundleVerdict's.
func AssessBundleWithKeys(value map[string]interface{}, directory *witness.Directory, keys []cosekey.Key, newReader ExtensionReaderFactory) (verdict, pageVerdict string, report map[string]any, err error) { //nolint:antislop // backs exported bundlecheck.AssessBundleWithKeys, cli.AssessBundle, and cli.AssessBundleWithKeys
	env := &AssessEnv{Directory: directory, Keys: keys, NewReader: newReader}
	verdict, pageVerdict, report = BundleAssessment(value, env)
	return verdict, pageVerdict, report, env.ReaderError
}

// readsKind says whether a reader may be asked for an extension: AAC lists it
// uninterpreted and the core does not read it.
func readsKind(kind, status string) bool {
	return status == "uninterpreted" && !slices.Contains(coreReadKinds, kind)
}

// applyReader runs the reader over a bundle the core has assessed: it returns
// the extension entries with the reader's replacements and additions, the
// claims with the reader's, the reader's witness claim (nil when it added
// none) and every reader claim, reported with the reader's name. The context
// carries copies of what the core reported, so nothing the reader does changes
// the core's result.
func applyReader(env *AssessEnv, reader ExtensionReader, ctx *ExtensionContext, listed []aacbundle.ExtensionResult, entries []map[string]any, claims []aacbundle.ClaimResult) ([]map[string]any, []aacbundle.ClaimResult, map[string]any, []map[string]any) { //nolint:antislop // returns reader_witnesses for the report exported bundlecheck.AssessBundleWithKeys and cli.AssessBundleWithKeys return, where callers assert map[string]any
	var name string
	if !env.guard("Name", func() { name = reader.Name() }) {
		return entries, claims, nil, nil
	}
	// The reader gets its own copy of everything the core reported or still
	// reads (the member bundle a composed container checks after this call
	// included), so nothing it does can change what the core found.
	ctx.Value = deepCopy(ctx.Value)
	ctx.Result = deepCopy(ctx.Result)
	ctx.Witnesses = deepCopy(ctx.Witnesses)
	ctx.Receipts = deepCopy(ctx.Receipts)
	ctx.SignatureStates = deepCopy(ctx.SignatureStates)
	var reported []map[string]any
	add := func(from []aacbundle.ClaimResult) []map[string]any {
		out := readerClaims(name, from, &claims)
		reported = append(reported, out...)
		return out
	}
	copyFields := func(fields []ExtensionField, put func(string, any)) bool {
		for _, f := range fields {
			if f.Name == "" {
				env.fail("%s returned a field with an empty name", name)
				return false
			}
			if !json.Valid(f.Value) {
				env.fail("%s returned invalid JSON for field %q", name, f.Name)
				return false
			}
			dec := json.NewDecoder(bytes.NewReader(f.Value))
			dec.UseNumber()
			var decoded any
			if err := dec.Decode(&decoded); err != nil {
				env.fail("%s returned invalid JSON for field %q", name, f.Name)
				return false
			}
			put(f.Name, decoded)
		}
		return true
	}
	var witnesses map[string]any
	var witnessClaim aacbundle.ClaimResult
	var receipts []ReaderReceipt
	var ok bool
	if env.guard("Witnesses", func() { witnessClaim, receipts, ok = reader.Witnesses(ctx) }) && ok {
		ctx.Anchored = true
		var receiptMaps []map[string]any
		if receipts != nil {
			receiptMaps = make([]map[string]any, 0, len(receipts))
			for _, r := range receipts {
				m := map[string]any{}
				if !copyFields(r.Fields, func(k string, v any) { m[k] = v }) {
					continue
				}
				if r.Witness != nil {
					w := *r.Witness
					m["ts_url"] = w.TSURL
					m["binding"] = w.Binding
					m["status"] = w.Status
					m["reason"] = w.Reason
					m["key_id"] = clonePtr(w.KeyID)
					m["registration_time"] = clonePtr(w.RegistrationTime)
					m["registration_time_reason"] = clonePtr(w.RegistrationTimeReason)
					m["registration_time_text"] = w.RegistrationTimeText
				} else if r.Status != "" {
					m["status"] = r.Status
				}
				if r.Via != "" {
					m["via"] = r.Via
				}
				receiptMaps = append(receiptMaps, m)
			}
		}
		witnesses = map[string]any{"read_by": name, "status": witnessClaim.Status, "findings": nonNilStrings(witnessClaim.Findings), "receipts": receiptMaps}
		// As for the checkpoint's own receipts, only a failing claim changes the verdict.
		if witnessClaim.Status == "fail" {
			claims = append(claims, witnessClaim)
			reported = append(reported, map[string]any{"read_by": name, "status": witnessClaim.Status, "findings": nonNilStrings(witnessClaim.Findings)})
		}
	}
	recordEntry := func(entry ExtensionEntry, kind string, readClaims []aacbundle.ClaimResult, setClaims bool, replaceAt int) {
		var reportedClaims []map[string]any
		if setClaims {
			reportedClaims = add(readClaims)
		}
		m := map[string]any{}
		if !copyFields(entry.Fields, func(k string, v any) { m[k] = v }) {
			return
		}
		if entry.Status != "" {
			m["status"] = entry.Status
		}
		m["kind"], m["read_by"] = kind, name
		if setClaims {
			m["claims"] = reportedClaims
		}
		if replaceAt >= 0 {
			entries[replaceAt] = m
		} else {
			entries = append(entries, m)
		}
	}
	for i, x := range listed {
		if !readsKind(x.Kind, x.Status) {
			continue
		}
		var entry *ExtensionEntry
		var readClaims []aacbundle.ClaimResult
		var read bool
		if !env.guard("Read("+x.Kind+")", func() { entry, readClaims, read = reader.Read(ctx, x.Kind) }) || !read {
			continue
		}
		if entry == nil {
			env.fail("%s read %s and returned no entry", name, x.Kind)
			continue
		}
		recordEntry(*entry, x.Kind, readClaims, true, i)
	}
	var finished []ExtensionEntry
	var finishClaims []aacbundle.ClaimResult
	if env.guard("Finish", func() { finished, finishClaims = reader.Finish(ctx) }) {
		present := map[string]bool{}
		for _, x := range listed {
			if !readsKind(x.Kind, x.Status) {
				present[x.Kind] = true
			}
		}
		for _, entry := range finished {
			kind := entry.Kind
			if kind == "" || present[kind] || slices.Contains(coreOwnedKinds, kind) {
				env.fail("%s finished with an entry for kind %q, which the core reads or no kind", name, kind)
				continue
			}
			recordEntry(entry, kind, nil, false, -1)
		}
		add(finishClaims)
	}
	return entries, claims, witnesses, reported
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// deepCopy is v with every map, slice, pointer and interface value copied, so
// the copy shares no memory with v (unexported struct fields keep their
// shallow copy).
func deepCopy[T any](v T) T {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		var zero T
		return zero
	}
	if out, ok := deepCopyValue(rv).Interface().(T); ok {
		return out
	}
	return v
}

func deepCopyValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(deepCopyValue(v.Elem()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(deepCopyValue(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		for _, k := range v.MapKeys() {
			out.SetMapIndex(k, deepCopyValue(v.MapIndex(k)))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopyValue(v.Index(i)))
		}
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(deepCopyValue(v.Field(i)))
			}
		}
		return out
	default:
		return v
	}
}

// readerClaims folds a reader's claims into the verdict and reports them with
// the reader's name.
func readerClaims(name string, claims []aacbundle.ClaimResult, into *[]aacbundle.ClaimResult) []map[string]any {
	reported := make([]map[string]any, 0, len(claims))
	for _, c := range claims {
		*into = append(*into, c)
		reported = append(reported, map[string]any{"read_by": name, "status": c.Status, "findings": nonNilStrings(c.Findings)})
	}
	return reported
}

// Uncovered is an ML-DSA checkpoint a value states that no named key checks.
type Uncovered struct {
	LogID  string
	record checkpoint.Record
}

// Signs reports whether key signed the checkpoint.
func (u Uncovered) Signs(key cosekey.Key) bool {
	signer, err := checkpointSigner(u.LogID, key)
	if err != nil {
		return false
	}
	// A draft -01 checkpoint is read the earlier way, as AAC reads it.
	if u.record.EarlierForm() {
		return u.record.VerifyEarlierFormSignatureWith(signer) == nil
	}
	return u.record.VerifySignatureWith(signer) == nil
}

// UncoveredCheckpoints are the logs and keys, once each, of the ML-DSA checkpoints
// value states (its composed members' and parent log's included) that no key
// in LogKeys, named for that log, signed.
func (e *AssessEnv) UncoveredCheckpoints(value map[string]interface{}) []Uncovered { //nolint:antislop // reads members of the open decoded bundle object; []any would be no type
	var uncovered []Uncovered
	seen := map[[2]string]bool{}
	for _, record := range statedCheckpoints(value) {
		found := Uncovered{LogID: record.LogID, record: record}
		covered := slices.ContainsFunc(e.LogKeys, func(named LogKey) bool {
			return named.LogID == record.LogID && found.Signs(named.Key)
		})
		id := [2]string{record.LogID, record.KeyID}
		if isMLDSA(record) && !covered && !seen[id] {
			seen[id] = true
			uncovered = append(uncovered, found)
		}
	}
	return uncovered
}
