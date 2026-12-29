// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/veraison/go-cose"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// The evidence_link extension of agent-action-capsule's design note
// docs/interop/ucp-extension.md (pinned in testdata/ucp-extension, sections 3
// to 6). A checkout or an order that carries the extension's member gets the
// rows below after the rows it already has; a member that is absent leaves
// those rows unchanged. The adapter fetches nothing: everything beyond the
// artifact itself comes from the trust policy, which carries what the relying
// party retained.
const (
	// ExtensionMember is the member's name, in a checkout and in an order.
	ExtensionMember = "org.agentactioncapsule.shopping.evidence_link"

	// KeyProfile names, under the trust policy's key_sets, the retained
	// business profile (the /.well-known/ucp document): its keys[] and the
	// extension's config (record_kids, sealed_terms).
	KeyProfile = "ucp.profile"
	// PinProfileOrigin is the origin that retained profile was served from.
	// It must equal the transaction's merchant origin, or the profile is not
	// used.
	PinProfileOrigin = "ucp.profile.origin"
	// RecordedCapsules is the policy's recorded object {uri: capsule}: the
	// capsules the caller fetched for the references the member carries.
	RecordedCapsules = "ucp.evidence_link.capsules"
	// RecordedTermsFiles is the recorded object {document_uri: terms file}.
	RecordedTermsFiles = "ucp.evidence_link.terms_files"
	// RecordedMandate is the recorded AP2 checkout_mandate string of the
	// completion request.
	RecordedMandate = "ucp.evidence_link.mandate"
	// RecordedCheckout is the recorded completed checkout response an order
	// is joined to.
	RecordedCheckout = "ucp.evidence_link.checkout"

	// ObjectEvidenceLink is the object name of the extension's reports.
	ObjectEvidenceLink = "ucp.evidence_link"
)

// The extension's check names. The ones for a capsule repeat once per capsule
// and carry the capsule's role in detail's "target" member: terms, deal, or
// "<kind>/<id>" of the order entry.
const (
	PropELMember         = "ucp.evidence_link.member"
	PropELProfile        = "ucp.evidence_link.profile"
	PropELMandateMatch   = "ucp.evidence_link.mandate_match"
	PropELMandateSig     = "ucp.evidence_link.mandate_signature"
	PropELChain          = "ucp.evidence_link.chain"
	PropELReference      = "ucp.evidence_link.reference"
	PropELResolved       = "ucp.evidence_link.resolved"
	PropELCapsuleID      = "ucp.evidence_link.capsule_id"
	PropELSignature      = "ucp.evidence_link.signature"
	PropELKeyID          = "ucp.evidence_link.key_id"
	PropELAttribution    = "ucp.evidence_link.attribution"
	PropELTermsOrigin    = "ucp.evidence_link.terms.origin"
	PropELTermsRole      = "ucp.evidence_link.terms.role"
	PropELTermsStanding  = "ucp.evidence_link.terms.standing"
	PropELTermsDocument  = "ucp.evidence_link.terms.document"
	PropELDealRole       = "ucp.evidence_link.deal.role"
	PropELDealCheckout   = "ucp.evidence_link.deal.checkout"
	PropELDealTerms      = "ucp.evidence_link.deal.terms"
	PropELDealMandate    = "ucp.evidence_link.deal.mandate"
	PropELRecordEntry    = "ucp.evidence_link.record.entry"
	PropELRecordDealLink = "ucp.evidence_link.record.deal_link"
)

const (
	methodELMember      = "agent-action-capsule docs/interop/ucp-extension.md §4, §5: the member's form"
	methodELProfile     = "docs/interop/ucp-extension.md §3, §6: the retained profile's config.record_kids name keys[] entries; the record keys are the OKP/Ed25519 and ML-DSA (AKP) ones that may verify; the profile is that of the transaction's origin"
	methodELMandate     = "docs/interop/ucp-extension.md §4: the extension member of the mandate's embedded checkout equals the session's (compared; not a buyer authorization)"
	methodELMandateSig  = "AP2 checkout_mandate, when it is a plain compact JWS (an SD-JWT with key binding is not read), signature (ES256, ES384 or ES512, JWS signing input header.payload as sent) under the platform key the retained key_sets." + PlatformKeySetName + " lists for the header's kid; NOT_CHECKED without that key set"
	methodELChain       = "docs/interop/ucp-extension.md §5 Joining an order to a held checkout"
	methodELResolved    = "the capsule the caller supplied for the reference's uri (the adapter fetches nothing)"
	methodELCapsuleID   = "AAC capsule_id: SHA-256 of the JCS form without capsule_id, signature and key_id (go/canonical ComputeCapsuleID), equal to the reference's digest"
	methodELSignature   = "AAC producer envelope over the recomputed capsule_id (go/envelope VerifyWithKeys); an ML-DSA envelope is verified under the profile's record keys"
	methodELKeyID       = "the record's key_id names the key the envelope verified under: the Ed25519 public key, or the ML-DSA key's COSE Key Thumbprint (go/envelope RecordSigner)"
	methodELAttribution = "docs/interop/ucp-extension.md §6 Attribution: that key is a record key that config.record_kids names in the retained profile's keys[]"
	methodELTerms       = "docs/interop/ucp-extension.md §6 The terms file and the effect table"
	methodELDeal        = "docs/interop/ucp-extension.md §6 effect table, row commerce.deal (2026-12-16) or ucp.deal (2026-12-06, §16)"
	methodELEntry       = "docs/interop/ucp-extension.md §6 effect table, row commerce.order_entry (2026-12-16) or ucp.order_entry (2026-12-06, §16): the JSON digest of the entry the snapshot shows"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ruleSet is the version of the note whose rules read a record: the record's
// own signed effect.type chooses it (§16), whatever version the merchant's
// profile entry now names.
type ruleSet int

const (
	setNone    ruleSet = iota
	setLegacy          // 2026-12-06: ucp.terms, ucp.deal, ucp.order_entry
	setNeutral         // 2026-12-16: commerce.terms, commerce.deal, commerce.order_entry
)

func (r ruleSet) String() string {
	switch r {
	case setLegacy:
		return "ucp.*"
	case setNeutral:
		return "commerce.*"
	}
	return "no known"
}

// setOf returns the rule set whose name for kind (terms, deal, order_entry)
// is effect.type typ.
func setOf(typ wireStr, kind string) ruleSet {
	if !typ.valid() {
		return setNone
	}
	switch typ.val {
	case "ucp." + kind:
		return setLegacy
	case "commerce." + kind:
		return setNeutral
	}
	return setNone
}

// purposeProblem is the 2026-12-16 rule that every entry of a record's
// references is cited acted_on (§6); the 2026-12-06 note has no such rule.
func purposeProblem(set ruleSet, refs []wireObj[capsuleRefWire]) string {
	if set != setNeutral {
		return ""
	}
	for i, rv := range refs {
		if rv.val == nil || !rv.val.CitationPurpose.is("acted_on") {
			return fmt.Sprintf("references[%d] is not cited acted_on", i)
		}
	}
	return ""
}

// typeProblem is the role row's problem for a record whose effect.type is not
// kind's name under any version, or whose names are not the anchor's: a deal
// whose records mix the two sets of names matches neither version.
func typeProblem(typ wireStr, kind string, set, anchor ruleSet) string {
	switch {
	case set == setNone:
		return fmt.Sprintf("effect.type is not %q or %q", "commerce."+kind, "ucp."+kind)
	case anchor != setNone && set != anchor:
		return fmt.Sprintf("effect.type %q is a %s name, but the deal's records are %s names: a deal whose records mix the two sets of names matches neither version", typ.val, set, anchor)
	}
	return ""
}

// evidenceLinkReports returns the extension's reports for a checkout or an
// order object, or nil when it carries no member. origin is the transaction's
// merchant origin: the signed webhook's UCP-Agent origin, else the policy's
// ucp.keys.origin.
func evidenceLinkReports(obj *ucpObject, origin string, policy adapter.TrustPolicy, response bool) []adapter.PropertyResult {
	if !obj.EvidenceLink.present {
		return nil
	}
	isOrder := obj.CheckoutID.present()
	e := &elCheck{obj: obj, origin: origin, policy: policy, isOrder: isOrder, response: response}
	if !obj.EvidenceLink.isObject() {
		e.add(PropELMember, adapter.Fail, methodELMember, "the member is not an object", nil)
		return e.out
	}
	e.loadProfile()
	if isOrder {
		e.order()
	} else {
		e.checkout()
	}
	return e.out
}

type elCheck struct {
	obj     *ucpObject
	origin  string
	policy  adapter.TrustPolicy
	isOrder bool
	// response is true for a body read from an HTTP response, which is never a request half.
	response bool
	out      []adapter.PropertyResult

	// profile is the retained business profile when it is bound to origin.
	profile *elProfile
	// recorded inputs, parsed lazily.
	capsules   map[string]wireRawObj[capsuleWire]
	capsuleIDs map[string]cachedCapsuleID
	terms      map[string]jsontext.Value
	// checkout is the held completed checkout of an order, if any.
	held    *ucpObject
	mandate *string
	// mixed is set when an order's records do not all carry one set of names.
	mixed bool
}

type cachedCapsuleID struct {
	id  string
	err error
}

func (e *elCheck) add(prop string, st adapter.Status, method, detail string, extra map[string]string) {
	e.out = append(e.out, adapter.NativeCheckReport(prop, ObjectEvidenceLink, st, method, detail, extra))
}

func target(t string) map[string]string { return map[string]string{"target": t} }

// --- the retained profile -------------------------------------------------

type elProfile struct {
	recordKeys    []recordKey
	sealedTerms   ref
	cardForms     []string
	endpointOrigs []string
}

func (e *elCheck) loadProfile() {
	text := e.policy.KeySets[KeyProfile]
	if len(text) == 0 {
		e.add(PropELProfile, adapter.NotChecked, methodELProfile, "no business profile was supplied ("+KeyProfile+"); records are not attributable", nil)
		return
	}
	pin := e.policy.Pin(PinProfileOrigin)
	switch {
	case e.origin == "":
		e.add(PropELProfile, adapter.NotChecked, methodELProfile, "the transaction's merchant origin is not known (for a webhook, its signature must verify), so the profile is not bound to it", nil)
		return
	case pin == "":
		e.add(PropELProfile, adapter.NotChecked, methodELProfile, "the trust policy gives no "+PinProfileOrigin, nil)
		return
	case pin != e.origin:
		e.add(PropELProfile, adapter.Fail, methodELProfile, fmt.Sprintf("the profile was retained from %s; the transaction is %s's: it is not used", pin, e.origin), nil)
		return
	}
	var ks keySet
	var root *elProfileDoc
	if jsontext.Value(text).Kind() == '{' {
		var err error
		root, err = parseIJSONObject[elProfileDoc](text)
		if err != nil {
			e.add(PropELProfile, adapter.Fail, methodELProfile, "the profile is not I-JSON: "+err.Error(), nil)
			return
		}
		ks, err = keySetFromSlice(root.Keys)
		if err != nil {
			e.add(PropELProfile, adapter.Fail, methodELProfile, "the profile's keys[] are unreadable: "+err.Error(), nil)
			return
		}
	} else {
		if _, err := ijson.Parse(text); err != nil {
			e.add(PropELProfile, adapter.Fail, methodELProfile, "the profile is not I-JSON: "+err.Error(), nil)
			return
		}
		var err error
		ks, err = parseKeySet(text)
		if err != nil {
			e.add(PropELProfile, adapter.Fail, methodELProfile, "the profile's keys[] are unreadable: "+err.Error(), nil)
			return
		}
		root = &elProfileDoc{}
	}
	var cfg *elProfileConfigWire
	if u := root.UCP.val; u != nil && u.Capabilities.val != nil {
		for _, en := range u.Capabilities.val.EvidenceLink.items {
			if en.val != nil && en.val.Config.val != nil {
				cfg = en.val.Config.val
				break
			}
		}
	}
	if cfg == nil {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "the profile's capabilities carry no "+ExtensionMember+" config", nil)
		return
	}
	kids := cfg.RecordKids.items
	keys, passedOver, err := readRecordKeys(ks, kids)
	if err != nil {
		e.add(PropELProfile, adapter.Fail, methodELProfile, err.Error(), nil)
		return
	}
	if len(kids) == 0 {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "config.record_kids is empty or absent", nil)
		return
	}
	sealedObj := cfg.SealedTerms
	if sealedObj.val == nil {
		// Preserve main's detail text when config.sealed_terms is absent or
		// not an object: main passed a typed nil map to readRef, which passed
		// the object check and failed on type.
		sealedObj.val = &elRefWire{}
	}
	sealedRef, why := readRef(sealedObj, true, false)
	if why != "" {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "config.sealed_terms: "+why, nil)
		return
	}
	if k, bad := firstExtraKey(cfg.Extra); bad {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "config has an unexpected member "+quote(k), nil)
		return
	}
	// The merchant's card and Evidence Request endpoint (§14, 2026-12-16): each
	// is optional on its own; they are read for form and not fetched here.
	if why := configLinkProblem(cfg.HistoryCard, true); why != "" {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "config.history_card: "+why, nil)
		return
	}
	if why := configLinkProblem(cfg.EvidenceRequests, false); why != "" {
		e.add(PropELProfile, adapter.Fail, methodELProfile, "config.evidence_requests: "+why, nil)
		return
	}
	p := &elProfile{recordKeys: keys, sealedTerms: sealedRef}
	if cfg.CardForms.present {
		if !cfg.CardForms.valid {
			e.add(PropELProfile, adapter.Fail, methodELProfile, "config.card_forms is not an array", nil)
			return
		}
		for _, f := range cfg.CardForms.items {
			fs, ok := f.str()
			if !ok || fs == "" {
				e.add(PropELProfile, adapter.Fail, methodELProfile, "config.card_forms has a member that is not a string", nil)
				return
			}
			p.cardForms = append(p.cardForms, fs)
		}
	}
	if u := root.UCP.val; u != nil && u.Services.val != nil {
		for _, s := range u.Services.val.Shopping.items {
			if s.val != nil {
				if ep := s.val.Endpoint.val; ep != "" {
					p.endpointOrigs = append(p.endpointOrigs, originOf(ep))
				}
			}
		}
	}
	e.profile = p
	detail := e.origin
	if len(passedOver) > 0 {
		detail += "; passed over: " + strings.Join(passedOver, ", ")
	}
	e.add(PropELProfile, adapter.Pass, methodELProfile, detail, nil)
}

// configLinkProblem checks an optional config member that is an object with an
// HTTPS uri, and a nonempty form when withForm is set.
func configLinkProblem(link wireObj[elConfigLink], withForm bool) string {
	if !link.present {
		return ""
	}
	if link.val == nil {
		return "not an object"
	}
	if k, bad := firstExtraKey(link.val.Extra); bad {
		return "unexpected member " + quote(k)
	}
	if !withForm && link.val.Form.present() {
		return `unexpected member "form"`
	}
	if withForm && (!link.val.Form.valid() || link.val.Form.val == "") {
		return "form is missing or not a nonempty string"
	}
	if !isHTTPSURL(link.val.URI) {
		return "uri is not an HTTPS URL"
	}
	return ""
}

func isHTTPSURL(s wireStr) bool {
	return s.valid() && strings.HasPrefix(s.val, "https://") && originOf(s.val) != ""
}

// originOf returns scheme://host[:port] of an absolute URL, or "" when the
// text is not one.
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// --- recorded inputs ------------------------------------------------------

func (e *elCheck) recordedMandate() (string, bool) {
	if e.mandate == nil {
		s := ""
		ok := false
		if text := e.policy.Recorded[RecordedMandate]; len(text) > 0 {
			s, ok = parseIJSONString(text)
		}
		if !ok {
			e.mandate = new(string)
			return "", false
		}
		e.mandate = &s
		return s, true
	}
	return *e.mandate, *e.mandate != ""
}

func (e *elCheck) heldCheckout() *ucpObject {
	if e.held == nil {
		if text := e.policy.Recorded[RecordedCheckout]; len(text) > 0 {
			e.held, _ = parseUCPObject(text)
		}
	}
	return e.held
}

// --- references and capsules ---------------------------------------------

// ref is an AAC typed digest reference with the extension's locators.
type ref struct {
	digest, uri, documentURI string
}

// readRef reads a typed digest reference, reporting why it is not one.
func readRef(obj wireObj[elRefWire], needDocument, allowProofs bool) (ref, string) {
	if obj.val == nil {
		return ref{}, "not an object"
	}
	m := obj.val
	var r ref
	if k, bad := firstExtraKey(m.Extra); bad {
		return r, "unexpected member " + quote(k)
	}
	if !needDocument && m.DocumentURI.present() {
		return r, `unexpected member "document_uri"`
	}
	if !allowProofs && m.Proofs.present() {
		return r, `unexpected member "proofs"`
	}
	if !m.Type.is("agent-action-capsule") {
		return r, `type is not "agent-action-capsule"`
	}
	if !m.DigestAlg.is("SHA-256") {
		return r, `digest_alg is not "SHA-256"`
	}
	r.digest = m.Digest.val
	if !isHex64(m.Digest) {
		return r, "digest is not 64 lowercase hexadecimal digits"
	}
	r.uri = m.URI.val
	if !isHTTPSURL(m.URI) {
		return r, "uri is not an HTTPS URL"
	}
	if m.Proofs.present() {
		// The proof file's URL (§13.1): carried, not fetched or verified here.
		if !isHTTPSURL(m.Proofs) {
			return r, "proofs is not an HTTPS URL"
		}
	}
	if needDocument {
		r.documentURI = m.DocumentURI.val
		if !isHTTPSURL(m.DocumentURI) {
			return r, "document_uri is not an HTTPS URL"
		}
	}
	return r, ""
}

// capsule is a resolved record. ok is true when it was supplied and
// recomputes to its reference's digest; the other rows are reported either way.
type capsule struct {
	doc *capsuleWire
	raw jsontext.Value
	id  string
}

func (e *elCheck) loadCapsules() {
	if e.capsules == nil {
		if text := e.policy.Recorded[RecordedCapsules]; len(text) > 0 {
			if m, err := parseIJSONObject[map[string]wireRawObj[capsuleWire]](text); err == nil {
				e.capsules = *m
			}
		}
		if e.capsules == nil {
			e.capsules = map[string]wireRawObj[capsuleWire]{}
		}
	}
}

func (e *elCheck) capsuleIDFor(uri string, raw jsontext.Value) (string, error) {
	if e.capsuleIDs == nil {
		e.capsuleIDs = map[string]cachedCapsuleID{}
	}
	if c, ok := e.capsuleIDs[uri]; ok {
		return c.id, c.err
	}
	id, err := computeCapsuleIDRaw(raw)
	e.capsuleIDs[uri] = cachedCapsuleID{id: id, err: err}
	return id, err
}

// peek returns a supplied capsule that recomputes to r, without reporting
// rows: the rules a record's names choose are known before its rows are.
func (e *elCheck) peek(r ref) *capsuleWire {
	e.loadCapsules()
	entry, ok := e.capsules[r.uri]
	if !ok || entry.val == nil {
		return nil
	}
	if id, err := e.capsuleIDFor(r.uri, entry.raw); err != nil || id != r.digest || !entry.val.CapsuleID.is(id) {
		return nil
	}
	return entry.val
}

// peekByDigest returns a supplied capsule whose capsule_id is digest: a deal
// capsule cites its terms capsule by digest alone.
func (e *elCheck) peekByDigest(digest string) *capsuleWire {
	e.loadCapsules()
	for uri, entry := range e.capsules {
		if entry.val == nil || !entry.val.CapsuleID.is(digest) {
			continue
		}
		if id, err := e.capsuleIDFor(uri, entry.raw); err == nil && id == digest {
			return entry.val
		}
	}
	return nil
}

// recordSet is the rule set of a capsule's own effect.type.
func recordSet(m *capsuleWire, kind string) ruleSet {
	return setOf(m.effect().Type, kind)
}

// resolve reports the reference, resolved, capsule_id, signature, key_id and
// attribution rows of one capsule reference and returns the capsule when it
// was supplied and recomputes (the later rows of the role use it).
func (e *elCheck) resolve(role string, r ref) *capsule {
	x := target(role)
	e.loadCapsules()
	entry, supplied := e.capsules[r.uri]
	if !supplied || entry.val == nil {
		why := "unresolved: no capsule was supplied for " + r.uri
		if supplied {
			why = "unresolved: the capsule supplied for " + r.uri + " is not an object"
		}
		e.add(PropELResolved, adapter.NotChecked, methodELResolved, why, x)
		return nil
	}
	e.add(PropELResolved, adapter.Pass, methodELResolved, r.uri, x)

	id, err := e.capsuleIDFor(r.uri, entry.raw)
	switch {
	case err != nil:
		e.add(PropELCapsuleID, adapter.Fail, methodELCapsuleID, "unresolved link: the capsule's id cannot be recomputed: "+err.Error(), x)
		return nil
	case id != r.digest:
		e.add(PropELCapsuleID, adapter.Fail, methodELCapsuleID, fmt.Sprintf("unresolved link: the capsule recomputes to %s, not the reference's %s", id, r.digest), x)
		return nil
	case !entry.val.CapsuleID.is(id):
		e.add(PropELCapsuleID, adapter.Fail, methodELCapsuleID, "unresolved link: the capsule's carried capsule_id is not the recomputed one", x)
		return nil
	}
	e.add(PropELCapsuleID, adapter.Pass, methodELCapsuleID, id, x)
	e.signature(id, entry.val, entry.raw, x)
	return &capsule{doc: entry.val, raw: entry.raw, id: id}
}

// signature reports the producer signature, the key_id binding and the
// attribution as three rows, so "signature valid but not attributable" is
// reported apart from "signature invalid".
func (e *elCheck) signature(id string, m *capsuleWire, raw jsontext.Value, x map[string]string) {
	sigHex, hasSig := m.Signature.str()
	keyHex, hasKey := m.KeyID.str()
	if !hasSig && !hasKey {
		e.add(PropELSignature, adapter.NotPresent, methodELSignature, "the record carries no producer signature", x)
		e.add(PropELKeyID, adapter.NotPresent, methodELKeyID, "no key_id", x)
		e.add(PropELAttribution, adapter.NotPresent, methodELAttribution, "an unsigned record is not attributable", x)
		return
	}
	data, err := hex.DecodeString(sigHex)
	if !hasSig || !hasKey || err != nil {
		e.add(PropELSignature, adapter.Fail, methodELSignature, "signature and key_id are not both present, or the signature is not hexadecimal", x)
		e.add(PropELKeyID, adapter.NotChecked, methodELKeyID, "no verified key", x)
		e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "no valid signature", x)
		return
	}
	candidates := e.profile.mldsaKeys()
	res := envelope.VerifyWithKeys(id, data, candidates)
	// An ML-DSA envelope names its key by thumbprint. With no record key of
	// that thumbprint its signature is unchecked, not invalid, unless key_id
	// cannot name the key the envelope does (bundle draft, Local members of a
	// record).
	if len(res.Findings) > 0 && res.Findings[0].Code == "envelope_key_unresolved" {
		if !keyIDMayName(keyHex, data, candidates) {
			e.add(PropELSignature, adapter.Fail, methodELSignature, "key_id cannot name the key the envelope's kid names", x)
			e.add(PropELKeyID, adapter.Fail, methodELKeyID, "key_id cannot name the key the envelope's kid names", x)
			e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "signature invalid", x)
			return
		}
		e.add(PropELSignature, adapter.NotChecked, methodELSignature, "unresolved: no record key for the envelope's kid (envelope_key_unresolved)", x)
		e.add(PropELKeyID, adapter.NotChecked, methodELKeyID, "no verified key", x)
		e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "signature not checked", x)
		return
	}
	if !res.OK {
		why := "the producer envelope does not verify"
		if len(res.Findings) > 0 {
			why += ": " + res.Findings[0].Code
		}
		e.add(PropELSignature, adapter.Fail, methodELSignature, why, x)
		e.add(PropELKeyID, adapter.NotChecked, methodELKeyID, "no verified key", x)
		e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "signature invalid", x)
		return
	}
	if res.Alg != envelope.COSEAlgorithmEdDSA {
		e.mldsaSigner(raw, keyHex, candidates, res, x)
		return
	}
	verified := hex.EncodeToString(res.PublicKey)
	e.add(PropELSignature, adapter.Pass, methodELSignature, "verified under "+verified, x)
	if keyHex != verified {
		e.add(PropELKeyID, adapter.Fail, methodELKeyID, fmt.Sprintf("key_id %s is not the key the envelope verified under (%s)", keyHex, verified), x)
		e.add(PropELAttribution, adapter.Fail, methodELAttribution, "signature valid but not attributable: key_id was rewritten", x)
		return
	}
	e.add(PropELKeyID, adapter.Pass, methodELKeyID, "", x)
	if e.profile == nil {
		e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "no profile bound to the transaction's origin", x)
		return
	}
	if kid, ok := e.profile.kidOf(cosekey.KtyOKP, res.PublicKey); ok {
		e.add(PropELAttribution, adapter.Pass, methodELAttribution, "record key "+quote(kid), x)
		return
	}
	// No binding for the key is unattributed, not failed (§6).
	e.add(PropELAttribution, adapter.NotChecked, methodELAttribution, "signature valid but not attributable: signed by a key this profile does not name, "+verified, x)
}

// mldsaSigner reports the rows of an ML-DSA envelope that verified. Only the
// profile's record keys were candidates, so the key it verified under is one;
// key_id must name that key, in either thumbprint hash it may use.
func (e *elCheck) mldsaSigner(raw jsontext.Value, keyHex string, candidates []cosekey.Key, res envelope.VerificationResult, x map[string]string) {
	kid, _ := e.profile.kidOf(cosekey.KtyAKP, res.PublicKey)
	// Two keys may share a kid, so the thumbprint says which one signed.
	thumbprint := cosekey.Thumbprint(cosekey.Key{Kty: cosekey.KtyAKP, Alg: res.Alg, Pub: res.PublicKey}, crypto.SHA256)
	e.add(PropELSignature, adapter.Pass, methodELSignature, fmt.Sprintf("verified under %x (record key %s)", thumbprint, quote(kid)), x)
	if !recordSignerOK(raw, candidates) {
		e.add(PropELKeyID, adapter.Fail, methodELKeyID, fmt.Sprintf("key_id %s does not name the key the envelope verified under (record key %s)", keyHex, quote(kid)), x)
		e.add(PropELAttribution, adapter.Fail, methodELAttribution, "signature valid but not attributable: key_id was rewritten", x)
		return
	}
	e.add(PropELKeyID, adapter.Pass, methodELKeyID, "", x)
	e.add(PropELAttribution, adapter.Pass, methodELAttribution, "record key "+quote(kid), x)
}

// keyIDMayName reports whether keyHex could be a thumbprint of the key an
// ML-DSA envelope's kid names, when no candidate has that kid: it is the kid,
// or a thumbprint in the other hash, which only an ML-DSA-87 key may have in
// SHA-384 (48 bytes). A thumbprint of a candidate is not one: that key is not
// the one the kid names.
func keyIDMayName(keyHex string, data []byte, candidates []cosekey.Key) bool {
	keyID, err := hex.DecodeString(keyHex)
	var message cose.Sign1Message
	if err != nil || message.UnmarshalCBOR(data) != nil {
		return false
	}
	alg, err := message.Headers.Protected.Algorithm()
	if err != nil {
		return false
	}
	kid := envelope.ProtectedKID(data)
	if len(keyID) == len(kid) {
		return bytes.Equal(keyID, kid)
	}
	if _, another := cosekey.Select(keyID, candidates); another {
		return false
	}
	hash := cosekey.ThumbprintHash(keyID)
	return hash == crypto.SHA256 || (hash == crypto.SHA384 && int64(alg) == cosekey.AlgMLDSA87)
}

// --- checkout -------------------------------------------------------------

func (e *elCheck) checkout() {
	var m elCheckoutMemberWire
	_ = jsonv2.Unmarshal(e.obj.EvidenceLink.raw, &m)
	dealID := m.DealID.val
	var problems []string
	// The request half carries only buyer_card; every response once the
	// merchant has assigned a deal id carries deal_id and terms (§4).
	hasDeal := m.DealID.present()
	hasTerms := m.Terms.present
	hasCard := m.BuyerCard.present
	hasStatus := e.obj.Status.present()
	isResponse := hasStatus || e.response
	requestHalf := !hasDeal && !hasTerms && !isResponse
	if k, bad := firstExtraKey(m.Extra); bad {
		problems = append(problems, "unexpected member "+quote(k))
	}
	var termsRef ref
	why := "request half"
	switch {
	case requestHalf && !hasCard:
		problems = append(problems, "the member carries neither buyer_card nor deal_id and terms")
	case !hasDeal && !hasTerms && isResponse:
		problems = append(problems, "a checkout response must carry deal_id and terms once a deal id is assigned")
	case requestHalf:
	default:
		if dealID == "" {
			problems = append(problems, "deal_id is missing")
		}
		termsRef, why = readRef(m.Terms, true, false)
		if why != "" {
			problems = append(problems, "terms: "+why)
		}
	}
	if hasCard {
		if why := cardProblem(m.BuyerCard); why != "" {
			problems = append(problems, "buyer_card: "+why)
		} else if e.profile != nil {
			form := m.BuyerCard.val.Form.val
			if !slices.Contains(e.profile.cardForms, form) {
				problems = append(problems, "buyer_card: form "+quote(form)+" is not one of the profile's card_forms")
			}
		}
	}
	if len(problems) > 0 {
		e.add(PropELMember, adapter.Fail, methodELMember, strings.Join(problems, "; "), nil)
	} else {
		e.add(PropELMember, adapter.Pass, methodELMember, "", nil)
	}
	if requestHalf {
		return
	}
	e.mandateRows()
	if why == "" {
		e.termsRows(termsRef, dealID)
	}
}

func cardProblem(obj wireObj[elBuyerCardWire]) string {
	if obj.val == nil {
		return "not an object"
	}
	c := obj.val
	if k, bad := firstExtraKey(c.Extra); bad {
		return "unexpected member " + quote(k)
	}
	if !c.Form.valid() || c.Form.val == "" {
		return "form is missing"
	}
	if !c.DigestAlg.is("SHA-256") {
		return `digest_alg is not "SHA-256"`
	}
	if !isHex64(c.Digest) {
		return "digest is not 64 lowercase hexadecimal digits"
	}
	if !isHex64(c.ExpectedPin) {
		return "expected_pin is not 64 lowercase hexadecimal digits"
	}
	if !isHTTPSURL(c.URI) {
		return "uri is not an HTTPS URL"
	}
	return ""
}

// mandateRows compares the extension member of the mandate's embedded
// checkout with the session's (§4) and, when the caller supplied the platform
// key set (PlatformKeySetName), verifies the mandate's compact JWS signature.
// The match is a comparison, never a buyer authorization; a passing signature
// shows the key the policy lists as the platform's signed those octets and nothing about who the buyer
// is.
func (e *elCheck) mandateRows() {
	mandate, ok := e.recordedMandate()
	if !ok {
		e.add(PropELMandateMatch, adapter.NotChecked, methodELMandate, "no mandate was supplied ("+RecordedMandate+")", nil)
		e.add(PropELMandateSig, adapter.NotChecked, methodELMandateSig, "no mandate was supplied", nil)
		return
	}
	e.mandateSignature(mandate)
	parts := strings.Split(mandate, ".")
	if len(parts) != 3 {
		e.add(PropELMandateMatch, adapter.NotChecked, methodELMandate, "the mandate is not a compact JWS whose payload embeds the checkout (an SD-JWT is not read)", nil)
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		e.add(PropELMandateMatch, adapter.Fail, methodELMandate, "the mandate's payload is not base64url", nil)
		return
	}
	embedded, err := parseUCPObject(payload)
	if err != nil {
		e.add(PropELMandateMatch, adapter.Fail, methodELMandate, "the mandate's payload is not a JSON object", nil)
		return
	}
	if !sameID(embedded.ID, e.obj.ID) {
		e.add(PropELMandateMatch, adapter.Fail, methodELMandate, "the mandate embeds another checkout (id differs from the session's)", nil)
		return
	}
	if embedded.EvidenceLink.isNullOrAbsent() {
		e.add(PropELMandateMatch, adapter.Fail, methodELMandate, "mandate_scope_mismatch: the mandate's embedded checkout carries no extension member", nil)
		return
	}
	got, gotErr := jcsRaw(embedded.EvidenceLink.raw)
	want, wantErr := jcsRaw(e.obj.EvidenceLink.raw)
	if gotErr != nil || wantErr != nil || !bytes.Equal(got, want) {
		e.add(PropELMandateMatch, adapter.Fail, methodELMandate, "mandate_scope_mismatch: the extension member at completion differs from the one the mandate embeds", nil)
		return
	}
	e.add(PropELMandateMatch, adapter.Pass, methodELMandate, "the member equals the mandate's embedded one", nil)
}

// mandateSignature reports PropELMandateSig for a recorded mandate: PASS or
// FAIL when the platform key set is supplied, NOT_CHECKED (with the old
// reason) when it is not, and NOT_CHECKED for an SD-JWT, which is not read.
func (e *elCheck) mandateSignature(mandate string) {
	text := e.policy.KeySets[PlatformKeySetName]
	if len(text) == 0 {
		e.add(PropELMandateSig, adapter.NotChecked, methodELMandateSig, "the platform key is not an input, so the mandate's signature is not checked", nil)
		return
	}
	if isSDJWT(mandate) {
		e.add(PropELMandateSig, adapter.NotChecked, methodELMandateSig, "the mandate is an SD-JWT, which is not read", nil)
		return
	}
	parts := strings.Split(mandate, ".")
	if len(parts) != 3 {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate is not a compact JWS of three parts", nil)
		return
	}
	hb, err := b64url.DecodeString(parts[0])
	if err != nil {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's protected header is not base64url without padding", nil)
		return
	}
	hdr, err := parseIJSONObject[jwsHeader](hb)
	if err != nil {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's protected header is not a JSON object", nil)
		return
	}
	alg, kid := hdr.Alg.val, hdr.Kid.val
	if hdr.Crit {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's protected header has crit, and no extension is understood", nil)
		return
	}
	spec, ok := ap2Algs[alg]
	if !ok {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, fmt.Sprintf("alg %q is not one AP2 accepts (ES256, ES384, ES512)", alg), nil)
		return
	}
	if kid == "" {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's protected header has no kid", nil)
		return
	}
	if _, err := b64url.DecodeString(parts[1]); err != nil {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's payload is not base64url without padding", nil)
		return
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's signature is not base64url without padding", nil)
		return
	}
	ks, err := parseKeySet(text)
	if err != nil {
		e.add(PropELMandateSig, adapter.NotChecked, methodELMandateSig, "the trust policy's "+PlatformKeySetName+" is unreadable: "+err.Error(), nil)
		return
	}
	k, found, skipped := ks.lookup(kid)
	if !found {
		why := "kid " + quote(kid) + " is not listed among the platform keys usable for verification"
		if skipped != "" {
			why += " (a key with that kid is " + skipped + ")"
		}
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, why, nil)
		return
	}
	pub, err := k.publicKey()
	switch {
	case errors.Is(err, errUnsupportedKey):
		e.add(PropELMandateSig, adapter.NotChecked, methodELMandateSig, "kid "+quote(kid)+": "+err.Error(), nil)
		return
	case err != nil:
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "kid "+quote(kid)+" is not a usable key: "+err.Error(), nil)
		return
	}
	ec, isEC := pub.(*ecdsa.PublicKey)
	if !isEC || ec.Curve.Params().Name != spec.crv {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, fmt.Sprintf("the key for kid %s is not a %s key, as %s requires", quote(kid), spec.crv, alg), nil)
		return
	}
	if !verifyECDSA(ec, spec.hash, []byte(parts[0]+"."+parts[1]), sig) {
		e.add(PropELMandateSig, adapter.Fail, methodELMandateSig, "the mandate's signature does not verify under the platform key for kid "+quote(kid), nil)
		return
	}
	e.add(PropELMandateSig, adapter.Pass, methodELMandateSig, "kid "+quote(kid), nil)
}

// isSDJWT reports whether s is an SD-JWT (draft-ietf-oauth-selective-
// disclosure-jwt): a compact JWS of three non-empty base64url parts, then
// "~" and zero or more non-empty base64url disclosures each followed by "~",
// then either nothing or a key-binding JWT (another compact JWS). Anything
// else with a "~" is a malformed compact JWS, not an SD-JWT.
func isSDJWT(s string) bool {
	segments := strings.Split(s, "~")
	if len(segments) < 2 || !isCompactJWS(segments[0]) {
		return false
	}
	for _, d := range segments[1 : len(segments)-1] {
		if d == "" {
			return false
		}
		if _, err := b64url.DecodeString(d); err != nil {
			return false
		}
	}
	last := segments[len(segments)-1]
	return last == "" || isCompactJWS(last)
}

// isCompactJWS: three non-empty base64url parts joined by ".".
func isCompactJWS(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := b64url.DecodeString(p); err != nil {
			return false
		}
	}
	return true
}

// termsRows resolves the terms capsule and its file (§6).
func (e *elCheck) termsRows(r ref, dealID string) {
	x := target("terms")
	standing := false
	if e.profile != nil {
		standing = e.profile.sealedTerms.digest == r.digest
	}
	// A per-buyer reference is served only from the origin of the merchant's
	// checkout endpoint; a platform never sends checkout credentials
	// elsewhere (§6 The terms file).
	// Without a bound profile a reference cannot be told standing from
	// per-buyer, so the stricter rule applies to it.
	if !standing {
		for _, u := range []string{r.uri, r.documentURI} {
			ok := e.origin != "" && originOf(u) == e.origin
			if e.profile != nil {
				ok = ok && slices.Contains(e.profile.endpointOrigs, e.origin)
			}
			if !ok {
				e.add(PropELTermsOrigin, adapter.NotChecked, methodELTerms, fmt.Sprintf("unresolved: %s is not on the origin of the merchant's checkout endpoint (or that origin is not known and bound)", u), x)
				e.add(PropELTermsDocument, adapter.NotChecked, methodELTerms, "unresolved: the terms reference is not on a trusted origin", x)
				return
			}
		}
	}
	c := e.resolve("terms", r)
	if c == nil {
		e.add(PropELTermsDocument, adapter.NotChecked, methodELTerms, "unresolved: the terms capsule is not resolved", x)
		return
	}
	eff := c.doc.effect()
	refs := c.doc.References.items
	var problems []string
	termsSet := setOf(eff.Type, "terms")
	if p := typeProblem(eff.Type, "terms", termsSet, setNone); p != "" {
		problems = append(problems, p)
	}
	if p := purposeProblem(termsSet, refs); p != "" {
		problems = append(problems, p)
	}
	if !eff.Status.is("confirmed") {
		problems = append(problems, `effect.status is not "confirmed"`)
	}
	if eff.RequestDigest.present() {
		problems = append(problems, "effect.request_digest is present")
	}
	if !isHex64(eff.ResponseDigest) {
		problems = append(problems, "effect.response_digest is not a digest")
	}
	if standing {
		if eff.ExternalRef.present() || len(refs) != 0 {
			problems = append(problems, "the standing terms capsule has an external_ref or references")
		}
	} else if e.profile != nil {
		if !eff.ExternalRef.is(dealID) {
			problems = append(problems, "effect.external_ref is not the deal id")
		}
	} else if eff.ExternalRef.present() {
		// Without a profile standing terms cannot be told from per-buyer terms,
		// so each shape is checked as it stands: per-buyer terms name the deal
		// and cite one standing terms capsule.
		if !eff.ExternalRef.is(dealID) {
			problems = append(problems, "effect.external_ref is not the deal id")
		}
		if len(refs) != 1 || !isTypedCapsuleRef(refs[0]) {
			problems = append(problems, "a per-buyer terms capsule must cite one standing terms capsule")
		}
	} else if len(refs) != 0 {
		problems = append(problems, "the terms capsule has no external_ref but cites a record")
	}
	if len(problems) > 0 {
		e.add(PropELTermsRole, adapter.Fail, methodELTerms, strings.Join(problems, "; "), x)
	} else {
		e.add(PropELTermsRole, adapter.Pass, methodELTerms, "", x)
	}

	switch {
	case e.profile == nil:
		e.add(PropELTermsStanding, adapter.NotChecked, methodELTerms, "no bound profile: the profile's sealed_terms is not known", x)
	case standing:
		if e.profile.sealedTerms.uri != r.uri || e.profile.sealedTerms.documentURI != r.documentURI {
			e.add(PropELTermsStanding, adapter.Fail, methodELTerms, "the terms reference has the profile's digest but other locators", x)
		} else {
			e.add(PropELTermsStanding, adapter.Pass, methodELTerms, "the profile's sealed_terms", x)
		}
	default:
		if len(refs) == 1 && citesDigest(refs[0], e.profile.sealedTerms.digest) {
			e.add(PropELTermsStanding, adapter.Pass, methodELTerms, "a per-buyer capsule that cites the profile's sealed_terms", x)
		} else {
			e.add(PropELTermsStanding, adapter.Fail, methodELTerms, "a per-buyer terms capsule must cite the profile's sealed_terms alone", x)
		}
	}

	// The terms file: its JCS digest, not its octets, is compared, so a
	// reordered or re-spaced equal file passes.
	if e.terms == nil {
		if text := e.policy.Recorded[RecordedTermsFiles]; len(text) > 0 {
			if m, err := parseIJSONObject[map[string]jsontext.Value](text); err == nil {
				e.terms = *m
			}
		}
		if e.terms == nil {
			e.terms = map[string]jsontext.Value{}
		}
	}
	file, has := e.terms[r.documentURI]
	if !has {
		e.add(PropELTermsDocument, adapter.NotChecked, methodELTerms, "unresolved: no terms file was supplied for "+r.documentURI, x)
		return
	}
	digest, err := jsonDigestRaw(file)
	want := eff.ResponseDigest.val
	switch {
	case err != nil:
		e.add(PropELTermsDocument, adapter.Fail, methodELTerms, "the terms file has no JCS form: "+err.Error(), x)
	case digest != want:
		e.add(PropELTermsDocument, adapter.Fail, methodELTerms, fmt.Sprintf("the terms file's JSON digest %s is not the capsule's response_digest %s", digest, want), x)
	default:
		e.add(PropELTermsDocument, adapter.Pass, methodELTerms, digest, x)
	}
}

// isTypedCapsuleRef reports whether v is a whole typed reference to a capsule.
func isTypedCapsuleRef(v wireObj[capsuleRefWire]) bool {
	return v.val != nil && v.val.Type.is("agent-action-capsule") && v.val.DigestAlg.is("SHA-256") && isHex64(v.val.Digest)
}

// citesDigest reports whether a capsule's references entry is a whole typed
// reference to the capsule with this digest.
func citesDigest(v wireObj[capsuleRefWire], digest string) bool {
	return isTypedCapsuleRef(v) && v.val.Digest.val == digest
}

// sameID reports whether two JSON values are the same nonempty string: ids
// are compared as strings, never as arbitrary JSON values.
func sameID(a, b wireStr) bool {
	return a.valid() && b.valid() && a.val != "" && a.val == b.val
}

func sameIDStr(a wireStr, b string) bool {
	return a.valid() && a.val != "" && a.val == b
}

// --- order ----------------------------------------------------------------

func (e *elCheck) order() {
	var m elOrderMemberWire
	_ = jsonv2.Unmarshal(e.obj.EvidenceLink.raw, &m)
	dealID := m.DealID.val
	var problems []string
	if dealID == "" {
		problems = append(problems, "deal_id is missing")
	}
	if k, bad := firstExtraKey(m.Extra); bad {
		problems = append(problems, "unexpected member "+quote(k))
	}
	// The deal capsule is named "once it exists" (§5).
	hasDealRef := m.Deal.present
	var dealRef ref
	why := ""
	if hasDealRef {
		if dealRef, why = readRef(m.Deal, false, true); why != "" {
			problems = append(problems, "deal: "+why)
		}
	}
	type entryRef struct {
		kind, id string
		ref      ref
	}
	var entries []entryRef
	seen := map[string]bool{}
	if m.Records.present && !m.Records.valid {
		problems = append(problems, "records is not an array")
	}
	recs := m.Records.items
	for i, rv := range recs {
		var kind, id, rwhy string
		var rr ref
		if rv.val != nil {
			if rv.val.Target.val != nil {
				kind = rv.val.Target.val.Kind.val
				id = rv.val.Target.val.ID.val
			}
			rr, rwhy = readRef(rv.val.Record, false, true)
			if k, bad := firstExtraKey(rv.val.Extra); bad {
				rwhy = "unexpected member " + quote(k)
			} else if rv.val.Target.val != nil {
				if k, bad := firstExtraKey(rv.val.Target.val.Extra); bad {
					rwhy = "target has an unexpected member " + quote(k)
				}
			}
		}
		switch {
		case kind != "fulfillment_event" && kind != "adjustment", id == "":
			problems = append(problems, fmt.Sprintf("records[%d]: target is not a fulfillment_event or adjustment with an id", i))
		case seen[kind+"/"+id]:
			problems = append(problems, fmt.Sprintf("records[%d]: more than one entry names %s/%s", i, kind, id))
		case rwhy != "":
			problems = append(problems, fmt.Sprintf("records[%d]: record: %s", i, rwhy))
		default:
			seen[kind+"/"+id] = true
			entries = append(entries, entryRef{kind, id, rr})
		}
	}
	if len(problems) > 0 {
		e.add(PropELMember, adapter.Fail, methodELMember, strings.Join(problems, "; "), nil)
	} else {
		e.add(PropELMember, adapter.Pass, methodELMember, "", nil)
	}

	held := e.heldCheckout()

	// The deal's own names choose the rules for the deal and its records (§16);
	// the terms capsule it cites is one of its records.
	anchor := setNone
	termsSet := setNone
	if hasDealRef && why == "" {
		if m := e.peek(dealRef); m != nil {
			anchor = recordSet(m, "deal")
			if anchor != setNone {
				for _, rv := range m.References.items {
					if rv.val != nil && rv.val.Type.is("agent-action-capsule") {
						if d := rv.val.Digest.val; d != "" {
							if tm := e.peekByDigest(d); tm != nil {
								termsSet = recordSet(tm, "terms")
							}
						}
					}
				}
			}
		}
	}
	if anchor == setNone {
		// Without the deal capsule the entries still have to agree with each other.
		for _, en := range entries {
			if m := e.peek(en.ref); m != nil {
				if anchor = recordSet(m, "order_entry"); anchor != setNone {
					break
				}
			}
		}
	}
	var deal *capsule
	if hasDealRef && why == "" {
		deal = e.resolve("deal", dealRef)
		if deal != nil {
			e.dealRows(deal, dealID, held, termsSet)
		}
	}
	for _, en := range entries {
		x := target(en.kind + "/" + en.id)
		c := e.resolve(en.kind+"/"+en.id, en.ref)
		if c == nil {
			continue
		}
		e.entryRows(c, en.kind, en.id, dealID, deal, x, anchor)
	}
	// The chain row follows the rows it depends on.
	e.chain(dealID, held, deal != nil, len(recs), len(problems) == 0)
}

// chain joins the order to a held checkout (§5): the order's id is the one the
// checkout named, its checkout_id is the checkout's id, and the deal id is the
// checkout's. Without a checkout the records and links are still verified, and
// nothing about the buyer's authorization is reported.
func (e *elCheck) chain(dealID string, held *ucpObject, dealResolved bool, records int, memberOK bool) {
	// A deal finishes under the version it started with (§16): records that mix
	// the two sets of names are no chain, with or without a held checkout.
	if e.mixed {
		e.add(PropELChain, adapter.Fail, methodELChain, "the order's records mix ucp.* and commerce.* names: they match neither version", nil)
		return
	}
	// A deal that fails its role (names and shape that agree with no version)
	// is no chain, with or without a held checkout.
	if dealResolved {
		for _, r := range e.out {
			if r.DetailFields["check"] == PropELDealRole && r.Status == adapter.Fail {
				e.add(PropELChain, adapter.Fail, methodELChain, "the deal capsule fails its role: "+r.Detail, nil)
				return
			}
		}
	}
	if held == nil {
		e.add(PropELChain, adapter.NotChecked, methodELChain, "no completed checkout was supplied ("+RecordedCheckout+"): records and links are verified, the buyer's authorization is not", nil)
		return
	}
	var problems []string
	if !held.Status.is("completed") {
		problems = append(problems, `the held checkout's status is not "completed"`)
	}
	if held.Order.val == nil || !sameID(held.Order.val.ID, e.obj.ID) {
		problems = append(problems, "order.id is not the one the completed checkout named")
	}
	if !sameID(held.ID, e.obj.CheckoutID) {
		problems = append(problems, "order.checkout_id is not the checkout's id")
	}
	if hm := held.checkoutMember(); hm == nil || !sameIDStr(hm.DealID, dealID) {
		problems = append(problems, "the order's deal_id is not the checkout's")
	}
	// The ids agreeing is not the chain: the deal capsule must commit to this
	// checkout and every record must cite that deal capsule.
	linked := 0
	if dealResolved {
		for _, r := range e.out {
			switch r.DetailFields["check"] {
			case PropELDealCheckout, PropELRecordDealLink:
				if r.Status == adapter.Fail {
					problems = append(problems, r.DetailFields["check"]+" failed for "+r.DetailFields["target"])
				}
				if r.Status == adapter.Pass && r.DetailFields["check"] == PropELRecordDealLink {
					linked++
				}
			}
		}
	}
	switch {
	case len(problems) > 0:
		e.add(PropELChain, adapter.Fail, methodELChain, strings.Join(problems, "; "), nil)
	case !dealResolved:
		e.add(PropELChain, adapter.NotChecked, methodELChain, "the ids agree, but the deal capsule is not resolved, so its commitment to the checkout is not shown", nil)
	case !memberOK:
		e.add(PropELChain, adapter.NotChecked, methodELChain, "the ids agree, but the member is malformed", nil)
	case linked != records:
		e.add(PropELChain, adapter.NotChecked, methodELChain, fmt.Sprintf("the ids agree, but %d of %d records are not resolved to a record that cites the deal capsule", records-linked, records), nil)
	default:
		e.add(PropELChain, adapter.Pass, methodELChain, "", nil)
	}
}

func (e *elCheck) dealRows(c *capsule, dealID string, held *ucpObject, termsSet ruleSet) {
	x := target("deal")
	eff := c.doc.effect()
	set := setOf(eff.Type, "deal")
	var problems []string
	if p := typeProblem(eff.Type, "deal", set, setNone); p != "" {
		problems = append(problems, p)
	}
	if set != setNone && termsSet != setNone && termsSet != set {
		e.mixed = true
		problems = append(problems, fmt.Sprintf("the terms capsule it cites names %s, the deal %s: a deal whose records mix the two sets of names matches neither version", termsSet, set))
	}
	if !eff.Status.is("confirmed") {
		problems = append(problems, `effect.status is not "confirmed"`)
	}
	if !eff.ExternalRef.is(dealID) {
		problems = append(problems, "effect.external_ref is not the deal id")
	}
	responseDigest := eff.ResponseDigest.val
	if !isHex64(eff.ResponseDigest) {
		problems = append(problems, "effect.response_digest is not a digest")
	}
	refs := c.doc.References.items
	var deal dealRefs
	if set == setNeutral {
		// 2026-12-16: the mandate is an optional typed reference, never request_digest.
		if eff.RequestDigest.present() {
			problems = append(problems, "a commerce.deal capsule carries a request_digest: the mandate is a typed reference, so the names and the shape match neither version")
		}
		deal = readDealRefs(refs, responseDigest)
		problems = append(problems, deal.problems...)
		if held != nil && !ap2Negotiated(held) && deal.mandate != "" {
			problems = append(problems, "the deal cites an AP2 mandate but the checkout carries none")
		}
	} else {
		// 2026-12-06 (and unknown names, which already failed): request_digest is the
		// mandate's JSON digest, and absent without AP2.
		hasReq := eff.RequestDigest.present()
		switch {
		case held != nil && !ap2Negotiated(held):
			if hasReq {
				problems = append(problems, "effect.request_digest is present but the checkout carries no AP2 mandate")
			}
		case held != nil && !isHex64(eff.RequestDigest):
			problems = append(problems, "effect.request_digest is not the digest of an AP2 mandate")
		case hasReq && !isHex64(eff.RequestDigest):
			problems = append(problems, "effect.request_digest is not a digest")
		}
		if len(refs) != 1 {
			problems = append(problems, "references is not the terms capsule alone")
		} else if !isTypedCapsuleRef(refs[0]) {
			problems = append(problems, "references[0] is not a typed capsule reference")
		} else {
			deal.terms = refs[0].val.Digest.val
		}
	}
	if len(problems) > 0 {
		e.add(PropELDealRole, adapter.Fail, methodELDeal, strings.Join(problems, "; "), x)
	} else {
		e.add(PropELDealRole, adapter.Pass, methodELDeal, "", x)
	}

	if held == nil {
		e.add(PropELDealCheckout, adapter.NotChecked, methodELDeal, "no completed checkout was supplied", x)
		e.add(PropELDealTerms, adapter.NotChecked, methodELDeal, "no completed checkout was supplied", x)
	} else {
		d, err := jsonDigestRaw(held.raw)
		switch {
		case err != nil:
			e.add(PropELDealCheckout, adapter.Fail, methodELDeal, "the held checkout has no JCS form: "+err.Error(), x)
		case !eff.ResponseDigest.is(d):
			e.add(PropELDealCheckout, adapter.Fail, methodELDeal, fmt.Sprintf("the deal capsule does not commit to the held checkout (its response_digest is not %s)", d), x)
		default:
			e.add(PropELDealCheckout, adapter.Pass, methodELDeal, "the deal capsule commits to the completed checkout", x)
		}
		var wantTerms wireStr
		if hm := held.checkoutMember(); hm != nil && hm.Terms.val != nil {
			wantTerms = hm.Terms.val.Digest
		}
		if isHex64(wantTerms) && deal.terms == wantTerms.val {
			e.add(PropELDealTerms, adapter.Pass, methodELDeal, "the deal capsule cites the checkout's terms capsule", x)
		} else {
			e.add(PropELDealTerms, adapter.Fail, methodELDeal, "the deal capsule must cite the checkout's terms capsule alone", x)
		}
	}

	mandate, ok := e.recordedMandate()
	switch {
	case set == setNeutral && deal.badMandate:
		e.add(PropELDealMandate, adapter.Fail, methodELDeal, "the deal capsule's "+TypeAP2Mandate+" reference is not a SHA-256 typed digest reference", x)
	case set == setNeutral && deal.mandate == "" && deal.unaccepted == "":
		e.add(PropELDealMandate, adapter.NotChecked, methodELDeal, "no approval proof: the deal capsule cites no "+TypeAP2Mandate+" (never reported as approved)", x)
	case set == setNeutral && deal.mandate == "":
		e.add(PropELDealMandate, adapter.NotChecked, methodELDeal, fmt.Sprintf("unresolved: the deal capsule's reference type %q is not an accepted approval proof; no approval proof is shown", deal.unaccepted), x)
	case !ok:
		e.add(PropELDealMandate, adapter.NotChecked, methodELDeal, "no mandate was supplied ("+RecordedMandate+")", x)
	case set == setNeutral:
		d, err := canonical.JSONDigest(mandate)
		if err != nil || deal.mandate != d {
			e.add(PropELDealMandate, adapter.Fail, methodELDeal, "the deal capsule's "+TypeAP2Mandate+" reference is not the JSON digest of the supplied mandate string", x)
		} else {
			e.add(PropELDealMandate, adapter.Pass, methodELDeal, "", x)
		}
	default:
		d, err := canonical.JSONDigest(mandate)
		if err != nil || !eff.RequestDigest.is(d) {
			e.add(PropELDealMandate, adapter.Fail, methodELDeal, "the deal capsule's request_digest is not the JSON digest of the supplied mandate string", x)
		} else {
			e.add(PropELDealMandate, adapter.Pass, methodELDeal, "", x)
		}
	}
}

// The extension's own artifact types (§6): the protocol the deal's
// response_digest is over, and the optional approval proof.
const (
	TypeUCPCheckout        = "ucp.checkout"
	TypeACPCheckoutSession = "acp.checkout_session"
	TypeAP2Mandate         = "ap2.checkout_mandate"
)

// dealRefs is what a commerce.deal capsule's references say.
type dealRefs struct {
	problems   []string
	terms      string // the terms capsule's digest
	mandate    string // the AP2 mandate reference's digest, empty without one
	unaccepted string // the type of an approval proof this reader does not accept
	badMandate bool   // an ap2.checkout_mandate reference that is not a SHA-256 typed digest
}

// readDealRefs reads the references of a commerce.deal capsule (§6): one
// terms capsule, exactly one protocol reference equal to response_digest and
// of the protocol this reader reads (UCP), and at most one approval proof;
// every entry is cited acted_on.
func readDealRefs(refs []wireObj[capsuleRefWire], response string) dealRefs {
	var out dealRefs
	var capsules, protocols, proofs []*capsuleRefWire
	for i, rv := range refs {
		if rv.val == nil {
			out.problems = append(out.problems, fmt.Sprintf("references[%d] is not an object", i))
			continue
		}
		rm := rv.val
		// Other members are AAC's own reference metadata (such as retention),
		// which AAC's verifier checks; the extension reads identity and purpose.
		if !rm.Type.valid() || rm.Type.val == "" {
			out.problems = append(out.problems, fmt.Sprintf("references[%d] has no type", i))
			continue
		}
		if !rm.DigestAlg.is("SHA-256") || !isHex64(rm.Digest) {
			out.problems = append(out.problems, fmt.Sprintf("references[%d] is not a SHA-256 typed digest reference", i))
			if rm.Type.is(TypeAP2Mandate) {
				out.badMandate = true
			}
			continue
		}
		if !rm.CitationPurpose.is("acted_on") {
			out.problems = append(out.problems, fmt.Sprintf("references[%d] is not cited acted_on", i))
		}
		switch rm.Type.val {
		case "agent-action-capsule":
			capsules = append(capsules, rm)
		case TypeUCPCheckout, TypeACPCheckoutSession:
			protocols = append(protocols, rm)
		default:
			proofs = append(proofs, rm)
		}
	}
	if len(capsules) != 1 {
		out.problems = append(out.problems, fmt.Sprintf("the deal capsule cites %d capsules, not the terms capsule alone", len(capsules)))
	} else {
		out.terms = capsules[0].Digest.val
	}
	switch {
	case len(protocols) != 1:
		out.problems = append(out.problems, fmt.Sprintf("the deal capsule carries %d protocol references, not one", len(protocols)))
	case protocols[0].Digest.val != response:
		out.problems = append(out.problems, "the protocol reference does not equal response_digest")
	case protocols[0].Type.val != TypeUCPCheckout:
		out.problems = append(out.problems, fmt.Sprintf("the protocol reference names %v, not %s, the protocol that carried this checkout", protocols[0].Type.val, TypeUCPCheckout))
	}
	switch {
	case len(proofs) > 1:
		out.problems = append(out.problems, "the deal capsule cites more than one approval proof")
	case len(proofs) == 1 && proofs[0].Type.is(TypeAP2Mandate):
		out.mandate = proofs[0].Digest.val
	case len(proofs) == 1:
		out.unaccepted = proofs[0].Type.val
		if out.unaccepted == "" {
			out.unaccepted = "(no type)"
		}
	}
	return out
}

func (e *elCheck) entryRows(c *capsule, kind, id, dealID string, deal *capsule, x map[string]string, anchor ruleSet) {
	eff := c.doc.effect()
	refs := c.doc.References.items

	// Each record cites the deal capsule, as a whole reference.
	switch {
	case deal == nil:
		e.add(PropELRecordDealLink, adapter.NotChecked, methodELEntry, "the deal capsule is not resolved", x)
	case len(refs) == 1 && citesDigest(refs[0], deal.id):
		e.add(PropELRecordDealLink, adapter.Pass, methodELEntry, "", x)
	default:
		e.add(PropELRecordDealLink, adapter.Fail, methodELEntry, "the record does not cite the order's deal capsule alone", x)
	}

	var problems []string
	set := setOf(eff.Type, "order_entry")
	if p := purposeProblem(set, refs); p != "" {
		problems = append(problems, p)
	}
	if p := typeProblem(eff.Type, "order_entry", set, anchor); p != "" {
		problems = append(problems, p)
		if set != setNone {
			e.mixed = true
		}
	}
	if !eff.Status.is("confirmed") {
		problems = append(problems, `effect.status is not "confirmed"`)
	}
	if !eff.ExternalRef.is(dealID) {
		problems = append(problems, "effect.external_ref is not the order's deal id")
	}
	if eff.RequestDigest.present() {
		problems = append(problems, "effect.request_digest is present")
	}
	entry, n := e.entry(kind, id)
	switch {
	case n == 0:
		problems = append(problems, "the snapshot has no "+kind+" "+id)
	case n > 1:
		problems = append(problems, "the snapshot has more than one "+kind+" "+id+": the reference names no single entry")
	default:
		d, err := jsonDigestRaw(entry)
		if err != nil || !eff.ResponseDigest.is(d) {
			problems = append(problems, "effect.response_digest is not the JSON digest of the entry exactly as the snapshot shows it")
		}
	}
	if len(problems) > 0 {
		e.add(PropELRecordEntry, adapter.Fail, methodELEntry, strings.Join(problems, "; "), x)
	} else {
		e.add(PropELRecordEntry, adapter.Pass, methodELEntry, "", x)
	}
}

// entry finds the fulfillment event or adjustment a (kind, id) names.
func (e *elCheck) entry(kind, id string) (jsontext.Value, int) {
	var list []wireRawObj[ucpEntryItem]
	if kind == "fulfillment_event" {
		if f := e.obj.Fulfillment.val; f != nil {
			list = f.Events.items
		}
	} else {
		list = e.obj.Adjustments.items
	}
	var found jsontext.Value
	n := 0
	for _, item := range list {
		if item.val != nil && item.val.ID.is(id) {
			found = item.raw
			n++
		}
	}
	return found, n
}

// evidenceLinkProperties declares the extension's checks (FR-19). They are
// reported only for a checkout or an order that carries ExtensionMember, as
// native_check reports on the object ucp.evidence_link.
func evidenceLinkProperties() []adapter.Property {
	d := []struct{ name, method, supports string }{
		{PropELMember, methodELMember, "the member has the form §4 and §5 give (FAIL otherwise)"},
		{PropELProfile, methodELProfile, "the retained profile is the transaction origin's and its config is well formed; a record_kids entry that is not an Ed25519 or ML-DSA record key is passed over (NOT_CHECKED without a profile)"},
		{PropELMandateMatch, methodELMandate, "the member equals the one in the mandate's embedded checkout (compared; never a buyer authorization)"},
		{PropELMandateSig, methodELMandateSig, "the mandate's compact JWS verifies under the platform key set the caller supplied (FAIL: it does not, or its header is unusable; NOT_CHECKED: no platform key set, an unreadable one, an SD-JWT (UCP's usual mandate form, SD-JWT with key binding, is not read: PASS applies only to a plain compact JWS), or an unsupported key type)"},
		{PropELChain, methodELChain, "order.id, checkout_id and deal_id agree with a held completed checkout (NOT_CHECKED without one); FAIL, with or without one, when the deal capsule fails its role or the order's records mix the ucp.* and commerce.* names"},
		{PropELResolved, methodELResolved, "the caller supplied the capsule a reference names (NOT_CHECKED: unresolved)"},
		{PropELCapsuleID, methodELCapsuleID, "the supplied capsule recomputes to the reference's digest"},
		{PropELSignature, methodELSignature, "the producer envelope verifies over the recomputed capsule_id (NOT_CHECKED: an ML-DSA envelope no record key matches, unless key_id cannot name the key its signature names: FAIL)"},
		{PropELKeyID, methodELKeyID, "key_id names the key the envelope verified under"},
		{PropELAttribution, methodELAttribution, "that key is one of config.record_kids in the retained profile (NOT_CHECKED: signed by a key the profile does not name; FAIL: key_id was rewritten)"},
		{PropELTermsOrigin, methodELTerms, "a per-buyer reference is on the merchant's checkout origin (NOT_CHECKED: unresolved)"},
		{PropELTermsRole, methodELTerms, "the terms capsule has the effect-table shape of commerce.terms (2026-12-16) or ucp.terms (2026-12-06)"},
		{PropELTermsStanding, methodELTerms, "the terms reference is the profile's sealed_terms, or a per-buyer capsule citing it"},
		{PropELTermsDocument, methodELTerms, "the JCS digest of the supplied terms file is the capsule's response_digest (NOT_CHECKED without the file: unresolved)"},
		{PropELDealRole, methodELDeal, "the deal capsule has the effect-table shape of commerce.deal (2026-12-16: one protocol reference, an optional approval proof, no request_digest) or ucp.deal (2026-12-06: the mandate in request_digest), and its terms capsule has the same names"},
		{PropELDealCheckout, methodELDeal, "the deal capsule commits to the held completed checkout"},
		{PropELDealTerms, methodELDeal, "the deal capsule cites the checkout's terms capsule"},
		{PropELDealMandate, methodELDeal, "the deal capsule's mandate (the ap2.checkout_mandate reference of commerce.deal, the request_digest of ucp.deal) is the JSON digest of the supplied mandate string (NOT_CHECKED, as no approval proof, for a commerce.deal that cites none)"},
		{PropELRecordDealLink, methodELEntry, "each record cites the order's deal capsule"},
		{PropELRecordEntry, methodELEntry, "each record commits to its entry exactly as the snapshot shows it"},
	}
	out := make([]adapter.Property, len(d))
	for i, p := range d {
		out[i] = adapter.Property{Name: p.name, Object: ObjectEvidenceLink, Method: p.method, Supports: p.supports}
	}
	return out
}

// isHex64 reports whether s is a JSON string of 64 lowercase hexadecimal digits.
func isHex64(s wireStr) bool {
	return s.valid() && hex64.MatchString(s.val)
}
