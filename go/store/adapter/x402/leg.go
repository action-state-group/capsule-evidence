// SPDX-License-Identifier: Apache-2.0

package x402

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

// Properties reported only for a settlement-records leg. They are not
// native checks: wrapped_content_check is the content check of
// draft-mih-agent-settlement-records-01, Wrapping Existing Signed Objects,
// rule 2 (its failure is that draft's wrapped_digest_mismatch), reported
// once per wrapped x402 type with the type in detail; leg_amount and
// leg_network compare the leg's own members with the wrapped payment
// payload.
const (
	PropWrappedContent = "wrapped_content_check"
	PropLegAmount      = "leg_amount"
	PropLegNetwork     = "leg_network"
)

const (
	MethodWrappedContent = "settlement-records Wrapping Existing Signed Objects rule 2 (content check): SHA-256 over the content octets (base64url without padding, decoded) equals digest"
	MethodLegAmount      = "settlement.amount.value = the wrapped payment payload's accepted.amount, as decimal strings"
	MethodLegNetwork     = "settlement.payment_ref.network (x402.transaction qualifier) = the wrapped payment payload's accepted.network"
)

const (
	wrappedPaymentPayload = "x402.payment-payload"
	wrappedSettleResponse = "x402.settle-response"
	wrappedReceipt        = "x402.receipt"
)

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

var errNeitherForm = errors.New("a JSON object that is neither a settlement-records leg (no settlement member) nor an x402 payment payload (no x402Version)")

// checkJSON handles the two JSON input forms: a settlement-records leg (an
// object with a settlement member) and the bare payment payload.
func checkJSON(raw []byte, policy adapter.TrustPolicy) []adapter.PropertyResult {
	root, err := parseIJSONObject[legRootWire](raw)
	switch {
	case err == nil && root.Settlement.present:
		return checkLeg(root.Settlement.val, policy)
	case err == nil && !bool(root.X402Version):
		return checkSections(objects{payload: raw, payloadErr: errNeitherForm}, policy).all()
	}
	// The bare payment payload, or JSON that does not parse (reported by
	// payload_form).
	return checkSections(objects{payload: raw}, policy).all()
}

// unwrap finds the single wrapped entry of type typ, reports its content
// check, and returns the content octets (nil when absent or unusable).
func unwrap(o *out, wrapped []wrappedEntryWire, typ string) []byte {
	set := func(st adapter.Status, d string) { o.plain(PropWrappedContent, st, MethodWrappedContent, typ+": "+d) }
	var entries []wrappedEntryWire
	for _, e := range wrapped {
		if e.Type.valid && e.Type.val == typ {
			entries = append(entries, e)
		}
	}
	switch len(entries) {
	case 0:
		set(adapter.NotPresent, "no wrapped entry")
		return nil
	case 1:
	default:
		set(adapter.Fail, fmt.Sprintf("%d wrapped entries of this type; which one is meant is ambiguous", len(entries)))
		return nil
	}
	e := entries[0]
	if e.DigestAlg.val != "SHA-256" {
		set(adapter.NotChecked, fmt.Sprintf("digest_alg %q is not SHA-256", e.DigestAlg.val))
		return nil
	}
	digest := e.Digest.val
	if !digestRE.MatchString(digest) {
		set(adapter.Fail, fmt.Sprintf("digest %q is not 64 lowercase hex digits", digest))
		return nil
	}
	if !e.Content.present {
		set(adapter.NotPresent, "the entry carries the digest only: possession of a digest, nothing to check natively")
		return nil
	}
	if !e.Content.valid {
		set(adapter.Fail, "content is not a string")
		return nil
	}
	octets, err := base64.RawURLEncoding.Strict().DecodeString(e.Content.val)
	if err != nil {
		set(adapter.Fail, "content is not base64url without padding: "+err.Error())
		return nil
	}
	sum := sha256.Sum256(octets)
	if got := hex.EncodeToString(sum[:]); got != digest {
		// The octets held are not the ones the leg commits to; they are
		// still checked natively, and both results are reported.
		set(adapter.Fail, fmt.Sprintf("wrapped_digest_mismatch: content hashes to %s, digest is %s", got, digest))
		return octets
	}
	set(adapter.Pass, fmt.Sprintf("%d octets, SHA-256 %s", len(octets), digest))
	return octets
}

func checkLeg(settlement *legSettlementWire, policy adapter.TrustPolicy) []adapter.PropertyResult {
	ok := settlement != nil && (!settlement.Wrapped.present || settlement.Wrapped.valid)
	var wPay, wResp, wRcpt out
	var in objects
	if ok {
		in.payload = unwrap(&wPay, settlement.Wrapped.items, wrappedPaymentPayload)
		in.response = unwrap(&wResp, settlement.Wrapped.items, wrappedSettleResponse)
		in.receipt = unwrap(&wRcpt, settlement.Wrapped.items, wrappedReceipt)
	} else {
		for t, w := range map[string]*out{wrappedPaymentPayload: &wPay, wrappedSettleResponse: &wResp, wrappedReceipt: &wRcpt} {
			w.plain(PropWrappedContent, adapter.Fail, MethodWrappedContent, t+": settlement or settlement.wrapped is not of the draft's type")
		}
	}
	s := checkSections(in, policy)
	var legRows out
	if ok {
		checkLegCross(&legRows, settlement, s.pay)
	} else {
		legRows.plain(PropLegAmount, adapter.NotChecked, MethodLegAmount, "settlement not readable")
		legRows.plain(PropLegNetwork, adapter.NotChecked, MethodLegNetwork, "settlement not readable")
	}
	var res []adapter.PropertyResult
	for _, part := range [][]adapter.PropertyResult{wPay.results, s.payment.results, wResp.results, s.response.results,
		wRcpt.results, s.receipt.results, legRows.results} {
		res = append(res, part...)
	}
	return res
}

func checkLegCross(o *out, settlement *legSettlementWire, pay *payment) {
	var accepted *paymentAccepted
	if pay != nil && pay.inScope {
		accepted = pay.wire.Accepted.val
	}
	cross := func(prop, method, legPath, legVal string, legOK bool, member string, wantField jsonStr) {
		switch {
		case !legOK:
			o.plain(prop, adapter.NotPresent, method, "the leg has no "+legPath)
		case accepted == nil:
			o.plain(prop, adapter.NotChecked, method, "no in-scope x402 v2 payment payload to compare with")
		default:
			switch {
			case !wantField.valid:
				o.plain(prop, adapter.Fail, method, "accepted."+member+" is missing")
			case wantField.val == legVal:
				o.plain(prop, adapter.Pass, method, legPath+" "+legVal+" equals accepted."+member)
			default:
				o.plain(prop, adapter.Fail, method, fmt.Sprintf("%s %s, accepted.%s %s", legPath, legVal, member, wantField.val))
			}
		}
	}
	var value string
	var valueOK bool
	if settlement.Amount.val != nil {
		value, valueOK = settlement.Amount.val.Value.str()
	}
	var accAmount, accNetwork jsonStr
	if accepted != nil {
		accAmount, accNetwork = accepted.Amount, accepted.Network
	}
	cross(PropLegAmount, MethodLegAmount, "settlement.amount.value", value, valueOK, "amount", accAmount)

	var network, refType string
	var networkOK bool
	if settlement.PaymentRef.val != nil {
		network, networkOK = settlement.PaymentRef.val.Network.str()
		refType = settlement.PaymentRef.val.Type.val
	}
	if networkOK && refType != "x402.transaction" {
		o.plain(PropLegNetwork, adapter.NotChecked, MethodLegNetwork, fmt.Sprintf("payment_ref type %q is not x402.transaction", refType))
		return
	}
	cross(PropLegNetwork, MethodLegNetwork, "settlement.payment_ref.network", network, networkOK, "network", accNetwork)
}
