// SPDX-License-Identifier: Apache-2.0

package x402

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

// Receipt variants. Payload version 2 has two open upstream proposals with
// disjoint member names; the payload's members select one.
const (
	pr3186Head = "3dcef3c3"
	pr3140Head = "93b41d5a"
)

type receiptKind uint8

const (
	receiptKindV1 receiptKind = iota + 1
	receiptKindV23186
	receiptKindV23140
)

// receiptVariant is a receipt schema: its kind, label, EIP-712 domain version
// and Receipt type string.
type receiptVariant struct {
	kind                      receiptKind
	label, domainVersion, typ string
}

var (
	receiptV1     = receiptVariant{receiptKindV1, "v1", "1", typeReceiptV1}
	receiptV23186 = receiptVariant{receiptKindV23186, "v2 #3186 " + pr3186Head, "1", typeReceiptV2}
	receiptV23140 = receiptVariant{receiptKindV23140, "v2 #3140 " + pr3140Head, "2", typeReceiptV2PR3140}
)

func receiptDomain(version string) []byte {
	return keccak256(
		keccak256([]byte(typeEIP712DomainNoVC)),
		wordString(receiptDomainName),
		wordString(version),
		wordUint(big.NewInt(receiptDomainChainIDInt)),
	)
}

// selectVariant picks the schema for a receipt payload as transmitted.
func selectVariant(payload *receiptPayload) (receiptVariant, error) {
	if !payload.Version.valid {
		return receiptVariant{}, fmt.Errorf("payload.version is missing or not a number")
	}
	switch payload.Version.val.String() {
	case "1":
		return receiptV1, nil
	case "2":
		a, b := payload.has3186(), payload.has3140()
		switch {
		case a && !b:
			return receiptV23186, nil
		case b && !a:
			return receiptV23140, nil
		}
		return receiptVariant{}, errUnsupportedReceipt{"payload version 2 matching neither or both proposals (#3186, #3140)"}
	}
	return receiptVariant{}, errUnsupportedReceipt{"payload version " + payload.Version.val.String()}
}

type errUnsupportedReceipt struct{ what string }

func (e errUnsupportedReceipt) Error() string { return "unsupported receipt: " + e.what }

func appendOptionalReceiptStrings(words [][]byte, fields ...namedStr) ([][]byte, error) {
	for _, f := range fields {
		if f.val.present && !f.val.valid {
			return nil, fmt.Errorf("payload.%s is not a string", f.name)
		}
		words = append(words, wordString(f.val.val))
	}
	return words, nil
}

// receiptStructHash hashes a receipt payload as transmitted under variant v.
// An absent optional string member is the empty string and an absent
// settlementUnbound is false, as the extension requires.
func receiptStructHash(payload *receiptPayload, v receiptVariant) ([]byte, error) {
	version, err := parseUint256(payload.Version.val.String())
	if err != nil {
		return nil, fmt.Errorf("payload.version: %v", err)
	}
	words := [][]byte{keccak256([]byte(v.typ)), wordUint(version)}
	for _, f := range []namedStr{
		{"network", payload.Network},
		{"resourceUrl", payload.ResourceURL},
		{"payer", payload.Payer},
	} {
		if !f.val.valid {
			return nil, fmt.Errorf("payload.%s is missing or not a string", f.name)
		}
		words = append(words, wordString(f.val.val))
	}
	if !payload.IssuedAt.valid {
		return nil, fmt.Errorf("payload.issuedAt is missing or not a number")
	}
	issuedAt, err := parseUint256(payload.IssuedAt.val.String())
	if err != nil {
		return nil, fmt.Errorf("payload.issuedAt: %v", err)
	}
	words = append(words, wordUint(issuedAt))
	words, err = appendOptionalReceiptStrings(words, namedStr{"transaction", payload.Transaction})
	if err != nil {
		return nil, err
	}
	switch v.kind {
	case receiptKindV1:
	case receiptKindV23186:
		words, err = appendOptionalReceiptStrings(words,
			namedStr{"responseHash", payload.ResponseHash},
			namedStr{"responseHashAlg", payload.ResponseHashAlg},
			namedStr{"responseHashEncoding", payload.ResponseHashEncoding},
		)
		if err != nil {
			return nil, err
		}
	case receiptKindV23140:
		words, err = appendOptionalReceiptStrings(words, namedStr{"commitmentId", payload.CommitmentID})
		if err != nil {
			return nil, err
		}
		if payload.SettlementUnbound.present && !payload.SettlementUnbound.valid {
			return nil, fmt.Errorf("payload.settlementUnbound is not a boolean")
		}
		n := big.NewInt(0)
		if payload.SettlementUnbound.val {
			n = big.NewInt(1)
		}
		words = append(words, wordUint(n))
		words, err = appendOptionalReceiptStrings(words,
			namedStr{"contentHash", payload.ContentHash},
			namedStr{"contentHashAlg", payload.ContentHashAlg},
			namedStr{"requestHash", payload.RequestHash},
			namedStr{"receiptRef", payload.ReceiptRef},
		)
		if err != nil {
			return nil, err
		}
	}
	return keccak256(words...), nil
}

// checkReceiptOctets finds the receipt (a wrapped x402.receipt's octets, or
// else the one inside the settlement response) and reports the three
// receipt rows.
func checkReceiptOctets(o *out, octets []byte, resp *response, pay *payment, policy adapter.TrustPolicy) {
	var env *receiptEnvelope
	switch {
	case octets != nil:
		if len(octets) > 0 && octets[0] == '{' {
			e, err := parseIJSONObject[receiptEnvelope](octets)
			if err != nil {
				o.native(RowReceiptSignature, adapter.Fail, MethodReceiptSignature, "receipt octets: "+err.Error())
				o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "receipt not readable")
				o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, "receipt not readable")
				return
			}
			env = e
		} else {
			env = &receiptEnvelope{
				Format:    jsonStr{present: true, valid: true, val: "jws"},
				Signature: jsonStr{present: true, valid: true, val: string(octets)},
			}
		}
	case resp != nil && resp.hasReceipt:
		if resp.receipt == nil {
			o.native(RowReceiptSignature, adapter.Fail, MethodReceiptSignature, "receipt is not an object")
			o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "receipt not readable")
			o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, "receipt not readable")
			return
		}
		env = resp.receipt
	}
	if env == nil {
		o.native(RowReceiptSignature, adapter.NotPresent, MethodReceiptSignature, "no receipt in extensions[\"offer-receipt\"].info.receipt")
		o.native(RowReceiptSignerAuthorized, adapter.NotPresent, MethodReceiptAuth, "no receipt")
		o.native(RowDeliveryBinding, adapter.NotPresent, MethodDeliveryBinding, "no receipt")
		return
	}
	checkReceipt(o, env, policy)
}

func checkReceipt(o *out, env *receiptEnvelope, policy adapter.TrustPolicy) {
	format := env.Format.val
	if format == "jws" {
		o.native(RowReceiptSignature, adapter.NotChecked, MethodReceiptSignature, "JWS receipts are not checked in v0")
		o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "no signer established (JWS not checked)")
		o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, "JWS receipt not checked")
		return
	}
	if format != "eip712" {
		o.native(RowReceiptSignature, adapter.Fail, MethodReceiptSignature, fmt.Sprintf("format %q is not eip712 or jws", format))
		o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "no signer established")
		o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, "receipt not readable")
		return
	}
	if env.Payload.val == nil || !env.Signature.valid {
		o.native(RowReceiptSignature, adapter.Fail, MethodReceiptSignature, "an eip712 receipt needs payload and signature")
		o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "no signer established")
		o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, "receipt not readable")
		return
	}
	payload, sigHex := env.Payload.val, env.Signature.val
	variant, err := selectVariant(payload)
	if err != nil {
		st := adapter.Fail
		var unsupported errUnsupportedReceipt
		if errors.As(err, &unsupported) {
			st = adapter.NotChecked
		}
		o.native(RowReceiptSignature, st, MethodReceiptSignature, err.Error())
		o.native(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "no signer established")
		o.native(RowDeliveryBinding, adapter.NotChecked, MethodDeliveryBinding, err.Error())
		return
	}
	vx := map[string]string{"variant": variant.label}
	signer, err := func() (address, error) {
		h, err := receiptStructHash(payload, variant)
		if err != nil {
			return address{}, err
		}
		sig, err := parseHexBytes(sigHex)
		if err != nil {
			return address{}, err
		}
		return recoverAddress(typedDataDigest(receiptDomain(variant.domainVersion), h), sig)
	}()
	if err != nil {
		o.nativeX(RowReceiptSignature, adapter.Fail, MethodReceiptSignature, err.Error(), vx)
		o.nativeX(RowReceiptSignerAuthorized, adapter.NotChecked, MethodReceiptAuth, "no signer established", vx)
	} else {
		o.nativeX(RowReceiptSignature, adapter.Pass, MethodReceiptSignature, "signer recovered: "+signer.String(), vx)
		checkReceiptSigner(o, signer, policy, vx)
	}
	checkDeliveryBinding(o, payload, variant, vx)
}

func checkReceiptSigner(o *out, signer address, policy adapter.TrustPolicy, vx map[string]string) {
	set := func(st adapter.Status, d string) { o.nativeX(RowReceiptSignerAuthorized, st, MethodReceiptAuth, d, vx) }
	switch {
	case policy.Pin(PinReceiptSignerAuthorized) == "excluded":
		set(adapter.NotChecked, "excluded by policy")
	case len(policy.Keys[KeyReceiptSigner]) == 0:
		set(adapter.Inconclusive, "the policy names no authorized receipt signer; "+signer.String()+" unresolved")
	case inList(policy.Keys[KeyReceiptSigner], signer):
		set(adapter.Pass, signer.String()+" is an authorized receipt signer")
	default:
		set(adapter.Fail, signer.String()+" is not among the authorized receipt signers")
	}
}

// checkDeliveryBinding reports delivery_binding. The adapter holds no
// response body in v0, so a v2 receipt with a hash is NOT_PRESENT (body
// octets not held).
func checkDeliveryBinding(o *out, payload *receiptPayload, v receiptVariant, vx map[string]string) {
	set := func(st adapter.Status, d string) { o.nativeX(RowDeliveryBinding, st, MethodDeliveryBinding, d, vx) }
	switch v.kind {
	case receiptKindV1:
		set(adapter.NotChecked, "version 1 receipt: no content hash")
	case receiptKindV23186:
		if payload.ResponseHash.val == "" {
			set(adapter.NotPresent, "no hash in the receipt")
			return
		}
		set(adapter.NotPresent, "responseHash ("+payload.ResponseHashEncoding.val+") present; the response body octets are not held")
	case receiptKindV23140:
		if payload.ContentHash.val == "" {
			set(adapter.NotPresent, "no hash in the receipt")
			return
		}
		set(adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held")
	}
}
