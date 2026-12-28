// SPDX-License-Identifier: Apache-2.0

package x402

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

type pinnedReceiptRow struct {
	row     string
	status  adapter.Status
	detail  string
	variant string
}

func receiptRowsOnly(results []adapter.PropertyResult) []pinnedReceiptRow {
	var out []pinnedReceiptRow
	for _, r := range results {
		name := adapter.CheckName(r)
		switch name {
		case RowReceiptSignature, RowReceiptSignerAuthorized, RowDeliveryBinding:
			out = append(out, pinnedReceiptRow{
				row:     name,
				status:  r.Status,
				detail:  r.Detail,
				variant: r.DetailFields["variant"],
			})
		}
	}
	return out
}

func TestReceiptFormEdgeCasesPinned(t *testing.T) {
	payer := addressOf(testPayerKey).String()
	tx := hex0x(keccak256([]byte("fixture transaction (not a real transaction)")))
	bodyHash := hex.EncodeToString(keccak256([]byte("response body")))
	issuedAt := fxNow.Unix()

	// Valid signed envelopes for each EIP-712 receipt variant, using the same
	// keys and inputs as newFixture().
	v1Fix := newFixture()
	v1Sig := v1Fix.ReceiptSig

	v3186Fix := newFixture()
	v3186Fix.ReceiptVersion, v3186Fix.ReceiptVariant, v3186Fix.ReceiptResponseHash = 2, "3186", bodyHash
	v3186Fix.sign()
	v3186Sig := v3186Fix.ReceiptSig

	v3140Fix := newFixture()
	v3140Fix.ReceiptVersion, v3140Fix.ReceiptVariant, v3140Fix.ReceiptResponseHash = 2, "3140", bodyHash
	v3140Fix.sign()
	v3140Sig := v3140Fix.ReceiptSig

	// Signed v1 receipt with transaction omitted (defaults to "" in EIP-712).
	v1NoTxFix := newFixture()
	v1NoTxFix.ReceiptTx = ""
	v1NoTxFix.sign()
	v1NoTxSig := v1NoTxFix.ReceiptSig

	// Signed v2 #3186 receipt with responseHash and responseHashEncoding omitted.
	v3186NoHashFix := newFixture()
	v3186NoHashFix.ReceiptVersion, v3186NoHashFix.ReceiptVariant, v3186NoHashFix.ReceiptResponseHash = 2, "3186", ""
	v3186NoHashFix.sign()
	v3186NoHashSig := v3186NoHashFix.ReceiptSig

	// Signed v2 #3140 receipt with contentHash omitted and settlementUnbound omitted.
	v3140NoHashFix := newFixture()
	v3140NoHashFix.ReceiptVersion, v3140NoHashFix.ReceiptVariant, v3140NoHashFix.ReceiptResponseHash = 2, "3140", ""
	v3140NoHashFix.sign()
	v3140NoHashSig := v3140NoHashFix.ReceiptSig

	env := func(payloadJSON, sig string) []byte {
		return fmt.Appendf(nil, `{"format":"eip712","payload":%s,"signature":%s}`, payloadJSON, q(sig))
	}
	v1Base := fmt.Sprintf(`"version":1,"network":%s,"resourceUrl":%s,"payer":%s,"issuedAt":%d,"transaction":%s`,
		q(fxNetwork), q(fxURL), q(payer), issuedAt, q(tx))
	v3186Base := fmt.Sprintf(`"version":2,"network":%s,"resourceUrl":%s,"payer":%s,"issuedAt":%d,"transaction":%s,"responseHash":%s,"responseHashAlg":"sha256","responseHashEncoding":"raw"`,
		q(fxNetwork), q(fxURL), q(payer), issuedAt, q(tx), q(bodyHash))
	v3140Base := fmt.Sprintf(`"version":2,"network":%s,"resourceUrl":%s,"payer":%s,"issuedAt":%d,"transaction":%s,"commitmentId":"","settlementUnbound":false,"contentHash":%s,"contentHashAlg":"sha256","requestHash":"","receiptRef":""`,
		q(fxNetwork), q(fxURL), q(payer), issuedAt, q(tx), q(bodyHash))

	replaceMember := func(base, oldPart, newPart string) string {
		if !strings.Contains(base, oldPart) {
			t.Fatalf("missing %q in %s", oldPart, base)
		}
		return "{" + strings.Replace(base, oldPart, newPart, 1) + "}"
	}
	deleteMember := func(base, member string) string {
		for _, cand := range []string{"," + member, member + ","} {
			if strings.Contains(base, cand) {
				return "{" + strings.Replace(base, cand, "", 1) + "}"
			}
		}
		t.Fatalf("could not remove %q from %s", member, base)
		return ""
	}

	responseWithReceipt := func(rawReceipt string) []byte {
		return fmt.Appendf(nil,
			`{"success":true,"transaction":%s,"network":%s,"payer":%s,"extensions":{"offer-receipt":{"info":{"receipt":%s}}}}`,
			q(tx), q(fxNetwork), q(payer), rawReceipt)
	}

	const (
		varV1    = "v1"
		var3186  = "v2 #3186 " + pr3186Head
		var3140  = "v2 #3140 " + pr3140Head
		authPass = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8 is an authorized receipt signer"
		recPass  = "signer recovered: 0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
	)

	cases := []struct {
		name     string
		response []byte
		receipt  []byte
		want     []pinnedReceiptRow
	}{
		// ---- Form 1: EIP-712 v1 ----
		{
			name:    "v1/missing_version",
			receipt: env(deleteMember(v1Base, `"version":1`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.version is missing or not a number", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "payload.version is missing or not a number", ""},
			},
		},
		{
			name:    "v1/missing_network",
			receipt: env(deleteMember(v1Base, `"network":`+q(fxNetwork)), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.network is missing or not a string", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/missing_resourceUrl",
			receipt: env(deleteMember(v1Base, `"resourceUrl":`+q(fxURL)), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.resourceUrl is missing or not a string", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/missing_payer",
			receipt: env(deleteMember(v1Base, `"payer":`+q(payer)), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.payer is missing or not a string", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/missing_issuedAt",
			receipt: env(deleteMember(v1Base, fmt.Sprintf(`"issuedAt":%d`, issuedAt)), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.issuedAt is missing or not a number", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/missing_optional_transaction",
			receipt: env(deleteMember(v1Base, `"transaction":`+q(tx)), v1NoTxSig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, varV1},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/extra_member",
			receipt: env(`{`+v1Base+`,"extraText":"ignored","extraNumber":42}`, v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, varV1},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/wrong_type_number_for_network",
			receipt: env(replaceMember(v1Base, `"network":`+q(fxNetwork), `"network":84532`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.network is missing or not a string", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/wrong_type_number_for_transaction",
			receipt: env(replaceMember(v1Base, `"transaction":`+q(tx), `"transaction":123`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.transaction is not a string", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "v1/wrong_type_text_for_version",
			receipt: env(replaceMember(v1Base, `"version":1`, `"version":"1"`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.version is missing or not a number", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "payload.version is missing or not a number", ""},
			},
		},
		{
			name:    "v1/wrong_type_text_for_issuedAt",
			receipt: env(replaceMember(v1Base, fmt.Sprintf(`"issuedAt":%d`, issuedAt), fmt.Sprintf(`"issuedAt":"%d"`, issuedAt)), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.issuedAt is missing or not a number", varV1},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},

		// ---- Form 2: EIP-712 v2 #3186 ----
		{
			name:    "v2_3186/missing_network",
			receipt: env(deleteMember(v3186Base, `"network":`+q(fxNetwork)), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.network is missing or not a string", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash (raw) present; the response body octets are not held", var3186},
			},
		},
		{
			name:    "v2_3186/missing_issuedAt",
			receipt: env(deleteMember(v3186Base, fmt.Sprintf(`"issuedAt":%d`, issuedAt)), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.issuedAt is missing or not a number", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash (raw) present; the response body octets are not held", var3186},
			},
		},
		{
			name:    "v2_3186/missing_optional_responseHash",
			receipt: env(deleteMember(v3186Base, `"responseHash":`+q(bodyHash)), v3186NoHashSig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, var3186},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, var3186},
				{RowDeliveryBinding, adapter.NotPresent, "no hash in the receipt", var3186},
			},
		},
		{
			name:    "v2_3186/extra_member",
			receipt: env(`{`+v3186Base+`,"extraText":"ignored","extraNumber":42}`, v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, var3186},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash (raw) present; the response body octets are not held", var3186},
			},
		},
		{
			name:    "v2_3186/wrong_type_number_for_network",
			receipt: env(replaceMember(v3186Base, `"network":`+q(fxNetwork), `"network":84532`), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.network is missing or not a string", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash (raw) present; the response body octets are not held", var3186},
			},
		},
		{
			name:    "v2_3186/wrong_type_number_for_responseHash",
			receipt: env(replaceMember(v3186Base, `"responseHash":`+q(bodyHash), `"responseHash":123`), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.responseHash is not a string", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "no hash in the receipt", var3186},
			},
		},
		{
			name:    "v2_3186/wrong_type_number_for_responseHashEncoding",
			receipt: env(replaceMember(v3186Base, `"responseHashEncoding":"raw"`, `"responseHashEncoding":7`), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.responseHashEncoding is not a string", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash () present; the response body octets are not held", var3186},
			},
		},
		{
			name:    "v2_3186/wrong_type_text_for_version",
			receipt: env(replaceMember(v3186Base, `"version":2`, `"version":"2"`), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.version is missing or not a number", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "payload.version is missing or not a number", ""},
			},
		},
		{
			name:    "v2_3186/wrong_type_text_for_issuedAt",
			receipt: env(replaceMember(v3186Base, fmt.Sprintf(`"issuedAt":%d`, issuedAt), fmt.Sprintf(`"issuedAt":"%d"`, issuedAt)), v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.issuedAt is missing or not a number", var3186},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3186},
				{RowDeliveryBinding, adapter.NotPresent, "responseHash (raw) present; the response body octets are not held", var3186},
			},
		},

		// ---- Form 3: EIP-712 v2 #3140 ----
		{
			name:    "v2_3140/missing_payer",
			receipt: env(deleteMember(v3140Base, `"payer":`+q(payer)), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.payer is missing or not a string", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/missing_optional_contentHash_and_settlementUnbound",
			receipt: env(deleteMember(strings.TrimPrefix(strings.TrimSuffix(deleteMember(v3140Base, `"contentHash":`+q(bodyHash)), "}"), "{"), `"settlementUnbound":false`), v3140NoHashSig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, var3140},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, var3140},
				{RowDeliveryBinding, adapter.NotPresent, "no hash in the receipt", var3140},
			},
		},
		{
			name:    "v2_3140/extra_member",
			receipt: env(`{`+v3140Base+`,"extraText":"ignored","extraNumber":42}`, v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, var3140},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_number_for_resourceUrl",
			receipt: env(replaceMember(v3140Base, `"resourceUrl":`+q(fxURL), `"resourceUrl":42`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.resourceUrl is missing or not a string", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_number_for_contentHash",
			receipt: env(replaceMember(v3140Base, `"contentHash":`+q(bodyHash), `"contentHash":123`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.contentHash is not a string", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "no hash in the receipt", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_number_for_commitmentId",
			receipt: env(replaceMember(v3140Base, `"commitmentId":""`, `"commitmentId":99`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.commitmentId is not a string", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_text_for_settlementUnbound",
			receipt: env(replaceMember(v3140Base, `"settlementUnbound":false`, `"settlementUnbound":"false"`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.settlementUnbound is not a boolean", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_number_for_settlementUnbound",
			receipt: env(replaceMember(v3140Base, `"settlementUnbound":false`, `"settlementUnbound":1`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.settlementUnbound is not a boolean", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},
		{
			name:    "v2_3140/wrong_type_text_for_version",
			receipt: env(replaceMember(v3140Base, `"version":2`, `"version":"2"`), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.version is missing or not a number", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "payload.version is missing or not a number", ""},
			},
		},
		{
			name:    "v2_3140/wrong_type_text_for_issuedAt",
			receipt: env(replaceMember(v3140Base, fmt.Sprintf(`"issuedAt":%d`, issuedAt), fmt.Sprintf(`"issuedAt":"%d"`, issuedAt)), v3140Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "payload.issuedAt is missing or not a number", var3140},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", var3140},
				{RowDeliveryBinding, adapter.NotPresent, "contentHash (decoded entity body) present; the response body octets are not held", var3140},
			},
		},

		// ---- Form 4: JWS receipt (JSON envelope & raw compact octets) ----
		{
			name:    "jws/missing_signature",
			receipt: []byte(`{"format":"jws"}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "JWS receipts are not checked in v0", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established (JWS not checked)", ""},
				{RowDeliveryBinding, adapter.NotChecked, "JWS receipt not checked", ""},
			},
		},
		{
			name:    "jws/missing_format",
			receipt: []byte(`{"signature":"eyJhbGciOiJFUzI1NksiLCJraWQiOiJrIn0.e30.c2ln"}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, `format "" is not eip712 or jws`, ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "jws/extra_member",
			receipt: []byte(`{"format":"jws","signature":"eyJ.e30.c2ln","extra":"kept","extraNum":1}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "JWS receipts are not checked in v0", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established (JWS not checked)", ""},
				{RowDeliveryBinding, adapter.NotChecked, "JWS receipt not checked", ""},
			},
		},
		{
			name:    "jws/wrong_type_number_for_format",
			receipt: []byte(`{"format":123,"signature":"eyJ.e30.c2ln"}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, `format "" is not eip712 or jws`, ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "jws/wrong_type_number_for_signature",
			receipt: []byte(`{"format":"jws","signature":123}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "JWS receipts are not checked in v0", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established (JWS not checked)", ""},
				{RowDeliveryBinding, adapter.NotChecked, "JWS receipt not checked", ""},
			},
		},
		{
			name:    "jws/raw_compact_octets",
			receipt: []byte(`eyJhbGciOiJFUzI1NksiLCJraWQiOiJrIn0.e30.c2ln`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "JWS receipts are not checked in v0", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established (JWS not checked)", ""},
				{RowDeliveryBinding, adapter.NotChecked, "JWS receipt not checked", ""},
			},
		},

		// ---- Envelope-level, embedded-in-response, and unsupported-version forms ----
		{
			name:    "envelope/missing_payload",
			receipt: fmt.Appendf(nil, `{"format":"eip712","signature":%s}`, q(v1Sig)),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "an eip712 receipt needs payload and signature", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "envelope/missing_signature",
			receipt: fmt.Appendf(nil, `{"format":"eip712","payload":{%s}}`, v1Base),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "an eip712 receipt needs payload and signature", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "envelope/extra_member",
			receipt: fmt.Appendf(nil, `{"format":"eip712","payload":{%s},"signature":%s,"extra":"kept","extraNum":9}`, v1Base, q(v1Sig)),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, varV1},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "envelope/wrong_type_number_for_signature",
			receipt: fmt.Appendf(nil, `{"format":"eip712","payload":{%s},"signature":123}`, v1Base),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "an eip712 receipt needs payload and signature", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "envelope/wrong_type_number_for_payload",
			receipt: fmt.Appendf(nil, `{"format":"eip712","payload":123,"signature":%s}`, q(v1Sig)),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "an eip712 receipt needs payload and signature", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "envelope/wrong_type_text_for_payload",
			receipt: fmt.Appendf(nil, `{"format":"eip712","payload":"text","signature":%s}`, q(v1Sig)),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "an eip712 receipt needs payload and signature", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "unsupported/version_3",
			receipt: env(replaceMember(v1Base, `"version":1`, `"version":3`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "unsupported receipt: payload version 3", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "unsupported receipt: payload version 3", ""},
			},
		},
		{
			name:    "unsupported/version_1_float_token",
			receipt: env(replaceMember(v1Base, `"version":1`, `"version":1.0`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "unsupported receipt: payload version 1.0", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "unsupported receipt: payload version 1.0", ""},
			},
		},
		{
			name:    "unsupported/v2_neither_proposal",
			receipt: env(replaceMember(v1Base, `"version":1`, `"version":2`), v1Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "unsupported receipt: payload version 2 matching neither or both proposals (#3186, #3140)", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "unsupported receipt: payload version 2 matching neither or both proposals (#3186, #3140)", ""},
			},
		},
		{
			name:    "unsupported/v2_both_proposals",
			receipt: env(`{`+v3186Base+`,"contentHash":`+q(bodyHash)+`}`, v3186Sig),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.NotChecked, "unsupported receipt: payload version 2 matching neither or both proposals (#3186, #3140)", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "no signer established", ""},
				{RowDeliveryBinding, adapter.NotChecked, "unsupported receipt: payload version 2 matching neither or both proposals (#3186, #3140)", ""},
			},
		},
		{
			name:     "embedded/receipt_number_instead_of_object",
			response: responseWithReceipt(`123`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "receipt is not an object", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "receipt not readable", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:     "embedded/receipt_text_instead_of_object",
			response: responseWithReceipt(`"not-an-object"`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "receipt is not an object", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "receipt not readable", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:     "embedded/receipt_null_instead_of_object",
			response: responseWithReceipt(`null`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "receipt is not an object", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "receipt not readable", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:     "embedded/v1_extra_member",
			response: responseWithReceipt(string(env(`{`+v1Base+`,"extraText":"ignored"}`, v1Sig))),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Pass, recPass, varV1},
				{RowReceiptSignerAuthorized, adapter.Pass, authPass, varV1},
				{RowDeliveryBinding, adapter.NotChecked, "version 1 receipt: no content hash", varV1},
			},
		},
		{
			name:    "octets/duplicate_member_rejected",
			receipt: []byte(`{"format":"eip712","format":"eip712"}`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, `receipt octets: duplicate member "format"`, ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "receipt not readable", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
		{
			name:    "octets/truncated_json",
			receipt: []byte(`{"format":`),
			want: []pinnedReceiptRow{
				{RowReceiptSignature, adapter.Fail, "receipt octets: EOF", ""},
				{RowReceiptSignerAuthorized, adapter.NotChecked, "receipt not readable", ""},
				{RowDeliveryBinding, adapter.NotChecked, "receipt not readable", ""},
			},
		},
	}

	policy := fixturePolicy()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := receiptRowsOnly(CheckObjects(nil, tc.response, tc.receipt, policy))
			if len(got) != len(tc.want) {
				t.Fatalf("got %d receipt rows (%+v), want %d (%+v)", len(got), got, len(tc.want), tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("row %d:\n got  %+v\n want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}
