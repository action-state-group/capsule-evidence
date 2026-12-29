// SPDX-License-Identifier: Apache-2.0

package acp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/acp"
)

// TestWireEdgePins records present behaviour for edge-case wire shapes
// (non-object elements in settlement.wrapped, non-string entry fields,
// non-object settlement, JSON-RPC null error / missing result, and null
// kind-identifying members) on untouched main before replacing ijson.Obj with
// typed wire structs.
func TestWireEdgePins(t *testing.T) {
	ad := acp.Adapter{}

	token, err := os.ReadFile(filepath.Join("testdata", "delegate-payment-response.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(token)
	tokHex := hex.EncodeToString(sum[:])
	tokB64 := base64.RawURLEncoding.EncodeToString(token)

	t.Run("settlement.wrapped skips non-objects and non-string types", func(t *testing.T) {
		raw := []byte(`{"settlement":{"wrapped":[123,"bad",null,{"type":999},{"type":"acp.delegate-payment-response","digest_alg":"SHA-256","digest":"` + tokHex + `","content":"` + tokB64 + `"}]}}`)
		got := ad.Check(raw, adapter.TrustPolicy{})
		require.Len(t, got, 3)
		assert.Equal(t, adapter.Pass, got[0].Status)
		assert.Equal(t, adapter.Pass, got[1].Status)
		assert.Equal(t, acp.CheckDelegatePaymentSignature, adapter.CheckName(got[2]))
		assert.Equal(t, adapter.NotPresent, got[2].Status)
	})

	t.Run("settlement entry non-string digest_alg and non-object settlement", func(t *testing.T) {
		rawBadAlg := []byte(`{"settlement":{"wrapped":[{"type":"acp.delegate-payment-response","digest_alg":123,"digest":"` + tokHex + `","content":"` + tokB64 + `"}]}}`)
		got := ad.Check(rawBadAlg, adapter.TrustPolicy{})
		require.Len(t, got, 2)
		assert.Equal(t, adapter.NotChecked, got[0].Status)
		assert.Equal(t, `acp.delegate-payment-response: digest_alg "" is not SHA-256`, got[0].Detail)
		assert.Equal(t, adapter.NotPresent, got[1].Status)

		rawNumSettlement := []byte(`{"settlement":123}`)
		got = ad.Check(rawNumSettlement, adapter.TrustPolicy{})
		require.Len(t, got, 2)
		assert.Equal(t, adapter.Fail, got[0].Status)
		assert.Equal(t, "settlement.wrapped is missing or not an array", got[0].Detail)
		assert.Equal(t, adapter.NotPresent, got[1].Status)
	})

	t.Run("JSON-RPC null error member and missing result member", func(t *testing.T) {
		rawNullErr := []byte(`{"jsonrpc":"2.0","id":1,"error":null,"result":` + string(token) + `}`)
		got := ad.Check(rawNullErr, adapter.TrustPolicy{})
		require.Len(t, got, 2)
		assert.Equal(t, adapter.NotChecked, got[0].Status)
		assert.Equal(t, adapter.Fail, got[1].Status)
		assert.Equal(t, "a JSON-RPC error response carries no ACP object", got[1].Detail)

		rawNoResult := []byte(`{"jsonrpc":"2.0","id":1}`)
		got = ad.Check(rawNoResult, adapter.TrustPolicy{})
		require.Len(t, got, 2)
		assert.Equal(t, adapter.NotChecked, got[0].Status)
		assert.Equal(t, adapter.Fail, got[1].Status)
		assert.Equal(t, "JSON-RPC response: no result member", got[1].Detail)
	})

	t.Run("null kind-identifying members keep present dispatch", func(t *testing.T) {
		got := ad.Check([]byte(`{"type":null,"data":null}`), adapter.TrustPolicy{})
		require.Len(t, got, 3)
		assert.Equal(t, adapter.Fail, got[1].Status)
		assert.Contains(t, got[1].Detail, "order event body")
		assert.Equal(t, acp.CheckOrderEventHMAC, adapter.CheckName(got[2]))
		assert.Equal(t, adapter.NotPresent, got[2].Status)

		got = ad.Check([]byte(`{"checkout_session_id":null}`), adapter.TrustPolicy{})
		require.Len(t, got, 2)
		assert.Equal(t, adapter.Fail, got[1].Status)
		assert.Contains(t, got[1].Detail, "an ACP Order on its own")

		got = ad.Check([]byte(`{"order":null}`), adapter.TrustPolicy{})
		require.Len(t, got, 4)
		assert.Equal(t, adapter.Fail, got[1].Status)
		assert.Contains(t, got[1].Detail, "CheckoutSessionWithOrder")
		assert.Equal(t, acp.CheckCheckoutSessionSignature, adapter.CheckName(got[2]))
		assert.Equal(t, acp.CheckOrderSignature, adapter.CheckName(got[3]))
	})
}
