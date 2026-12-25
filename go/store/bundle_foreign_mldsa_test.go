// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func candidateKey(identity emit.SigningIdentity) cosekey.Key {
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
}

// mldsaForeign is an ML-DSA book of two records as a holder of its log
// received it.
func mldsaForeign(t *testing.T, identity emit.SigningIdentity) ([]ForeignRecord, []byte, []Record) {
	t.Helper()
	book := openConfig(t, mldsaConfig(t, newFixture(t, "book-a", 1), identity))
	mustAppend(t, book, observation("s", `{"n":1}`))
	mustAppend(t, book, observation("s", `{"n":2}`))
	return foreignOf(t, book)
}

// assertTrustedOnlyWith checks the bundle's record signatures are the
// caller's to trust only under keys. The bundle carries the keys, so AAC
// verifies the signatures with no key or a wrong one too, and says where the
// key came from; this package names those records.
func assertTrustedOnlyWith(t *testing.T, data []byte, keys []cosekey.Key, wrong cosekey.Key) {
	t.Helper()
	decoded, err := decodeJSON(data)
	require.NoError(t, err)
	for who, c := range map[string]struct {
		keys   []cosekey.Key
		source string
	}{
		"the signers' keys": {keys, aacbundle.KeyFromCaller},
		"a wrong key":       {[]cosekey.Key{wrong}, aacbundle.KeyFromBundle},
		"no key":            {nil, aacbundle.KeyFromBundle},
	} {
		strict := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: c.keys}})
		assert.Equal(t, aacbundle.VerdictValid, strict.Verdict, who)
		var untrusted []string
		for _, record := range strict.Records {
			assert.Equal(t, c.source, record.KeySource, who)
			if c.source == aacbundle.KeyFromBundle {
				untrusted = append(untrusted, FindingRecordSignerUntrusted+":"+record.CapsuleID)
			}
		}
		var public [][]byte
		for _, key := range c.keys {
			public = append(public, key.Pub)
		}
		verified, err := VerifyBundleWithKeys(data, public...)
		require.NoError(t, err, who)
		var named []string
		for _, finding := range verified.Findings {
			if strings.HasPrefix(finding, FindingRecordSignerUntrusted) {
				named = append(named, finding)
			}
		}
		assert.ElementsMatch(t, untrusted, named, who)
		for _, finding := range untrusted {
			id := strings.TrimPrefix(finding, FindingRecordSignerUntrusted+":")
			assert.Contains(t, verified.Findings, "producer_signature_unchecked:"+id, who)
		}
	}
}

func TestForeignBundleWithKeys(t *testing.T) {
	ctx := context.Background()
	for name, identity := range map[string]emit.SigningIdentity{
		"ML-DSA-65":           mldsaIdentity(t, 1),
		"ML-DSA-87":           mldsa87Identity(t, 2, false),
		"ML-DSA-87, CNSA 2.0": mldsa87Identity(t, 3, true),
	} {
		t.Run(name, func(t *testing.T) {
			records, statement, recs := mldsaForeign(t, identity)
			root := recs[0].RecordID
			key, wrong := candidateKey(identity), candidateKey(mldsaOther(t, identity))

			data, err := ForeignBundleWithKeys(ctx, statement, records, root, []cosekey.Key{key})
			require.NoError(t, err)
			assertTrustedOnlyWith(t, data, []cosekey.Key{key}, wrong)

			for who, keys := range map[string][]cosekey.Key{"a wrong key": {wrong}, "no key": nil} {
				_, err = ForeignBundleWithKeys(ctx, statement, records, root, keys)
				assert.ErrorIs(t, err, ErrInvalid, who)
				assert.ErrorContains(t, err, "no candidate key matches its kid", who)
			}
			_, err = ForeignBundle(ctx, statement, records, root)
			assert.ErrorIs(t, err, ErrInvalid)
			assert.ErrorContains(t, err, "ForeignBundleWithKeys")
		})
	}
}

// Every record is carried and checked, so a log with two ML-DSA signers needs
// both keys, not only the root's.
func TestForeignBundleWithKeysNeedsEverySigner(t *testing.T) {
	ctx := context.Background()
	first, second := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	records, statement, recs := mldsaForeign(t, first)
	var c struct {
		CapsuleID string `json:"capsule_id"`
	}
	require.NoError(t, json.Unmarshal(records[1].Capsule, &c))
	var err error
	records[1].Envelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: c.CapsuleID, JSON: records[1].Capsule}, second)
	require.NoError(t, err)
	root := recs[0].RecordID
	both := []cosekey.Key{candidateKey(first), candidateKey(second)}

	data, err := ForeignBundleWithKeys(ctx, statement, records, root, both)
	require.NoError(t, err)
	assertTrustedOnlyWith(t, data, both, candidateKey(mldsaIdentity(t, 99)))

	_, err = ForeignBundleWithKeys(ctx, statement, records, root, []cosekey.Key{candidateKey(first)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, c.CapsuleID)
}

// A key that resolves the envelope does not excuse a signature that is wrong.
func TestForeignBundleWithKeysRefusesABadSignature(t *testing.T) {
	identity := mldsaIdentity(t, 1)
	records, statement, recs := mldsaForeign(t, identity)
	records[1].Envelope[len(records[1].Envelope)-1] ^= 1
	_, err := ForeignBundleWithKeys(context.Background(), statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(identity)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "does not verify")
}

// An envelope of another record is refused as such, not as a missing key.
func TestForeignBundleReportsAnotherRecordsEnvelope(t *testing.T) {
	identity := mldsaIdentity(t, 1)
	records, statement, recs := mldsaForeign(t, identity)
	var err error
	// Signed over the first record's id, by a key that is not given.
	records[1].Envelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: recs[0].RecordID, JSON: records[0].Capsule}, mldsaIdentity(t, 2))
	require.NoError(t, err)
	_, err = ForeignBundleWithKeys(context.Background(), statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(identity)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "does not verify")
}

// An Ed25519 log needs no key, and one it does not need changes nothing.
func TestForeignBundleWithKeysLeavesEd25519Alone(t *testing.T) {
	ctx := context.Background()
	records, statement, recs := foreignOf(t, checkpointedBook(t, "foreign", 7))
	want, err := ForeignBundle(ctx, statement, records, recs[0].RecordID)
	require.NoError(t, err)
	got, err := ForeignBundleWithKeys(ctx, statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(mldsaIdentity(t, 1))})
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
