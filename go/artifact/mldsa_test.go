// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	"github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func mldsaRecord(t *testing.T, params mldsa.Parameters, cnsa2 bool) (artifact.Record, []byte, []byte) {
	t.Helper()
	identity := func() emit.SigningIdentity {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		build := emit.NewMLDSA65SigningIdentity
		if params == mldsa.MLDSA87() {
			build = emit.NewMLDSA87SigningIdentity
		}
		id, err := build(key)
		require.NoError(t, err)
		if cnsa2 {
			id, err = id.WithCNSA2()
			require.NoError(t, err)
		}
		return id
	}
	signer, other := identity(), identity()
	record, _ := testutil.Record(t, "mldsa")
	envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: record.CapsuleID, JSON: record.Capsule}, signer)
	require.NoError(t, err)
	record.ProducerEnvelope = envelope
	return record, signer.PublicKey(), other.PublicKey()
}

func TestMLDSARecords(t *testing.T) {
	for _, test := range []struct {
		name   string
		params mldsa.Parameters
		cnsa2  bool
	}{{"ML-DSA-65", mldsa.MLDSA65(), false}, {"ML-DSA-87", mldsa.MLDSA87(), false}, {"ML-DSA-87 CNSA 2.0", mldsa.MLDSA87(), true}} {
		t.Run(test.name, func(t *testing.T) {
			record, key, other := mldsaRecord(t, test.params, test.cnsa2)
			ed, _, err := ed25519.GenerateKey(nil)
			require.NoError(t, err)

			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(key))
			require.NoError(t, err)
			_, err = artifact.Verify(record, nil, artifact.AnySigner(), artifact.ResolveKeys(key))
			require.NoError(t, err)

			_, err = artifact.Verify(record, []ed25519.PublicKey{ed})
			assert.ErrorIs(t, err, artifact.ErrInvalid, "no key to resolve the signature")
			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(other))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "wrong key")
			_, err = artifact.Verify(record, []ed25519.PublicKey{ed}, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner, "a resolving key authorizes nothing")
			var untrusted *artifact.UntrustedSignerError
			require.ErrorAs(t, err, &untrusted)
			assert.Equal(t, record.CapsuleID, untrusted.CapsuleID)
			assert.Equal(t, map[mldsa.Parameters]int64{mldsa.MLDSA65(): -49, mldsa.MLDSA87(): -50}[test.params], untrusted.Alg)
			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(untrusted.PublicKey))
			assert.NoError(t, err, "the key is given in the form TrustMLDSA takes")
			_, err = artifact.Verify(record, nil, artifact.AnySigner(), artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(make([]byte, 1312)))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "ML-DSA-44")
		})
	}
}

func TestMLDSAStoreWritesAndReopens(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	open := func() *jsonl.Store {
		store, err := jsonl.New(path, "ns", nil, artifact.TrustMLDSA(key))
		require.NoError(t, err)
		require.NoError(t, store.Init(ctx))
		return store
	}
	require.NoError(t, open().Put(ctx, record))
	got, err := open().Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
}

const storedKeyName = "producer_public_key"

func withStoredKey(record artifact.Record, a artifact.Artifact) artifact.Record {
	a.Name = storedKeyName
	record.Artifacts = append(append([]artifact.Artifact(nil), record.Artifacts...), a)
	return record
}

func present(key []byte) artifact.Artifact {
	return artifact.Artifact{Content: key, State: artifact.Present}
}

func TestResolveStoredKeys(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			record, key, other := mldsaRecord(t, params, false)
			ed, _, err := ed25519.GenerateKey(nil)
			require.NoError(t, err)
			trusted := []ed25519.PublicKey{ed}
			on := artifact.ResolveStoredKeys()
			good := withStoredKey(record, present(key))
			wrong := withStoredKey(record, present(other))

			_, err = artifact.Verify(good, nil, on, artifact.AnySigner())
			require.NoError(t, err)
			_, err = artifact.Verify(good, nil, on, artifact.TrustMLDSA(key))
			require.NoError(t, err)
			_, err = artifact.Verify(good, trusted, on)
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner, "a stored key authorizes nothing")
			_, err = artifact.Verify(good, trusted, on, artifact.TrustMLDSA(other))
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)

			_, err = artifact.Verify(wrong, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "the right key never covers a wrong stored one")
			assert.NotErrorIs(t, err, artifact.ErrCorrupt)
			otherSum := sha256.Sum256(other)
			wrongMatching := withStoredKey(record, artifact.Artifact{Content: other, State: artifact.Present, ContentSHA256: hex.EncodeToString(otherSum[:])})
			_, err = artifact.Verify(wrongMatching, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "wrong stored key with matching digest stays invalid")
			assert.NotErrorIs(t, err, artifact.ErrCorrupt)
			keySum := sha256.Sum256(key)
			keyDigest := hex.EncodeToString(keySum[:])
			flipped := append([]byte(nil), key...)
			flipped[0] ^= 0x01
			corruptKey := withStoredKey(record, artifact.Artifact{Content: flipped, State: artifact.Present, ContentSHA256: keyDigest})
			for _, opts := range [][]artifact.Option{{on, artifact.AnySigner()}, {on, artifact.TrustMLDSA(key)}} {
				_, err = artifact.Verify(corruptKey, nil, opts...)
				assert.ErrorIs(t, err, artifact.ErrCorrupt, "bit-flipped stored key")
				assert.NotErrorIs(t, err, artifact.ErrInvalid)
				assert.NotErrorIs(t, err, artifact.ErrUntrustedSigner)
			}
			wrongDigest := withStoredKey(record, artifact.Artifact{Content: key, State: artifact.Present, ContentSHA256: strings.Repeat("0", 64)})
			_, err = artifact.Verify(wrongDigest, trusted, on)
			assert.ErrorIs(t, err, artifact.ErrCorrupt, "valid untrusted stored key with wrong digest")
			assert.NotErrorIs(t, err, artifact.ErrInvalid)
			assert.NotErrorIs(t, err, artifact.ErrUntrustedSigner)
			boundWrongDigest := withStoredKey(record, artifact.Artifact{Content: key, Binding: artifact.PayloadDigest, State: artifact.Present, ContentSHA256: strings.Repeat("0", 64)})
			_, err = artifact.Verify(boundWrongDigest, trusted, on, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "bound stored key with wrong digest stays invalid")
			assert.NotErrorIs(t, err, artifact.ErrCorrupt)
			dupWrongDigest := withStoredKey(wrongDigest, present(key))
			_, err = artifact.Verify(dupWrongDigest, trusted, on, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "duplicate stored key with wrong digest stays invalid")
			assert.NotErrorIs(t, err, artifact.ErrCorrupt)
			_, err = artifact.Verify(withStoredKey(record, present([]byte("short"))), nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(withStoredKey(record, present(make([]byte, 32))), nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "an Ed25519-sized stored key resolves nothing")

			// Only a present, unbound artifact is a stored key.
			bound := withStoredKey(record, artifact.Artifact{Content: key, Binding: artifact.PayloadDigest, State: artifact.Present})
			_, err = artifact.Verify(bound, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "a bound key is refused, not skipped")
			_, err = artifact.Verify(bound, trusted, on, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(withStoredKey(wrong, present(key)), trusted, on)
			assert.ErrorIs(t, err, artifact.ErrInvalid, "two stored keys")
			purged := withStoredKey(record, artifact.Artifact{State: artifact.Purged, ContentSHA256: strings.Repeat("0", 64)})
			_, err = artifact.Verify(purged, nil, on, artifact.TrustMLDSA(key))
			require.NoError(t, err, "a purged key falls back to the caller's")
			_, err = artifact.Verify(purged, nil, on, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable, "no stored key and none supplied")
			_, err = artifact.Verify(purged, nil, on, artifact.AnySigner(), artifact.ResolveKeys(other))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable, "a supplied key that is another signer's matches no kid: could not check")
			assert.ErrorContains(t, err, "no supplied key matches")
			// A key that does match the kid but a signature that fails is invalid, not unresolved.
			broken := purged
			broken.ProducerEnvelope = append([]byte(nil), purged.ProducerEnvelope...)
			broken.ProducerEnvelope[len(broken.ProducerEnvelope)-1] ^= 0xff
			_, err = artifact.Verify(broken, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable, "a matching key with a failing signature stays invalid")
			// An altered capsule is invalid whatever key is held.
			altered := purged
			altered.Capsule = append([]byte(nil), purged.Capsule...)
			altered.Capsule[len(altered.Capsule)/2] ^= 0x01
			_, err = artifact.Verify(altered, nil, on, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable, "an altered capsule stays invalid")
			_, err = artifact.Verify(wrong, nil, on, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable, "a wrong stored key stays invalid")
			never := withStoredKey(record, artifact.Artifact{State: artifact.NeverRetained})
			_, err = artifact.Verify(never, nil, on, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable, "a key never retained is not held either")
			_, err = artifact.Verify(never, nil, on, artifact.AnySigner(), artifact.ResolveKeys(other))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable, "a key never retained plus another signer's key is not checked either")
			// A malformed artifact is not a key that is merely missing, nor only an untrusted signer.
			for name, bad := range map[string]artifact.Artifact{
				"present without content":     {State: artifact.Present},
				"unknown state":               {State: "gone"},
				"purged with content":         {State: artifact.Purged, Content: key, ContentSHA256: strings.Repeat("0", 64)},
				"purged without digest":       {State: artifact.Purged},
				"purged with invalid digest":  {State: artifact.Purged, ContentSHA256: "not-a-digest"},
				"never-retained with content": {State: artifact.NeverRetained, Content: key},
				"never-retained with digest":  {State: artifact.NeverRetained, ContentSHA256: strings.Repeat("0", 64)},
			} {
				_, err = artifact.Verify(withStoredKey(record, bad), nil, on, artifact.AnySigner())
				assert.ErrorIs(t, err, artifact.ErrInvalid, name)
				assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable, name)
				_, err = artifact.Verify(withStoredKey(record, bad), trusted, on, artifact.ResolveKeys(key))
				assert.ErrorIs(t, err, artifact.ErrInvalid, name)
				assert.NotErrorIs(t, err, artifact.ErrUntrustedSigner, name)
				assert.NotErrorIs(t, err, artifact.ErrKeyUnresolvable, name)
			}

			// Off by default: the stored key is an ordinary attachment.
			_, err = artifact.Verify(good, nil, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(wrong, nil, artifact.TrustMLDSA(key))
			require.NoError(t, err)
		})
	}
}

func TestResolveStoredKeysOtherRecords(t *testing.T) {
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	on := artifact.ResolveStoredKeys()

	edRecord, edKey := testutil.Record(t, "ed")
	_, err := artifact.Verify(withStoredKey(edRecord, present(key)), []ed25519.PublicKey{edKey}, on)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "a stored key beside an Ed25519 envelope")
	_, err = artifact.Verify(edRecord, []ed25519.PublicKey{edKey}, on)
	require.NoError(t, err)

	unsigned := record
	unsigned.Class, unsigned.ProducerEnvelope = artifact.ClassUnsignedCapsule, nil
	admit := artifact.Admit(artifact.ClassUnsignedCapsule)
	_, err = artifact.Verify(unsigned, []ed25519.PublicKey{edKey}, on, admit)
	require.NoError(t, err)
	for _, a := range []artifact.Artifact{present(key), {State: artifact.Purged, ContentSHA256: strings.Repeat("0", 64)}} {
		_, err = artifact.Verify(withStoredKey(unsigned, a), []ed25519.PublicKey{edKey}, on, admit)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
	}
}

func TestResolveStoredKeysSQLStore(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	record = withStoredKey(record, present(key))
	ed, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ledger.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	open := func(trusted []ed25519.PublicKey, opts ...artifact.Option) *sqlite.Store {
		store, err := sqlite.New(db, "ns", trusted, opts...)
		require.NoError(t, err)
		require.NoError(t, store.Init(ctx))
		return store
	}
	require.NoError(t, open(nil, artifact.TrustMLDSA(key)).Put(ctx, record))

	_, err = open(nil, artifact.AnySigner()).Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "option off")
	reader := open(nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	got, err := reader.Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
	unlisted := open([]ed25519.PublicKey{ed}, artifact.ResolveStoredKeys())
	_, err = unlisted.Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)

	require.NoError(t, unlisted.Purge(ctx, record.CapsuleID))
	assert.ErrorIs(t, reader.Put(ctx, record), artifact.ErrInvalid, "the purged record no longer verifies")
	_, err = reader.Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "the stored key was purged")
	keyed := open(nil, artifact.TrustMLDSA(key), artifact.ResolveStoredKeys())
	_, err = keyed.Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.ErrorIs(t, keyed.Put(ctx, record), artifact.ErrPurged)
}

func TestResolveStoredKeysJSONLPutAfterPurge(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	record = withStoredKey(record, present(key))
	store, err := jsonl.New(filepath.Join(t.TempDir(), "artifacts.jsonl"), "ns", nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	require.NoError(t, err)
	require.NoError(t, store.Init(ctx))
	require.NoError(t, store.Put(ctx, record))
	require.NoError(t, store.Put(ctx, record))
	require.NoError(t, store.Purge(ctx, record.CapsuleID))
	assert.ErrorIs(t, store.Put(ctx, record), artifact.ErrInvalid, "the purged record no longer verifies")
}
