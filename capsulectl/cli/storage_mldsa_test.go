// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mldsaIdentity is a fresh ML-DSA-65 identity and the COSE_Key a profile
// lists to trust it.
func mldsaIdentity(t *testing.T) (emit.SigningIdentity, string) {
	t.Helper()
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(private)
	require.NoError(t, err)
	return identity, coseKey(t, "mldsa65", hex.EncodeToString(identity.PublicKey()))
}

func fixtureRequest(t *testing.T) Request {
	t.Helper()
	r, err := ParseRequest(requestFixture(t))
	require.NoError(t, err)
	return r
}

// initialized saves p over a fresh store of the given type and opens it.
func initialized(t *testing.T, p Profile) *Target {
	t.Helper()
	require.NoError(t, SaveProfile(p, false))
	setup, err := OpenTarget(t.Context(), p, UseInitialization)
	require.NoError(t, err)
	require.NoError(t, setup.Close())
	target, err := OpenTarget(t.Context(), p, UsePublication)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, target.Close()) })
	return target
}

func sqliteProfile(t *testing.T) Profile {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type = "sqlite"
	p.Connection.Database = filepath.Join(t.TempDir(), "store.db")
	return p
}

// checkStoreTrust puts and reads one ML-DSA record through the artifact store
// of p under each trust list.
func checkStoreTrust(t *testing.T, p Profile) {
	t.Helper()
	identity, listed := mldsaIdentity(t)
	_, other := mldsaIdentity(t)
	record, err := SealWith(fixtureRequest(t), identity)
	require.NoError(t, err)

	p.TrustedKeys, p.TrustedCOSEKeys = nil, []string{listed}
	setup, err := OpenTarget(t.Context(), p, UseInitialization)
	require.NoError(t, err)
	require.NoError(t, setup.Close())

	open := func(p Profile) *Target {
		target, err := OpenTarget(t.Context(), p, UseArtifacts)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, target.Close()) })
		return target
	}
	right := open(p)
	require.NoError(t, right.Artifacts.Put(t.Context(), record))
	got, err := right.Artifacts.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)

	wrong := p
	wrong.TrustedCOSEKeys = []string{other}
	target := open(wrong)
	assert.Error(t, target.Artifacts.Put(t.Context(), record))
	_, err = target.Artifacts.Get(t.Context(), record.CapsuleID)
	assert.Error(t, err)

	// An Ed25519 list alone, as before this key list was read.
	none := p
	ed, _ := profileFixture(t)
	none.TrustedKeys, none.TrustedCOSEKeys = ed.TrustedKeys, nil
	target = open(none)
	assert.Error(t, target.Artifacts.Put(t.Context(), record))
	_, err = target.Artifacts.Get(t.Context(), record.CapsuleID)
	assert.Error(t, err)

	// Neither list: refused as before.
	neither := p
	neither.TrustedCOSEKeys = nil
	_, err = OpenTarget(t.Context(), neither, UseArtifacts)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "artifact operations require producer trusted_keys")
}

func TestArtifactStoresTrustTheProfilesCOSEKeys(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { checkStoreTrust(t, sqliteProfile(t)) })
	t.Run("jsonl", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := profileFixture(t)
		p.Type, p.LogID = "jsonl", ""
		p.Connection.Database = filepath.Join(t.TempDir(), "store")
		checkStoreTrust(t, p)
	})
	t.Run("mysql", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := mysqlProfile(t)
		checkStoreTrust(t, p)
	})
}

func TestMLDSARecordThroughAppendVerifyAndBundle(t *testing.T) {
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed}
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)

	record, err := SealWith(fixtureRequest(t), identity)
	require.NoError(t, err)
	raw, err := json.Marshal(record)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "capsule.json")
	require.NoError(t, os.WriteFile(file, raw, 0o600))
	out, err := invoke(t, "", "cll", "append", "--capsule", file, "--profile", p.Name)
	require.NoError(t, err, out)
	out, err = invoke(t, "", "get", "--capsule-id", record.CapsuleID, "--profile", p.Name)
	require.NoError(t, err, out)
	out, err = invoke(t, "", "verify", "--profile", p.Name)
	require.NoError(t, err, out)
	out, err = invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err, out)

	for _, command := range []string{"bundle", "disclose"} {
		path := filepath.Join(t.TempDir(), command+".json")
		out, err = invoke(t, "", command, "--root", record.CapsuleID, "--out", path, "--profile", p.Name)
		require.NoError(t, err, out)
		out, err = invoke(t, "", "verify", "--bundle", path, "--profile", p.Name)
		require.NoError(t, err, out)
	}

	// result build reads the log's records the same way, and countersign request --root
	// builds a bundle; both get past the record's signature.
	target, err := OpenTarget(t.Context(), p, UseRead)
	require.NoError(t, err)
	entries, err := target.Log.ScanEntries(t.Context(), 0, 100)
	require.NoError(t, err)
	var leaves [][]byte
	for _, entry := range entries {
		leaves = append(leaves, entry.Value)
	}
	_, cose, err := profileTrust(target.Profile)
	require.NoError(t, err)
	_, overlay, err := disclosures(t.Context(), target.Artifacts, leaves, "selected", BundleOptions{CandidateKeys: cose})
	require.NoError(t, err)
	assert.NotEmpty(t, overlay)
	assert.Contains(t, overlay, record.CapsuleID, "the ML-DSA record's disclosed payload is resolved as result build reads it")
	require.NoError(t, target.Close())
	_, err = invoke(t, "", "countersign", "request", "--service", "https://countersign.invalid", "--window", "2026-W50", "--root", record.CapsuleID, "--profile", p.Name)
	require.Error(t, err)
	assert.Contains(t, SafeError(err), "--out is required")

	// Without the key the same store refuses the record.
	_, other := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{other}
	require.NoError(t, SaveProfile(p, true))
	out, err = invoke(t, "", "cll", "append", "--capsule", file, "--profile", p.Name)
	assert.Error(t, err, out)
	out, err = invoke(t, "", "verify", "--profile", p.Name)
	assert.Error(t, err, out)
	out, err = invoke(t, "", "bundle", "--root", record.CapsuleID, "--out", filepath.Join(t.TempDir(), "no.json"), "--profile", p.Name)
	assert.Error(t, err, out)
}

// failOnce refuses the first append, after the artifact write.
type failOnce struct {
	cll.Backend
	failed bool
}

func (l *failOnce) Append(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
	if !l.failed {
		l.failed = true
		return cll.AppendResult{}, errors.New("simulated append failure")
	}
	return l.Backend.Append(ctx, input)
}

func TestPublishWithRetryKeepsTheStoredEnvelope(t *testing.T) {
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	other, otherListed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed, otherListed}
	target := initialized(t, p)
	target.Log = &failOnce{Backend: target.Log}
	request := fixtureRequest(t)

	first, err := target.PublishWith(t.Context(), request, identity)
	require.ErrorIs(t, err, ErrPending)
	stored, err := target.Artifacts.Get(t.Context(), first.CapsuleID)
	require.NoError(t, err)

	_, err = target.PublishWith(t.Context(), request, other)
	assert.ErrorIs(t, err, artifact.ErrConflict, "another signer")
	changed := request
	changed.Artifacts = []artifact.Artifact{{Name: "note", State: artifact.Present, Content: []byte("added")}}
	_, err = target.PublishWith(t.Context(), changed, identity)
	assert.ErrorIs(t, err, artifact.ErrConflict, "changed originals")

	second, err := target.PublishWith(t.Context(), request, identity)
	require.NoError(t, err)
	assert.Equal(t, first.CapsuleID, second.CapsuleID)
	assert.Equal(t, "appended", second.State)
	again, err := target.Artifacts.Get(t.Context(), first.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, stored.ProducerEnvelope, again.ProducerEnvelope)

	require.NoError(t, target.Artifacts.Purge(t.Context(), first.CapsuleID))
	_, err = target.PublishWith(t.Context(), request, identity)
	assert.Error(t, err, "a purged original is not written back")
}

func TestPublishWithConcurrentAttemptsAgree(t *testing.T) {
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed}
	target := initialized(t, p)
	request := fixtureRequest(t)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = target.PublishWith(t.Context(), request, identity)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		assert.NoError(t, err)
	}
}

func TestPublishWithRefusesAnUnlistedIdentity(t *testing.T) {
	p := sqliteProfile(t)
	identity, _ := mldsaIdentity(t)
	target := initialized(t, p)
	_, err := target.PublishWith(t.Context(), fixtureRequest(t), identity)
	assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	assert.Equal(t, "own_key_untrusted", errorCause(err))
}

// ownedRecorder is a plugin log that notes whether it was asked to publish.
type ownedRecorder struct {
	OwnedLog
	called bool
}

func (o *ownedRecorder) PublishWith(context.Context, Request, emit.SigningIdentity) (Publication, error) {
	o.called = true
	return Publication{}, nil
}

func TestPublishWithOnAPluginLogChecksTheProfilesTrust(t *testing.T) {
	identity, listed := mldsaIdentity(t)
	p, _ := profileFixture(t)
	owned := &ownedRecorder{}
	target := &Target{Profile: p, Owned: owned}
	_, err := target.PublishWith(t.Context(), fixtureRequest(t), identity)
	require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	assert.False(t, owned.called)

	target.Profile.TrustedCOSEKeys = []string{listed}
	_, err = target.PublishWith(t.Context(), fixtureRequest(t), identity)
	require.NoError(t, err)
	assert.True(t, owned.called)
}

func TestGetCapsuleWithKeys(t *testing.T) {
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed}
	target := initialized(t, p)
	pub, err := target.PublishWith(t.Context(), fixtureRequest(t), identity)
	require.NoError(t, err)
	keys, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	require.NoError(t, err)
	capsule, err := GetCapsuleWithKeys(t.Context(), target.Artifacts, pub.CapsuleID, keys)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(identity.KeyID()), capsule["key_id"])
	_, err = GetCapsule(t.Context(), target.Artifacts, pub.CapsuleID)
	assert.Error(t, err)
}

// The declared key is the producer's countersigning key, so a bundle of
// ML-DSA records still declares it: leaving it out would let a
// countersignature by that key read as independent.
func TestMLDSABundleStillDeclaresTheProducerKey(t *testing.T) {
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed}
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), p, UsePublication)
	require.NoError(t, err)
	pub, err := target.PublishWith(t.Context(), fixtureRequest(t), identity)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	out, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err, out)
	path := filepath.Join(t.TempDir(), "bundle.json")
	out, err = invoke(t, "", "bundle", "--root", pub.CapsuleID, "--out", path, "--profile", p.Name)
	require.NoError(t, err, out)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	bundle, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	declared, ok := DeclaredProducerKey(bundle)
	require.True(t, ok)
	assert.Equal(t, p.TrustedKeys[0], hex.EncodeToString(declared))
}
