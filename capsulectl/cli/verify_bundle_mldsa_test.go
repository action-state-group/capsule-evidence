// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	vector65 = "mldsa65-kid-sha256-keyid-sha256-signer"
	vector87 = "mldsa87-kid-sha384-keyid-sha384-signer"
)

type oneRecord struct{ capsule, envelope []byte }

func (r oneRecord) GetRecord(context.Context, string) ([]byte, []byte, error) {
	return r.capsule, r.envelope, nil
}

// mldsaBundle is a whole Evidence Bundle, VALID under its signer's key, around
// the one record of an AAC ML-DSA record vector. The case returned lists only
// that key.
func mldsaBundle(t *testing.T, name string) (map[string]interface{}, mldsaCase) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	return mldsaBundleSigned(t, name, signer)
}

// mldsaBundleSigned is mldsaBundle with the log's checkpoint signed by signer;
// checkpointKeys are the signers the build needs to read an ML-DSA one.
func mldsaBundleSigned(t *testing.T, name string, signer checkpoint.Signer, checkpointKeys ...checkpoint.TrustedSigner) (map[string]interface{}, mldsaCase) {
	t.Helper()
	c := mldsaVector(t, name)
	record, err := DecodeBundleJSON(c.Record)
	require.NoError(t, err)
	id := record["capsule_id"].(string)
	envelope, err := hex.DecodeString(record["signature"].(string))
	require.NoError(t, err)
	delete(record, "signature")
	delete(record, "key_id")
	capsule, err := canonical.JCS(record)
	require.NoError(t, err)

	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	leaf, err := hex.DecodeString(id)
	require.NoError(t, err)
	_, err = log.Append(t.Context(), cll.AppendInput{Value: leaf, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig("test-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	// A signer vector lists another key first, then the signer's.
	require.Len(t, c.Keys, 2)
	c.Keys = c.Keys[1:]
	keys, err := ParseCOSEKeys(c.Keys)
	require.NoError(t, err)
	built, err := aacbundle.BuildEvidenceBundle(t.Context(), aacbundle.ProofSourceFromCLL(log, oneRecord{capsule, envelope}),
		aacbundle.BuildOptions{Root: id, IntervalFrom: 1, CandidateKeys: keys, CheckpointKeys: checkpointKeys})
	require.NoError(t, err)
	encoded, err := json.Marshal(built)
	require.NoError(t, err)
	value, err := DecodeBundleJSON(encoded)
	require.NoError(t, err)
	return value, c
}

// withoutRecordKeys drops the keys the bundle carries (record-keys/v1), so a
// signature no caller key resolves is unchecked.
func withoutRecordKeys(t *testing.T, value map[string]interface{}) map[string]interface{} {
	t.Helper()
	extensions, _ := value["extensions"].(map[string]interface{})
	require.Contains(t, extensions, aacbundle.RecordKeysKind)
	delete(extensions, aacbundle.RecordKeysKind)
	if len(extensions) == 0 {
		delete(value, "extensions")
	}
	return value
}

const untrustedSigner = "the signatures match the key the bundle carries; that key is not one you trust yet; get the producer's key from the producer, not from this file, and give it with --trusted-cose-key <hex COSE_Key>"

// assertSigner checks report names its one ML-DSA record's signer.
func assertSigner(t *testing.T, report map[string]interface{}, source, trust, label string) {
	t.Helper()
	signers, _ := report["record_signers"].(map[string]interface{})
	require.Len(t, signers, 1, label)
	for _, signer := range signers {
		assert.Equal(t, map[string]interface{}{"key_source": source, "producer_trust": trust}, signer, label)
	}
}

// A capsule id carried twice, verified under the caller's key once and the
// bundle's once, is never reported trusted, in either order. Each composed
// member is assessed on its own result, and untrusted signatures are counted by
// the signature, not the id.
func TestARepeatedRecordIsNeverTrustedOnACarriedKey(t *testing.T) {
	caller := aacbundle.RecordResult{CapsuleID: "id", KeySource: aacbundle.KeyFromCaller}
	carried := aacbundle.RecordResult{CapsuleID: "id", KeySource: aacbundle.KeyFromBundle}
	value := map[string]interface{}{"records": []interface{}{
		map[string]interface{}{"capsule_id": "id", "signature": "aa"},
		map[string]interface{}{"capsule_id": "id", "signature": "bb"},
	}}
	for name, records := range map[string][]aacbundle.RecordResult{
		"caller first": {caller, carried},
		"bundle first": {carried, caller},
	} {
		env := &bundlecore.AssessEnv{}
		signers := env.NoteKeySources(value, aacbundle.StrictResult{Records: records})
		assert.Equal(t, bundlecore.RecordSigner{KeySource: aacbundle.KeyFromBundle, ProducerTrust: "not_performed: no trusted key"}, signers["id"], name)
		assert.Len(t, env.Untrusted, 2, name)
		// A sibling verified under the caller's key keeps its own report.
		sibling := env.NoteKeySources(value, aacbundle.StrictResult{Records: []aacbundle.RecordResult{caller}})
		assert.Equal(t, "passed", sibling["id"].ProducerTrust, name)
		assert.Len(t, env.Untrusted, 2, name)
	}
}

// composedAround is a VALID Ed25519 bundle carrying a composed/v1 block with
// one member per given bundle (at most two), joined by joins.
func composedAround(t *testing.T, joins []interface{}, members ...map[string]interface{}) map[string]interface{} {
	t.Helper()
	outer := producedValue(t)
	var observers, carried []interface{}
	ids := []string{"a", "b"}
	for i, body := range members {
		digest, err := aacbundle.BundleDigest(body)
		require.NoError(t, err)
		id := ids[i]
		observers = append(observers, map[string]interface{}{"id": id, "role": "party", "custody_domain": id})
		carried = append(carried, map[string]interface{}{"id": id, "observer": id, "request_digest": body["root"], "outcome": "artifact", "digest": digest, "bundle": body})
	}
	block := map[string]interface{}{"observers": observers, "members": carried, "joins": joins,
		// Replaced below: the digest does not cover itself.
		"composed_digest": outer["root"]}
	digest, err := aacbundle.ComposedDigest(block)
	require.NoError(t, err)
	block["composed_digest"] = digest
	outer["extensions"] = map[string]interface{}{aacbundle.ComposedKind: block}
	return outer
}

func producedValue(t *testing.T) map[string]interface{} {
	t.Helper()
	profile, key := profileFixture(t)
	store, log, root := checkpointedStore(t, key, profile.LogID)
	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root, ClosureDepth: 2, Payloads: "none"})
	require.NoError(t, err)
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	value, err := DecodeBundleJSON(encoded)
	require.NoError(t, err)
	return value
}

func verifyBundleWith(t *testing.T, path string, args ...string) (map[string]interface{}, string, error) {
	t.Helper()
	out, err := invoke(t, "", append([]string{"verify", "--bundle", path}, args...)...)
	var result map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	message := ""
	if err != nil {
		message = err.Error()
	}
	return result, message, err
}

func saveKeyProfile(t *testing.T, cose ...string) {
	t.Helper()
	p, _ := profileFixture(t)
	p.TrustedCOSEKeys = cose
	require.NoError(t, SaveProfile(p, false))
}

const oneUnchecked = "1 record signature was not checked: no key given with --trusted-cose-key or the profile matches it; give the producer's key with --trusted-cose-key <hex COSE_Key>"

func TestVerifyBundleChecksMLDSARecordsUnderTheGivenKeys(t *testing.T) {
	for name, other := range map[string]string{vector65: vector87, vector87: vector65} {
		for _, shape := range []string{"plain", "composed member", "no carried key", "composed member, no carried key"} {
			t.Run(name+", "+shape, func(t *testing.T) {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				value, c := mldsaBundle(t, name)
				wrong := mldsaVector(t, other).Keys[0]
				carried := !strings.Contains(shape, "no carried key")
				if !carried {
					value = withoutRecordKeys(t, value)
				}
				if strings.HasPrefix(shape, "composed member") {
					value = composedAround(t, []interface{}{}, value)
				}
				path := writeBundle(t, value)

				result, _, err := verifyBundleWith(t, path, "--trusted-cose-key", c.Keys[0])
				require.NoError(t, err, result)
				assert.Equal(t, "VALID", result["verdict"])
				if shape == "plain" || shape == "no carried key" {
					assertSigner(t, result, "caller", "passed", "the signer's key")
				}

				for label, args := range map[string][]string{
					"no key":               nil,
					"another signer's key": {"--trusted-cose-key", wrong},
				} {
					result, message, err := verifyBundleWith(t, path, args...)
					require.ErrorIs(t, err, ErrPartial, label)
					assert.Equal(t, 3, ExitCode(err), label)
					assert.Equal(t, "INCOMPLETE", result["verdict"], label)
					if !carried {
						assert.Equal(t, oneUnchecked, message, label)
						continue
					}
					assert.Equal(t, untrustedSigner, message, label)
					report := result
					if shape == "composed member" {
						_, composed := composedOf(t, result)
						report = composed["members"].([]interface{})[0].(map[string]interface{})["bundle"].(map[string]interface{})
					}
					assert.Equal(t, "withheld", status(report, "producer_trust"), label)
					assert.Equal(t, "pass", status(report, "producer_signatures"), label)
					assert.Equal(t, LeafFormatDraft, report["checked_against"].(map[string]interface{})["bundle_draft"], label)
					assertSigner(t, report, "bundle", "not_performed: no trusted key", label)
				}

				saveKeyProfile(t, c.Keys[0])
				result, _, err = verifyBundleWith(t, path, "--profile", "test")
				require.NoError(t, err, result)
				assert.Equal(t, "VALID", result["verdict"])
			})
		}
	}
}

// A signature that fails under the key that resolves it is a bad signature,
// not an unchecked one.
func TestVerifyBundleRejectsAnAlteredMLDSASignature(t *testing.T) {
	for _, name := range []string{vector65, vector87} {
		for _, shape := range []string{"plain", "composed member"} {
			t.Run(name+", "+shape, func(t *testing.T) {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				value, c := mldsaBundle(t, name)
				record := value["records"].([]interface{})[0].(map[string]interface{})
				signature, err := hex.DecodeString(record["signature"].(string))
				require.NoError(t, err)
				signature[len(signature)-1] ^= 1
				record["signature"] = hex.EncodeToString(signature)
				if shape == "composed member" {
					value = composedAround(t, []interface{}{}, value)
				}
				path := writeBundle(t, value)
				other := vector65
				if name == vector65 {
					other = vector87
				}
				// The bundle carries the signer's key, so the signature fails
				// with no trusted key and with only a wrong one too.
				for label, args := range map[string][]string{
					"the signer's key": {"--trusted-cose-key", c.Keys[0]},
					"a wrong key":      {"--trusted-cose-key", mldsaVector(t, other).Keys[0]},
					"no key":           nil,
				} {
					result, message, err := verifyBundleWith(t, path, args...)
					require.ErrorIs(t, err, ErrBundleInvalid)
					assert.Equal(t, 1, ExitCode(err), label)
					assert.Equal(t, "INVALID", result["verdict"])
					assert.NotContains(t, message, "not checked")
					if shape == "composed member" {
						_, composed := composedOf(t, result)
						result = composed["members"].([]interface{})[0].(map[string]interface{})["bundle"].(map[string]interface{})
					}
					assert.Equal(t, "fail", status(result, "producer_signatures"))
					for _, state := range result["record_signatures"].(map[string]interface{}) {
						assert.Equal(t, "invalid", state)
					}
				}
			})
		}
	}
}

// A key the bundle carries is not one the verifier trusts.
func TestVerifyBundleNeverTrustsAKeyTheBundleCarries(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	value, c := mldsaBundle(t, vector65)
	value = withoutRecordKeys(t, value)
	value["extensions"] = map[string]interface{}{"producer-key/v1": map[string]interface{}{"cose_key": c.Keys[0], "trusted_cose_keys": []interface{}{c.Keys[0]}}}
	result, _, err := verifyBundleWith(t, writeBundle(t, value))
	require.Error(t, err)
	for _, state := range result["record_signatures"].(map[string]interface{}) {
		assert.Equal(t, "unchecked", state)
	}
}

// The profile's keys and the flag's are added together: each of two signers'
// keys comes from one source, and dropping either leaves its record unchecked.
func TestVerifyBundleAddsTheFlagKeysToTheProfileKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a, c65 := mldsaBundle(t, vector65)
	b, c87 := mldsaBundle(t, vector87)
	path := writeBundle(t, composedAround(t, []interface{}{}, withoutRecordKeys(t, a), withoutRecordKeys(t, b)))
	saveKeyProfile(t, c65.Keys[0])

	result, _, err := verifyBundleWith(t, path, "--profile", "test", "--trusted-cose-key", c87.Keys[0])
	require.NoError(t, err, result)
	assert.Equal(t, "VALID", result["verdict"])

	_, message, err := verifyBundleWith(t, path, "--profile", "test")
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, message, "was not checked")
	assert.Contains(t, message, "capsulectl profile update --profile test --trusted-cose-key <hex COSE_Key> (there the flag sets the whole list")
	_, message, err = verifyBundleWith(t, path, "--trusted-cose-key", c87.Keys[0])
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, message, "was not checked")
}

// The hint counts signatures: two signers of one capsule are two, and one
// record carried by two members is one.
func TestVerifyBundleCountsTheUncheckedSignatures(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a, _ := mldsaBundle(t, vector65)
	b, _ := mldsaBundle(t, vector87)
	a, b = withoutRecordKeys(t, a), withoutRecordKeys(t, b)
	_, message, err := verifyBundleWith(t, writeBundle(t, composedAround(t, []interface{}{}, a, b)))
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "2 record signatures were not checked: no key given with --trusted-cose-key or the profile matches them; give the producer's key with --trusted-cose-key <hex COSE_Key>", message)
	_, message, err = verifyBundleWith(t, writeBundle(t, composedAround(t, []interface{}{}, a, a)))
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, oneUnchecked, message)
}

// The keys reach the plain reading, which the composed block's same_key join
// is reported from.
func TestVerifyBundleResolvesASameKeyJoinUnderTheGivenKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a, c := mldsaBundle(t, vector65)
	b, _ := mldsaBundle(t, vector65)
	join := map[string]interface{}{"members": []interface{}{"a", "b"}, "basis": "same_key", "state": "agree"}
	path := writeBundle(t, composedAround(t, []interface{}{join}, a, b))
	derived := func(result map[string]interface{}) interface{} {
		_, composed := composedOf(t, result)
		return composed["joins"].([]interface{})[0].(map[string]interface{})["derived"]
	}

	result, _, err := verifyBundleWith(t, path, "--trusted-cose-key", c.Keys[0])
	require.NoError(t, err, result)
	assert.Equal(t, "agree", derived(result))

	result, _, err = verifyBundleWith(t, path)
	require.ErrorIs(t, err, ErrPartial)
	assert.NotEqual(t, "agree", derived(result), "no key, so the join cannot be derived")
}

func TestVerifyBundleOutputWithOnlyEd25519RecordsIgnoresMLDSAKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, nil)
	key := mldsaVector(t, vector65).Keys[0]
	without, err := invoke(t, "", "verify", "--bundle", path)
	require.NoError(t, err)
	with, err := invoke(t, "", "verify", "--bundle", path, "--trusted-cose-key", key)
	require.NoError(t, err)
	assert.Equal(t, without, with)
}

func TestVerifyBundleRefusesBadKeyInput(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, nil)
	key := mldsaVector(t, vector65).Keys[0]
	for name, args := range map[string][]string{
		"not a COSE_Key":      {"verify", "--bundle", path, "--trusted-cose-key", "abcd"},
		"profile not there":   {"verify", "--bundle", path, "--profile", "absent"},
		"flag without bundle": {"verify", "--trusted-cose-key", key},
		"flag with a capsule": {"verify", "--capsule", path, "--trusted-cose-key", key},
		"flag with a history": {"verify", "--history", path, "--trusted-cose-key", key},
	} {
		_, err := invoke(t, "", args...)
		assert.Equal(t, 2, ExitCode(err), "%s: %v", name, err)
	}
}

// A plugin that replaces verify's RunE keeps the refusal, and its
// VerifyBundleFileWith call reads the profile it inherits.
func TestVerifyBundleKeysThroughAPluginVerb(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	value, c := mldsaBundle(t, vector65)
	path := writeBundle(t, value)
	saveKeyProfile(t, c.Keys[0])
	t.Setenv("CAPSULECTL_PLUGIN_API", "1")
	t.Setenv(ProfileEnv, "test")

	root := NewCommand()
	verify, _, err := root.Find([]string{"verify"})
	require.NoError(t, err)
	verify.RunE = func(cmd *cobra.Command, _ []string) error {
		bundle, _ := cmd.Flags().GetString("bundle")
		return VerifyBundleFileWith(cmd, bundle, nil)
	}
	root.SetOut(new(discard))
	root.SetErr(new(discard))
	root.SetArgs([]string{"verify", "--bundle", path})
	require.NoError(t, root.ExecuteContext(t.Context()))

	root.SetArgs([]string{"verify", "--bundle", "", "--trusted-cose-key", c.Keys[0]})
	assert.Equal(t, 2, ExitCode(root.ExecuteContext(t.Context())))
}

type discard struct{}

func (*discard) Write(p []byte) (int, error) { return len(p), nil }

// Another module's own assessment and page gate take the same keys.
func TestExportedBundleAssessmentTakesTheKeys(t *testing.T) {
	value, c := mldsaBundle(t, vector87)
	keys, err := ParseCOSEKeys(c.Keys)
	require.NoError(t, err)

	verdict, page, _, err := AssessBundleWithKeys(value, nil, keys, nil)
	require.NoError(t, err)
	assert.Equal(t, "VALID", verdict)
	assert.Equal(t, "VALID", page)
	assert.NoError(t, PageGateWithKeys(value, keys, nil))

	verdict, _ = BundleVerdict(value, nil)
	assert.Equal(t, "INCOMPLETE", verdict)
	assert.ErrorIs(t, PageGate(value), ErrPartial)
}

// An entry of the carried block that is not used is reported and fails nothing.
func TestVerifyBundleReportsIgnoredRecordKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	value, c := mldsaBundle(t, vector65)
	block := value["extensions"].(map[string]interface{})[aacbundle.RecordKeysKind].(map[string]interface{})
	block["cose_keys"] = append(block["cose_keys"].([]interface{}), "abcd")
	result, _, err := verifyBundleWith(t, writeBundle(t, value), "--trusted-cose-key", c.Keys[0])
	require.NoError(t, err, result)
	assert.Equal(t, "VALID", result["verdict"])
	assert.Equal(t, map[string]interface{}{"malformed_block": false, "ignored": []interface{}{map[string]interface{}{"index": float64(1), "reason": "malformed"}}}, result["record_keys"])
}
