// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pythonBundle = "testdata/python-mldsa65/bundle.json"

func pythonSignerKey(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/python-mldsa65/signer.cose.hex")
	require.NoError(t, err)
	return strings.TrimSpace(string(raw))
}

func pythonLogID(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(pythonBundle)
	require.NoError(t, err)
	value, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	return value["checkpoint"].(map[string]interface{})["log_id"].(string)
}

func claimStatus(report map[string]interface{}, claim string) interface{} {
	member, _ := report[claim].(map[string]interface{})
	return member["status"]
}

// A Bundle the released Python package wrote signs its records and its
// checkpoint with one ML-DSA key. The checkpoint is checked once the reader
// names that key for the log, and the finding prints the command that does.
func TestAnMLDSACheckpointIsCheckedByAKeyNamedForItsLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	key, logID := pythonSignerKey(t), pythonLogID(t)

	// A key given for records is not a key for the log.
	report, message, err := verifyBundleWith(t, pythonBundle, "--trusted-cose-key", key)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "withheld", claimStatus(report, "checkpoint"))
	assert.Contains(t, message, "no key named for log "+logID+" checks its ML-DSA checkpoint")

	// The printed command, run as printed.
	_, command, found := strings.Cut(message, "and name it: capsulectl ")
	require.True(t, found, message)
	command, _, _ = strings.Cut(command, ". ")
	out, err := invoke(t, "", strings.Fields(strings.ReplaceAll(command, "'", ""))...)
	require.NoError(t, err, out)
	var named map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(out), &named))
	assert.Equal(t, "VALID", named["verdict"])
	for _, claim := range []string{"checkpoint", "interval_coverage", "per_record_membership"} {
		assert.Equal(t, "pass", claimStatus(named, claim), claim)
	}
	assert.Equal(t, "same_as_record_signer", named["checkpoint_key"])
}

// The spoken line names the log's key and who has it, not the record keys the
// file carries, which are read here (#1707). A second gap is still said.
func TestTheLineNamesAMissingLogKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	key, logID := pythonSignerKey(t), pythonLogID(t)
	words := BuiltinWording().Entries
	// Who to ask for each key: a sender may pass on another signer's records.
	assert.Contains(t, words["say.verify.log_key"], "from the sender, not from the file")
	assert.Contains(t, words["say.verify.signer_key"], "from the signer")
	withVendorPart := func() string {
		raw, err := os.ReadFile(pythonBundle)
		require.NoError(t, err)
		value, err := DecodeBundleJSON(raw)
		require.NoError(t, err)
		value["extensions"].(map[string]interface{})["x-vendor/1"] = map[string]interface{}{"a": "b"}
		return writeBundle(t, value)
	}()
	notRead := BuiltinWording().Line("say.verify.not_read", V{"kinds": "x-vendor/1"})
	for name, c := range map[string]struct {
		path string
		args []string
		want string
	}{
		"no log key":               {pythonBundle, []string{"--trusted-cose-key", key}, words["say.verify.log_key"]},
		"a key for another log":    {pythonBundle, []string{"--trusted-cose-key", key, "--trusted-log-key", "other=" + key}, words["say.verify.log_key"]},
		"no signer's key either":   {pythonBundle, nil, words["say.verify.log_key"] + " " + words["say.verify.signer_key"]},
		"a part not read here too": {withVendorPart, []string{"--trusted-cose-key", key}, words["say.verify.log_key"] + " " + notRead},
		"only the signer's key":    {pythonBundle, []string{"--trusted-log-key", logID + "=" + key}, words["say.verify.unable"]},
	} {
		report, _, err := verifyBundleWith(t, c.path, c.args...)
		require.ErrorIs(t, err, ErrPartial, name)
		assert.Equal(t, 3, ExitCode(err), name)
		assert.Equal(t, "INCOMPLETE", report["verdict"], name)
		assert.Equal(t, c.want, report["say"], name)
	}
}

// Another key, or the right key named for another log, leaves the checkpoint
// unchecked, with no key to fill in.
func TestAnMLDSACheckpointNeedsItsOwnKeyForItsLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	key, logID := pythonSignerKey(t), pythonLogID(t)
	for name, named := range map[string]string{
		"another 65 key": logID + "=" + mldsaVector(t, vector65).Keys[1],
		"another 87 key": logID + "=" + mldsaVector(t, vector87).Keys[1],
		"another log":    "some-other-log=" + key,
	} {
		report, message, err := verifyBundleWith(t, pythonBundle, "--trusted-log-key", named)
		require.ErrorIs(t, err, ErrPartial, name)
		assert.Equal(t, "withheld", claimStatus(report, "checkpoint"), name)
		assert.Contains(t, message, "<hex COSE_Key>", name)
		assert.NotContains(t, report, "checkpoint_key", name)
	}
}

// A changed signature under the named key is INVALID.
func TestAChangedMLDSACheckpointSignatureIsInvalid(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	raw, err := os.ReadFile(pythonBundle)
	require.NoError(t, err)
	value, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	stated := value["checkpoint"].(map[string]interface{})
	cose := []byte(stated["cose"].(string))
	at := len(cose) - 10
	if cose[at] == 'A' {
		cose[at] = 'B'
	} else {
		cose[at] = 'A'
	}
	stated["cose"] = string(cose)
	report, _, err := verifyBundleWith(t, writeBundle(t, value), "--trusted-cose-key", pythonSignerKey(t), "--trusted-log-key", pythonLogID(t)+"="+pythonSignerKey(t))
	require.Error(t, err)
	assert.Equal(t, "INVALID", report["verdict"])
}

// A profile names its log's keys: an ML-DSA one in checkpoint.trusted_keys
// checks that log's checkpoint, and another log's not.
func TestAProfileNamesItsLogsMLDSAKey(t *testing.T) {
	path, err := filepath.Abs(pythonBundle)
	require.NoError(t, err)
	key, logID := pythonSignerKey(t), pythonLogID(t)
	for profileLog, verdict := range map[string]string{logID: "VALID", "test-log": "INCOMPLETE"} {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := profileFixture(t)
		p.LogID = profileLog
		p.Checkpoint.TrustedKeys = append(p.Checkpoint.TrustedKeys, key)
		require.NoError(t, SaveProfile(p, false))
		report, message, _ := verifyBundleWith(t, path, "--profile", p.Name, "--trusted-cose-key", key)
		assert.Equal(t, verdict, report["verdict"], message)
	}
}

// An ML-DSA-87 log, with its own key beside the records' one, in the bundle
// itself and in a composed member beside an Ed25519 checkpoint.
func TestAnMLDSA87LogUnderItsOwnKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	private, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	signer, err := checkpoint.NewMLDSASigner(private, checkpoint.ProfileDefault)
	require.NoError(t, err)
	public := private.PublicKey().Bytes()
	trusted, err := checkpoint.NewTrustedSigner("test-log", checkpoint.TrustedKey{Kty: cosekey.KtyAKP, Alg: -50, Pub: public}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	encoded, err := cbor.Marshal(map[int]any{1: cosekey.KtyAKP, 3: -50, -1: public})
	require.NoError(t, err)
	value, c := mldsaBundleSigned(t, vector65, signer, trusted)
	named := "test-log=" + hex.EncodeToString(encoded)
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	plain := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(plain, raw, 0o600))
	for name, path := range map[string]string{
		"plain":    plain,
		"composed": writeBundle(t, composedAround(t, []interface{}{}, value)),
	} {
		report, message, err := verifyBundleWith(t, path, "--trusted-cose-key", c.Keys[0], "--trusted-log-key", named)
		require.NoError(t, err, name+": "+message)
		assert.Equal(t, "VALID", report["verdict"], name)
		assert.NotContains(t, report, "checkpoint_key", name)
	}

	for name, wrong := range map[string]string{
		"another key": "test-log=" + mldsaVector(t, vector87).Keys[1],
		"another log": "some-other-log=" + hex.EncodeToString(encoded),
	} {
		report, _, err := verifyBundleWith(t, plain, "--trusted-cose-key", c.Keys[0], "--trusted-log-key", wrong)
		require.ErrorIs(t, err, ErrPartial, name)
		assert.Equal(t, "withheld", claimStatus(report, "checkpoint"), name)
	}
	stated := value["checkpoint"].(map[string]interface{})
	cose := []byte(stated["cose"].(string))
	at := len(cose) - 10
	if cose[at] == 'A' {
		cose[at] = 'B'
	} else {
		cose[at] = 'A'
	}
	stated["cose"] = string(cose)
	report, _, err := verifyBundleWith(t, writeBundle(t, value), "--trusted-cose-key", c.Keys[0], "--trusted-log-key", named)
	require.Error(t, err)
	assert.Equal(t, "INVALID", report["verdict"])
}

// A composed member's own log is named in the finding of an Ed25519 bundle,
// a key the profile trusts for records fills the command, and the command
// keeps a log key already given.
func TestTheLogKeyHintCoversMembersAndKeepsGivenKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	raw, err := os.ReadFile(pythonBundle)
	require.NoError(t, err)
	member, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	path := writeBundle(t, composedAround(t, []interface{}{}, member))
	key, logID := pythonSignerKey(t), pythonLogID(t)
	saveKeyProfile(t, key)
	other := "elsewhere=" + mldsaVector(t, vector65).Keys[1]

	_, message, err := verifyBundleWith(t, path, "--profile", "test", "--trusted-log-key", other)
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, message, "--trusted-log-key '"+other+"'")
	assert.Contains(t, message, "--trusted-log-key '"+logID+"="+key+"'")
}

// A log id from the file that a terminal would not show as it is gets quoted,
// with no command to paste.
func TestTheLogKeyHintQuotesAnUnsafeLogID(t *testing.T) {
	c := &cobra.Command{Use: "verify"}
	c.Flags().StringArray(trustedLogKeyFlag, nil, "")
	hint := logKeyHint(c, "bundle.json", []bundlecore.Uncovered{{LogID: "a\x1b[2Kb"}}, Profile{})
	assert.Contains(t, hint, `"a\x1b[2Kb"`)
	assert.NotContains(t, hint, "\x1b")
	assert.NotContains(t, hint, "name it:")
}

// A log is its (iss, sub). A checkpoint of another log of the same issuer,
// signed by the same key, is not checked by a key named for the issuer's log.
func TestAnotherSubOfTheSameIssuerIsNotThatLog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	signer, err := checkpoint.NewMLDSASigner(private, checkpoint.ProfileDefault)
	require.NoError(t, err)
	public := private.PublicKey().Bytes()
	trusted, err := checkpoint.NewTrustedSigner("test-log", checkpoint.TrustedKey{Kty: cosekey.KtyAKP, Alg: -49, Pub: public}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	encoded, err := cbor.Marshal(map[int]any{1: cosekey.KtyAKP, 3: -49, -1: public})
	require.NoError(t, err)
	value, c := mldsaBundleSigned(t, vector65, signer, trusted)
	args := []string{"--trusted-cose-key", c.Keys[0], "--trusted-log-key", "test-log=" + hex.EncodeToString(encoded)}
	report, message, err := verifyBundleWith(t, writeBundle(t, value), args...)
	require.NoError(t, err, message)
	require.Equal(t, "VALID", report["verdict"])

	// The same checkpoint with another sub, signed again.
	stated := value["checkpoint"].(map[string]interface{})
	raw, err := base64.RawURLEncoding.DecodeString(stated["cose"].(string))
	require.NoError(t, err)
	var signed cbor.Tag
	require.NoError(t, cbor.Unmarshal(raw, &signed))
	parts := signed.Content.([]any)
	var header map[any]any
	require.NoError(t, cbor.Unmarshal(parts[0].([]byte), &header))
	claims := header[uint64(15)].(map[any]any)
	require.Equal(t, "test-log", claims[uint64(2)])
	claims[uint64(2)] = "test-log/other"
	deterministic, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	parts[0], err = deterministic.Marshal(header)
	require.NoError(t, err)
	toBeSigned, err := deterministic.Marshal([]any{"Signature1", parts[0], []byte{}, parts[2]})
	require.NoError(t, err)
	parts[3], err = private.Sign(nil, toBeSigned, &mldsa.Options{})
	require.NoError(t, err)
	raw, err = deterministic.Marshal(signed)
	require.NoError(t, err)
	stated["cose"] = base64.RawURLEncoding.EncodeToString(raw)

	report, _, err = verifyBundleWith(t, writeBundle(t, value), args...)
	require.Error(t, err)
	assert.NotEqual(t, "VALID", report["verdict"])
	assert.NotEqual(t, "pass", claimStatus(report, "checkpoint"))
}

// Only the checkpoints the verifier reads are asked about, one per log and
// key, and no given argument that a terminal would not show is printed back.
func TestTheLogKeyHintAsksOnlyForCheckpointsRead(t *testing.T) {
	raw, err := os.ReadFile(pythonBundle)
	require.NoError(t, err)
	value, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	env := &bundlecore.AssessEnv{}
	stated := value["checkpoint"]
	require.Len(t, env.UncoveredCheckpoints(value), 1)
	delete(value, "checkpoint")
	value["extensions"].(map[string]interface{})["other/v1"] = map[string]interface{}{"checkpoint": stated}
	assert.Empty(t, env.UncoveredCheckpoints(value))
	// The parent log's two checkpoints are read too.
	for _, name := range []string{"parent", "earlier"} {
		value["extensions"] = map[string]interface{}{aacbundle.ParentLogWitnessKind: map[string]interface{}{name: map[string]interface{}{"checkpoint": stated}}}
		assert.Len(t, env.UncoveredCheckpoints(value), 1, name)
	}

	c := &cobra.Command{Use: "verify"}
	c.Flags().StringArray(trustedLogKeyFlag, nil, "")
	c.Flags().StringSlice(trustedCOSEKeyFlag, nil, "")
	require.NoError(t, c.Flags().Set(trustedLogKeyFlag, "a\x1b[2Kb=00"))
	hint := logKeyHint(c, "bundle.json", []bundlecore.Uncovered{{LogID: "test-log"}}, Profile{})
	assert.NotContains(t, hint, "\x1b")
	assert.NotContains(t, hint, "name it:")
}
