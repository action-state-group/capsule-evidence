// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"

	artifactsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// mldsaRecordKey is one record of the Python-written ML-DSA ledger.
type mldsaRecordKey struct {
	CapsuleID string `json:"capsule_id"`
	PublicKey string `json:"public_key"`
}

// coseKey encodes a raw ML-DSA public key as the AKP COSE_Key a profile
// lists: {1: 7, 3: alg, -1: pub}.
func coseKey(t *testing.T, name, publicKey string) string {
	t.Helper()
	switch name {
	case "mldsa65":
		return "a30107033830205907a0" + publicKey
	case "mldsa87":
		return "a3010703383120590a20" + publicKey
	}
	require.Failf(t, "not an ML-DSA record", "%s", name)
	return ""
}

// mldsaLedger opens a copy of the ledger capsule-evidence's Python SqlLedger wrote
// (testdata/ledger-profile/generate_mldsa.py) as the profile "led".
func mldsaLedger(t *testing.T) (string, map[string]mldsaRecordKey) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	source := filepath.Join("testdata", "ledger-profile", "mldsa")
	raw, err := os.ReadFile(filepath.Join(source, "keys.json"))
	require.NoError(t, err)
	var records map[string]mldsaRecordKey
	require.NoError(t, json.Unmarshal(raw, &records))
	dir := t.TempDir()
	raw, err = os.ReadFile(filepath.Join(source, ledgerFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ledgerFile), raw, 0o600))
	ledgerProfile(t, dir)
	return dir, records
}

// trustLedger replaces the trust lists of the profile "led".
func trustLedger(t *testing.T, records map[string]mldsaRecordKey, names ...string) {
	t.Helper()
	p, err := LoadProfile("led")
	require.NoError(t, err)
	p.TrustedKeys, p.TrustedCOSEKeys = nil, nil
	for _, name := range names {
		if name == "ed25519" {
			p.TrustedKeys = append(p.TrustedKeys, records[name].PublicKey)
		} else {
			p.TrustedCOSEKeys = append(p.TrustedCOSEKeys, coseKey(t, name, records[name].PublicKey))
		}
	}
	require.NoError(t, SaveProfile(p, true))
}

// refused is the Capsule IDs a list names for the record itself. seal() keeps
// no original, so every record also has an "originals" finding, whatever its
// key; those are not about the signature or its trust.
func refused(v map[string]any, list string) []string {
	ids := []string{}
	items, _ := v[list].([]any)
	for _, item := range items {
		finding, _ := item.(map[string]any)
		if finding["check"] == "record" {
			id, _ := finding["capsule_id"].(string)
			ids = append(ids, id)
		}
	}
	return ids
}

// ledgerRaw is the record file `get --raw --output` writes.
func ledgerRaw(t *testing.T, id string) (map[string]any, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "record.json")
	if out, err := invoke(t, "", "get", "--profile", "led", "--capsule-id", id, "--raw", "--output", path); err != nil {
		return nil, errors.Join(err, errors.New(out))
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var record map[string]any
	require.NoError(t, json.Unmarshal(raw, &record))
	return record, nil
}

func TestLedgerTrustsMLDSARecordsUnderListedKeys(t *testing.T) {
	_, records := mldsaLedger(t)
	mldsa65, mldsa87, ed := records["mldsa65"].CapsuleID, records["mldsa87"].CapsuleID, records["ed25519"].CapsuleID

	trustLedger(t, records, "mldsa65", "mldsa87", "ed25519")
	code, v, all := verifyLed(t)
	assert.Equal(t, 3, code, all) // the originals only
	assert.Empty(t, v["failed"], all)
	assert.EqualValues(t, 3, v["entries"], all)
	assert.Empty(t, refused(v, "failed"), all)
	assert.Empty(t, refused(v, "could_not_check"), all)

	// Only ML-DSA keys listed: the Ed25519 signer is then untrusted.
	trustLedger(t, records, "mldsa65", "mldsa87")
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, v["failed"], all)
	assert.Empty(t, refused(v, "failed"), all)
	assert.Equal(t, []string{ed}, refused(v, "could_not_check"), all)
	for _, id := range []string{mldsa65, mldsa87} {
		record, err := ledgerRaw(t, id)
		require.NoError(t, err)
		assert.Equal(t, id, record["capsule_id"])
	}
	_, err := ledgerRaw(t, ed)
	assert.Error(t, err)

	// Only an Ed25519 key listed: both ML-DSA signers are untrusted.
	trustLedger(t, records, "ed25519")
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, v["failed"], all)
	assert.Equal(t, []string{mldsa65, mldsa87}, refused(v, "could_not_check"), all)

	// The stored producer_public_key grants an unlisted signer nothing: the
	// record is not checked, never failed, and get refuses it.
	trustLedger(t, records, "mldsa87", "ed25519")
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, v["failed"], all)
	assert.Equal(t, []string{mldsa65}, refused(v, "could_not_check"), all)
	_, err = ledgerRaw(t, mldsa65)
	assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	code, out, errOut := runCapsulectl(t, "get", "--profile", "led", "--capsule-id", mldsa65)
	assert.NotEqual(t, 0, code, out+errOut)
	assert.Contains(t, out+errOut, "not authorized by the profile trusted_keys or trusted_cose_keys")
	var spoken map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &spoken), out)
	assert.Contains(t, spoken["say"], "This was signed with a key that isn't on my trusted list, so I can't rely on it.")
	assert.NotContains(t, spoken["say"], "Something went wrong on this device")

	code, out, errOut = runCapsulectl(t, "cll", "list", "--profile", "led")
	assert.Equal(t, 0, code, out+errOut)
	assert.Contains(t, out, mldsa65)
}

// A profile with no trusted key admits any signer, and reads ML-DSA records
// with the key the ledger stored beside each.
func TestLedgerWithNoTrustedKeyReadsMLDSARecords(t *testing.T) {
	_, records := mldsaLedger(t)
	code, v, all := verifyLed(t)
	assert.Equal(t, 3, code, all) // the originals only
	assert.Empty(t, v["failed"], all)
	assert.Empty(t, refused(v, "could_not_check"), all)
	for _, name := range []string{"mldsa65", "mldsa87"} {
		record, err := ledgerRaw(t, records[name].CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, records[name].CapsuleID, record["capsule_id"])
	}
}

// editStoredKey rewrites a record's producer_public_key artifact (another
// key's bytes, or purged when content is nil) and the store's row checksum, so
// the edit is judged as a key, not as a damaged row.
func editStoredKey(t *testing.T, dir, id string, content []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	store, err := artifactsqlite.New(db, ledgerName, nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	require.NoError(t, err)
	record, err := store.Get(t.Context(), id)
	require.NoError(t, err)
	at := slices.IndexFunc(record.Artifacts, func(a artifact.Artifact) bool { return a.Name == "producer_public_key" })
	require.GreaterOrEqual(t, at, 0)

	const where = ` WHERE capsule_id = ? AND name = 'producer_public_key'`
	var result sql.Result
	if content == nil {
		record.Artifacts[at].State, record.Artifacts[at].Content = artifact.Purged, nil
		result, err = db.ExecContext(t.Context(), `UPDATE capsule_store_artifacts SET content_bytes = NULL, retention_state = 'purged', purged_at = '2026-01-01T00:00:00.000Z'`+where, id)
	} else {
		sum := sha256.Sum256(content)
		record.Artifacts[at].Content, record.Artifacts[at].ContentSHA256 = content, hex.EncodeToString(sum[:])
		result, err = db.ExecContext(t.Context(), `UPDATE capsule_store_artifacts SET content_bytes = ?, content_sha256 = ?`+where, content, record.Artifacts[at].ContentSHA256, id)
	}
	require.NoError(t, err)
	rows, err := result.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)

	checksum, err := record.StorageChecksum()
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `UPDATE capsule_store_capsules SET record_sha256 = ? WHERE capsule_id = ?`, checksum, id)
	require.NoError(t, err)
}

func TestLedgerFailsAWrongStoredKey(t *testing.T) {
	dir, records := mldsaLedger(t)
	id := records["mldsa65"].CapsuleID
	other, err := hex.DecodeString(records["mldsa87"].PublicKey)
	require.NoError(t, err)
	editStoredKey(t, dir, id, other)
	// The right key in the list does not rescue a wrong stored one.
	trustLedger(t, records, "mldsa65", "mldsa87", "ed25519")
	code, v, all := verifyLed(t)
	assert.Equal(t, 1, code, all)
	assert.Equal(t, []string{id}, refused(v, "failed"), all)
	// Refused for the signature, not as a damaged store row.
	assert.Contains(t, findings(v, "failed"), "envelope_key_unresolved", all)
}

func TestLedgerPurgedStoredKeyNeedsTheListedKey(t *testing.T) {
	dir, records := mldsaLedger(t)
	id := records["mldsa65"].CapsuleID
	editStoredKey(t, dir, id, nil)
	trustLedger(t, records, "mldsa65", "mldsa87", "ed25519")
	code, v, all := verifyLed(t)
	assert.Equal(t, 3, code, all) // the originals only
	assert.Empty(t, refused(v, "failed"), all)
	assert.Empty(t, refused(v, "could_not_check"), all)
	// Keys listed, none of them the signer's: the ledger holds no key for this
	// record and none supplied matches it, which is unresolved, not a signature
	// that fails under its own key.
	trustLedger(t, records, "mldsa87", "ed25519")
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, refused(v, "failed"), all)
	assert.Equal(t, []string{id}, refused(v, "could_not_check"), all)
	_, err := ledgerRaw(t, id)
	assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable)

	// No list at all: nothing is held to check the signature with. That says
	// nothing against it, so the record could not be checked rather than failed.
	trustLedger(t, records)
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, refused(v, "failed"), all)
	assert.Equal(t, []string{id}, refused(v, "could_not_check"), all)
	assert.Contains(t, findings(v, "could_not_check"), "cannot be checked", all)
	_, err = ledgerRaw(t, id)
	assert.ErrorIs(t, err, artifact.ErrKeyUnresolvable)
	assert.Contains(t, SafeError(err), "does not hold this record's producer key")
	code, out, errOut := runCapsulectl(t, "get", "--profile", "led", "--capsule-id", id)
	assert.NotEqual(t, 0, code, out+errOut)
	assert.Contains(t, out+errOut, "does not hold this record's producer key")
	assert.NotContains(t, out+errOut, "not authorized")
	// The list still names the entry: its record is held, only unchecked.
	code, out, errOut = runCapsulectl(t, "cll", "list", "--profile", "led")
	assert.Equal(t, 0, code, out+errOut)
	assert.Contains(t, out, id)
}

func TestLedgerRefusesABadTrustedCOSEKey(t *testing.T) {
	_, records := mldsaLedger(t)
	p, err := LoadProfile("led")
	require.NoError(t, err)
	p.TrustedCOSEKeys = []string{records["mldsa65"].PublicKey}
	// An unreadable list must not become "any signer".
	_, err = openLedgerTarget(t.Context(), p, UseRead)
	assert.ErrorContains(t, err, "trusted COSE keys")
}

func TestVerifyCapsuleChecksAnMLDSARecordFile(t *testing.T) {
	_, records := mldsaLedger(t)
	verifyRecord := func(record map[string]any) (int, map[string]any, string) {
		t.Helper()
		raw, err := json.Marshal(record)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "record.json")
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		code, out, errOut := runCapsulectl(t, "verify", "--profile", "led", "--capsule", path)
		var v map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &v), out+errOut)
		return code, v, out + errOut
	}
	// altered flips one bit in the middle of a base64 member.
	altered := func(record map[string]any, member string) map[string]any {
		t.Helper()
		value, err := base64.StdEncoding.DecodeString(record[member].(string))
		require.NoError(t, err)
		value[len(value)-2] ^= 1
		out := map[string]any{}
		for k, v := range record {
			out[k] = v
		}
		out[member] = base64.StdEncoding.EncodeToString(value)
		return out
	}
	trustLedger(t, records, "mldsa65", "mldsa87", "ed25519")
	files := map[string]map[string]any{}
	for name, r := range records {
		record, err := ledgerRaw(t, r.CapsuleID)
		require.NoError(t, err)
		files[name] = record
	}

	for _, name := range []string{"mldsa65", "mldsa87", "ed25519"} {
		code, v, all := verifyRecord(files[name])
		assert.Equal(t, 3, code, all) // the original was never retained
		assert.Equal(t, "passed", v["producer_signature_and_trust"], all)
		assert.NotEmpty(t, v["missing_originals"], all)
	}
	// With only COSE keys listed the ML-DSA files pass the same way.
	trustLedger(t, records, "mldsa65", "mldsa87")
	for _, name := range []string{"mldsa65", "mldsa87"} {
		code, v, all := verifyRecord(files[name])
		assert.Equal(t, 3, code, all)
		assert.Equal(t, "passed", v["producer_signature_and_trust"], all)
	}
	code, v, all := verifyRecord(altered(files["mldsa65"], "producer_envelope"))
	assert.Equal(t, 1, code, all)
	assert.Equal(t, "failed", v["capsule_and_artifacts"], all)

	// An ML-DSA envelope that no key could verify fails with no key listed.
	trustLedger(t, records)
	other := map[string]any{}
	for k, value := range files["mldsa65"] {
		other[k] = value
	}
	other["producer_envelope"] = files["mldsa87"]["producer_envelope"]
	code, v, all = verifyRecord(other)
	assert.Equal(t, 1, code, all)
	assert.Equal(t, "failed", v["capsule_and_artifacts"], all)

	// An unlisted signer, with other keys listed or none at all, is not
	// checked rather than failed; an altered body still fails.
	for _, listed := range [][]string{{"mldsa87", "ed25519"}, {"ed25519"}, {}} {
		trustLedger(t, records, listed...)
		code, v, all = verifyRecord(files["mldsa65"])
		assert.Equal(t, 3, code, all)
		assert.Contains(t, v["producer_signature"], "not_performed: no trusted COSE_Key matches", all)
		assert.Contains(t, v["producer_signature"], "--trusted-cose-key", all)
		assert.Equal(t, "not_performed", v["producer_trust"], all)
		code, v, all = verifyRecord(altered(files["mldsa65"], "capsule"))
		assert.Equal(t, 1, code, all)
		assert.Equal(t, "failed", v["capsule_and_artifacts"], all)
	}

	// An empty signature fails too, with no key listed.
	trustLedger(t, records)
	empty := map[string]any{}
	for k, value := range files["mldsa65"] {
		empty[k] = value
	}
	empty["producer_envelope"] = emptySignature(t, files["mldsa65"]["producer_envelope"].(string))
	code, v, all = verifyRecord(empty)
	assert.Equal(t, 1, code, all)
	assert.Equal(t, "failed", v["capsule_and_artifacts"], all)

	// A good Ed25519 record with no Ed25519 key listed answers as before; one
	// that does not verify fails.
	for _, listed := range [][]string{{"mldsa65"}, {}} {
		trustLedger(t, records, listed...)
		code, v, all = verifyRecord(files["ed25519"])
		assert.Equal(t, 3, code, all)
		assert.Equal(t, "not_performed: no trusted key", v["producer_trust"], all)
		code, v, all = verifyRecord(altered(files["ed25519"], "capsule"))
		assert.Equal(t, 1, code, all)
		assert.Equal(t, "failed", v["capsule_and_artifacts"], all)
	}
}

// emptySignature is the ML-DSA envelope with its signature byte string, the
// last item (a 3-byte head and 3309 bytes), replaced by an empty one.
func emptySignature(t *testing.T, encoded string) string {
	t.Helper()
	envelope, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	envelope = append(envelope[:len(envelope)-3309-3], 0x40)
	return base64.StdEncoding.EncodeToString(envelope)
}

// A padding record's signer is no more known than a capsule's: an unlisted
// ML-DSA key is not checked, not a failure.
func TestVerifyCapsuleReportsAnUnlistedMLDSAPaddingRecordAsNotChecked(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.TrustedKeys = nil
	require.NoError(t, SaveProfile(p, false))
	body := map[string]any{"record_type": artifact.PaddingRecordType, "epistemic_type": "producer_claim", "store_nonce": strings.Repeat("ab", 32)}
	id, err := emit.DigestJSON(body)
	require.NoError(t, err)
	body["capsule_id"] = id
	capsule, err := json.Marshal(body)
	require.NoError(t, err)
	// An ML-DSA-65 envelope naming a key nobody lists; no key is looked for in
	// its signature, so zero bytes of the right size stand in.
	message := cose.NewSign1Message()
	message.Headers.Protected.SetAlgorithm(cose.Algorithm(envelope.COSEAlgorithmMLDSA65))
	message.Headers.Protected[cose.HeaderLabelContentType] = envelope.ContentType
	message.Headers.Protected[cose.HeaderLabelKeyID] = make([]byte, 32)
	message.Payload, err = hex.DecodeString(id)
	require.NoError(t, err)
	message.Signature = make([]byte, 3309)
	signed, err := message.MarshalCBOR()
	require.NoError(t, err)
	raw, err := json.Marshal(artifact.Record{CapsuleID: id, Capsule: capsule, ProducerEnvelope: signed})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "record.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	result, err := verifyCapsuleOutput(t, path)
	require.ErrorIs(t, err, ErrPartial, result)
	assert.Contains(t, result["producer_signature"], "not_performed")
}

// disclosureSigner signs with a local ML-DSA-65 key.
type disclosureSigner struct{ key *mldsa.PrivateKey }

func (s disclosureSigner) Algorithm() cose.Algorithm { return emit.AlgorithmMLDSA65 }

func (s disclosureSigner) Sign(random io.Reader, content []byte) ([]byte, error) {
	return s.key.Sign(random, content, &mldsa.Options{})
}

// mldsaDisclosure is a signed disclosure line as capsule-evidence's writer makes
// one: the Producer Envelope signs the line's id, and key_id is its kid, the
// key's thumbprint. emit.Sign signs only Capsules, so the envelope is built
// here.
func mldsaDisclosure(t *testing.T, key *mldsa.PrivateKey, kid, keyID []byte) artifact.Record {
	t.Helper()
	body := map[string]any{"kind": "disclosure_record", "what": "x"}
	raw, err := canonical.JCS(body)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	id := hex.EncodeToString(sum[:])
	protected := []byte{0xa3}
	for _, item := range []any{3, emit.ContentType, 4, kid, 1, int64(emit.AlgorithmMLDSA65)} {
		encoded, err := cbor.Marshal(item)
		require.NoError(t, err)
		protected = append(protected, encoded...)
	}
	wrapped, err := cbor.Marshal(protected)
	require.NoError(t, err)
	message := cose.NewSign1Message()
	message.Headers.RawProtected = wrapped
	message.Headers.Protected.SetAlgorithm(emit.AlgorithmMLDSA65)
	message.Payload = sum[:]
	require.NoError(t, message.Sign(rand.Reader, nil, disclosureSigner{key}))
	signature, err := message.MarshalCBOR()
	require.NoError(t, err)
	body["capsule_id"], body["signature"], body["key_id"] = id, hex.EncodeToString(signature), hex.EncodeToString(keyID)
	line, err := json.Marshal(body)
	require.NoError(t, err)
	return artifact.Record{CapsuleID: id, Class: artifact.ClassEntry, Capsule: line}
}

func TestLedgerChecksAnMLDSADisclosureLine(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	listed := coseKey(t, "mldsa65", hex.EncodeToString(identity.PublicKey()))
	_, other := mldsaIdentity(t)
	verify := func(keyID []byte, trusted ...string) map[string]any {
		record := mldsaDisclosure(t, key, identity.KeyID(), keyID)
		newLedger(t, record)
		p, err := LoadProfile("led")
		require.NoError(t, err)
		p.TrustedKeys, p.TrustedCOSEKeys = nil, trusted
		require.NoError(t, SaveProfile(p, true))
		out, _ := invoke(t, "", "verify", "--profile", "led")
		var report map[string]any
		require.NoError(t, json.Unmarshal([]byte(out[:strings.LastIndex(out, "}")+1]), &report), out)
		return report
	}
	findings := func(report map[string]any, list string) string {
		raw, err := json.Marshal(report[list])
		require.NoError(t, err)
		return string(raw)
	}

	matched := verify(identity.KeyID(), listed)
	assert.NotContains(t, findings(matched, "could_not_check"), bundlecore.LedgerWords("finding.ledger.signature", nil))
	assert.NotContains(t, findings(matched, "failed"), bundlecore.LedgerWords("finding.ledger.key", nil))

	for _, trusted := range [][]string{nil, {other}} {
		assert.Contains(t, findings(verify(identity.KeyID(), trusted...), "could_not_check"), bundlecore.LedgerWords("finding.ledger.signature", nil))
	}

	substituted := verify(identity.PublicKey()[:32], listed)
	assert.Contains(t, findings(substituted, "failed"), bundlecore.LedgerWords("finding.ledger.key", nil))
}

// Once a profile pins any key, a disclosure line signed by a key it does not
// list is not checked; with no pins an Ed25519 line passes as before
// (capsule-cli#816).
func TestLedgerHoldsDisclosureSignersToThePins(t *testing.T) {
	edLine := ledgerLines(t, "mixed")[3]
	edRecord := artifact.Record{CapsuleID: lineField(t, edLine, "capsule_id"), Class: artifact.ClassEntry, Capsule: []byte(edLine)}
	edListed := lineField(t, edLine, "key_id")
	edOtherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edOther := hex.EncodeToString(edOtherPublic)

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	pqRecord := mldsaDisclosure(t, key, identity.KeyID(), identity.KeyID())
	pqListed := coseKey(t, "mldsa65", hex.EncodeToString(identity.PublicKey()))
	_, pqOther := mldsaIdentity(t)

	untrusted := bundlecore.LedgerWords("finding.ledger.untrusted", nil)
	unverified := bundlecore.LedgerWords("finding.ledger.signature", nil)
	for name, tc := range map[string]struct {
		record   artifact.Record
		ed, cose []string
		want     string // the not-checked finding, "" when the line passes
	}{
		"ed pins, listed":               {edRecord, []string{edListed}, nil, ""},
		"ed pins, unlisted":             {edRecord, []string{edOther}, nil, untrusted},
		"ed pins, unlisted ML-DSA":      {pqRecord, []string{edOther}, nil, unverified},
		"ML-DSA pins, listed":           {pqRecord, nil, []string{pqListed}, ""},
		"ML-DSA pins, unlisted":         {pqRecord, nil, []string{pqOther}, unverified},
		"ML-DSA pins, unlisted Ed25519": {edRecord, nil, []string{pqOther}, untrusted},
		"both, listed Ed25519":          {edRecord, []string{edListed}, []string{pqListed}, ""},
		"both, unlisted Ed25519":        {edRecord, []string{edOther}, []string{pqListed}, untrusted},
		"both, listed ML-DSA":           {pqRecord, []string{edListed}, []string{pqListed}, ""},
		"both, unlisted ML-DSA":         {pqRecord, []string{edListed}, []string{pqOther}, unverified},
		"no pins, Ed25519":              {edRecord, nil, nil, ""},
		"no pins, ML-DSA":               {pqRecord, nil, nil, unverified},
	} {
		t.Run(name, func(t *testing.T) {
			newLedger(t, tc.record)
			p, err := LoadProfile("led")
			require.NoError(t, err)
			p.TrustedKeys, p.TrustedCOSEKeys = tc.ed, tc.cose
			require.NoError(t, SaveProfile(p, true))
			out, _ := invoke(t, "", "verify", "--profile", "led")
			var report map[string]any
			require.NoError(t, json.Unmarshal([]byte(out[:strings.LastIndex(out, "}")+1]), &report), out)
			unchecked, err := json.Marshal(report["could_not_check"])
			require.NoError(t, err)
			failed, err := json.Marshal(report["failed"])
			require.NoError(t, err)
			for _, finding := range []string{untrusted, unverified} {
				if finding == tc.want {
					assert.Contains(t, string(unchecked), finding)
				} else {
					assert.NotContains(t, string(unchecked), finding)
				}
				assert.NotContains(t, string(failed), finding)
			}
		})
	}
}
