// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"

	artifactmysql "github.com/action-state-group/capsule-evidence/go/artifact/mysql"

	artifactpostgres "github.com/action-state-group/capsule-evidence/go/artifact/postgres"

	artifactsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/action-state-group/checkpointed-local-log/go/cll"

	cllmysql "github.com/action-state-group/checkpointed-local-log/go/store/mysql"

	cllpostgres "github.com/action-state-group/checkpointed-local-log/go/store/postgres"

	cllsqlite "github.com/action-state-group/checkpointed-local-log/go/store/sqlite"

	driver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ledgerLines(t *testing.T, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "ledger-profile", name+".jsonl"))
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func lineField(t *testing.T, line, name string) string {
	t.Helper()
	var v map[string]any
	require.NoError(t, json.Unmarshal([]byte(line), &v))
	s, _ := v[name].(string)
	return s
}

// unsignedRecord and entryRecord are the two classes with no envelope.
func unsignedRecord(t *testing.T, line string) artifact.Record {
	return artifact.Record{CapsuleID: lineField(t, line, "capsule_id"), Class: artifact.ClassUnsignedCapsule, Capsule: []byte(line)}
}

func entryRecord(body string) artifact.Record {
	sum := sha256.Sum256([]byte(body))
	return artifact.Record{CapsuleID: hex.EncodeToString(sum[:]), Class: artifact.ClassEntry, Capsule: []byte(body)}
}

// writeLedger appends records to the directory ledger at dir through the Go
// backends, as a ledger writer does: the id to the log, the record to the
// store.
func writeLedger(t *testing.T, dir string, records ...artifact.Record) {
	t.Helper()
	path := filepath.Join(dir, ledgerFile)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, cllsqlite.Init(path, ledgerName))
	log, err := cllsqlite.Open(path, ledgerName)
	require.NoError(t, err)
	defer func() { require.NoError(t, log.Close()) }()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	store, err := artifactsqlite.New(db, ledgerName, nil, artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	for _, r := range records {
		id, err := hex.DecodeString(r.CapsuleID)
		require.NoError(t, err)
		_, err = log.Append(t.Context(), cll.AppendInput{Value: id, AppendedAt: time.Now().UTC()})
		require.NoError(t, err)
		require.NoError(t, store.Put(t.Context(), r))
	}
}

// ledgerProfile makes a ledger profile "led" over dir.
func ledgerProfile(t *testing.T, dir string, extra ...string) {
	t.Helper()
	out, err := invoke(t, "", append([]string{"profile", "create", "--name", "led", "--type", "ledger", "--ledger", dir}, extra...)...)
	require.NoError(t, err, out)
}

func newLedger(t *testing.T, records ...artifact.Record) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "capsule-ledger")
	writeLedger(t, dir, records...)
	ledgerProfile(t, dir)
	return dir
}

// pythonLedger is a copy of the fixture capsule-evidence's SqlLedger wrote.
func pythonLedger(t *testing.T) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", "ledger-profile", ledgerFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ledgerFile), raw, 0o600))
	ledgerProfile(t, dir)
	return dir
}

func verifyLed(t *testing.T) (int, map[string]any, string) {
	t.Helper()
	return verifyLedWith(t, 0, nil)
}

func verifyLedWith(t *testing.T, pageSize int, boundTaken func()) (int, map[string]any, string) {
	t.Helper()
	args := []string{"verify", "--profile", "led"}
	root, _ := buildTreeFor(true, args, []*cobra.Command{verifyCommand(pageSize, boundTaken)})
	root.SetArgs(args)
	var stderr bytes.Buffer
	f, e := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, e)
	t.Cleanup(func() { _ = f.Close() })
	code := runTo(t.Context(), root, "capsulectl", f, &stderr)
	b, e := os.ReadFile(f.Name())
	require.NoError(t, e)
	out, errOut := string(b), stderr.String()
	var v map[string]any
	if code != 2 {
		require.NoError(t, json.Unmarshal([]byte(out), &v), out+errOut)
	}
	return code, v, out + errOut
}

func findings(v map[string]any, list string) string {
	raw, _ := json.Marshal(v[list])
	return string(raw)
}

const changedWords = "This file was changed after it was locked."

func TestLedgerVerifyUnsignedAndOpaqueEntries(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	newLedger(t, unsignedRecord(t, lines[0]), unsignedRecord(t, lines[1]))
	code, v, all := verifyLed(t)
	assert.Equal(t, 0, code, all)
	assert.EqualValues(t, 0, v["records_passed"], all)
	assert.JSONEq(t, `{"unsigned_capsule":{"records":2,"checks_ok":2},"entry":{"records":0,"checks_ok":0}}`, findings(v, "not_verified_evidence"), all)

	newLedger(t, entryRecord("not JSON at all"), entryRecord(`{"kind":"something_else"}`))
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, v["failed"], all)
	assert.NotContains(t, all, changedWords)
	assert.JSONEq(t, `{"unsigned_capsule":{"records":0,"checks_ok":0},"entry":{"records":2,"checks_ok":0}}`, findings(v, "not_verified_evidence"), all)
}

// A ledger written by capsule-evidence's Python SqlLedger: its stamp holds and
// matches the log's checkpoint.
func TestLedgerVerifyPythonLedger(t *testing.T) {
	pythonLedger(t)
	code, v, all := verifyLed(t)
	assert.Equal(t, 3, code, all) // the opaque entry only
	assert.Empty(t, v["failed"], all)
	assert.EqualValues(t, 3, v["entries"], all)
	assert.NotContains(t, findings(v, "could_not_check"), "checkpoint_stamp")
	assert.NotContains(t, findings(v, "could_not_check"), `"sequence":3`)
}

func pythonStamp(t *testing.T, dir string) (string, []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	var id string
	var body []byte
	require.NoError(t, db.QueryRow(`SELECT capsule_id,capsule_bytes FROM capsule_store_capsules WHERE instr(CAST(capsule_bytes AS TEXT),'checkpoint_stamp')>0`).Scan(&id, &body))
	return id, body
}

// A checkpoint whose stamp is not there, or does not hold, is reported.
func TestLedgerCheckpointWithoutAStamp(t *testing.T) {
	dir := pythonLedger(t)
	id, _ := pythonStamp(t, dir)
	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM capsule_store_capsules WHERE capsule_id=?`, id)
	require.NoError(t, err)
	store, err := artifactsqlite.New(db, ledgerName, nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), artifact.Record{CapsuleID: id, Class: artifact.ClassEntry, Capsule: []byte("gone")}))
	require.NoError(t, db.Close())
	code, v, all := verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Contains(t, findings(v, "could_not_check"), "checkpoint_stamp")
}

func TestGradeStamp(t *testing.T) {
	id, body := pythonStamp(t, pythonLedger(t))
	good := gradeEntry(body, id)
	require.Empty(t, good.failed+good.unchecked)
	require.NotEmpty(t, good.checkpoint)

	var line map[string]any
	require.NoError(t, json.Unmarshal(body, &line))
	changed := func(edit func(map[string]any)) lineVerdict {
		var copied map[string]any
		require.NoError(t, json.Unmarshal(body, &copied))
		edit(copied)
		raw, err := json.Marshal(copied)
		require.NoError(t, err)
		return gradeEntry(raw, copied["capsule_id"].(string))
	}
	v := changed(func(m map[string]any) { delete(m, "checkpoint_cose") })
	assert.NotEmpty(t, v.unchecked)
	assert.Nil(t, v.checkpoint)
	v = changed(func(m map[string]any) {
		m["checkpoint_cose"] = nil
		m["checkpoint"].(map[string]any)["root"] = strings.Repeat("e", 64)
	})
	assert.NotEmpty(t, v.failed, "a changed body is not hidden by a null statement")
	v = changed(func(m map[string]any) {
		cose := m["checkpoint_cose"].(string)
		last := "0"
		if strings.HasSuffix(cose, "0") {
			last = "1"
		}
		m["checkpoint_cose"] = cose[:len(cose)-1] + last
	})
	assert.NotEmpty(t, v.failed, "a broken signature")
	// A correctly signed stamp under another id counts for nothing.
	v = changed(func(m map[string]any) { m["capsule_id"] = strings.Repeat("c", 64) })
	assert.NotEmpty(t, v.failed)
	assert.Nil(t, v.checkpoint)
	// The JSON checkpoint says something else than was signed: its digest,
	// and so its id, follow the edit.
	v = changed(func(m map[string]any) {
		checkpoint := m["checkpoint"].(map[string]any)
		checkpoint["root"] = strings.Repeat("d", 64)
		raw, err := json.Marshal(checkpoint)
		require.NoError(t, err)
		digest, err := pythonDigest(raw)
		require.NoError(t, err)
		m["capsule_id"] = digest
	})
	assert.Equal(t, bundlecore.LedgerWords("finding.ledger.statement_claims", nil), v.failed)
	// A member whose name differs only in case does not stand in for one.
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &raw))
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw["checkpoint"], &claims))
	root := claims["root"].(string)
	claims["root"] = strings.Repeat("d", 64)
	edited, err := json.Marshal(claims)
	require.NoError(t, err)
	edited = append(edited[:len(edited)-1], []byte(`,"zROOT":0,"ROOT":"`+root+`"}`)...)
	digest, err := pythonDigest(edited)
	require.NoError(t, err)
	forged := `{"kind":"checkpoint_stamp","capsule_id":"` + digest + `","checkpoint":` + string(edited) + `,"checkpoint_cose":` + string(raw["checkpoint_cose"]) + `}`
	assert.Equal(t, bundlecore.LedgerWords("finding.ledger.statement_claims", nil), gradeEntry([]byte(forged), digest).failed)
}

func TestGradeDisclosureAndBackfill(t *testing.T) {
	backfill := `{"checkpoint_entry_digest":"` + strings.Repeat("a", 64) + `","witness":{"ts_url":"https://example.org/é","entry_hash":"x","receipt_b64":"y","leaf_index":1,"tree_size":2}}`
	id, err := pythonDigest([]byte(backfill))
	require.NoError(t, err)
	line := func(id string) []byte {
		return []byte(`{"kind":"checkpoint_witness_backfill","v":1,"capsule_id":"` + id + `",` + backfill[1:])
	}
	assert.Equal(t, lineVerdict{}, gradeEntry(line(id), id))
	other := strings.Repeat("b", 64)
	assert.NotEmpty(t, gradeEntry(line(other), other).failed)

	// A body left whole under another leaf is a broken binding, not opaque.
	assert.NotEmpty(t, gradeEntry(line(id), other).failed)
	// A backfill without the shape capsule-evidence writes does not pass.
	empty := `{"checkpoint_entry_digest":null,"witness":null}`
	emptyID, err := pythonDigest([]byte(empty))
	require.NoError(t, err)
	v := gradeEntry([]byte(`{"kind":"checkpoint_witness_backfill","capsule_id":"`+emptyID+`",`+empty[1:]), emptyID)
	assert.NotEmpty(t, v.unchecked)

	// Nor does one holding a value the format forbids.
	for _, extra := range []string{`null`, `[]`, `1.5`} {
		bad := strings.Replace(backfill, `"tree_size":2`, `"tree_size":2,"more":`+extra, 1)
		var v lineVerdict
		if badID, err := pythonDigest([]byte(bad)); err == nil {
			v = gradeEntry([]byte(`{"kind":"checkpoint_witness_backfill","capsule_id":"`+badID+`",`+bad[1:]), badID)
		} else {
			v = gradeEntry([]byte(`{"kind":"checkpoint_witness_backfill","capsule_id":"`+other+`",`+bad[1:]), other)
		}
		assert.NotEmpty(t, v.unchecked, extra)
	}

	// The two integers have no upper bound, and are numbers, not strings.
	const big = "99999999999999999999"
	for _, quoted := range []bool{false, true} {
		value := big
		if quoted {
			value = `"` + big + `"`
		}
		body := strings.Replace(backfill, `"leaf_index":1,"tree_size":2`, `"leaf_index":`+value+`,"tree_size":`+value, 1)
		bodyID, err := pythonDigest([]byte(body))
		require.NoError(t, err)
		v := gradeEntry([]byte(`{"kind":"checkpoint_witness_backfill","capsule_id":"`+bodyID+`",`+body[1:]), bodyID)
		assert.Equal(t, quoted, v.unchecked != "", value)
		assert.Empty(t, v.failed)
	}

	// A signed disclosure record must name the key that signed it.
	signed := ledgerLines(t, "mixed")[3]
	signedID := lineField(t, signed, "capsule_id")
	assert.Equal(t, lineVerdict{}, gradeEntry([]byte(signed), signedID))
	var disclosed map[string]any
	require.NoError(t, json.Unmarshal([]byte(signed), &disclosed))
	disclosed["key_id"] = strings.ToUpper(lineField(t, signed, "key_id"))
	upper, err := json.Marshal(disclosed)
	require.NoError(t, err)
	assert.Equal(t, lineVerdict{}, gradeEntry(upper, signedID), "the same key, spelled in capitals")
	disclosed["key_id"] = other
	forged, err := json.Marshal(disclosed)
	require.NoError(t, err)
	assert.Equal(t, bundlecore.LedgerWords("finding.ledger.key", nil), gradeEntry(forged, signedID).failed)

	disclosure := []byte(`{"kind":"disclosure_record","capsule_id":"` + other + `","what":"x"}`)
	assert.NotEmpty(t, gradeEntry(disclosure, other).failed)
}

// Padding is signed but is no capsule, so it is counted apart; a capsule the
// whole-store checks fail is counted as passed nowhere.
func TestLedgerCountsPaddingAndStoreFailures(t *testing.T) {
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	newLedger(t, vectors.Records["padding"])
	code, v, all := verifyLed(t)
	assert.Equal(t, 0, code, all)
	assert.EqualValues(t, 0, v["records_passed"], all)
	assert.JSONEq(t, `{"unsigned_capsule":{"records":0,"checks_ok":0},"entry":{"records":1,"checks_ok":1}}`, findings(v, "not_verified_evidence"), all)
	assert.Contains(t, all, "Only signed capsules count as verified evidence")
	assert.NotContains(t, all, "since it was locked")

	// The second line of "logonly" names a parent that is not in this ledger.
	var orphan map[string]any
	require.NoError(t, json.Unmarshal([]byte(ledgerLines(t, "logonly")[0]), &orphan))
	orphan["chain"] = map[string]any{"parent_capsule_id": strings.Repeat("9", 64), "relation": "follows"}
	delete(orphan, "capsule_id")
	id, err := canonical.ComputeCapsuleID(orphan)
	require.NoError(t, err)
	orphan["capsule_id"] = id
	raw, err := json.Marshal(orphan)
	require.NoError(t, err)
	newLedger(t, unsignedRecord(t, string(raw)))
	code, v, all = verifyLed(t)
	assert.Equal(t, 1, code, all)
	assert.Contains(t, findings(v, "failed"), "store_checks", all)
	assert.JSONEq(t, `{"unsigned_capsule":{"records":1,"checks_ok":0},"entry":{"records":0,"checks_ok":0}}`, findings(v, "not_verified_evidence"), all)
}

// A record that names a signer verifies under any signer unless keys are
// pinned; an untrusted one could not be checked and is not tampering.
func TestLedgerSignedRecords(t *testing.T) {
	signed := ledgerLines(t, "mixed")[1]
	envelope, err := hex.DecodeString(lineField(t, signed, "signature"))
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(signed), &body))
	delete(body, "signature")
	delete(body, "key_id")
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	record := artifact.Record{CapsuleID: lineField(t, signed, "capsule_id"), Capsule: raw, ProducerEnvelope: envelope}
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	newLedger(t, vectors.Records["basic"], vectors.Records["padding"])
	_, both, report := verifyLed(t)
	assert.EqualValues(t, 1, both["records_passed"], report)
	assert.Contains(t, findings(both, "not_verified_evidence"), `"entry":{"checks_ok":1,"records":1}`, report)
	dir := newLedger(t, record)
	code, v, all := verifyLed(t)
	assert.Empty(t, v["failed"], all)
	assert.NotEqual(t, 2, code, all)
	// A signed capsule is not among the records counted apart.
	assert.JSONEq(t, `{"unsigned_capsule":{"records":0,"checks_ok":0},"entry":{"records":0,"checks_ok":0}}`, findings(v, "not_verified_evidence"), all)

	other, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	out, err := invoke(t, "", "profile", "update", "--profile", "led", "--trusted-key", hex.EncodeToString(other))
	require.NoError(t, err, out)
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Empty(t, v["failed"], all)
	assert.Contains(t, findings(v, "could_not_check"), "not among the profile's trusted keys")

	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE capsule_store_capsules SET capsule_bytes=X'7b7d'`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	code, _, all = verifyLed(t)
	assert.Equal(t, 1, code, all)
}

func TestLedgerEntryWithoutARecord(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	dir := newLedger(t, unsignedRecord(t, lines[0]), unsignedRecord(t, lines[1]))
	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM capsule_store_capsules WHERE capsule_id=?`, lineField(t, lines[1], "capsule_id"))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	code, v, all := verifyLed(t)
	assert.Equal(t, 1, code, all)
	assert.Contains(t, findings(v, "failed"), "holds no record")
	out, err := invoke(t, "", "cll", "list", "--profile", "led")
	assert.ErrorIs(t, err, artifact.ErrCorrupt, out)
	out, err = invoke(t, "", "cll", "list", "--profile", "led", "--limit", "1")
	assert.NoError(t, err, out)
}

// What is appended while verify reads is not part of that answer.
func TestLedgerVerifyOneBound(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	dir := newLedger(t, unsignedRecord(t, lines[0]))
	_, v, all := verifyLedWith(t, 1, func() {
		writeLedger(t, dir, unsignedRecord(t, lines[1]))
	})
	assert.EqualValues(t, 1, v["entries"], all)
	_, v, all = verifyLed(t)
	assert.EqualValues(t, 2, v["entries"], all)
}

// A checkpoint published once verify has begun is not reported as lacking the
// stamp that lies past its bound.
func TestLedgerCheckpointPublishedWhileVerifying(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	dir := newLedger(t, unsignedRecord(t, lines[0]))
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	seed := hex.EncodeToString(private.Seed())
	t.Setenv("LEDGER_SEED", seed)
	public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	out, err := invoke(t, "", "profile", "create", "--name", "writer", "--type", "sqlite", "--sqlite-path", filepath.Join(dir, ledgerFile), "--log-id", ledgerName,
		"--checkpoint-signing-key-env", "LEDGER_SEED", "--checkpoint-trusted-key", public)
	require.NoError(t, err, out)
	code, v, all := verifyLedWith(t, 0, func() {
		out, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", "writer")
		require.NoError(t, err, out)
	})
	assert.Equal(t, 0, code, all)
	assert.NotContains(t, findings(v, "could_not_check"), "checkpoint_stamp")
	// That writer made no stamp, so the next run reports it.
	code, v, all = verifyLed(t)
	assert.Equal(t, 3, code, all)
	assert.Contains(t, findings(v, "could_not_check"), "checkpoint_stamp")
}

func TestLedgerGetAndList(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	dir := newLedger(t, unsignedRecord(t, lines[0]))
	id := lineField(t, lines[0], "capsule_id")
	out, err := invoke(t, "", "get", "--profile", "led", "--capsule-id", id)
	require.NoError(t, err, out)
	assert.Contains(t, out, id)
	out, err = invoke(t, "", "cll", "list", "--profile", "led")
	require.NoError(t, err, out)
	assert.Contains(t, out, id)

	// A record no entry names is not part of the ledger.
	db, err := sql.Open("sqlite", filepath.Join(dir, ledgerFile))
	require.NoError(t, err)
	store, err := artifactsqlite.New(db, ledgerName, nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	loose := entryRecord("loose")
	require.NoError(t, store.Put(context.Background(), loose))
	require.NoError(t, db.Close())
	out, err = invoke(t, "", "get", "--profile", "led", "--capsule-id", loose.CapsuleID)
	assert.ErrorContains(t, err, "does not name", out)
	_, err = invoke(t, "", "cll", "list", "--profile", "led", "--log-id", "other")
	assert.ErrorContains(t, err, "one name")
}

func TestLedgerRefusesEveryWrite(t *testing.T) {
	lines := ledgerLines(t, "logonly")
	dir := newLedger(t, unsignedRecord(t, lines[0]))
	path := filepath.Join(dir, ledgerFile)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, args := range [][]string{
		{"store", "init"}, {"publish"}, {"cll", "append"},
		{"cll", "checkpoint", "create"}, {"cll", "checkpoint", "publish"}, {"cll", "checkpoint", "cadence"}, {"cll", "checkpoint", "status"},
		{"record", "action"}, {"record", "answer"}, {"bundle"}, {"disclose"}, {"permalink"},
		{"countersign", "request"},
	} {
		out, err := invoke(t, "", append(args, "--profile", "led")...)
		assert.ErrorContains(t, err, "read-only ledger", "%v: %s", args, out)
	}
	p, err := LoadProfile("led")
	require.NoError(t, err)
	for _, use := range []TargetUse{UseCLL, UsePublication, UseInitialization} {
		_, err := OpenTarget(t.Context(), p, use)
		assert.ErrorContains(t, err, "read-only ledger")
		_, err = OpenOwnedTarget(t.Context(), p, use, nil)
		assert.ErrorContains(t, err, "read-only ledger")
	}
	// The log a read target hands out cannot write either.
	target, err := OpenTarget(t.Context(), p, UseRead)
	require.NoError(t, err)
	_, err = target.Log.Append(t.Context(), cll.AppendInput{Value: make([]byte, 32), AppendedAt: time.Now().UTC()})
	assert.ErrorContains(t, err, "read-only ledger")
	assert.ErrorContains(t, target.Log.CommitCLL(t.Context(), 0, nil, cll.State{}), "read-only ledger")
	assert.ErrorContains(t, target.Log.CommitWitness(t.Context(), 0, cll.WitnessState{}), "read-only ledger")
	require.NoError(t, target.Close())
	// A flag's value that looks like --profile does not hide the ledger one.
	out, err := invoke(t, "", "bundle", "--profile", "led", "--html", "--profile=other")
	assert.ErrorContains(t, err, "read-only ledger", out)
	t.Setenv("CAPSULECTL_PLUGIN_API", "cli-plugin/v1")
	t.Setenv("CAPSULECTL_PROFILE", "led")
	out, err = invoke(t, "", "cll", "checkpoint", "status")
	assert.ErrorContains(t, err, "read-only ledger", out)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// A plugin is not run for a ledger profile.
func TestLedgerRefusesAPlugin(t *testing.T) {
	root := pluginRoot(t)
	launcher := writeLauncher(t, root, "capsulectl-guard", markingPlugin, 0o755)
	newLedger(t)
	for _, args := range [][]string{
		{"guard", "write", "--profile", "led"},
		{"guard", "write", "--profile=led"},
		{"guard", "write", "--help", "--profile", "led"},
	} {
		code, out, errOut := runCapsulectl(t, args...)
		assert.Equal(t, 2, code, "%v: %s%s", args, out, errOut)
		assert.Contains(t, out+errOut, "read-only ledger", "%v", args)
	}
	assert.NoFileExists(t, launcher+".ran")
}

func TestLedgerProfileRefusals(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	const sentinel = "S3ntinelPassw0rd"
	for _, location := range []string{
		"postgres://user:" + sentinel + "@db.example/ledgers",
		"postgres://db.example/ledgers?password=" + sentinel,
		"mysql://db.example/ledgers?passwd=" + sentinel,
	} {
		out, err := invoke(t, "", "profile", "create", "--name", "x", "--type", "ledger", "--ledger", location, "--log-id", "orders")
		require.Error(t, err)
		assert.NotContains(t, out+err.Error(), sentinel)
	}
	_, err := invoke(t, "", "profile", "create", "--name", "x", "--type", "ledger", "--ledger", t.TempDir(), "--log-id", "orders")
	assert.ErrorContains(t, err, "one name")

	// A server ledger never borrows a user or password from the environment.
	_, err = invoke(t, "", "profile", "create", "--name", "x", "--type", "ledger", "--ledger", "postgres://db.example/ledgers", "--log-id", "orders")
	assert.ErrorContains(t, err, "database user and password")

	// Guided setup asks for what a ledger needs.
	out, err := invoke(t, "guided\npostgres://db.example/ledgers\norders\nreader\n", "profile", "create", "--interactive", "--type", "ledger", "--mysql-password-env", "LEDGER_PASSWORD")
	require.NoError(t, err, out)
	p, err := LoadProfile("guided")
	require.NoError(t, err)
	assert.Equal(t, []string{"orders", "orders", "reader"}, []string{p.LogID, p.Namespace, p.Credentials.Username})

	// A server that cannot be reached says nothing of the password.
	t.Setenv("LEDGER_PASSWORD", sentinel)
	for _, location := range []string{"postgres://127.0.0.1:1/ledgers?sslmode=disable", "mysql://127.0.0.1:1/ledgers?tls=false"} {
		out, err := invoke(t, "", "profile", "create", "--name", "srv"+location[:5], "--type", "ledger", "--ledger", location, "--log-id", "orders", "--mysql-user", "reader", "--mysql-password-env", "LEDGER_PASSWORD")
		require.NoError(t, err, out)
		out, err = invoke(t, "", "profile", "show", "srv"+location[:5])
		require.NoError(t, err)
		assert.NotContains(t, out, sentinel)
		out, err = invoke(t, "", "verify", "--profile", "srv"+location[:5])
		require.Error(t, err)
		assert.NotContains(t, out+err.Error(), sentinel)
	}

	empty := t.TempDir()
	ledgerProfile(t, empty)
	_, err = invoke(t, "", "verify", "--profile", "led")
	assert.ErrorContains(t, err, "no ledger.db")
	assert.NoFileExists(t, filepath.Join(empty, ledgerFile))
	require.NoError(t, os.WriteFile(filepath.Join(empty, "ledger.jsonl"), nil, 0o600))
	_, err = invoke(t, "", "verify", "--profile", "led")
	assert.ErrorContains(t, err, "older ledger")
}

const markingPlugin = `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"guard","vendor":"ACME","version":"1.0.0","plugin_api":"cli-plugin/v1","subcommands":["write"]}'
  exit 0
fi
echo "$@" >> "$0.ran"
`

type serverStore interface {
	Init(context.Context) error
	Put(context.Context, artifact.Record) error
}

// serverLedger provisions a ledger and a select-only reader on a server, and
// checks that the reader verifies it and cannot advance it.
func serverLedger(t *testing.T, scheme, location string, admin []string, reader string,
	initLog func(context.Context) error, openLog func(context.Context, string) (cll.Backend, error), store serverStore, db *sql.DB, name string) {
	t.Helper()
	ctx := t.Context()
	require.NoError(t, initLog(ctx))
	require.NoError(t, store.Init(ctx))
	for _, statement := range admin {
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err, statement)
	}
	lines := ledgerLines(t, "logonly")
	writer, err := openLog(ctx, "writer")
	require.NoError(t, err)
	defer func() { require.NoError(t, writer.Close()) }()
	for _, r := range []artifact.Record{unsignedRecord(t, lines[0]), unsignedRecord(t, lines[1])} {
		id, err := hex.DecodeString(r.CapsuleID)
		require.NoError(t, err)
		_, err = writer.Append(ctx, cll.AppendInput{Value: id, AppendedAt: time.Now().UTC()})
		require.NoError(t, err)
		require.NoError(t, store.Put(ctx, r))
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("LEDGER_PASSWORD", reader)
	out, err := invoke(t, "", "profile", "create", "--name", "led", "--type", "ledger", "--ledger", location, "--log-id", name,
		"--mysql-user", reader, "--mysql-password-env", "LEDGER_PASSWORD")
	require.NoError(t, err, out)
	code, v, all := verifyLed(t)
	assert.Equal(t, 0, code, all)
	assert.Contains(t, findings(v, "not_verified_evidence"), `"unsigned_capsule":{"checks_ok":2,"records":2}`, all)
	out, err = invoke(t, "", "cll", "list", "--profile", "led")
	require.NoError(t, err, out)
	out, err = invoke(t, "", "get", "--profile", "led", "--capsule-id", lineField(t, lines[0], "capsule_id"))
	require.NoError(t, err, out)

	// The database, not only capsulectl, keeps the reader from advancing it.
	readerLog, err := openLog(ctx, reader)
	require.NoError(t, err)
	defer func() { require.NoError(t, readerLog.Close()) }()
	_, err = readerLog.Append(ctx, cll.AppendInput{Value: make([]byte, 32), AppendedAt: time.Now().UTC()})
	require.Error(t, err, scheme)
	var my *driver.MySQLError
	var pg *pgconn.PgError
	assert.True(t, (errors.As(err, &my) && my.Number == 1142) || (errors.As(err, &pg) && pg.Code == "42501"), "the database must deny it: %v", err)
	entries, err := writer.ScanEntries(ctx, 0, 10)
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestLedgerMySQLSelectOnly(t *testing.T) {
	port := os.Getenv("CAPSULE_CLI_TEST_MYSQL_PORT")
	if port == "" {
		t.Skip("set CAPSULE_CLI_TEST_MYSQL_PORT for isolated MySQL integration")
	}
	name := fmt.Sprintf("ledger-%d", time.Now().UnixNano())
	reader := fmt.Sprintf("r%d", time.Now().UnixNano()%1e12)
	dsn := func(user string) string {
		password := ""
		if user != "root" {
			password = user
		}
		return user + ":" + password + "@tcp(127.0.0.1:" + port + ")/capsule_cli_test?parseTime=true"
	}
	db, err := sql.Open("mysql", dsn("root"))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.Exec("DROP USER IF EXISTS '" + reader + "'")
		assert.NoError(t, err)
		assert.NoError(t, db.Close())
	})
	store, err := artifactmysql.New(db, name, nil, artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	require.NoError(t, err)
	serverLedger(t, "mysql", "mysql://127.0.0.1:"+port+"/capsule_cli_test?tls=false",
		[]string{"CREATE USER '" + reader + "' IDENTIFIED BY '" + reader + "'", "GRANT SELECT ON capsule_cli_test.* TO '" + reader + "'"}, reader,
		func(ctx context.Context) error { return cllmysql.Init(ctx, dsn("root"), name) },
		func(ctx context.Context, user string) (cll.Backend, error) {
			if user == "writer" {
				user = "root"
			}
			return cllmysql.Open(ctx, dsn(user), name)
		}, store, db, name)
}

func TestLedgerPostgresSelectOnly(t *testing.T) {
	port := os.Getenv("CAPSULE_CLI_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set CAPSULE_CLI_TEST_POSTGRES_PORT for isolated PostgreSQL integration")
	}
	name := fmt.Sprintf("ledger-%d", time.Now().UnixNano())
	reader := fmt.Sprintf("r%d", time.Now().UnixNano()%1e12)
	location := "postgres://127.0.0.1:" + port + "/capsule_cli_test?sslmode=disable"
	dsn := func(user string) string {
		return "postgres://" + user + ":" + user + "@127.0.0.1:" + port + "/capsule_cli_test?sslmode=disable"
	}
	db, err := sql.Open("pgx", dsn("postgres"))
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, statement := range []string{"DROP OWNED BY " + reader, "DROP ROLE IF EXISTS " + reader} {
			_, err := db.Exec(statement)
			assert.NoError(t, err)
		}
		assert.NoError(t, db.Close())
	})
	store, err := artifactpostgres.New(db, name, nil, artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	require.NoError(t, err)
	serverLedger(t, "postgres", location,
		[]string{"CREATE ROLE " + reader + " LOGIN PASSWORD '" + reader + "'", "GRANT SELECT ON ALL TABLES IN SCHEMA public TO " + reader}, reader,
		func(ctx context.Context) error { return cllpostgres.Init(ctx, dsn("postgres"), name) },
		func(ctx context.Context, user string) (cll.Backend, error) {
			if user == "writer" {
				user = "postgres"
			}
			return cllpostgres.Open(ctx, dsn(user), name)
		}, store, db, name)
}

// offlineLauncher is a stand-in plugin whose handshake carries member (a raw
// JSON member such as `"ledger_offline":true`, or none).
func offlineLauncher(name, member string) string {
	if member != "" {
		member = "," + member
	}
	return `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"` + name + `","vendor":"ACME","version":"test","plugin_api":"cli-plugin/v1"` + member + `}'
  exit 0
fi
echo "ran capsulectl-` + name + `: $*"
`
}

// A plugin that declares ledger_offline is not stopped by a ledger profile
// named with --profile, whatever its name, including the names the core once
// listed; one that does not declare it still is, with the line that says what
// to do, and an ordinary ledger write carries no such advice.
func TestLedgerDoesNotStopAPluginThatDeclaresLedgerOffline(t *testing.T) {
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-acme", offlineLauncher("acme", `"ledger_offline":true`), 0o755)
	writeLauncher(t, root, "capsulectl-judge", offlineLauncher("judge", `"ledger_offline":true`), 0o755)
	newLedger(t)
	for _, name := range []string{"acme", "judge"} {
		code, out, errOut := runCapsulectl(t, name, "pin", "--profile", "led")
		assert.Equal(t, 0, code, "%s%s", out, errOut)
		assert.Contains(t, out, "ran capsulectl-"+name+": pin")
	}
}

func TestLedgerRefusesAPluginThatDoesNotDeclareLedgerOffline(t *testing.T) {
	root := pluginRoot(t)
	// None of these declares it: the names the core once listed get no
	// special treatment, `result` (never offline) included, and false, null and
	// an absent member all mean the same.
	for name, member := range map[string]string{
		"judge": "", "calibration": `"ledger_offline":false`, "contract": `"ledger_offline":null`,
		"discover": "", "map": "", "settlement": "", "result": "",
	} {
		writeLauncher(t, root, "capsulectl-"+name, offlineLauncher(name, member), 0o755)
	}
	newLedger(t)
	for _, name := range []string{"judge", "calibration", "contract", "discover", "map", "settlement", "result"} {
		code, out, errOut := runCapsulectl(t, name, "pin", "--profile", "led")
		assert.Equal(t, 2, code, "%s: %s%s", name, out, errOut)
		assert.Contains(t, out+errOut, "read-only ledger", name)
		assert.Contains(t, out+errOut, "install its current release and try again", name)
	}
	// `result build` was once refused by name; it is refused as the plugin it
	// is, and the launcher never runs.
	code, out, errOut := runCapsulectl(t, "result", "build", "--profile", "led")
	assert.Equal(t, 2, code, "%s%s", out, errOut)
	assert.Contains(t, out+errOut, "install its current release and try again")
	assert.NotContains(t, out, "ran capsulectl-result")
	// An ordinary ledger write is refused without the plugin advice.
	code, out, errOut = runCapsulectl(t, "publish", "--profile", "led")
	assert.Equal(t, 2, code, "%s%s", out, errOut)
	assert.Contains(t, out+errOut, "read-only ledger")
	assert.NotContains(t, out+errOut, "install its current release")
}

// ledger_offline is a bool member: a non-bool value fails the handshake, and
// null reads as false.
func TestPluginHandshakeLedgerOfflineMember(t *testing.T) {
	root := pluginRoot(t)
	for member, want := range map[string]bool{`"ledger_offline":true`: true, `"ledger_offline":false`: false, `"ledger_offline":null`: false, "": false} {
		path := writeLauncher(t, root, "capsulectl-probe", offlineLauncher("probe", member), 0o755)
		info, err := readPluginMetadataAs(path, path, "capsulectl-probe")
		require.NoError(t, err, member)
		assert.Equal(t, want, info.LedgerOffline, member)
	}
	// A repeated or differently cased member is no declaration, so it cannot
	// overwrite an explicit false.
	for _, member := range []string{`"ledger_offline":false,"LEDGER_OFFLINE":true`, `"LEDGER_OFFLINE":true`, `"ledger_offline":true,"ledger_offline":null`, `"ledger_offline":true,"ledger_offline":true`} {
		path := writeLauncher(t, root, "capsulectl-probe", offlineLauncher("probe", member), 0o755)
		info, err := readPluginMetadataAs(path, path, "capsulectl-probe")
		require.NoError(t, err, member)
		assert.False(t, info.LedgerOffline, member)
	}
	for _, member := range []string{`"ledger_offline":"yes"`, `"ledger_offline":1`, `"ledger_offline":[true]`} {
		path := writeLauncher(t, root, "capsulectl-probe", offlineLauncher("probe", member), 0o755)
		_, err := readPluginMetadataAs(path, path, "capsulectl-probe")
		assert.Error(t, err, member)
	}
}

// A plugin built on this core says it in its handshake.
func TestNewPluginCommandEmitsLedgerOffline(t *testing.T) {
	oldRunning, oldGrafts, oldExtensions := runningPlugin, grafts, bundleExtensions
	t.Cleanup(func() { runningPlugin, grafts, bundleExtensions = oldRunning, oldGrafts, oldExtensions })
	for _, declared := range []bool{true, false} {
		root := NewPluginCommand(PluginMetadata{Name: "acme", Vendor: "ACME", LedgerOffline: declared}, &cobra.Command{Use: "pin", Run: func(*cobra.Command, []string) {}})
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetArgs([]string{"cli-plugin-metadata"})
		require.NoError(t, root.Execute())
		var raw map[string]any
		require.NoError(t, json.Unmarshal(out.Bytes(), &raw), out.String())
		_, present := raw["ledger_offline"]
		assert.Equal(t, declared, present, out.String())
	}
}
