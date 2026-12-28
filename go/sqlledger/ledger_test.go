// SPDX-License-Identifier: Apache-2.0

package sqlledger

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	cllsqlite "github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const childEnv = "SQLLEDGER_CASE_CHILD"

// signedLine seals one capsule and returns it as a ledger line.
func signedLine(t testing.TB, label string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	identity, err := emit.NewEd25519SigningIdentity(private)
	require.NoError(t, err)
	result, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: label, ActionType: emit.ActionTypeFYI, Operator: "acme", Developer: "agent@v1",
			Timestamp: time.Now(), Provenance: emit.ProvenanceCollector,
		},
		Payload:     map[string]any{"label": label},
		AgentOutput: map[string]any{"status": "OK"},
		Runtime:     "test",
		Identity:    identity,
	})
	require.NoError(t, err)
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(result.Payload, &members))
	members["signature"], _ = json.Marshal(hex.EncodeToString(result.Envelope))
	members["key_id"], _ = json.Marshal(hex.EncodeToString(public))
	line, err := json.Marshal(members)
	require.NoError(t, err)
	return line
}

func capsuleRecord(t testing.TB, label string) artifact.Record {
	t.Helper()
	record, err := RecordFromLine(signedLine(t, label))
	require.NoError(t, err)
	return record
}

// entry is a record of the class that carries any bytes, under SHA-256(label).
func entry(label string, body ...string) artifact.Record {
	sum := sha256.Sum256([]byte(label))
	content := label
	if len(body) > 0 {
		content = body[0]
	}
	return artifact.Record{CapsuleID: hex.EncodeToString(sum[:]), Capsule: []byte(content), Class: artifact.ClassEntry}
}

func open(t testing.TB, dir string) *Ledger {
	t.Helper()
	ledger, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ledger.Close() })
	return ledger
}

func count(t testing.TB, ledger *Ledger) uint64 {
	t.Helper()
	n, err := ledger.Count(context.Background())
	require.NoError(t, err)
	return n
}

// coveredCases maps every case id of test-vectors/ledger/cases.json that a
// SQLite directory ledger can run to the test here that runs it; a case this
// writer cannot run says why. TestEveryListedCaseIsAccountedFor keeps the list
// and the vector file in step.
var coveredCases = map[string]string{
	"injected_failure_leaves_neither":   "TestInjectedFailureLeavesNeither",
	"killed_client_leaves_neither":      "TestKilledClientLeavesNeither",
	"lost_commit_repeat_is_one_entry":   "TestLostCommitRepeatIsOneEntry",
	"concurrent_processes_stay_dense":   "TestConcurrentProcessesStayDense",
	"same_id_different_records":         "TestSameIDDifferentRecords",
	"same_id_identical_records":         "TestSameIDIdenticalRecords",
	"reader_bound_is_complete":          "TestReaderBoundIsComplete",
	"unshareable_pair_is_refused":       "TestNoConstructorTakesALogAndAStoreApart",
	"two_checkpointers_one_checkpoint":  "n/a: this writer publishes no checkpoint",
	"failed_stamp_leaves_state":         "n/a: this writer publishes no checkpoint",
	"loser_publishes_next":              "n/a: this writer publishes no checkpoint",
	"short_lived_writers_cross_cadence": "n/a: this writer publishes no checkpoint",
	"idle_ledger_publishes_none":        "n/a: this writer publishes no checkpoint",
	"deadlock_is_retried":               "n/a: MySQL only",
	"serialization_failure_is_retried":  "n/a: PostgreSQL only",
}

func TestEveryListedCaseIsAccountedFor(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "ledger", "cases.json"))
	require.NoError(t, err)
	var vectors struct {
		Cases []struct {
			ID       string   `json:"id"`
			Backends []string `json:"backends"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	listed := map[string]bool{}
	for _, c := range vectors.Cases {
		listed[c.ID] = true
		_, ok := coveredCases[c.ID]
		assert.True(t, ok, "case %s is listed in cases.json but neither run nor excused here", c.ID)
	}
	for id := range coveredCases {
		assert.True(t, listed[id], "case %s is accounted for here but not in cases.json", id)
	}
}

func TestAppendReadsBackWhatWasWritten(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	record := capsuleRecord(t, "a/1")
	got, err := ledger.Append(t.Context(), record)
	require.NoError(t, err)
	assert.Equal(t, Appended{Seq: 1, Inserted: true}, got)
	read, err := ledger.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, read.Capsule)
	assert.Equal(t, record.ProducerEnvelope, read.ProducerEnvelope)
	assert.Equal(t, uint64(1), count(t, ledger))
}

func TestInjectedFailureLeavesNeither(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	// The log append succeeds, then the store refuses the record (an entry has no
	// producer envelope), inside the same transaction.
	bad := entry("bad")
	bad.ProducerEnvelope = []byte{1}
	_, err := ledger.Append(t.Context(), bad)
	require.ErrorIs(t, err, artifact.ErrInvalid)
	assert.Zero(t, count(t, ledger))
	_, err = ledger.Get(t.Context(), bad.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrNotFound)
	// The ledger carries on: the next append is position 1.
	got, err := ledger.Append(t.Context(), entry("good"))
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Seq)
}

func TestLostCommitRepeatIsOneEntry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	ledger := open(t, dir)
	record := capsuleRecord(t, "a/1")
	first, err := ledger.Append(t.Context(), record)
	require.NoError(t, err)
	// The answer to the commit was lost: the writer, perhaps after a restart,
	// appends the same record again.
	require.NoError(t, ledger.Close())
	again := open(t, dir)
	second, err := again.Append(t.Context(), record)
	require.NoError(t, err)
	assert.Equal(t, Appended{Seq: first.Seq, Inserted: false}, second)
	assert.Equal(t, uint64(1), count(t, again))
}

func TestSameIDDifferentRecords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	a, b := open(t, dir), open(t, dir)
	id := entry("one")
	other := id
	other.Capsule = []byte("another body")
	results := make([]error, 2)
	var wg sync.WaitGroup
	for i, run := range []func() error{
		func() error { _, err := a.Append(t.Context(), id); return err },
		func() error { _, err := b.Append(t.Context(), other); return err },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = run() }()
	}
	wg.Wait()
	conflicts := 0
	for _, err := range results {
		if errors.Is(err, artifact.ErrConflict) {
			conflicts++
		} else {
			require.NoError(t, err)
		}
	}
	assert.Equal(t, 1, conflicts, "one writer succeeds, one gets a conflict")
	assert.Equal(t, uint64(1), count(t, a), "nothing is orphaned")
}

func TestSameIDIdenticalRecords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	a, b := open(t, dir), open(t, dir)
	record := entry("one")
	var wg sync.WaitGroup
	results := make([]Appended, 2)
	errs := make([]error, 2)
	for i, l := range []*Ledger{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); results[i], errs[i] = l.Append(t.Context(), record) }()
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	assert.Equal(t, uint64(1), count(t, a))
	assert.Equal(t, results[0].Seq, results[1].Seq)
	assert.Equal(t, 1, btoi(results[0].Inserted)+btoi(results[1].Inserted), "exactly one wrote it")
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestConcurrentProcessesStayDense runs N processes (this test binary again),
// each on its own connections, appending to one directory.
func TestConcurrentProcessesStayDense(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	open(t, dir) // created once; the processes then open an existing ledger
	const processes, each = 4, 25
	var wg sync.WaitGroup
	outputs := make([]string, processes)
	for p := range processes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run", "^TestAppendChild$")
			cmd.Env = append(os.Environ(), childEnv+"=append:"+dir+":"+strconv.Itoa(p)+":"+strconv.Itoa(each))
			out, err := cmd.CombinedOutput()
			if err != nil {
				outputs[p] = string(out)
			}
		}()
	}
	wg.Wait()
	for p, out := range outputs {
		require.Empty(t, out, "process %d failed", p)
	}
	ledger := open(t, dir)
	assert.Equal(t, uint64(processes*each), count(t, ledger))
	entries, err := ledger.log.ScanEntries(t.Context(), 0, processes*each+1)
	require.NoError(t, err)
	require.Len(t, entries, processes*each)
	seen := map[string]bool{}
	for i, e := range entries {
		assert.Equal(t, uint64(i+1), e.Seq, "positions are dense")
		assert.False(t, seen[string(e.Value)], "one entry per id")
		seen[string(e.Value)] = true
		_, err := ledger.Get(t.Context(), hex.EncodeToString(e.Value))
		assert.NoError(t, err, "every entry has its record")
	}
}

// TestAppendChild is the body of the child processes: not a test when run alone.
func TestAppendChild(t *testing.T) {
	spec, ok := os.LookupEnv(childEnv)
	if !ok || !strings.HasPrefix(spec, "append:") {
		t.Skip("runs only as a child of another test")
	}
	parts := strings.Split(strings.TrimPrefix(spec, "append:"), ":")
	process, _ := strconv.Atoi(parts[1])
	n, _ := strconv.Atoi(parts[2])
	ledger, err := Open(parts[0])
	require.NoError(t, err)
	defer ledger.Close()
	for i := range n {
		_, err := ledger.Append(context.Background(), entry(fmt.Sprintf("p%d-%d", process, i)))
		require.NoError(t, err)
	}
}

func TestKilledClientLeavesNeither(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	open(t, dir)
	cmd := exec.Command(os.Args[0], "-test.run", "^TestKilledChild$")
	cmd.Env = append(os.Environ(), childEnv+"=killed:"+dir)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "READY") {
				ready <- scanner.Text()
				return
			}
		}
		ready <- ""
	}()
	select {
	case line := <-ready:
		require.Equal(t, "READY", line, "the child did not reach its open transaction")
	case <-time.After(60 * time.Second):
		t.Fatal("the child never reached its open transaction")
	}
	require.NoError(t, cmd.Process.Kill()) // the log append and the record are written, uncommitted
	_ = cmd.Wait()
	ledger := open(t, dir)
	assert.Zero(t, count(t, ledger), "no entry")
	_, err = ledger.Get(t.Context(), entry("killed").CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrNotFound, "no record")
	got, err := ledger.Append(t.Context(), entry("after"))
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Seq)
}

// TestKilledChild opens a transaction, writes the entry and the record, says so
// and waits to be killed before committing.
func TestKilledChild(t *testing.T) {
	spec, ok := os.LookupEnv(childEnv)
	if !ok || !strings.HasPrefix(spec, "killed:") {
		t.Skip("runs only as a child of another test")
	}
	ledger, err := Open(strings.TrimPrefix(spec, "killed:"))
	require.NoError(t, err)
	record := entry("killed")
	id, _ := hex.DecodeString(record.CapsuleID)
	tx, err := ledger.log.Begin(context.Background())
	require.NoError(t, err)
	_, err = tx.Append(context.Background(), cll.AppendInput{Value: id, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	require.NoError(t, ledger.records.PutOn(context.Background(), tx.Handle(), record))
	fmt.Println("READY")
	time.Sleep(time.Minute)
}

func TestReaderBoundIsComplete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	writer, reader := open(t, dir), open(t, dir)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if _, err := writer.Append(context.Background(), entry(fmt.Sprintf("w%d", i))); err != nil {
				done <- err
				return
			}
		}
	}()
	defer func() { close(stop); require.NoError(t, <-done) }()
	for range 20 {
		bound := count(t, reader)
		var after uint64
		for after < bound {
			page, err := reader.log.ScanEntries(t.Context(), after, 7)
			require.NoError(t, err)
			require.NotEmpty(t, page)
			for _, e := range page {
				if e.Seq > bound {
					return
				}
				_, err := reader.Get(t.Context(), hex.EncodeToString(e.Value))
				require.NoError(t, err, "position %d of a read bounded at %d lacks its record", e.Seq, bound)
				after = e.Seq
			}
		}
	}
}

// Nothing in this package takes a log and a store apart: Open builds both from
// one database file and one name, so they can always share a transaction. An
// already-open ledger whose records live in another file is therefore not
// expressible; what is refused instead is a directory that is not this ledger.
func TestNoConstructorTakesALogAndAStoreApart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	ledger := open(t, dir)
	_, err := ledger.Append(t.Context(), entry("one"))
	require.NoError(t, err)
	// The record is in the log's own file.
	_, statErr := os.Stat(filepath.Join(dir, DatabaseFile))
	require.NoError(t, statErr)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), "records", "no second database file")
	}
}

func TestAnOlderLedgerDirectoryIsNotWrittenTo(t *testing.T) {
	for _, old := range []string{"ledger.jsonl", "manifest.json"} {
		dir := filepath.Join(t.TempDir(), "old")
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, old), []byte("x"), 0o600))
		_, err := Open(dir)
		require.ErrorIs(t, err, ErrRefused, old)
		assert.NoFileExists(t, filepath.Join(dir, DatabaseFile))
	}
}

func TestAnInterruptedInPlaceImportIsNotForked(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "led")
	backup := dir + backupSuffix
	require.NoError(t, os.MkdirAll(backup, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(backup, "manifest.json"), []byte("{}"), 0o600))

	_, err := Open(dir)
	require.ErrorIs(t, err, ErrRefused, "the real path is missing")
	assert.NoFileExists(t, filepath.Join(dir, DatabaseFile))

	require.NoError(t, os.MkdirAll(dir, 0o700))
	_, err = Open(dir)
	require.ErrorIs(t, err, ErrRefused, "the real path is an empty directory")

	link := filepath.Join(parent, "link")
	require.NoError(t, os.Symlink(dir, link))
	_, err = Open(link)
	require.ErrorIs(t, err, ErrRefused, "a link to it agrees")

	dangling := filepath.Join(parent, "dangling")
	gone := filepath.Join(parent, "gone")
	require.NoError(t, os.Symlink(gone, dangling))
	require.NoError(t, os.MkdirAll(gone+backupSuffix, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(gone+backupSuffix, "manifest.json"), []byte("{}"), 0o600))
	_, err = Open(dangling)
	require.ErrorContains(t, err, "interrupted", "a dangling link is followed to the backup beside its target")

	// A path that already holds its own ledger is never refused for a backup beside it.
	other := filepath.Join(parent, "other")
	require.NoError(t, os.MkdirAll(other+backupSuffix, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(other+backupSuffix, "manifest.json"), []byte("{}"), 0o600))
	require.NoError(t, os.MkdirAll(other, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(other, DatabaseFile), nil, 0o600))
	_, err = Open(other)
	assert.NotErrorIs(t, err, ErrRefused)
}

func TestRecordFromLineRefusesWhatIsNotASignedLine(t *testing.T) {
	good := signedLine(t, "a/1")
	for name, line := range map[string][]byte{
		"not json":    []byte("{"),
		"no id":       []byte(`{"signature":"00"}`),
		"no sig":      []byte(`{"capsule_id":"` + strings.Repeat("a", 64) + `"}`),
		"sig not hex": []byte(`{"capsule_id":"` + strings.Repeat("a", 64) + `","signature":"zz"}`),
	} {
		_, err := RecordFromLine(line)
		assert.ErrorIs(t, err, artifact.ErrInvalid, name)
	}
	record, err := RecordFromLine(good)
	require.NoError(t, err)
	assert.NotContains(t, string(record.Capsule), `"signature"`)
	assert.NotContains(t, string(record.Capsule), `"key_id"`)
}

func TestRecordFromLineRejectsMalformedAndAmbiguousJSON(t *testing.T) {
	cases := []struct {
		name string
		line []byte
	}{
		{"null capsule_id", []byte(`{"capsule_id":null,"signature":"aa"}`)},
		{"empty capsule_id", []byte(`{"capsule_id":"","signature":"aa"}`)},
		{"non-string capsule_id", []byte(`{"capsule_id":123,"signature":"aa"}`)},
		{"null signature", []byte(`{"capsule_id":"abc","signature":null}`)},
		{"empty signature", []byte(`{"capsule_id":"abc","signature":""}`)},
		{"non-string signature", []byte(`{"capsule_id":"abc","signature":123}`)},
		{"null key_id", []byte(`{"capsule_id":"abc","signature":"aa","key_id":null}`)},
		{"empty key_id", []byte(`{"capsule_id":"abc","signature":"aa","key_id":""}`)},
		{"non-string key_id", []byte(`{"capsule_id":"abc","signature":"aa","key_id":123}`)},
		{"duplicate capsule_id", []byte(`{"capsule_id":"abc","capsule_id":"def","signature":"aa"}`)},
		{"duplicate signature", []byte(`{"capsule_id":"abc","signature":"aa","signature":"bb"}`)},
		{"escaped duplicate capsule_id", []byte(`{"capsule_id":"abc","\u0063apsule_id":"def","signature":"aa"}`)},
		{"nested duplicate key", []byte(`{"capsule_id":"abc","signature":"aa","nested":{"a":1,"a":2}}`)},
		{"deep nested escaped duplicate key", []byte(`{"capsule_id":"abc","signature":"aa","nested":[{"a":1,"\u0061":2}]}`)},
		{"lone surrogate in key_id", []byte(`{"capsule_id":"abc","signature":"aa","key_id":"\ud800"}`)},
		{"uppercase lone surrogate in key_id", []byte(`{"capsule_id":"abc","signature":"aa","key_id":"\uD800"}`)},
		{"lone surrogate in signature", []byte(`{"capsule_id":"abc","signature":"\ud800"}`)},
		{"lone high surrogate in nested field", []byte(`{"capsule_id":"abc","signature":"aa","nested":{"k":"\ud800"}}`)},
		{"lone low surrogate in nested field", []byte(`{"capsule_id":"abc","signature":"aa","nested":{"k":"\udc00"}}`)},
		{"paired high surrogates", []byte(`{"capsule_id":"abc","signature":"aa","nested":{"k":"\ud800\ud800"}}`)},
		{"lone surrogate in key name", []byte(`{"capsule_id":"abc","signature":"aa","\ud800":1}`)},
		{"invalid utf8 in value", []byte("{\"capsule_id\":\"abc\",\"signature\":\"aa\",\"x\":\"\xff\"}")},
		{"invalid utf8 in key", []byte("{\"capsule_id\":\"abc\",\"signature\":\"aa\",\"\xff\":1}")},
		{"invalid utf8 trailing", []byte("{\"capsule_id\":\"abc\",\"signature\":\"aa\"}\xff")},
		{"cesu8 surrogate bytes", []byte("{\"capsule_id\":\"abc\",\"signature\":\"aa\",\"x\":\"\xed\xa0\x80\"}")},
		{"top-level null", []byte(`null`)},
		{"top-level array", []byte(`[]`)},
		{"trailing empty object", []byte(`{}{}`)},
		{"trailing object after valid line", []byte(`{"capsule_id":"abc","signature":"aa"}{}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RecordFromLine(tc.line)
			require.ErrorIs(t, err, artifact.ErrInvalid)
		})
	}
}

func TestRecordFromLineMatchesLegacyBytesOnValidLines(t *testing.T) {
	legacy := func(line []byte) (artifact.Record, error) {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(line, &members); err != nil {
			return artifact.Record{}, err
		}
		var id, signature string
		if err := json.Unmarshal(members["capsule_id"], &id); err != nil {
			return artifact.Record{}, err
		}
		if err := json.Unmarshal(members["signature"], &signature); err != nil {
			return artifact.Record{}, err
		}
		envelope, err := hex.DecodeString(signature)
		if err != nil || len(envelope) == 0 {
			return artifact.Record{}, errors.New("bad hex")
		}
		delete(members, "signature")
		delete(members, "key_id")
		var capsule bytes.Buffer
		encoder := json.NewEncoder(&capsule)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(members); err != nil {
			return artifact.Record{}, err
		}
		return artifact.Record{
			CapsuleID:        id,
			Capsule:          bytes.TrimSuffix(capsule.Bytes(), []byte("\n")),
			ProducerEnvelope: envelope,
		}, nil
	}

	lines := []struct {
		name string
		line []byte
	}{
		{"signed capsule", signedLine(t, "a/1")},
		{"html chars", []byte(`{"capsule_id":"abc","signature":"aa","s":"<a>&b","a\u003cb":"x"}`)},
		{"raw u2028 u2029", []byte("{\"capsule_id\":\"abc\",\"signature\":\"aa\",\"s\":\"a\u2028b\u2029c\"}")},
		{"escaped u2028 u2029", []byte(`{"capsule_id":"abc","signature":"aa","s":"a\u2028b\u2029c"}`)},
		{"unicode and surrogate pair", []byte(`{"capsule_id":"abc","signature":"aa","s":"héllo 世界 \ud83d\ude00"}`)},
		{"nested objects and whitespace", []byte(`{ "capsule_id" : "abc" , "signature" : "aa" , "key_id" : "deadbeef" , "n" : { "z" : 1 , "a" : [ 0 , -0 , 1.0 , 1e5 , 123456789012345678901234567890 ] } }`)},
		{"absent key_id", []byte(`{"capsule_id":"abc","signature":"0102","body":{"k":"v"}}`)},
		{"present key_id", []byte(`{"capsule_id":"abc","signature":"0102","key_id":"abcd","body":{"k":"v"}}`)},
		{"escaped signature", []byte(`{"capsule_id":"abc","signature":"\u0061\u0061"}`)},
	}
	for _, tc := range lines {
		t.Run(tc.name, func(t *testing.T) {
			want, err := legacy(tc.line)
			require.NoError(t, err)
			got, err := RecordFromLine(tc.line)
			require.NoError(t, err)
			assert.Equal(t, want.CapsuleID, got.CapsuleID)
			assert.Equal(t, want.Capsule, got.Capsule)
			assert.Equal(t, want.ProducerEnvelope, got.ProducerEnvelope)
		})
	}
}

func TestAWrongSignatureIsRefusedAndWritesNothing(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	record := capsuleRecord(t, "a/1")
	record.ProducerEnvelope = append([]byte{}, record.ProducerEnvelope...)
	record.ProducerEnvelope[len(record.ProducerEnvelope)-1] ^= 1
	_, err := ledger.Append(t.Context(), record)
	require.Error(t, err)
	assert.Zero(t, count(t, ledger))
}

// A process killed after the log's schema and before the store's leaves a
// database that has the log and no record tables; the next open completes it.
func TestAnInterruptedInitializationIsCompletedByTheNextOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, cllsqlite.Init(filepath.Join(dir, DatabaseFile), Name)) // the log only
	ledger := open(t, dir)
	got, err := ledger.Append(t.Context(), capsuleRecord(t, "a/1"))
	require.NoError(t, err)
	assert.Equal(t, Appended{Seq: 1, Inserted: true}, got)
	require.NoError(t, ledger.Close())
	again := open(t, dir) // and a complete ledger opens again unchanged
	assert.Equal(t, uint64(1), count(t, again))
}

// The earlier interruption: the file exists (SQLite made it) and holds nothing yet.
func TestAnEmptyDatabaseFileIsCompletedByTheNextOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, DatabaseFile), nil, 0o600))
	ledger := open(t, dir)
	got, err := ledger.Append(t.Context(), capsuleRecord(t, "a/1"))
	require.NoError(t, err)
	assert.Equal(t, Appended{Seq: 1, Inserted: true}, got)
}

// A database that holds entries but lost the log's metadata is damaged: it is
// refused and left as it was, not re-initialized.
func TestADatabaseWithEntriesAndNoMetadataIsRefusedAndUnchanged(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "led")
	ledger := open(t, dir)
	_, err := ledger.Append(t.Context(), entry("one"))
	require.NoError(t, err)
	require.NoError(t, ledger.Close())
	path := filepath.Join(dir, DatabaseFile)
	raw, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	_, err = raw.Exec(`DELETE FROM cll_meta`)
	require.NoError(t, err)
	require.NoError(t, raw.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	_, err = Open(dir)
	require.Error(t, err)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the refused database was not touched")
}

func TestIDsListsTheEntriesInLogOrderFromAPosition(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	var want []string
	for _, label := range []string{"a", "b", "c"} {
		rec := entry(label)
		_, err := ledger.Append(t.Context(), rec)
		require.NoError(t, err)
		want = append(want, rec.CapsuleID)
	}
	got, err := ledger.IDs(t.Context(), 0, 10)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	rest, err := ledger.IDs(t.Context(), 1, 10)
	require.NoError(t, err)
	assert.Equal(t, want[1:], rest)
	one, err := ledger.IDs(t.Context(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, want[:1], one)
}

func TestAppendRefusesAnInvalidCapsuleIDAndWritesNothing(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	for _, id := range []string{"", "xyz", strings.Repeat("g", 64)} {
		rec := entry("a")
		rec.CapsuleID = id
		_, err := ledger.Append(t.Context(), rec)
		require.ErrorIs(t, err, artifact.ErrInvalid, id)
	}
	n, err := ledger.Count(t.Context())
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestAClosedLedgerRefusesToAppendOrList(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	require.NoError(t, ledger.Close())
	_, err := ledger.Append(t.Context(), entry("a"))
	require.Error(t, err)
	_, err = ledger.IDs(t.Context(), 0, 10)
	require.Error(t, err)
}

func TestACancelledContextStopsAnAppend(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := ledger.Append(ctx, entry("a"))
	require.Error(t, err)
	n, err := ledger.Count(t.Context())
	require.NoError(t, err)
	assert.Zero(t, n, "a cancelled append wrote nothing")
}

func TestHoldsEntriesIsFalseForAFileWithoutTheTableAndErrorsOnANonDatabase(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.db")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	holds, err := holdsEntries(empty)
	require.NoError(t, err)
	assert.False(t, holds)
	junk := filepath.Join(dir, "junk.db")
	require.NoError(t, os.WriteFile(junk, []byte("not a database, long enough to look like a header......................"), 0o600))
	_, err = holdsEntries(junk)
	require.Error(t, err)
}

func TestAppendPanicRollsBackTransaction(t *testing.T) {
	ledger := open(t, filepath.Join(t.TempDir(), "led"))
	realNow := ledger.now
	panickingRecord := entry("panic")
	ledger.now = func() time.Time { panic("clock failure") }

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = ledger.Append(t.Context(), panickingRecord)
	}()
	require.Equal(t, "clock failure", recovered)

	ledger.now = realNow
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	got, err := ledger.Append(ctx, entry("after"))
	require.NoError(t, err)
	assert.Equal(t, Appended{Seq: 1, Inserted: true}, got)
	assert.Equal(t, uint64(1), count(t, ledger))
	_, err = ledger.Get(t.Context(), panickingRecord.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrNotFound)
}

// capsule-evidence#1243: a key_id naming another key is not dropped.
func TestRecordFromLineHoldsALineNamingAnotherKeyAsAnEntry(t *testing.T) {
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(signedLine(t, "a/1"), &members))
	members["key_id"], _ = json.Marshal(strings.Repeat("a", 64))
	line, err := json.Marshal(members)
	require.NoError(t, err)

	record, err := RecordFromLine(append(line, '\n'))
	require.NoError(t, err)
	assert.Equal(t, artifact.ClassEntry, record.Class)
	assert.Equal(t, string(line), string(record.Capsule), "held as written, key_id included")
	assert.Empty(t, record.ProducerEnvelope)

	// An envelope that does not verify is not admitted by naming another key.
	var signature string
	require.NoError(t, json.Unmarshal(members["signature"], &signature))
	last := "00"
	if strings.HasSuffix(signature, last) {
		last = "01"
	}
	members["signature"], _ = json.Marshal(signature[:len(signature)-2] + last)
	line, err = json.Marshal(members)
	require.NoError(t, err)
	_, err = RecordFromLine(line)
	assert.ErrorIs(t, err, artifact.ErrInvalid)
}
