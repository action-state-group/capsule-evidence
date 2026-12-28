// SPDX-License-Identifier: Apache-2.0

// Package sqlledger writes the SQL ledger of docs/ledger.md in a directory
// (SQLite, `ledger.db`): the log entry and the record commit in one
// transaction, so a failure leaves neither. It reads and writes the same files
// as the Python and Rust ledgers and passes the same conformance cases
// (test-vectors/ledger/cases.json).
package sqlledger

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	artsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	cllsqlite "github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
)

const (
	// DatabaseFile is the file a directory ledger keeps its database in.
	DatabaseFile = "ledger.db"
	// Name is the ledger's name inside a directory ledger's database: its log
	// and its record store share it.
	Name = "seal"
	// maxRetries bounds the reruns of a transaction the database aborted.
	maxRetries = 4
	// backupSuffix names the old store an in-place import keeps beside the
	// path it converts.
	backupSuffix = ".pre-sql"
)

// IndexPaths are the paths a new ledger declares for the record store's index
// extension, so a reader can narrow its candidates; the log still decides
// membership, order and the upper bound.
var IndexPaths = []string{
	"chain.parent_capsule_id",
	"developer",
	"disposition.verdict_class",
	"effect.status",
	"record_type",
}

// ErrRefused means the directory cannot be this ledger: it holds an older
// ledger, an in-place import was interrupted there, or it holds no ledger and
// none was to be created.
var ErrRefused = errors.New("sqlledger: refused")

// Appended is the outcome of one Append.
type Appended struct {
	// Seq is the entry's position, from 1.
	Seq uint64
	// Inserted is false when the identical record was already there.
	Inserted bool
}

// Ledger is an open directory ledger. It is safe for concurrent use; other
// processes may write the same directory at the same time.
type Ledger struct {
	mu      sync.Mutex
	log     *cllsqlite.Store
	records *artsqlite.Store
	db      *sql.DB
	now     func() time.Time
}

// Open opens the ledger in directory, creating it when absent. A directory that
// holds an older ledger (`ledger.jsonl` or `manifest.json`), or whose in-place
// import was interrupted, is refused.
func Open(directory string) (*Ledger, error) {
	for _, old := range []string{"ledger.jsonl", "manifest.json"} {
		if _, err := os.Stat(filepath.Join(directory, old)); err == nil {
			return nil, fmt.Errorf("%w: %s holds an older ledger", ErrRefused, directory)
		}
	}
	path := filepath.Join(directory, DatabaseFile)
	_, err := os.Stat(path)
	creating := errors.Is(err, os.ErrNotExist)
	if err != nil && !creating {
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	if creating {
		// An in-place import killed between its two renames leaves the old
		// ledger complete in `<real dir>.pre-sql`: a new ledger here would fork
		// the history. Checked again once the directory exists, because a path
		// spelled through a missing directory only resolves then.
		for _, stage := range []func() error{
			func() error { return nil },
			func() error { return os.MkdirAll(directory, 0o700) },
		} {
			if err := stage(); err != nil {
				return nil, fmt.Errorf("%w: cannot create %s: %v", ErrRefused, directory, err)
			}
			if interruptedInPlace(directory) {
				return nil, fmt.Errorf("%w: an in-place import of %s was interrupted; finish it with capsule-evidence ledger import --sql",
					ErrRefused, directory)
			}
		}
		if err := cllsqlite.Init(path, Name); err != nil {
			return nil, fmt.Errorf("open ledger: %w", err)
		}
	}
	log, err := cllsqlite.OpenUnvalidated(path, Name)
	if err != nil {
		// A process killed after SQLite made the file and before the log's metadata was
		// committed leaves a database with no log and no entry. Only that is completed; a
		// database that holds entries but lost its metadata is damaged, and is left alone.
		if holds, holdErr := holdsEntries(path); holdErr != nil || holds {
			return nil, fmt.Errorf("open ledger: %w", errors.Join(err, holdErr))
		}
		if initErr := cllsqlite.Init(path, Name); initErr != nil {
			return nil, fmt.Errorf("open ledger: %w", errors.Join(err, initErr))
		}
		if log, err = cllsqlite.OpenUnvalidated(path, Name); err != nil {
			return nil, fmt.Errorf("open ledger: %w", err)
		}
	}
	db, err := sql.Open("sqlite", (&url.URL{
		Scheme: "file", Path: absolute(path), RawQuery: "mode=rw&_busy_timeout=5000&_foreign_keys=1",
	}).String())
	if err != nil {
		return nil, errors.Join(err, log.Close())
	}
	db.SetMaxOpenConns(1)
	records, err := artsqlite.New(db, Name, nil,
		artifact.AnySigner(),
		artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry),
		artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling))
	if err != nil {
		return nil, errors.Join(err, db.Close(), log.Close())
	}
	l := &Ledger{log: log, records: records, db: db, now: time.Now}
	// Provisioning is idempotent and runs on every open, not only the first: a process
	// killed after the log's schema and before the store's would otherwise leave a
	// database every later open accepts and every append fails on.
	ctx := context.Background()
	if err := records.Init(ctx); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	if err := records.Migrate(ctx); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	if err := records.InitIndex(ctx, IndexPaths); err != nil && !errors.Is(err, artifact.ErrConflict) {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

// Append appends capsuleID to the log and puts record, in one transaction: the
// log first, whose lock orders writers. The identical record again succeeds
// with Inserted false; another record under the id is artifact.ErrConflict and
// writes nothing. After a lost connection or an unknown commit result, append
// the same record again.
func (l *Ledger) Append(ctx context.Context, record artifact.Record) (Appended, error) {
	if len(record.CapsuleID) != 64 {
		return Appended{}, fmt.Errorf("%w: capsule id", artifact.ErrInvalid)
	}
	// hex.DecodeString accepts uppercase; re-encoding enforces lowercase.
	id, err := hex.DecodeString(record.CapsuleID)
	if err != nil || hex.EncodeToString(id) != record.CapsuleID {
		return Appended{}, fmt.Errorf("%w: capsule id", artifact.ErrInvalid)
	}
	l.mu.Lock() // one transaction at a time on this store; other processes queue on the database
	defer l.mu.Unlock()
	for attempt := 0; ; attempt++ {
		result, err := l.appendOnce(ctx, id, record)
		if !errors.Is(err, cll.ErrContention) {
			return result, err
		}
		if attempt >= maxRetries {
			return Appended{}, err
		}
		select {
		case <-time.After(time.Duration(10<<attempt) * time.Millisecond):
		case <-ctx.Done():
			return Appended{}, ctx.Err()
		}
	}
}

func (l *Ledger) appendOnce(ctx context.Context, id []byte, record artifact.Record) (_ Appended, err error) {
	tx, err := l.log.Begin(ctx)
	if err != nil {
		return Appended{}, err
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	entry, err := tx.Append(ctx, cll.AppendInput{Value: id, AppendedAt: l.now().UTC()})
	if err != nil {
		return Appended{}, err
	}
	if err = l.records.PutOn(ctx, tx.Handle(), record); err != nil {
		return Appended{}, err
	}
	if err = tx.Commit(); err != nil {
		return Appended{}, err
	}
	committed = true
	return Appended{Seq: entry.Entry.Seq, Inserted: entry.Outcome == cll.AppendInserted}, nil
}

// Count is the number of entries.
func (l *Ledger) Count(ctx context.Context) (uint64, error) { return l.log.EntryCount(ctx) }

// IDs returns the capsule ids of up to limit entries after position after, in
// log order.
func (l *Ledger) IDs(ctx context.Context, after uint64, limit int) ([]string, error) {
	entries, err := l.log.ScanEntries(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = hex.EncodeToString(e.Value)
	}
	return ids, nil
}

// Get returns the record under id, verified.
func (l *Ledger) Get(ctx context.Context, id string) (artifact.Record, error) {
	return l.records.Get(ctx, id)
}

// Close releases the ledger. An Append in progress finishes first.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.db.Close(), l.log.Close())
}

func absolute(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// interruptedInPlace reports whether an in-place conversion of directory was
// killed between its two renames: the real path (symbolic links followed, even
// a dangling one) holds no ledger and `<real path>.pre-sql` holds the old
// store's manifest.
func interruptedInPlace(directory string) bool {
	if existing, err := filepath.EvalSymlinks(directory); err == nil {
		return pendingBackup(absolute(existing))
	}
	real := absolute(directory)
	for hops := 0; ; hops++ {
		info, err := os.Lstat(real)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			break
		}
		target, err := os.Readlink(real)
		if err != nil {
			return true
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(real), target)
		}
		real = target
		if hops >= 64 {
			return true // a link chain too long to resolve is refused, never guessed
		}
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(real)); err == nil {
		real = filepath.Join(parent, filepath.Base(real))
	}
	return pendingBackup(filepath.Clean(real))
}

func pendingBackup(real string) bool {
	backup := real + backupSuffix
	if info, err := os.Stat(filepath.Join(backup, "manifest.json")); err != nil || !info.Mode().IsRegular() {
		return false
	}
	// Pending while the path holds no ledger of its own, whatever else is there.
	for _, own := range []string{"manifest.json", DatabaseFile} {
		if _, err := os.Stat(filepath.Join(real, own)); err == nil {
			return false
		}
	}
	return true
}

// RecordFromLine is the record a ledger line (one JSON object: a signed
// Capsule's members plus `signature`, the Producer Envelope in hex, and
// `key_id`) is stored as: the class `capsule`, the Capsule without those two
// members and the envelope. It is what the Python reader rebuilds the line
// from. A line must be strict JSON (no duplicate object names, invalid UTF-8,
// or unpaired surrogates) with non-empty string `capsule_id`, `signature`
// (non-empty hex), and, when present, `key_id`; the store itself decides
// whether the envelope verifies. A line whose `key_id` is not the envelope's
// kid is held as the class `entry`, as written, when its Ed25519 envelope
// verifies, and refused otherwise.
func RecordFromLine(line []byte) (artifact.Record, error) {
	var members map[string]json.RawMessage
	if err := jsonv2.Unmarshal(line, &members); err != nil {
		return artifact.Record{}, fmt.Errorf("%w: ledger line: %v", artifact.ErrInvalid, err)
	}
	if members == nil {
		return artifact.Record{}, fmt.Errorf("%w: ledger line is not a JSON object", artifact.ErrInvalid)
	}
	id, err := ledgerString(members, "capsule_id")
	if err != nil {
		return artifact.Record{}, err
	}
	signature, err := ledgerString(members, "signature")
	if err != nil {
		return artifact.Record{}, err
	}
	var keyID string
	if _, ok := members["key_id"]; ok {
		var err error
		if keyID, err = ledgerString(members, "key_id"); err != nil {
			return artifact.Record{}, err
		}
	}
	envelope, err := hex.DecodeString(signature)
	if err != nil || len(envelope) == 0 {
		return artifact.Record{}, fmt.Errorf("%w: ledger line signature is not hex", artifact.ErrInvalid)
	}
	// A reader restores key_id from the envelope, so a line naming another key
	// would not be rebuilt as written: it is held as an entry, as Python does.
	// Only a verified envelope is held, so no bad signature is admitted.
	if kid := upstreamenvelope.ProtectedKID(envelope); keyID != "" && kid != nil && keyID != hex.EncodeToString(kid) {
		if result := upstreamenvelope.VerifyWithKeys(id, envelope, nil); !result.OK {
			return artifact.Record{}, fmt.Errorf("%w: ledger line key_id does not name the envelope's key, and the signature does not verify without it", artifact.ErrInvalid)
		}
		return artifact.Record{CapsuleID: id, Capsule: bytes.Clone(bytes.TrimRight(line, "\r\n")), Class: artifact.ClassEntry}, nil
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

func ledgerString(members map[string]json.RawMessage, name string) (string, error) {
	raw, ok := members[name]
	if !ok {
		return "", fmt.Errorf("%w: ledger line %s", artifact.ErrInvalid, name)
	}
	var value *string
	if err := jsonv2.Unmarshal(raw, &value); err != nil || value == nil || *value == "" {
		return "", fmt.Errorf("%w: ledger line %s", artifact.ErrInvalid, name)
	}
	return *value, nil
}

// holdsEntries reports whether the database already has a log entry: such a
// ledger is never re-initialized to repair a missing piece of metadata.
func holdsEntries(path string) (bool, error) {
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: absolute(path), RawQuery: "mode=ro"}).String())
	if err != nil {
		return false, err
	}
	defer db.Close()
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cll_entries'`).Scan(&tables); err != nil {
		return false, err
	}
	if tables == 0 {
		return false, nil
	}
	var any int
	err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM cll_entries)`).Scan(&any)
	return any == 1, err
}
