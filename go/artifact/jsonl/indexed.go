// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"modernc.org/sqlite" // the derived index
)

// The index's tables, each as SQLite keeps it in sqlite_master.
const (
	journalTable = `CREATE TABLE journal (id INTEGER PRIMARY KEY CHECK (id = 1), covered INTEGER NOT NULL, last_offset INTEGER NOT NULL, last_digest BLOB NOT NULL)`
	linesTable   = `CREATE TABLE lines (capsule_id TEXT PRIMARY KEY, offset INTEGER NOT NULL, length INTEGER NOT NULL)`
)

// waiting is called before a store waits for a lock of the index; tests set it.
var waiting = func() {}

// NewIndexed is New through a derived index at indexPath, so that opening the
// store and reading or writing one record do not cost in proportion to the
// file's length.
//
// The file is first read at the first Get or Put, not by NewIndexed, so a
// caller that serializes writers holds its lock by then.
//
// The index is used while the file still holds, where it was, the last line
// the index covers; lines appended after it are scanned in. Otherwise the
// index is rebuilt from the file. Earlier lines are not re-read at open: Get
// checks each record it returns. The index is not authenticated and may be
// deleted. Purge, InitIndex and Reindex read the whole file, as ever.
func NewIndexed(path, indexPath, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	// Checked and opened under one spelling.
	// Both are fixed here, so that a later change of directory cannot make
	// them one file.
	path, indexPath = resolvePath(path), resolvePath(indexPath)
	// SQLite creates and deletes files of these names beside its database.
	if slices.ContainsFunc([]string{"", "-journal", "-wal", "-shm", ".lock", ".lock-journal"}, func(suffix string) bool { return sameFile(path, indexPath+suffix) }) {
		return nil, fmt.Errorf("%w: the index path is the store's file", artifact.ErrInvalid)
	}
	// SQLite follows a link and names its own files after the target.
	if info, err := os.Lstat(indexPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: the index path is a symbolic link", artifact.ErrInvalid)
	}
	return &Store{path: path, indexPath: indexPath, config: config, index: make(map[string]indexEntry), partial: true}, nil
}

// resolvePath is path as the file system reads it: absolute, with the links of
// its directory followed and no trailing separator. ".." is not removed by
// name, which would leave a linked directory the wrong way.
func resolvePath(path string) string {
	if !filepath.IsAbs(path) {
		if wd, err := os.Getwd(); err == nil {
			path = wd + string(os.PathSeparator) + path
		}
	}
	dir, name := filepath.Split(strings.TrimRight(path, string(os.PathSeparator)))
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolved, name)
	}
	return path
}

// sameFile reports whether two paths name one file, or would once created.
func sameFile(a, b string) bool {
	if resolvePath(a) == resolvePath(b) {
		return true
	}
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

// Indexed reports whether the store is NewIndexed's, which writes its index
// when it reads.
func (s *Store) Indexed() bool { return s.indexPath != "" }

// withIndex runs f in one transaction on the index. The index is derived data
// rebuilt from s.path: Put and Purge sync s.path before updating or replacing
// the index (on a reopened store, the first lookup in entryLocked scans new
// lines and looks up the ID in one transaction before any sync of s.path).
// The transaction takes the write lock as it begins, so two readers of a stale
// index wait for each other (busy_timeout) instead of failing on the upgrade.
// During scanning, coveredBy checks the file size and the SHA-256 of the last
// covered line against s.path, scanning again from the start when the file
// shrank or rewrote that tail. The index file is replaced only when it is
// damaged (damaged, or an entry that is not its record's line); contention and
// failures to read either file leave it in place. Get still verifies every
// read record fail-closed, so the index does not require its own file or
// directory sync.
func (s *Store) withIndex(f func(*sql.Tx) error) error {
	return s.withIndexOpen(true, f)
}

// withIndexOpen runs f in one transaction on the index. When create is false,
// it opens without O_CREATE, SQLite opens with mode=rw, and schema creation is
// skipped so a deleted or emptied index file is not treated as an empty index.
func (s *Store) withIndexOpen(create bool, f func(*sql.Tx) error) (result error) {
	absolute := s.indexPath
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	file, err := os.OpenFile(absolute, flags, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	query := "_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"
	if create {
		query += "&_txlock=immediate"
	} else {
		query += "&mode=rw"
	}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: query}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, db.Close()) }()
	waiting()
	tx, err := db.Begin()
	if err != nil {
		if !create {
			// Close the gap if s.indexPath was unlinked between file.Close
			// and SQLite opening it with mode=rw.
			if _, statErr := os.Stat(absolute); errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(statErr, err)
			}
		}
		return err
	}
	if create {
		if err := makeSchema(tx); err != nil {
			return errors.Join(err, tx.Rollback())
		}
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// makeSchema creates the tables the index lacks. A table that is not the one
// this code creates, column for column, is a damaged index.
func makeSchema(tx *sql.Tx) error {
	for _, table := range []string{journalTable, linesTable} {
		if _, err := tx.Exec(strings.Replace(table, "TABLE", "TABLE IF NOT EXISTS", 1)); err != nil {
			return err
		}
	}
	var other int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name COLLATE NOCASE IN ('journal','lines') AND sql NOT IN (?,?)",
		journalTable, linesTable).Scan(&other); err != nil {
		return err
	}
	if other > 0 {
		return fmt.Errorf("%w: another schema", errIndexDamaged)
	}
	return nil
}

// catchUp brings the index up to the file, once (or again if the index file
// was deleted).
func (s *Store) catchUp() error {
	if s.caughtUp {
		_, err := os.Stat(s.indexPath)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.caughtUp = false
	}
	return s.syncIndex(nil, false)
}

// syncIndex brings the index up to the file and runs afterScan in the same
// transaction. replacing says the caller holds the replacement lock.
func (s *Store) syncIndex(afterScan func(*sql.Tx) error, replacing bool) error {
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s.forgetIndex()
	}
	if err != nil {
		return err
	}
	defer file.Close()
	var scanErr, afterErr error
	run := func() error {
		scanErr, afterErr = nil, nil
		return s.withIndex(func(tx *sql.Tx) error {
			if scanErr = scanNewTx(tx, file); scanErr != nil {
				return scanErr
			}
			if afterScan != nil {
				afterErr = afterScan(tx)
			}
			return afterErr
		})
	}
	txErr := run()
	// An error of the caller's lookup is returned as it is, unless it is a row
	// that does not scan.
	ofLookup := func() bool { return scanErr == nil && afterErr != nil && !errors.Is(afterErr, errIndexDamaged) }
	if txErr != nil && !ofLookup() && damaged(txErr) {
		if !replacing {
			unlock, err := s.lockReplacing()
			if err != nil {
				return errors.Join(txErr, err)
			}
			defer unlock()
		}
		// Looked at again: another process may have replaced it meanwhile.
		if txErr = run(); txErr != nil && !ofLookup() && damaged(txErr) {
			if err := s.forgetIndex(); err != nil {
				return err
			}
			txErr = run()
		}
	}
	if txErr != nil {
		if ofLookup() {
			return txErr
		}
		return fmt.Errorf("jsonl index: %w", txErr)
	}
	s.caughtUp = true
	return nil
}

// errIndexDamaged marks an index value that is not what the schema holds.
var errIndexDamaged = errors.New("damaged index")

// damaged reports whether err says the index itself is wrong, so that making it
// again from the store's file is the repair. A busy or locked database, an I/O
// error or a full disk is not.
func damaged(err error) bool {
	var failure *sqlite.Error
	if errors.As(err, &failure) {
		switch failure.Code() & 0xff {
		case 11, 19, 20, 26: // CORRUPT, CONSTRAINT, MISMATCH, NOTADB
			return true
		}
		return false
	}
	return errors.Is(err, errIndexDamaged)
}

// lockReplacing waits until this store is the only one replacing the index.
// The lock is SQLite's write lock on a database beside the index, so it is the
// same on every platform and is let go when the process ends.
func (s *Store) lockReplacing() (func(), error) {
	uri := url.URL{Scheme: "file", Path: s.indexPath + ".lock", RawQuery: "_pragma=busy_timeout(5000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	waiting()
	tx, err := db.Begin()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("jsonl index: replacement lock: %w", err), db.Close())
	}
	return func() { _, _ = tx.Rollback(), db.Close() }, nil
}

func (s *Store) forgetIndex() error {
	if err := os.Remove(s.indexPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func scanNewTx(tx *sql.Tx, file *os.File) error {
	start, err := coveredBy(tx, file)
	if err != nil {
		return err
	}
	if start == 0 {
		if _, err := tx.Exec("DELETE FROM lines; DELETE FROM journal"); err != nil {
			return err
		}
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(file, lineBufferSize)
	var lastLine []byte
	var lastOffset int64
	var scanned bool
	for offset := start; ; {
		token, err := readRawLine(reader)
		if err != nil {
			return err
		}
		line, terminated := bytes.CutSuffix(token, []byte{'\n'})
		if !terminated {
			break // the end, or a torn last line; still record any complete lines scanned
		}
		var peek struct {
			CapsuleID string `json:"capsule_id"`
		}
		if err := jsonv2.Unmarshal(line, &peek); err == nil && peek.CapsuleID != "" {
			if _, err := tx.Exec("INSERT OR REPLACE INTO lines VALUES (?,?,?)", peek.CapsuleID, offset, len(token)-1); err != nil {
				return err
			}
		}
		// Copy token because readRawLine may return a slice aliased to
		// reader's internal buffer, which the next read overwrites.
		lastLine = append(lastLine[:0], token...)
		lastOffset = offset
		scanned = true
		offset += int64(len(token))
	}
	if !scanned {
		return nil
	}
	sum := sha256.Sum256(lastLine)
	_, err = tx.Exec("INSERT OR REPLACE INTO journal VALUES (1,?,?,?)", lastOffset+int64(len(lastLine)), lastOffset, sum[:])
	return err
}

func lookupLineTx(tx *sql.Tx, id string) (indexEntry, bool, error) {
	var entry indexEntry
	err := tx.QueryRow("SELECT offset,length FROM lines WHERE capsule_id=?", id).Scan(&entry.offset, &entry.length)
	if errors.Is(err, sql.ErrNoRows) {
		return indexEntry{}, false, nil
	}
	if err != nil {
		return indexEntry{}, false, err
	}
	return entry, true, nil
}

// coveredBy is the length of the file the index covers, 0 when the file no
// longer holds the last covered line where it was.
func coveredBy(tx *sql.Tx, file *os.File) (int64, error) {
	var covered, lastOffset int64
	var digest []byte
	err := tx.QueryRow("SELECT covered,last_offset,last_digest FROM journal WHERE id=1").Scan(&covered, &lastOffset, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, indexValueError(err)
	}
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if lastOffset < 0 || lastOffset >= covered || covered > info.Size() {
		return 0, nil
	}
	// Hashed as it is read: the length is the index's, so it sizes nothing.
	sum := sha256.New()
	if _, err := io.Copy(sum, io.NewSectionReader(file, lastOffset, covered-lastOffset)); err != nil {
		return 0, err
	}
	if !bytes.Equal(sum.Sum(nil), digest) {
		return 0, nil
	}
	return covered, nil
}

// indexValueError marks a row that does not scan: SQLite's own errors keep
// their code.
func indexValueError(err error) error {
	var failure *sqlite.Error
	if errors.As(err, &failure) {
		return err
	}
	return fmt.Errorf("%w: %w", errIndexDamaged, err)
}

// entryLocked is where id's record is. An entry of the derived index that does
// not point at id's line is damage: the index is made again from the file.
func (s *Store) entryLocked(id string) (indexEntry, bool, error) {
	entry, ok := s.index[id]
	if ok || !s.partial {
		return entry, ok, nil
	}
	entry, ok, err := s.indexedEntry(id, false)
	if err != nil || !ok {
		return indexEntry{}, false, err
	}
	if good, err := s.isLineOf(id, entry); err != nil || good {
		return entry, true, err
	}
	unlock, err := s.lockReplacing()
	if err != nil {
		return indexEntry{}, false, err
	}
	defer unlock()
	// Looked at again: another process may have replaced it meanwhile.
	entry, ok, err = s.indexedEntry(id, true)
	if err != nil {
		return indexEntry{}, false, err
	}
	if !ok {
		return indexEntry{}, false, nil
	}
	if good, err := s.isLineOf(id, entry); err != nil || good {
		return entry, true, err
	}
	if err := s.forgetIndex(); err != nil {
		return indexEntry{}, false, err
	}
	s.caughtUp = false
	return s.indexedEntry(id, true)
}

// indexedEntry is what the derived index says of id, brought up to the file
// first when it is not yet.
func (s *Store) indexedEntry(id string, replacing bool) (entry indexEntry, ok bool, err error) {
	lookup := func(tx *sql.Tx) error {
		var err error
		entry, ok, err = lookupLineTx(tx, id)
		if err != nil {
			return indexValueError(err)
		}
		return nil
	}
	if s.caughtUp {
		err := s.withIndexOpen(false, lookup)
		if err == nil {
			return entry, ok, nil
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errIndexDamaged) {
			return indexEntry{}, false, err
		}
		s.caughtUp = false
	}
	entry, ok = indexEntry{}, false
	if err := s.syncIndex(lookup, replacing); err != nil {
		return indexEntry{}, false, err
	}
	return entry, ok, nil
}

// isLineOf reports whether entry is one whole line of the file, and not another
// record's. The line's end is looked for before it is read, so that nothing is
// allocated by a length the index alone names. A line that does not parse is
// left to readAt, which reports the record as corrupt.
func (s *Store) isLineOf(id string, entry indexEntry) (bool, error) {
	file, err := os.Open(s.path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if entry.offset < 0 || entry.length < 0 || entry.offset >= info.Size() || entry.length >= info.Size()-entry.offset {
		return false, nil
	}
	if entry.length > int64(math.MaxInt) {
		return true, nil // no buffer holds it here: readAt says so
	}
	if entry.offset > 0 {
		var before [1]byte
		if _, err := file.ReadAt(before[:], entry.offset-1); err != nil {
			return false, err
		}
		if before[0] != '\n' {
			return false, nil
		}
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(file, entry.offset, entry.length+1), lineBufferSize)
	for seen := int64(0); ; {
		part, err := reader.ReadSlice('\n')
		seen += int64(len(part))
		switch {
		case err == nil:
			if seen != entry.length+1 {
				return false, nil
			}
			line := make([]byte, entry.length)
			if _, err := file.ReadAt(line, entry.offset); err != nil {
				return false, err
			}
			var peek struct {
				CapsuleID string `json:"capsule_id"`
			}
			return jsonv2.Unmarshal(line, &peek) != nil || peek.CapsuleID == id, nil
		case errors.Is(err, io.EOF):
			return false, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return false, err
		}
	}
}

// loadLocked reads the whole file into the in-memory index, for the
// operations that rewrite or list it.
func (s *Store) loadLocked(context.Context) error {
	if !s.partial {
		return nil
	}
	file, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer file.Close()
	s.index, s.order = make(map[string]indexEntry), nil
	if err := s.scanIndex(file); err != nil {
		return err
	}
	s.partial = false
	return nil
}
