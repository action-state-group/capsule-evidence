// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A book over an IndexedFileStore, with the default indexes, opens without its
// history: it holds its size and last record, and reads the rest from the
// store's index when a write or a lookup needs it. The first answer made from
// the history (a bundle, a reply, a close, a report, a checkpoint) loads and
// verifies all of it, as Open does for every other store, and the book stays
// loaded.
type unloadedBook struct {
	size uint64
	last Record
}

// indexedStore is the store that can be opened without its history, or nil:
// a caller's own index is rebuilt at Open, as ever.
func indexedStore(cfg Config) *IndexedFileStore {
	if cfg.Operational != nil || cfg.Discovery != nil || cfg.Authenticated != nil {
		return nil
	}
	s, _ := cfg.Store.(*IndexedFileStore)
	return s
}

// resume adopts the state the index holds, when it describes this book and the
// substrate and store end where it does. Anything else leaves the book to
// recover in full.
func (b *Book) resume(ctx context.Context) (bool, error) {
	var bookID, lastID string
	var size uint64
	err := b.index_.db.QueryRowContext(ctx, "SELECT book_id,size,last_id FROM book WHERE id=1").Scan(&bookID, &size, &lastID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var stored uint64
	if err := b.index_.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq),0) FROM positions").Scan(&stored); err != nil {
		return false, err
	}
	committed, err := b.commitments.Size(ctx)
	if err != nil {
		return false, err
	}
	if bookID != b.id || stored != size || committed != size {
		return false, nil
	}
	state := &unloadedBook{size: size}
	if size > 0 {
		entries, err := b.commitments.Entries(ctx, size-1, 1)
		if err != nil {
			return false, err
		}
		if len(entries) != 1 || entries[0].Seq != size || entries[0].RecordID != lastID {
			return false, nil
		}
		if state.last, err = b.readRecord(ctx, lastID); err != nil {
			return false, err
		}
		if state.last.Seq != size {
			return false, nil
		}
	}
	b.unloaded = state
	return true, nil
}

// readRecord reads one record from the store and checks it as Open checks each.
func (b *Book) readRecord(ctx context.Context, recordID string) (Record, error) {
	stored, err := b.store.GetRecord(ctx, recordID)
	if err != nil {
		return Record{}, err
	}
	record, err := decodeStored(stored)
	if err != nil {
		return Record{}, err
	}
	if record.RecordID != recordID || record.Header.BookID != b.id {
		return Record{}, fmt.Errorf("%w: record %s belongs to book %q", ErrCorrupt, record.RecordID, record.Header.BookID)
	}
	return record, nil
}

// load loads the history, if Open did not.
func (b *Book) load(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.loadLocked(ctx)
}

func (b *Book) loadLocked(ctx context.Context) error {
	if b.unloaded == nil {
		return nil
	}
	if b.released {
		return ErrReleased
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Once per book, as Open does for other stores: a request that is
	// cancelled meanwhile must not leave the next one to read it all again.
	return b.recoverAll(context.WithoutCancel(ctx))
}

// recoverAll is Open's recovery: every record checked and every index rebuilt.
// On an error the book stays unloaded.
func (b *Book) recoverAll(ctx context.Context) error {
	b.records, b.log, b.subjects, b.roots = make(map[string]Record), nil, nil, make(map[string]IndexRoot)
	err := b.recover(ctx)
	if err == nil {
		// recover committed every stored record the log did not hold.
		err = b.rebuildIndexes(ctx)
	}
	if err == nil && b.index_ != nil {
		err = b.saveState(ctx)
	}
	if err != nil {
		b.records, b.log, b.subjects = nil, nil, nil
		return err
	}
	// pending stays until here: after a failure the flush admits it, which
	// keeps an unloaded book's count.
	b.unloaded, b.pending, b.stale = nil, nil, false
	return nil
}

// saveState writes what resume reads, from the loaded history.
func (b *Book) saveState(ctx context.Context) error {
	tx, err := b.index_.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	write := func() error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM subjects"); err != nil {
			return err
		}
		for _, s := range b.subjects {
			closed := ""
			if s.close != nil {
				closed = s.close.RecordID
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO subjects VALUES (?,?,?)", s.root.RecordID, s.statement.Membership == MembershipLog, closed); err != nil {
				return err
			}
		}
		var last string
		if n := len(b.log); n > 0 {
			last = b.log[n-1].RecordID
		}
		_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO book VALUES (1,?,?,?)", b.id, int64(len(b.log)), last)
		return err
	}
	if err := write(); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// saveLoaded saves a loaded book's state after record, repairing what an
// earlier failure left behind.
func (b *Book) saveLoaded(ctx context.Context, record Record) error {
	if !b.stale {
		return b.saveAdmitted(ctx, record)
	}
	if err := b.operational.Rebuild(ctx, b.source()); err != nil {
		return err
	}
	return b.saveState(ctx)
}

var errBehind = errors.New("the saved state is behind the log")

// saveAdmitted adds one committed record to the saved state.
func (b *Book) saveAdmitted(ctx context.Context, record Record) error {
	tx, err := b.index_.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	write := func() error {
		switch record.Header.RecordType {
		case RecordTypeSubjectRoot:
			if statement, err := readSubjectRoot(record.Header.Statement); err == nil {
				if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO subjects VALUES (?,?,'')", record.RecordID, statement.Membership == MembershipLog); err != nil {
					return err
				}
			}
		case RecordTypeSubjectClose:
			for _, root := range record.Header.LinksTo(Closes) {
				if _, err := tx.ExecContext(ctx, "UPDATE subjects SET close_id=? WHERE root_id=? AND close_id=''", record.RecordID, root); err != nil {
					return err
				}
			}
		}
		// Only from the record before: a state that missed one stays short of
		// the journals, and the next open recovers in full.
		result, err := tx.ExecContext(ctx, "UPDATE book SET size=?,last_id=? WHERE id=1 AND size=?", int64(record.Seq), record.RecordID, int64(record.Seq)-1)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, errBehind)
		}
		return nil
	}
	if err := write(); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// subjectsForLocked returns the subjects h's admission reads: of an unloaded
// book, those h cites and the log subject. A subject_root or subject_close is
// checked against the loaded history.
func (b *Book) subjectsForLocked(ctx context.Context, h Header) ([]subjectOf, error) {
	if b.unloaded == nil {
		return b.subjects, nil
	}
	cited := h.LinksTo(Cites)
	query := "SELECT root_id,close_id FROM subjects WHERE is_log=1"
	args := make([]any, len(cited))
	if len(cited) > 0 {
		for i, id := range cited {
			args[i] = id
		}
		query += " OR root_id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(cited)), ",") + ")"
	}
	rows, err := b.index_.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var found [][2]string
	for rows.Next() {
		var ids [2]string
		if err := rows.Scan(&ids[0], &ids[1]); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		found = append(found, ids)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []subjectOf
	for _, ids := range found {
		root, err := b.readRecord(ctx, ids[0])
		if err != nil {
			return nil, err
		}
		statement, err := readSubjectRoot(root.Header.Statement)
		if err != nil || root.Header.RecordType != RecordTypeSubjectRoot {
			return nil, fmt.Errorf("%w: record %s is indexed as a subject_root", ErrCorrupt, ids[0])
		}
		subject := subjectOf{root: root, statement: statement}
		if ids[1] != "" {
			closed, err := b.readRecord(ctx, ids[1])
			if err != nil {
				return nil, err
			}
			subject.close = &closed
		}
		out = append(out, subject)
	}
	slices.SortFunc(out, func(x, y subjectOf) int { return int(x.root.Seq) - int(y.root.Seq) })
	return out, nil
}

// sizeLocked is the number of committed records.
func (b *Book) sizeLocked() uint64 {
	if b.unloaded != nil {
		return b.unloaded.size
	}
	return uint64(len(b.log))
}

// lastLocked is the last committed record, if the book has one.
func (b *Book) lastLocked() (Record, bool) {
	if b.unloaded != nil {
		return b.unloaded.last, b.unloaded.size > 0
	}
	if len(b.log) == 0 {
		return Record{}, false
	}
	return b.log[len(b.log)-1], true
}

// matches confirms that a record the index returned answers the filter.
func (f Filter) matches(r Record) bool {
	h := r.Header
	var correlation Correlation
	if h.Correlation != nil {
		correlation = *h.Correlation
	}
	switch {
	case f.RecordType != "" && h.RecordType != f.RecordType,
		f.SubjectRef != "" && h.SubjectRef != f.SubjectRef,
		f.CounterpartyRef != "" && h.CounterpartyRef != f.CounterpartyRef,
		f.ExchangeID != "" && correlation.ExchangeID != f.ExchangeID,
		f.RequestDigest != "" && correlation.RequestDigest != f.RequestDigest,
		f.FromSeq != 0 && r.Seq < f.FromSeq,
		f.ToSeq != 0 && r.Seq > f.ToSeq:
		return false
	}
	if f.LinkType == "" && f.LinkTarget == "" {
		return true
	}
	return slices.ContainsFunc(h.Links, func(l Link) bool {
		return (f.LinkType == "" || l.Type == f.LinkType) && (f.LinkTarget == "" || l.Target == f.LinkTarget)
	})
}
