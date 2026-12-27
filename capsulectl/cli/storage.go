// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"

	artifactjsonl "github.com/action-state-group/capsule-evidence/go/artifact/jsonl"

	artifactmysql "github.com/action-state-group/capsule-evidence/go/artifact/mysql"

	artifactsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/action-state-group/checkpointed-local-log/go/cll"

	clljsonl "github.com/action-state-group/checkpointed-local-log/go/store/jsonl"

	cllmysql "github.com/action-state-group/checkpointed-local-log/go/store/mysql"

	cllsqlite "github.com/action-state-group/checkpointed-local-log/go/store/sqlite"

	driver "github.com/go-sql-driver/mysql"
)

// jsonlFile names the fixed artifact and CLL files inside a jsonl profile's
// connection.database directory.
const (
	JSONLArtifactFile = "artifacts.jsonl"
	JSONLLogFile      = "cll.jsonl"
)

// jsonlDir returns the absolute storage directory for a jsonl profile.
func jsonlDir(p Profile) (string, error) {
	return filepath.Abs(p.Connection.Database)
}

// ErrConflict is part of the bundle check.
var ErrConflict = bundlecore.ErrConflict

// ErrPending is part of the bundle check.
var ErrPending = bundlecore.ErrPending

// ErrReadOnlyCLL is part of the bundle check.
var ErrReadOnlyCLL = bundlecore.ErrReadOnlyCLL

// ErrPartial is part of the bundle check.
var ErrPartial = bundlecore.ErrPartial

// The causes an incomplete verification names after ErrPartial's text, with
// Hint, where the site knows which one applies.
const (
	causeMissingOriginal    = "a required original is unavailable"
	causeUnverifiedOriginal = "a bound original could not be verified"
	causeStoreOriginals     = "a record's original is missing or not verified"
	causeNoTrustedKey       = "the profile lists no trusted Ed25519 key, so the producer's trust was not checked: get the public key from the producer, not from this file, and pin it with `capsulectl profile update --profile NAME --trusted-key PUBLIC_KEY_HEX`"
	causeNoSignature        = "the capsule carries no producer signature"
	causeUnresolvedKey      = "the signature's key was not resolved, so the signature was not checked"
	causeSentPair           = "a sent pair is not checked here"
	causeVerifierDidNotRun  = "the verifier could not check a record"
)

// openLog and initLog dispatch CLL storage by profile type. MySQL and SQLite are
// peer backends. For SQLite the coordinate is a file path (opened as its own
// single-writer handle); for MySQL it is the shared DSN.
func OpenLog(ctx context.Context, p Profile, coordinate, logID string) (cll.Backend, error) {
	switch p.Type {
	case "mysql":
		return cllmysql.Open(ctx, coordinate, logID)
	case "sqlite":
		return cllsqlite.Open(coordinate, logID)
	case "jsonl":
		// The file is the log; coordinate is the profile's storage directory.
		return clljsonl.Open(filepath.Join(coordinate, JSONLLogFile))
	default:
		return nil, InputError("profile type must be mysql, sqlite or jsonl")
	}
}

func initLog(ctx context.Context, p Profile, coordinate, logID string) error {
	switch p.Type {
	case "mysql":
		return cllmysql.Init(ctx, coordinate, logID)
	case "sqlite":
		return cllsqlite.Init(coordinate, logID)
	case "jsonl":
		return clljsonl.Init(filepath.Join(coordinate, JSONLLogFile))
	default:
		return InputError("profile type must be mysql, sqlite or jsonl")
	}
}

// NewArtifactStore opens p's artifact store. It trusts the Ed25519 keys given
// and the ML-DSA keys p lists in trusted_cose_keys.
func NewArtifactStore(p Profile, db *sql.DB, keys []ed25519.PublicKey) (ArtifactStore, error) {
	return newArtifactStore(p, db, keys, true)
}

// newArtifactStore is NewArtifactStore; without indexed, a jsonl profile's
// originals are read without their index, as a read-only directory needs.
// opts come after the trusted keys: with none, a record's signer must be one
// of those.
func newArtifactStore(p Profile, db *sql.DB, keys []ed25519.PublicKey, indexed bool, opts ...artifact.Option) (ArtifactStore, error) {
	cose, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	if err != nil {
		return nil, err
	}
	opts = append([]artifact.Option{trustMLDSA(cose)}, opts...)
	switch p.Type {
	case "mysql":
		return artifactmysql.New(db, p.Namespace, keys, opts...)
	case "sqlite":
		return artifactsqlite.New(db, p.Namespace, keys, opts...)
	case "jsonl":
		dir, e := jsonlDir(p)
		if e != nil {
			return nil, e
		}
		path := filepath.Join(dir, JSONLArtifactFile)
		if indexed && p.LogOwner() == LogStore {
			return artifactjsonl.NewIndexed(path, path+".index", p.Namespace, keys, opts...)
		}
		return artifactjsonl.New(path, p.Namespace, keys, opts...)
	default:
		return nil, InputError("profile type must be mysql, sqlite or jsonl")
	}
}

// ArtifactStore is the subset of the artifact SDK the CLI drives, satisfied
// by every backend (jsonl, mysql, sqlite) so OpenTarget can pick one by
// profile type. Purge erases a record's originals; only a book's retention
// calls it.
type ArtifactStore interface {
	Init(context.Context) error
	Put(context.Context, artifact.Record) error
	Get(context.Context, string) (artifact.Record, error)
	Purge(context.Context, string) error
}

type Target struct {
	db        *sql.DB
	Artifacts ArtifactStore
	// Log is the CLL of a plain profile. A profile whose log a plugin keeps
	// has no such log: its one log is the plugin's (Owned), and Log stays nil.
	Log     cll.Backend
	Owned   OwnedLog
	Profile Profile
}

// ErrPluginLogProfile refuses a CLL-only operation on a profile whose log a
// plugin keeps, rather than reaching for a second log.
var ErrPluginLogProfile = InputError("not available on a profile whose log a plugin keeps: that log is the profile's one log")

// targetUse names the actual dependencies instead of inferring artifact access
// from whether a command also needs a log. CLL-only commands never build SDK
// artifact handles; publication explicitly needs both.
type TargetUse uint8

const (
	UseArtifacts TargetUse = iota
	UseCLL
	UsePublication
	UseCLLRead
	UseInitialization
	// useRead is useCLLRead with the artifact store: a read of a log's
	// records as well as its entries, writing nothing.
	UseRead
)

func (t *Target) Close() error {
	var e error
	if t.Log != nil {
		e = t.Log.Close()
	}
	if t.Owned != nil {
		e = errors.Join(e, t.Owned.Release())
	}
	// The jsonl backend uses no *sql.DB, so t.db is nil for that profile type.
	if t.db != nil {
		e = errors.Join(e, t.db.Close())
	}
	return e
}

// connection opens the backend named by the profile type. MySQL and SQLite are
// peer backends: neither is the default body, each is a named case.
func connection(p Profile) (*sql.DB, string, error) {
	switch p.Type {
	case "mysql":
		return mysqlConnection(p)
	case "sqlite":
		return SqliteConnection(p)
	case "jsonl":
		return jsonlConnection(p)
	default:
		return nil, "", InputError("profile type must be mysql, sqlite or jsonl")
	}
}

// jsonlConnection uses no database handle. It resolves the storage directory
// and returns it as the coordinate without side effects; the directory is
// provisioned only by store init (see openTarget), so a mistyped path fails
// loudly instead of silently creating an empty tree. The artifact store and CLL
// log open their own files (artifacts.jsonl, cll.jsonl) inside it.
func jsonlConnection(p Profile) (*sql.DB, string, error) {
	dir, e := jsonlDir(p)
	if e != nil {
		return nil, "", e
	}
	return nil, dir, nil
}

func mysqlConnection(p Profile) (*sql.DB, string, error) {
	password, e := p.Credentials.Password.resolve()
	if e != nil {
		return nil, "", e
	}
	cfg := driver.NewConfig()
	cfg.User = p.Credentials.Username
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(p.Connection.Host, strconv.Itoa(p.Connection.Port))
	cfg.DBName = p.Connection.Database
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.TLSConfig = p.Connection.TLS
	cfg.Timeout = 10 * time.Second
	cfg.ReadTimeout = 30 * time.Second
	cfg.WriteTimeout = 30 * time.Second
	dsn := cfg.FormatDSN()
	db, e := sql.Open("mysql", dsn)
	if e != nil {
		return nil, "", e
	}
	db.SetMaxOpenConns(4)
	return db, dsn, nil
}

// sqliteConnection opens the local artifact database handle and returns the
// absolute file path as the CLL coordinate. A single open connection serializes
// writers; foreign_keys and WAL match the cll-go SQLite store so both sets of
// tables share one file safely.
func SqliteConnection(p Profile) (*sql.DB, string, error) {
	absolute, e := filepath.Abs(p.Connection.Database)
	if e != nil {
		return nil, "", e
	}
	uri := (&url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=rwc"}).String()
	db, e := sql.Open("sqlite", uri)
	if e != nil {
		return nil, "", e
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{"PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL"} {
		if _, e = db.ExecContext(context.Background(), pragma); e != nil {
			return nil, "", errors.Join(e, db.Close())
		}
	}
	return db, absolute, nil
}

// missingLogIDReason says why a profile without a log_id cannot serve a log
// command, and what to pass instead.
func missingLogIDReason(p Profile) string {
	if p.HasOwnedStore() {
		return "profile " + p.Name + " has no log_id: the " + p.LogOwner() + " plugin keeps several logs in its store; name one with --log-id (cll list), or add a log with `capsulectl profile update --profile " + p.Name + " --log-id NAME`"
	}
	command := "capsulectl profile update --profile " + p.Name + " --log-id NAME"
	if p.Type == "jsonl" {
		// A jsonl profile must also say who keeps the log; cll is the core.
		command += " --log cll"
	}
	return "profile " + p.Name + " has no log_id, which this command needs: `" + command + "`"
}

// ErrPluginStoreWrite refuses a core write on a store a plugin owns: only the
// owner writes its logs, so each write keeps the owner's bookkeeping (a deal
// store's index and the cadence's live set) whole.
var ErrPluginStoreWrite = InputError("a store owned by a plugin is written by that plugin only; this command would write to it. Read it with `cll list` or `get`, or use the owner plugin's verbs")

// writes reports whether a target opened for use can write.
func (use TargetUse) writes() bool {
	return use == UseCLL || use == UsePublication || use == UseInitialization
}

// PluginStoreWriter is held by a plugin while it holds the writer lock of a
// store it owns. OpenOwnedTarget takes it, so that a core command, which has
// none, never opens such a store for writing. It guards against a write by
// mistake, not against code that implements it to get around it.
type PluginStoreWriter interface {
	// HoldsPluginStore reports whether the writer lock is still held.
	HoldsPluginStore() bool
	// PluginStoreOwner is the plugin's name. A store marked for another
	// owner is refused before anything is written to it.
	PluginStoreOwner() string
}

// OpenTarget opens p for use. A store a plugin owns is never opened for
// writing here (ErrPluginStoreWrite): its owner opens it with OpenOwnedTarget.
func OpenTarget(ctx context.Context, p Profile, use TargetUse) (*Target, error) {
	if p.Type == LedgerProfileType {
		return openLedgerTarget(ctx, p, use)
	}
	if use.writes() {
		if p.HasOwnedStore() {
			return nil, ErrPluginStoreWrite
		}
		// The profile's fields can be edited (profile update --namespace), so
		// the store says so too (capsule-cli#242, #428).
		if m, err := storeOwnerMarker(ctx, p); err != nil {
			return nil, err
		} else if m.found || m.legacy {
			return nil, ErrPluginStoreWrite
		}
	}
	t, err := openTarget(ctx, p, use)
	var logErr *logOpenError
	// Only a failure that a missing log can cause is looked into: the CLL
	// reports missing metadata as ErrCorrupt.
	if use != UseInitialization && !p.HasOwnedStore() && errors.As(err, &logErr) &&
		(errors.Is(logErr, cll.ErrCorrupt) || missingTable(logErr)) && logNeverProvisioned(ctx, p) {
		return nil, notInitialized("it has no log " + strconv.Quote(p.LogID))
	}
	return t, err
}

// errStoreNotInitialized leads the refusal of a sqlite or mysql store that
// lacks what a command needs. It is of no exit class of its own: exit 1.
var errStoreNotInitialized = errors.New("store is not initialized")

// logOpenError marks openTarget's failure to open the CLL, keeping its cause.
type logOpenError struct{ error }

func (e *logOpenError) Unwrap() error { return e.error }

func notInitialized(missing string) error {
	return HintActions(errStoreNotInitialized, missing+"; check that the profile names the intended store and log, then run `capsulectl store init` with a writable profile for this store", actionStoreInit)
}

// missingTable reports that a sqlite or mysql query named a table the store
// does not have.
func missingTable(err error) bool {
	if mysqlErr, ok := errors.AsType[*driver.MySQLError](err); ok {
		return mysqlErr.Number == 1146 // ER_NO_SUCH_TABLE
	}
	// SQLite has no result code of its own for it.
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// The rows the CLL and the artifact SDK keep: all of each facility's tables,
// since a row left in any of them means the store was used.
var (
	logRows = []string{
		"SELECT 1 FROM cll_meta WHERE log_id=? LIMIT 1",
		"SELECT 1 FROM cll_entries WHERE log_id=? LIMIT 1",
		"SELECT 1 FROM cll_nodes WHERE log_id=? LIMIT 1",
		"SELECT 1 FROM cll_witnesses WHERE log_id=? LIMIT 1",
	}
	artifactRows = []string{
		"SELECT 1 FROM capsule_store_capsules LIMIT 1",
		"SELECT 1 FROM capsule_store_artifacts LIMIT 1",
		"SELECT 1 FROM capsule_store_index_paths LIMIT 1",
		"SELECT 1 FROM capsule_store_index_records LIMIT 1",
		"SELECT 1 FROM capsule_store_index LIMIT 1",
	}
)

// holdsNothing reports that every query finds no row or no table. Anything
// left is damage that store init cannot repair, and a query that fails
// otherwise says nothing, so both report false.
func holdsNothing(ctx context.Context, db *sql.DB, queries []string, args ...any) bool {
	for _, query := range queries {
		var one int
		if err := db.QueryRowContext(ctx, query, args...).Scan(&one); !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
			return false
		}
	}
	return true
}

// logNeverProvisioned reports whether p's store holds nothing for its log.
func logNeverProvisioned(ctx context.Context, p Profile) bool {
	if p.Type != "sqlite" && p.Type != "mysql" {
		return false
	}
	db, _, err := connection(p)
	if err != nil {
		return false
	}
	// A failed close of this read-only probe changes nothing it found.
	defer func() { _ = db.Close() }()
	return holdsNothing(ctx, db, logRows, p.LogID)
}

// explainArtifacts replaces an artifact store failure that is a missing table
// with the store init refusal. It is applied to a failed call, never at open,
// so a caller may still open first and Init the store itself.
func (t *Target) explainArtifacts(ctx context.Context, err error) error {
	if t.db == nil || t.Profile.Type == LedgerProfileType || t.Profile.HasOwnedStore() || !missingTable(err) || !holdsNothing(ctx, t.db, artifactRows) {
		return err
	}
	return notInitialized("it has no artifact tables")
}

// ownerMarker is what a sqlite store records about its owner.
type ownerMarker struct {
	// found: the store carries the plugin_owned marker, naming owner.
	found bool
	owner string
	// legacy: the store carries the older deal_shelf table, which records no
	// owner. The core keeps recognising it for good: it protects stores the
	// owner's plugin has not opened since the neutral marker (docs/design/428,
	// section 7); it only refuses writes and never picks an owner.
	legacy bool
}

// storeOwnerMarker reads p's SQLite file for the owner marker without
// creating the file.
func storeOwnerMarker(ctx context.Context, p Profile) (m ownerMarker, err error) {
	if p.Type != "sqlite" || p.Connection.Database == "" {
		return m, nil
	}
	absolute, err := filepath.Abs(p.Connection.Database)
	if err != nil {
		return m, err
	}
	if _, err := os.Stat(absolute); errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro"}).String())
	if err != nil {
		return m, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	has := func(table string) (bool, error) {
		var n int
		err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
		return n > 0, err
	}
	if m.legacy, err = has("deal_shelf"); err != nil {
		return m, err
	}
	owned, err := has("plugin_owned")
	if err != nil || !owned {
		return m, err
	}
	if err = db.QueryRowContext(ctx, `SELECT owner FROM plugin_owned LIMIT 1`).Scan(&m.owner); errors.Is(err, sql.ErrNoRows) {
		return m, nil
	} else if err != nil {
		return m, err
	}
	m.found = true
	return m, nil
}

// OpenOwnedTarget opens a log of a store for its owner plugin, which holds the
// store's writer lock (w). p is the profile, or a view of it on one of its
// logs (a side log is opened without the artifact store, with its namespace
// cleared).
func OpenOwnedTarget(ctx context.Context, p Profile, use TargetUse, w PluginStoreWriter) (*Target, error) {
	if p.Type == LedgerProfileType {
		return openLedgerTarget(ctx, p, use)
	}
	if use.writes() {
		if w == nil || !w.HoldsPluginStore() {
			return nil, ErrPluginStoreWrite
		}
		if owner := w.PluginStoreOwner(); owner != "" {
			m, err := storeOwnerMarker(ctx, p)
			if err != nil {
				return nil, err
			}
			if m.found && m.owner != owner {
				return nil, InputError("this store is marked as owned by the " + m.owner + " plugin, not " + owner)
			}
		}
	}
	return openTarget(ctx, p, use)
}

// MarkOwned records, in the target's sqlite store, that the plugin owner owns
// it (the plugin_owned marker), so the core refuses to write it whatever a
// profile says. The owner calls it while it holds the writer lock (w), on its
// writable paths only. A store marked for another owner is refused.
func (t *Target) MarkOwned(ctx context.Context, owner string, w PluginStoreWriter) error {
	if t.Profile.Type != "sqlite" {
		return InputError("only a sqlite store carries an owner marker")
	}
	return MarkStoreOwned(ctx, t.db, owner, w)
}

// MarkStoreOwned is Target.MarkOwned on a sqlite handle the plugin holds
// itself (its session's own connection): a session that writes without ever
// opening a target marks the store the same way.
func MarkStoreOwned(ctx context.Context, db *sql.DB, owner string, w PluginStoreWriter) error {
	if w == nil || !w.HoldsPluginStore() {
		return ErrPluginStoreWrite
	}
	if db == nil {
		return InputError("only a sqlite store carries an owner marker")
	}
	if !validLogOwner(owner) || owner == LogCLL {
		return InputError("the owner of a store is the name of a plugin")
	}
	if named := w.PluginStoreOwner(); named != "" && named != owner {
		return InputError("a writer for the " + named + " plugin cannot mark a store as " + owner + "'s")
	}
	// Already marked for this owner: nothing is written, so a plugin's
	// read-only checks of a marked store leave its files as they are.
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'plugin_owned'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS plugin_owned (owner TEXT NOT NULL, version INTEGER NOT NULL)`); err != nil {
			return err
		}
	}
	var current string
	switch err := db.QueryRowContext(ctx, `SELECT owner FROM plugin_owned LIMIT 1`).Scan(&current); {
	case errors.Is(err, sql.ErrNoRows):
		_, err = db.ExecContext(ctx, `INSERT INTO plugin_owned (owner, version) VALUES (?, 1)`, owner)
		return err
	case err != nil:
		return err
	case current != owner:
		return InputError("this store is marked as owned by the " + current + " plugin, not " + owner)
	}
	return nil
}

// legacyUnowned reports whether p is a profile with no owner over a store only
// the older, owner-less marker covers: the one case where the user names the
// owner, since nothing in the store does.
func legacyUnowned(ctx context.Context, p Profile) bool {
	if p.LogOwner() != "" {
		return false
	}
	m, err := storeOwnerMarker(ctx, p)
	return err == nil && m.legacy && !m.found
}

// storeRecordsOwner reports whether p's sqlite store records p's log owner as
// its own: a profile can then be brought in line with the store, which is
// aligning it with what is there and not moving a log to another owner.
func storeRecordsOwner(ctx context.Context, p Profile) bool {
	m, err := storeOwnerMarker(ctx, p)
	return err == nil && m.found && m.owner == p.LogOwner()
}

// checkOwnerAgainstStore refuses a profile whose declared log owner disagrees
// with the owner its sqlite store records, so `profile update --log` cannot be
// used to disguise a store.
func checkOwnerAgainstStore(ctx context.Context, p Profile) error {
	m, err := storeOwnerMarker(ctx, p)
	if err != nil {
		return err
	}
	switch {
	case m.found && p.LogOwner() != m.owner:
		return InputError("the store at " + p.Connection.Database + " records its owner as the " + m.owner + " plugin: the profile's log must be " + m.owner)
	case m.legacy && !m.found && p.LogOwner() == "":
		return InputError("the store at " + p.Connection.Database + " is owned by a plugin (legacy marker): the profile's log cannot be cll")
	}
	return nil
}

func openTarget(ctx context.Context, p Profile, use TargetUse) (_ *Target, err error) {
	needsArtifacts := use == UseArtifacts || use == UsePublication || use == UseRead || (use == UseInitialization && p.Namespace != "") ||
		// A book keeps its records' originals in the artifact store.
		(use == UseCLL && p.HasPluginLog() && p.Namespace != "")
	needsCLL := use == UseCLL || use == UseCLLRead || use == UseRead || use == UsePublication || (use == UseInitialization && p.LogID != "")
	if needsArtifacts && p.Namespace == "" {
		return nil, InputError("profile " + p.Name + " has no namespace, which this command needs: `capsulectl profile update --profile " + p.Name + " --namespace NAME`")
	}
	if needsCLL && p.LogID == "" {
		return nil, InputError(missingLogIDReason(p))
	}
	if p.ReadOnly && use != UseArtifacts && use != UseCLLRead && use != UseRead {
		return nil, ErrReadOnlyCLL
	}
	keys, cose, err := profileTrust(p)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 && len(cose) == 0 && needsArtifacts {
		return nil, InputError(trustedKeysHint(p.Name))
	}
	db, dsn, err := connection(p)
	if err != nil {
		return nil, err
	}
	t := &Target{db: db, Profile: p}
	defer func() {
		if err != nil {
			err = errors.Join(err, t.Close())
		}
	}()
	// The jsonl backend has no auto-creating handle: store init provisions the
	// directory; any other use requires it to already exist so a mistyped path
	// or an uninitialized store fails clearly rather than fabricating a tree.
	if p.Type == "jsonl" {
		if use == UseInitialization {
			if err = os.MkdirAll(dsn, 0o755); err != nil {
				return nil, err
			}
		} else if _, statErr := os.Stat(dsn); statErr != nil {
			err = InputErrorActions("jsonl storage directory does not exist; run 'store init'", actionStoreInit)
			return nil, err
		}
	}
	// CLL-only commands do not need producer policy or an artifact store. The
	// SDK constructor rightly requires trust, but that is not a CLL requirement.
	if needsArtifacts {
		// A read writes nothing, the originals' index included.
		indexed := use != UseArtifacts && use != UseRead
		t.Artifacts, err = newArtifactStore(p, db, keys, indexed)
		if err != nil {
			return nil, err
		}
	}
	if use == UseInitialization && needsArtifacts {
		if err = t.Artifacts.Init(ctx); err != nil {
			return nil, err
		}
	}
	if needsCLL && p.HasPluginLog() && backendFor(p) == nil {
		return nil, errLogNeedsPlugin(p)
	}
	if needsCLL && p.HasPluginLog() && (use == UseCLLRead || use == UseRead) {
		// Reads (cll list, checkpoint status) never open the book: that
		// needs its signing keys and takes its writer lock.
	} else if needsCLL && p.HasPluginLog() && use == UseInitialization {
		// store init signs nothing, so it creates the book's files without
		// opening the book: no signing or checkpoint key, no trust check.
		if key := recordKeyFrom(ctx); key != "" {
			// store init checked the backend takes it before opening the target.
			err = backendFor(p).(RecordKeyInitializer).InitWithRecordKey(ctx, p, key)
		} else {
			err = backendFor(p).Init(ctx, p)
		}
		if err != nil {
			return nil, err
		}
	} else if needsCLL && p.HasPluginLog() {
		book, err := backendFor(p).Open(ctx, p, t.Artifacts)
		if err != nil {
			return nil, err
		}
		t.Owned = book
	} else if needsCLL {
		if use == UseInitialization {
			if err = initLog(ctx, p, dsn, p.LogID); err != nil {
				return nil, err
			}
		}
		// Assigned only on success: a failed open returns a typed nil, which
		// close would call.
		log, err := OpenLog(ctx, p, dsn, p.LogID)
		if err != nil {
			return nil, &logOpenError{err}
		}
		t.Log = log
	}
	return t, nil
}

// Publication reports Capsule identity and delivery state. A caller should
// retain the frozen request and use the same signing configuration and target.
type Publication struct {
	Namespace string `json:"namespace"`
	LogID     string `json:"log_id"`
	CapsuleID string `json:"capsule_id"`
	// SealedID is the id `seal` gives the same request, when it differs
	// from CapsuleID: on a book profile the published capsule carries its
	// record header, so its id is the record's. The book records SealedID
	// as the record's subject_ref; claims cite CapsuleID.
	SealedID string `json:"sealed_id,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	State    string `json:"state"`
	// Warning is set when the record committed but a later step of the
	// append failed (jsonl profiles); the position stands.
	Warning string `json:"warning,omitempty"`
}

// errOwnKeyUntrusted marks an untrusted-signer refusal of the profile's own
// signing key, so the spoken line blames the profile and not a stranger's
// record. It adds no text to the error line.
var errOwnKeyUntrusted = errors.New("own signing key not trusted")

func publisherKey(p Profile) (ed25519.PrivateKey, error) {
	private, err := PrivateKey(p.Signing)
	if err != nil {
		return nil, err
	}
	if err := RequirePublisherKey(p, private); err != nil {
		return nil, err
	}
	return private, nil
}

func RequirePublisherKey(p Profile, private ed25519.PrivateKey) error {
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return InputError("the profile's signing key is not an Ed25519 key")
	}
	trusted, err := ParseKeys(p.TrustedKeys)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(trusted, func(key ed25519.PublicKey) bool { return bytes.Equal(key, public) }) {
		return nil
	}
	return errors.Join(ErrInput, artifact.ErrUntrustedSigner, errOwnKeyUntrusted)
}

// requirePublisherIdentity refuses an identity whose public key p does not
// list.
func requirePublisherIdentity(p Profile, identity emit.SigningIdentity) error {
	keys, cose, err := profileTrust(p)
	if err != nil {
		return err
	}
	public := identity.PublicKey()
	if slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return bytes.Equal(k, public) }) ||
		slices.ContainsFunc(cose, func(k cosekey.Key) bool { return bytes.Equal(k.Pub, public) }) {
		return nil
	}
	return errors.Join(ErrInput, artifact.ErrUntrustedSigner, errOwnKeyUntrusted)
}

// preparePublication persists the deterministic record through the artifact SDK.
// Retries reuse the frozen request and signer.
func (t *Target) preparePublication(ctx context.Context, r Request, private ed25519.PrivateKey) (Publication, error) {
	record, err := Seal(r, private)
	if err != nil {
		return Publication{}, err
	}
	if len(MissingBindings(record)) != 0 {
		return Publication{}, Hint(ErrPartial, causeMissingOriginal)
	}
	if err = t.Artifacts.Put(ctx, record); err != nil {
		return Publication{}, t.explainArtifacts(ctx, err)
	}
	return Publication{Namespace: t.Profile.Namespace, LogID: t.Profile.LogID, CapsuleID: record.CapsuleID, State: "pending"}, nil
}

// Publish seals r and appends it. On a plain profile the capsule is put in
// the artifact store and its id appended to the CLL. On a book profile the
// book seals it, carrying its record header, as the record itself.
func (t *Target) Publish(ctx context.Context, r Request, private ed25519.PrivateKey) (Publication, error) {
	if t.Owned != nil {
		return t.Owned.Publish(ctx, r, private)
	}
	result, err := t.preparePublication(ctx, r, private)
	if err != nil {
		return result, err
	}
	return t.appendPublication(ctx, result)
}

// OwnedIdentityLog is an OwnedLog that can publish under a signing identity.
// Target.PublishWith needs it on a plugin's log and passes the identity
// through unchanged.
type OwnedIdentityLog interface {
	PublishWith(ctx context.Context, r Request, identity emit.SigningIdentity) (Publication, error)
}

// PublishWith is Publish under any signing identity, ML-DSA included. The
// profile must trust the identity's public key. A retry of the same request
// keeps the envelope already stored, since an ML-DSA signature differs on
// every signing.
func (t *Target) PublishWith(ctx context.Context, r Request, identity emit.SigningIdentity) (Publication, error) {
	// Checked here because a plugin's log does not go through the artifact
	// store's own check.
	if err := requirePublisherIdentity(t.Profile, identity); err != nil {
		return Publication{}, err
	}
	if t.Owned != nil {
		owned, ok := t.Owned.(OwnedIdentityLog)
		if !ok {
			return Publication{}, InputError("this profile's log plugin cannot publish under a signing identity")
		}
		return owned.PublishWith(ctx, r, identity)
	}
	record, err := SealWith(r, identity)
	if err != nil {
		return Publication{}, err
	}
	if len(MissingBindings(record)) != 0 {
		return Publication{}, Hint(ErrPartial, causeMissingOriginal)
	}
	if err = putKeepingEnvelope(ctx, t.Artifacts, record); err != nil {
		return Publication{}, t.explainArtifacts(ctx, err)
	}
	return t.appendPublication(ctx, Publication{Namespace: t.Profile.Namespace, LogID: t.Profile.LogID, CapsuleID: record.CapsuleID, State: "pending"})
}

// putKeepingEnvelope puts record. When the store already holds this capsule
// (an earlier attempt, or a concurrent one) and the two differ only in the
// signature bytes of one signer, it puts record under the stored envelope, so
// the store still applies its own checks. Anything else stays a conflict.
func putKeepingEnvelope(ctx context.Context, store ArtifactStore, record artifact.Record) error {
	conflict := store.Put(ctx, record)
	if !errors.Is(conflict, artifact.ErrConflict) {
		return conflict
	}
	stored, err := store.Get(ctx, record.CapsuleID)
	if err != nil {
		return errors.Join(conflict, err)
	}
	if !bytes.Equal(envelope.ProtectedKID(stored.ProducerEnvelope), envelope.ProtectedKID(record.ProducerEnvelope)) {
		return conflict
	}
	record.ProducerEnvelope = stored.ProducerEnvelope
	prepared, err := artifact.Prepare(record)
	if err != nil {
		return err
	}
	want, err := stored.StorageChecksum()
	if err != nil {
		return err
	}
	got, err := prepared.StorageChecksum()
	if err != nil {
		return err
	}
	if got != want {
		return conflict
	}
	return store.Put(ctx, record)
}

// appendPublication appends a stored record's id to a plain profile's log.
func (t *Target) appendPublication(ctx context.Context, result Publication) (Publication, error) {
	entry, err := appendRecord(ctx, t.Log, result.CapsuleID)
	if err != nil {
		return result, err
	}
	result.Sequence = entry.Seq
	result.State = "appended"
	return result, nil
}
func appendRecord(ctx context.Context, log cll.Backend, capsuleID string) (cll.Entry, error) {
	id, e := hex.DecodeString(capsuleID)
	if e != nil || len(id) != cll.EntryBytes {
		return cll.Entry{}, errors.New("invalid capsule identity")
	}
	result, e := log.Append(ctx, cll.AppendInput{Value: id, AppendedAt: time.Now().UTC()})
	if e != nil {
		return cll.Entry{}, ErrPending
	}
	return result.Entry, nil
}

// trustedKeysHint is the message when artifact operations have no producer key
// to trust, with the command that fixes it.
func trustedKeysHint(profile string) string {
	return "artifact operations require producer trusted_keys: pin the public key of each producer whose records this profile accepts (for your own log, your signing key's public key) with `capsulectl profile update --profile " + profile + " --trusted-key PUBLIC_KEY_HEX` for an Ed25519 key, or `--trusted-cose-key COSE_KEY_HEX` for an ML-DSA key; on profile update each of these flags replaces its whole list"
}
