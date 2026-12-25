// SPDX-License-Identifier: Apache-2.0

package cli

// The `ledger` profile reads a ledger: one CLL log and one artifact store of
// the same name on one SQL database (capsule-evidence docs/ledger.md). It is read
// only and goes through the two components' Go backends; no table is read here.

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
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	aacenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	artifactmysql "github.com/action-state-group/capsule-evidence/go/artifact/mysql"
	artifactpostgres "github.com/action-state-group/capsule-evidence/go/artifact/postgres"
	artifactsqlite "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	cllmysql "github.com/action-state-group/checkpointed-local-log/go/store/mysql"
	cllpostgres "github.com/action-state-group/checkpointed-local-log/go/store/postgres"
	cllsqlite "github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
	driver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/spf13/cobra"
)

// LedgerProfileType is the Profile.Type of a read-only ledger.
const LedgerProfileType = "ledger"

const (
	// A directory ledger keeps both components in one file under a fixed name,
	// so a moved directory still opens (capsule-evidence docs/ledger.md).
	ledgerFile = "ledger.db"
	ledgerName = "seal"
)

var ledgerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ledgerWords is a sentence of the built-in pack; a key it lacks is a defect
// the tests catch.
func ledgerWords(key string, values V) string {
	sentence := BuiltinWording().Entries[key]
	for name, value := range values {
		sentence = strings.ReplaceAll(sentence, "{"+name+"}", fmt.Sprint(value))
	}
	return FirstNonEmpty(sentence, key)
}

func ledgerRefusal(key string) error { return InputError(ledgerWords(key, nil)) }

// ledgerLocation is where a ledger profile's connection.database points.
type ledgerLocation struct {
	scheme string // "" for a directory, else mysql or postgres
	dir    string
	url    *url.URL
}

// parseLedgerLocation reads connection.database. A URL carries no credential:
// the profile's secret references do, so nothing printed from a profile can
// hold one. No error quotes the value.
func parseLedgerLocation(value string) (ledgerLocation, error) {
	if !strings.Contains(value, "://") {
		if value == "" {
			return ledgerLocation{}, ledgerRefusal("error.ledger.location")
		}
		return ledgerLocation{dir: value}, nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || len(u.Path) < 2 || strings.Contains(u.Path[1:], "/") || u.Fragment != "" {
		return ledgerLocation{}, ledgerRefusal("error.ledger.location")
	}
	var allowed []string
	switch u.Scheme {
	case "mysql":
		allowed = []string{"tls"}
	case "postgres", "postgresql":
		allowed = []string{"sslmode", "sslrootcert"}
	default:
		return ledgerLocation{}, ledgerRefusal("error.ledger.location")
	}
	if u.User != nil {
		return ledgerLocation{}, ledgerRefusal("error.ledger.url_credentials")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ledgerLocation{}, ledgerRefusal("error.ledger.location")
	}
	for name := range query {
		if !slices.Contains(allowed, name) {
			return ledgerLocation{}, ledgerRefusal("error.ledger.url_credentials")
		}
	}
	scheme := u.Scheme
	if scheme == "postgresql" {
		scheme = "postgres"
	}
	return ledgerLocation{scheme: scheme, url: u}, nil
}

// validateLedgerProfile checks the fields a ledger profile has.
func validateLedgerProfile(p Profile) error {
	location, err := parseLedgerLocation(p.Connection.Database)
	if err != nil {
		return err
	}
	if p.LogID != p.Namespace || !ledgerNamePattern.MatchString(p.LogID) || (location.scheme == "" && p.LogID != ledgerName) {
		return ledgerRefusal("error.ledger.name")
	}
	// A driver would otherwise take a user or password from its environment,
	// and so another role than the profile's.
	if location.scheme != "" && (p.Credentials.Username == "" || p.Credentials.Password == (Secret{})) {
		return ledgerRefusal("error.ledger.credentials")
	}
	if p.Log != "" && p.Log != LogCLL {
		return ledgerRefusal("error.ledger.write")
	}
	return nil
}

// redactedError hides a credential a driver might quote, and keeps the cause
// for errors.Is.
type redactedError struct {
	cause  error
	secret string
}

func (e redactedError) Error() string {
	message := e.cause.Error()
	for _, form := range []string{e.secret, url.QueryEscape(e.secret), url.PathEscape(e.secret)} {
		message = strings.ReplaceAll(message, form, "[redacted]")
	}
	return message
}
func (e redactedError) Unwrap() error { return e.cause }

func redact(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	return redactedError{err, secret}
}

// openLedgerTarget opens both components of a ledger for reading. It is the
// one way a ledger profile is opened, and it refuses every use that writes.
func openLedgerTarget(ctx context.Context, p Profile, use TargetUse) (_ *Target, err error) {
	if use.writes() {
		return nil, ledgerRefusal("error.ledger.write")
	}
	if err := validateLedgerProfile(p); err != nil {
		return nil, err
	}
	location, err := parseLedgerLocation(p.Connection.Database)
	if err != nil {
		return nil, err
	}
	keys, err := ParseKeys(p.TrustedKeys)
	if err != nil {
		return nil, err
	}
	// A parse error returns before an empty list could mean "any signer".
	cose, err := ParseCOSEKeys(p.TrustedCOSEKeys)
	if err != nil {
		return nil, err
	}
	// Without pinned keys any verified signer is admitted, as the ledger's
	// writer does. An ML-DSA envelope names its key only by thumbprint, so the
	// key the ledger stored with the record resolves it; it authorizes nothing,
	// and an unlisted signer is then untrusted rather than a bad signature.
	options := []artifact.Option{artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry), artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling), artifact.ResolveStoredKeys()}
	if len(keys) == 0 && len(cose) == 0 {
		options = append(options, artifact.AnySigner())
	} else {
		// A trusted ML-DSA key also resolves the envelopes it signed.
		options = append(options, trustMLDSA(cose))
	}
	var password string
	if location.scheme != "" {
		if password, err = p.Credentials.Password.resolve(); err != nil {
			return nil, err
		}
		if password == "" {
			return nil, ledgerRefusal("error.ledger.credentials")
		}
	}
	t := &Target{Profile: p}
	defer func() {
		if err != nil {
			err = redact(errors.Join(err, t.Close()), password)
		}
	}()
	switch location.scheme {
	case "":
		err = openDirectoryLedger(t, location.dir, keys, options)
	case "mysql":
		err = openMySQLLedger(ctx, t, location.url, password, keys, options)
	default:
		err = openPostgresLedger(ctx, t, location.url, password, keys, options)
	}
	if err != nil {
		return nil, err
	}
	t.Log = readOnlyLog{t.Log}
	return t, nil
}

func openDirectoryLedger(t *Target, dir string, keys []ed25519.PublicKey, options []artifact.Option) error {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for _, old := range []string{"ledger.jsonl", "manifest.json"} {
		if _, err := os.Lstat(filepath.Join(absolute, old)); !errors.Is(err, fs.ErrNotExist) {
			return ledgerRefusal("error.ledger.old")
		}
	}
	path := filepath.Join(absolute, ledgerFile)
	if _, err := os.Stat(path); err != nil {
		return ledgerRefusal("error.ledger.missing")
	}
	// CLL's Open makes no schema or metadata write; mode=rw never creates.
	log, err := cllsqlite.Open(path, ledgerName)
	if err != nil {
		return err
	}
	t.Log = log
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=5000"}
	if t.db, err = sql.Open("sqlite", uri.String()); err != nil {
		return err
	}
	t.db.SetMaxOpenConns(1)
	t.Artifacts, err = readStore(artifactsqlite.New(t.db, ledgerName, keys, options...))
	return err
}

func openMySQLLedger(ctx context.Context, t *Target, u *url.URL, password string, keys []ed25519.PublicKey, options []artifact.Option) error {
	cfg := driver.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.DBName = t.Profile.Credentials.Username, password, "tcp", u.Path[1:]
	cfg.Addr = u.Host
	if u.Port() == "" {
		cfg.Addr = net.JoinHostPort(u.Hostname(), "3306")
	}
	cfg.ParseTime, cfg.Loc = true, time.UTC
	cfg.TLSConfig = FirstNonEmpty(u.Query().Get("tls"), "true")
	if cfg.TLSConfig != "true" && cfg.TLSConfig != "false" {
		return ledgerRefusal("error.ledger.location")
	}
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 10*time.Second, 5*time.Minute, 30*time.Second
	dsn := cfg.FormatDSN()
	log, err := cllmysql.Open(ctx, dsn, t.Profile.LogID)
	if err != nil {
		return err
	}
	t.Log = log
	if t.db, err = sql.Open("mysql", dsn); err != nil {
		return err
	}
	t.db.SetMaxOpenConns(4)
	t.Artifacts, err = readStore(artifactmysql.New(t.db, t.Profile.Namespace, keys, options...))
	return err
}

func openPostgresLedger(ctx context.Context, t *Target, u *url.URL, password string, keys []ed25519.PublicKey, options []artifact.Option) error {
	target := *u
	target.User = url.UserPassword(t.Profile.Credentials.Username, password)
	query := target.Query()
	if query.Get("sslmode") == "" {
		query.Set("sslmode", "verify-full")
		target.RawQuery = query.Encode()
	}
	config, err := pgx.ParseConfig(target.String())
	if err != nil {
		// The parse error is dropped: it may quote the connection string.
		return ledgerRefusal("error.ledger.location")
	}
	log, err := cllpostgres.Open(ctx, target.String(), t.Profile.LogID)
	if err != nil {
		return err
	}
	t.Log = log
	t.db = stdlib.OpenDB(*config)
	t.db.SetMaxOpenConns(4)
	t.Artifacts, err = readStore(artifactpostgres.New(t.db, t.Profile.Namespace, keys, options...))
	return err
}

// readStore adapts a backend to the Target's store, which a read-only use
// never writes: the write methods refuse.
func readStore[S interface {
	Get(context.Context, string) (artifact.Record, error)
}](s S, err error) (ArtifactStore, error) {
	if err != nil {
		return nil, err
	}
	return readOnlyStore{s}, nil
}

type readOnlyStore struct {
	get interface {
		Get(context.Context, string) (artifact.Record, error)
	}
}

func (s readOnlyStore) Get(ctx context.Context, id string) (artifact.Record, error) {
	return s.get.Get(ctx, id)
}
func (readOnlyStore) Init(context.Context) error { return ledgerRefusal("error.ledger.write") }
func (readOnlyStore) Put(context.Context, artifact.Record) error {
	return ledgerRefusal("error.ledger.write")
}
func (readOnlyStore) Purge(context.Context, string) error {
	return ledgerRefusal("error.ledger.write")
}

// readOnlyLog is a ledger's log with every write refused.
type readOnlyLog struct{ cll.Backend }

func (readOnlyLog) Append(context.Context, cll.AppendInput) (cll.AppendResult, error) {
	return cll.AppendResult{}, ledgerRefusal("error.ledger.write")
}
func (readOnlyLog) CommitCLL(context.Context, uint64, []byte, cll.State) error {
	return ledgerRefusal("error.ledger.write")
}
func (readOnlyLog) CommitWitness(context.Context, uint32, cll.WitnessState) error {
	return ledgerRefusal("error.ledger.write")
}
func (l readOnlyLog) EntryCount(ctx context.Context) (uint64, error) {
	counter, ok := l.Backend.(cll.EntryCounter)
	if !ok {
		return 0, errors.New("this log cannot say how many entries it has")
	}
	return counter.EntryCount(ctx)
}

// ledgerRecord is the record of an id the log holds. An entry with no record
// is damage, not a gap.
func ledgerRecord(ctx context.Context, t *Target, id string) (artifact.Record, error) {
	r, err := t.Artifacts.Get(ctx, id)
	if errors.Is(err, artifact.ErrNotFound) {
		return artifact.Record{}, fmt.Errorf("%w: %s", artifact.ErrCorrupt, ledgerWords("error.ledger.no_record", V{"id": id}))
	}
	return r, err
}

// ledgerGet is `get` on a ledger: a record no entry names is not part of it.
func ledgerGet(ctx context.Context, t *Target, id string) (artifact.Record, error) {
	identity, err := hex.DecodeString(id)
	if err != nil {
		return artifact.Record{}, err
	}
	if _, err := t.Log.GetEntry(ctx, identity); err != nil {
		if errors.Is(err, cll.ErrNotFound) {
			return artifact.Record{}, InputError(ledgerWords("error.ledger.not_in_log", V{"id": id}))
		}
		return artifact.Record{}, err
	}
	return ledgerRecord(ctx, t, id)
}

// ledgerOfflinePlugin reports whether c is the placeholder of a plugin whose
// handshake declares ledger_offline: it never reads or writes a profile's log
// (it checks or folds the files it is given), so a ledger profile named by
// --profile or the environment does not stop it. The declaration is the
// plugin's own word, which the core does not check, as every plugin check here
// is: a plugin on a trusted root already runs with the user's permissions, so
// this guard stops a mistaken command, not a hostile plugin.
func ledgerOfflinePlugin(c *cobra.Command) bool {
	return c.Annotations[ledgerOfflineAnnotation] == "true"
}

// guardLedger refuses, on a ledger profile, every command that writes, every
// checkpoint command and every plugin command, before it reads input, loads a
// key or forwards anything.
func guardLedger(root *cobra.Command) {
	refused := map[string]string{
		"store init": "error.ledger.write", "publish": "error.ledger.write", "cll append": "error.ledger.write",
		"cll checkpoint create": "error.ledger.checkpoint", "cll checkpoint publish": "error.ledger.checkpoint",
		"cll checkpoint cadence": "error.ledger.checkpoint", "cll checkpoint status": "error.ledger.checkpoint",
		"record action": "error.ledger.write", "record answer": "error.ledger.write",
		"bundle": "error.ledger.write", "disclose": "error.ledger.write", "permalink": "error.ledger.write",
		"countersign request": "error.ledger.write",
	}
	var walk func(*cobra.Command, []string)
	walk = func(c *cobra.Command, path []string) {
		for _, child := range c.Commands() {
			walk(child, append(path[:len(path):len(path)], child.Name()))
		}
		key := refused[strings.Join(path, " ")]
		pluginName := c.Annotations[pluginAnnotation]
		plugin := pluginName != "" && !ledgerOfflinePlugin(c)
		if plugin {
			key = "error.ledger.plugin"
		}
		run := c.RunE
		if key == "" || run == nil {
			return
		}
		c.RunE = func(c *cobra.Command, args []string) error {
			var name string
			// Read the profile as the command will: a plugin's line as it is
			// forwarded, a raw core line with the command's own flags (so a
			// flag's value is not taken for --profile).
			switch {
			case plugin:
				name = profileInArgs(args)
			case c.DisableFlagParsing:
				name, _, _ = rawFlags(c, args)
			default:
				name, _ = c.Flags().GetString("profile")
			}
			if name == "" {
				name = inheritedProfile()
			}
			if name != "" {
				// A profile that does not load is the command's own to report.
				if p, err := LoadProfile(name); err == nil && p.Type == LedgerProfileType {
					return ledgerRefusal(key)
				}
			}
			return run(c, args)
		}
	}
	walk(root, nil)
}

// ledgerPage is the CLL page size a ledger is verified with; tests shrink it.
var ledgerPage = cll.MaxScanLimit

// ledgerBoundTaken runs once the bound is read; a test writes there.
var ledgerBoundTaken = func() {}

// verifyLedger grades every position up to one bound by its record class.
// Only a broken binding fails; what nothing here can judge could not be
// checked, so an unsigned entry never reads as tampering.
func verifyLedger(c *cobra.Command, p Profile) (err error) {
	ctx := c.Context()
	t, err := OpenTarget(ctx, p, UseRead)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()
	// The checkpoint state is read before the bound: its stamp committed with
	// it, so it lies within.
	state, err := t.Log.LoadCLL(ctx)
	if err != nil {
		return err
	}
	counter, ok := t.Log.(cll.EntryCounter)
	if !ok {
		return errors.New("this log cannot say how many entries it has")
	}
	bound, err := counter.EntryCount(ctx)
	if err != nil {
		return err
	}
	ledgerBoundTaken()
	keys, cose, err := profileTrust(p)
	if err != nil {
		return err
	}
	var latest []byte
	var covered uint64
	if state.Checkpoint != nil {
		latest, covered = state.Checkpoint.Bytes, state.Checkpoint.IndexedSeq
	}

	found := storeFindingsInput{failed: []storeCheck{}, unchecked: []storeCheck{}}
	// Only a capsule record counts as passed: the other classes are not
	// verified evidence (capsule-evidence#633, door 2), so they are counted apart.
	stamped := latest == nil
	// classes has each position's class when it is counted apart, else nil.
	var classes []*classCount
	apart := map[artifact.Class]*classCount{artifact.ClassUnsignedCapsule: {}, artifact.ClassEntry: {}}
	var position uint64
	var page []cll.Entry
	for position < bound {
		if len(page) == 0 {
			if page, err = t.Log.ScanEntries(ctx, position, ledgerPage); err != nil {
				return err
			}
		}
		if len(page) == 0 || page[0].Seq != position+1 {
			return fmt.Errorf("%w: the log's positions are not numbered from 1", cll.ErrCorrupt)
		}
		entry := page[0]
		page, position = page[1:], entry.Seq
		at := storeCheck{Sequence: entry.Seq, CapsuleID: hex.EncodeToString(entry.Value)}
		var v lineVerdict
		var missing []string
		check := "record"
		var class *classCount
		r, err := ledgerRecord(ctx, t, at.CapsuleID)
		if err == nil {
			class = apart[r.Class]
		}
		switch {
		case errors.Is(err, artifact.ErrUntrustedSigner):
			v.unchecked = ledgerWords("finding.ledger.untrusted", nil)
		case errors.Is(err, artifact.ErrKeyUnresolvable):
			// Tested before ErrInvalid, which it also matches: a purged stored
			// key says nothing against the signature.
			v.unchecked = ledgerWords("finding.ledger.key_not_held", nil)
		case errors.Is(err, artifact.ErrInvalid), errors.Is(err, artifact.ErrCorrupt), errors.Is(err, artifact.ErrDigestMismatch), errors.Is(err, artifact.ErrUnsupported):
			v.failed = err.Error()
		case err != nil:
			return err
		case r.Class == artifact.ClassEntry:
			v = gradeEntry(r.Capsule, at.CapsuleID, cose...)
			if v.failed == "" && v.unchecked == "" && len(keys)+len(cose) > 0 && unlistedDisclosureSigner(r.Capsule, keys) {
				v.unchecked = ledgerWords("finding.ledger.untrusted", nil)
			}
			if v.checkpoint != nil && bytes.Equal(v.checkpoint, latest) {
				stamped = true
			}
		default:
			capsule, err := aacbundle.Decode(r.Capsule)
			if err != nil {
				v.failed = err.Error()
				break
			}
			// A padding record is no capsule.
			if capsule["record_type"] != artifact.PaddingRecordType {
				v.capsule, missing = capsule, MissingBindings(r)
			} else if class == nil {
				class = apart[artifact.ClassEntry]
			}
		}
		if v.failed != "" {
			at.Check, at.Reason = check, v.failed
			found.failed = append(found.failed, at)
		}
		if v.unchecked != "" {
			at.Check, at.Reason = check, v.unchecked
			found.unchecked = append(found.unchecked, at)
		}
		for _, name := range missing {
			at.Check, at.Reason = "originals", "original not retained: "+name
			found.unchecked = append(found.unchecked, at)
		}
		classes = append(classes, class)
		// A position with no capsule to check still counts as present, so a
		// child of it is no orphan.
		if v.capsule == nil {
			found.capsules = append(found.capsules, at.CapsuleID)
			found.incomplete = found.incomplete || v.failed != "" || v.unchecked != "" || len(missing) > 0
		} else {
			found.capsules = append(found.capsules, v.capsule)
		}
		found.owners = append(found.owners, at)
		found.read = append(found.read, v.capsule != nil)
	}
	if !stamped {
		found.unchecked = append(found.unchecked, storeCheck{Sequence: covered, Check: "checkpoint_stamp", Reason: ledgerWords("finding.ledger.no_stamp", nil)})
	}
	out := map[string]any{
		"log_id": p.LogID, "entries": position,
		"not_verified_evidence": map[string]*classCount{"unsigned_capsule": apart[artifact.ClassUnsignedCapsule], "entry": apart[artifact.ClassEntry]},
		"checkpoint":            "not_performed: stamps are checked, the log is not replayed against them",
		"business_truth":        "not_performed",
	}
	// A position passed only when neither its record nor the whole-store
	// checks found anything.
	found.settle = func(failed, unchecked []storeCheck) {
		found := map[uint64]bool{}
		for _, f := range slices.Concat(failed, unchecked) {
			if f.Check != "checkpoint_stamp" {
				found[f.Sequence] = true
			}
		}
		passed := 0
		for i, class := range classes {
			ok := !found[uint64(i)+1]
			switch {
			case class != nil:
				class.Records++
				if ok {
					class.ChecksOK++
				}
			case ok:
				passed++
			}
		}
		out["records_passed"] = passed
		// The usual line says a file is unchanged since it was locked, which
		// nothing says of an unsigned record.
		if len(failed)+len(unchecked) == 0 {
			Narrate(out, NarrateWith(c, func(w Wording) Narration {
				return Narration{Voice: VoiceReport, Say: w.Line("say.verify.ledger", nil)}
			}))
		}
	}
	return reportStore(c, out, found)
}

// classCount counts the records of a class that is not verified evidence.
type classCount struct {
	Records  int `json:"records"`
	ChecksOK int `json:"checks_ok"`
}

// lineVerdict is one position's grade. failed is a broken binding; unchecked
// is content this verifier cannot judge.
type lineVerdict struct {
	failed, unchecked string
	capsule           any
	// checkpoint is the COSE statement of a stamp that holds.
	checkpoint []byte
}

// gradeEntry grades an `entry` record, which makes no claim of its own: its
// content is judged by what it says it is.
func gradeEntry(line []byte, id string, cose ...cosekey.Key) lineVerdict {
	record, err := aacbundle.Decode(line)
	if err == nil {
		_, err = emit.DecodePayload(line) // refuses a repeated member name
	}
	var grade func() lineVerdict
	if err == nil {
		switch record["kind"] {
		case "disclosure_record":
			grade = func() lineVerdict { return gradeDisclosure(record, id, cose) }
		case "checkpoint_stamp":
			grade = func() lineVerdict { return gradeStamp(line, id) }
		case "checkpoint_witness_backfill":
			grade = func() lineVerdict { return gradeBackfill(line, id) }
		}
	}
	// Opaque bytes, or a capsule whose signature is not one this verifier
	// reads: neither is shown to have been changed.
	if grade == nil {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.opaque", nil)}
	}
	if record["capsule_id"] != id {
		return lineVerdict{failed: ledgerWords("finding.ledger.binding", nil)}
	}
	return grade()
}

// unlistedDisclosureSigner reports a disclosure line signed with an Ed25519
// key the profile does not list. An ML-DSA signature verifies only under a
// listed key, so it needs no second look.
func unlistedDisclosureSigner(line []byte, trusted []ed25519.PublicKey) bool {
	record, err := aacbundle.Decode(line)
	if err != nil || record["kind"] != "disclosure_record" {
		return false
	}
	signature, _ := record["signature"].(string)
	signed, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	kid := aacenvelope.ProtectedKID(signed)
	// An Ed25519 kid is the key itself, and the only kid that verifies
	// without a candidate key.
	id, _ := record["capsule_id"].(string)
	if _, err := emit.VerifyEnvelope(id, signed); err != nil {
		return false
	}
	return !slices.ContainsFunc(trusted, func(k ed25519.PublicKey) bool { return bytes.Equal(k, kid) })
}

// A disclosure record's id is the digest of its body without the signature.
func gradeDisclosure(record map[string]any, id string, cose []cosekey.Key) lineVerdict {
	body := make(map[string]any, len(record))
	for k, v := range record {
		if k != "capsule_id" && k != "signature" && k != "key_id" {
			body[k] = v
		}
	}
	raw, err := canonical.JCS(body)
	if err != nil {
		return lineVerdict{unchecked: err.Error()}
	}
	if digest := sha256.Sum256(raw); hex.EncodeToString(digest[:]) != id {
		return lineVerdict{failed: ledgerWords("finding.ledger.binding", nil)}
	}
	envelope, _ := record["signature"].(string)
	if envelope == "" {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.unsigned", nil)}
	}
	signed, err := hex.DecodeString(envelope)
	if err != nil {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.signature", nil)}
	}
	// cose resolves an ML-DSA envelope, which names its key by thumbprint.
	public := make([][]byte, len(cose))
	for i, key := range cose {
		public[i] = key.Pub
	}
	if _, err := emit.VerifyEnvelopeWithKeys(id, signed, public...); err != nil {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.signature", nil)}
	}
	// The digest does not cover key_id, so it is held to the envelope's kid:
	// the key itself for Ed25519, its thumbprint for ML-DSA.
	carried, _ := record["key_id"].(string)
	if key, err := hex.DecodeString(carried); err != nil || !bytes.Equal(key, aacenvelope.ProtectedKID(signed)) {
		return lineVerdict{failed: ledgerWords("finding.ledger.key", nil)}
	}
	return lineVerdict{}
}

// members reads a JSON object by exact member names; encoding/json's struct
// matching ignores case.
func members(raw []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// member reads one member of the wanted JSON type; null and absent are not it.
func exactMember[T any](m map[string]json.RawMessage, name string) (value T, ok bool) {
	raw, ok := m[name]
	if !ok || string(raw) == "null" {
		return value, false
	}
	return value, json.Unmarshal(raw, &value) == nil
}

// saysWhatWasSigned reports whether the JSON checkpoint states every signed
// claim as the statement does.
func saysWhatWasSigned(raw []byte, signed checkpoint.Record) bool {
	m := members(raw)
	logID, a := exactMember[string](m, "log_id")
	keyID, b := exactMember[string](m, "key_id")
	size, c := exactMember[uint64](m, "mmr_size")
	root, d := exactMember[string](m, "root")
	prevSize, e := exactMember[uint64](m, "prev_size")
	prevRoot, f := exactMember[string](m, "prev_root")
	stamp, g := exactMember[string](m, "timestamp")
	at, err := time.Parse(time.RFC3339Nano, stamp)
	return a && b && c && d && e && f && g && err == nil && logID == signed.LogID && keyID == signed.KeyID &&
		size == signed.MMRSize && root == signed.Root && prevSize == signed.PrevSize && prevRoot == signed.PrevRoot && at.Equal(signed.Timestamp)
}

// gradeStamp checks a checkpoint stamp: its id is its checkpoint's digest, the
// COSE statement verifies, and the JSON checkpoint says what was signed. No Go
// verifier reads the JSON signature, so a stamp without a statement could not
// be checked.
func gradeStamp(line []byte, id string) lineVerdict {
	m := members(line)
	body := m["checkpoint"]
	if len(body) == 0 {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.opaque", nil)}
	}
	// The binding first: nothing in the statement's field hides a body that
	// is not the leaf's.
	if digest, err := pythonDigest(body); err != nil {
		return lineVerdict{unchecked: err.Error()}
	} else if digest != id {
		return lineVerdict{failed: ledgerWords("finding.ledger.binding", nil)}
	}
	cose, ok := exactMember[string](m, "checkpoint_cose")
	if !ok && m["checkpoint_cose"] != nil {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.opaque", nil)}
	}
	if cose == "" {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.no_statement", nil)}
	}
	statement, err := hex.DecodeString(cose)
	if err != nil {
		return lineVerdict{failed: ledgerWords("finding.ledger.statement", nil)}
	}
	signed, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return lineVerdict{failed: ledgerWords("finding.ledger.statement", nil)}
	}
	if signed.Alg != int64(-8) {
		// An ML-DSA statement names its key by thumbprint only.
		return lineVerdict{unchecked: ledgerWords("finding.ledger.statement_key", nil)}
	}
	if err := signed.VerifySignature(); err != nil {
		return lineVerdict{failed: ledgerWords("finding.ledger.statement", nil)}
	}
	if !saysWhatWasSigned(body, signed) {
		return lineVerdict{failed: ledgerWords("finding.ledger.statement_claims", nil)}
	}
	return lineVerdict{checkpoint: statement}
}

// plainJSON holds only objects, strings, booleans and integers.
func plainJSON(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return false
	}
	var plain func(any) bool
	plain = func(value any) bool {
		switch v := value.(type) {
		case string, bool:
			return true
		case json.Number:
			return !strings.ContainsAny(v.String(), ".eE")
		case map[string]any:
			for _, item := range v {
				if !plain(item) {
					return false
				}
			}
			return true
		}
		return false
	}
	return plain(value)
}

// A witness backfill's id is the hash of its body, which has the shape
// capsule-evidence writes (docs/artifact-store.md).
func gradeBackfill(line []byte, id string) lineVerdict {
	m := members(line)
	stamp, ok := exactMember[string](m, "checkpoint_entry_digest")
	witness := members(m["witness"])
	ok = ok && plainJSON(m["witness"])
	for _, name := range []string{"ts_url", "entry_hash", "receipt_b64"} {
		_, has := exactMember[string](witness, name)
		ok = ok && has
	}
	// plainJSON admits no fraction, so a number is an integer of any size.
	for _, name := range []string{"leaf_index", "tree_size"} {
		_, has := exactMember[json.Number](witness, name)
		ok = ok && has && !bytes.HasPrefix(witness[name], []byte(`"`))
	}
	if _, present := witness["is_stub"]; present {
		_, has := exactMember[bool](witness, "is_stub")
		ok = ok && has
	}
	if _, err := hex.DecodeString(stamp); !ok || err != nil || len(stamp) != 64 || stamp != strings.ToLower(stamp) {
		return lineVerdict{unchecked: ledgerWords("finding.ledger.opaque", nil)}
	}
	body := `{"checkpoint_entry_digest":"` + stamp + `","witness":` + string(m["witness"]) + `}`
	if digest, err := pythonDigest([]byte(body)); err != nil {
		return lineVerdict{unchecked: err.Error()}
	} else if digest != id {
		return lineVerdict{failed: ledgerWords("finding.ledger.binding", nil)}
	}
	return lineVerdict{}
}

// pythonDigest is the id capsule-evidence gives checkpoint bookkeeping: SHA-256 of
// Python's json.dumps(value, sort_keys=True, separators=(",", ":")), which
// escapes every non-ASCII character. A number with a fraction or exponent is
// spelled differently there, so it cannot be reproduced here.
func pythonDigest(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", err
	}
	var b strings.Builder
	if err := pythonJSON(&b, value); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

func pythonJSON(b *strings.Builder, value any) error {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(v))
	case json.Number:
		if strings.ContainsAny(v.String(), ".eE") || v.String() == "-0" {
			return errors.New("a number with a fraction or exponent cannot be reproduced")
		}
		b.WriteString(v.String())
	case string:
		pythonString(b, v)
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := pythonJSON(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys) // byte order is Python's code point order
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pythonString(b, k)
			b.WriteByte(':')
			if err := pythonJSON(b, v[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unexpected JSON value %T", value)
	}
	return nil
}

func pythonString(b *strings.Builder, s string) {
	short := map[rune]string{'"': `\"`, '\\': `\\`, '\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}
	b.WriteByte('"')
	for _, r := range s {
		switch escaped, ok := short[r]; {
		case ok:
			b.WriteString(escaped)
		case r >= 0x20 && r < utf8.RuneSelf-1:
			b.WriteRune(r)
		default:
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(b, `\u%04x`, unit)
			}
		}
	}
	b.WriteByte('"')
}
