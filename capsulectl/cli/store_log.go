// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	clljsonl "github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
)

// LogStore is the Profile.Log of a log the core keeps as an evidence store
// (go/store's Book): unlike LogCLL it holds every record's header and every
// checkpoint, so it can answer evidence requests. The core serves it through
// the same LogBackend seam a plugin's log uses. "store" is a core command
// name, so no plugin can claim it.
const LogStore = "store"

// The record types a published and an appended capsule are stored under, the
// same ones the book plugin writes.
const (
	recordOwnCapsule       = "own_capsule"
	recordPublishedCapsule = "published_capsule"
)

func init() { RegisterLogBackend(LogStore, storeBackend{}) }

// LogPlugin is the plugin that keeps the profile's log, and empty when the
// core keeps it (LogCLL or LogStore).
func (p Profile) LogPlugin() string {
	if owner := p.LogOwner(); owner != LogStore {
		return owner
	}
	return ""
}

// validateStoreProfile refuses a LogStore profile that lacks something its
// Book cannot open without.
func validateStoreProfile(p Profile) error {
	missing := ""
	switch {
	case p.Type != "jsonl" || p.LogID == "":
		return InputError("log: store needs a jsonl profile with a log_id")
	case p.Namespace == "":
		missing = "--namespace"
	case !operatorVisible(p.Operator):
		missing = "--operator"
	case p.Signing == (Secret{}):
		missing = "--signing-key-file"
	case len(p.TrustedKeys) == 0:
		missing = "--trusted-key"
	case p.Checkpoint.Signing == (Secret{}):
		missing = "--checkpoint-signing-key-file"
	case len(p.Checkpoint.TrustedKeys) == 0:
		missing = "--checkpoint-trusted-key"
	case p.Checkpoint.Endpoint != "":
		return InputError("log: store does not deliver checkpoints to a witness yet: leave --checkpoint-endpoint out, or use --log cll")
	}
	if missing != "" {
		return InputError("a --log store profile needs " + missing)
	}
	return nil
}

func storeDir(p Profile) string     { return filepath.Join(p.Connection.Database, "book") }
func storeLogPath(p Profile) string { return filepath.Join(storeDir(p), "log.jsonl") }

func errNoStore(p Profile) error {
	return InputErrorActions("profile "+p.Name+" has no evidence store yet; run 'store init'", actionStoreInit)
}

type storeBackend struct{}

var _ LogBackend = storeBackend{}

// Init creates the store's directory and empty log journal; it signs nothing.
func (storeBackend) Init(_ context.Context, p Profile) error {
	if err := os.MkdirAll(storeDir(p), 0o700); err != nil {
		return err
	}
	// Init on an existing journal checks it and repairs a torn final line, the
	// recovery an interrupted write needs.
	return clljsonl.Init(storeLogPath(p))
}

// storeNow is nil, so a store takes the time itself; tests replace it.
var storeNow func() time.Time

// Open opens the profile's Book. The log journal is opened first: it takes an
// exclusive lock, and the record journal repairs a torn final line when it
// opens, which must never happen under another process's write.
func (storeBackend) Open(ctx context.Context, p Profile, artifacts ArtifactStore) (_ OwnedLog, err error) {
	if err := validateStoreProfile(p); err != nil {
		return nil, err
	}
	recordKey, err := publisherKey(p)
	if err != nil {
		return nil, err
	}
	checkpointKey, err := PrivateKey(p.Checkpoint.Signing)
	if err != nil {
		return nil, err
	}
	checkpointPub, ok := checkpointKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, InputError("the checkpoint signing key is not an Ed25519 key")
	}
	if !CheckpointSignerTrusted(p, hex.EncodeToString(checkpointPub)) {
		return nil, InputError("the checkpoint signing key is not in checkpoint.trusted_keys: add its public key with `capsulectl profile update --profile " + p.Name + " --checkpoint-trusted-key <64-hex key>`")
	}
	signer, err := evidencestore.NewEd25519Signer(recordKey)
	if err != nil {
		return nil, err
	}
	if _, err = os.Stat(storeLogPath(p)); err != nil {
		return nil, errNoStore(p)
	}
	// The originals are what the records commit to: a missing file is never
	// replaced by an empty one.
	originals := filepath.Join(p.Connection.Database, JSONLArtifactFile)
	if err = os.Chmod(originals, 0o600); errors.Is(err, os.ErrNotExist) {
		return nil, InputError("profile " + p.Name + " has no " + JSONLArtifactFile + " in its database directory: restore it (`store init` creates an empty one, which is right only for a store that never held a record)")
	} else if err != nil {
		return nil, err
	}
	// The indexes are derived from the journals and may be deleted: they keep
	// a write from costing in proportion to the store's size.
	substrate, err := evidencestore.OpenCLLIndexed(storeLogPath(p), storeLogPath(p)+".index", p.LogID, checkpointKey)
	if err != nil {
		return nil, &logOpenError{err}
	}
	records, err := evidencestore.OpenIndexedFileStore(filepath.Join(storeDir(p), "records"))
	if err != nil {
		return nil, errors.Join(err, substrate.Release())
	}
	synced := evidencestore.SyncedFile(artifacts, originals)
	book, err := evidencestore.Open(ctx, evidencestore.Config{
		// The record names the tool that wrote it, not the store library.
		Developer: "capsulectl",
		BookID:    p.LogID, Operator: p.Operator,
		Now: storeNow, Store: records, Substrate: substrate, Originals: synced, Signer: signer,
	})
	if err != nil {
		return nil, errors.Join(err, records.Release(), substrate.Release())
	}
	// A crash between the log's checkpoint and the store's record of it
	// leaves the newest one only in the log: keep it.
	latest, err := substrate.Latest(ctx)
	switch {
	case errors.Is(err, evidencestore.ErrNotFound):
	case err != nil:
		return nil, errors.Join(err, book.Release())
	default:
		if err = records.PutCheckpoint(ctx, latest); err != nil {
			return nil, errors.Join(err, book.Release())
		}
	}
	return &storeLog{profile: p, book: book, substrate: substrate, originals: synced}, nil
}

// WitnessStore is never used: a store profile has no witness endpoint.
func (storeBackend) WitnessStore(Profile) cll.WitnessStateStore { return nil }

type storeLog struct {
	profile   Profile
	book      *evidencestore.Book
	substrate evidencestore.Substrate
	originals evidencestore.ArtifactStore
	// counterparty is who the records Publish appends were made with
	// (`publish --counterparty`), empty for none: the header member the
	// store's relationship gate reads.
	counterparty string
}

func (s *storeLog) Release() error { return s.book.Release() }

// completeHistory refuses a checkpoint list that does not run from the log's
// first checkpoint to its latest, each extending the one before: a history
// card made from a shorter list would leave history out.
func (s *storeLog) completeHistory(ctx context.Context) error {
	held, err := s.book.Checkpoints(ctx)
	if err != nil {
		return err
	}
	latest, err := s.substrate.Latest(ctx)
	if errors.Is(err, evidencestore.ErrNotFound) && len(held) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	incomplete := func(why string) error {
		return Hint(ErrConflict, "profile "+s.profile.Name+"'s checkpoint history is incomplete ("+why+"): nothing was answered, since a history card must start at the first checkpoint and leave none out; restore book/records/checkpoints.jsonl from a backup")
	}
	var prev checkpoint.Record
	for i, cp := range held {
		record, err := checkpoint.ParseRecord(cp.Statement)
		if err != nil {
			return err
		}
		switch {
		case i == 0 && record.PrevSize != 0:
			return incomplete("the earliest one held is not the first")
		case i > 0 && (record.PrevSize != prev.MMRSize || record.PrevRoot != prev.Root):
			return incomplete("one is missing from the middle")
		}
		prev = record
	}
	if len(held) == 0 || !bytes.Equal(held[len(held)-1].Statement, latest.Statement) {
		return incomplete("the latest one is missing")
	}
	return nil
}

// published returns the record that publishes capsuleID: the own_capsule that
// is it or that its request sealed to, or the record that wraps it.
func (s *storeLog) published(ctx context.Context, capsuleID string) (evidencestore.Record, bool, error) {
	if r, err := s.book.Get(ctx, capsuleID); err == nil && r.Header.RecordType == recordOwnCapsule {
		return r, true, nil
	} else if err != nil && !errors.Is(err, evidencestore.ErrNotFound) {
		return evidencestore.Record{}, false, err
	}
	records, err := s.book.Query(ctx, evidencestore.Filter{SubjectRef: capsuleID})
	if err != nil {
		return evidencestore.Record{}, false, err
	}
	for _, r := range records {
		if r.Header.RecordType == recordOwnCapsule || r.Header.RecordType == recordPublishedCapsule {
			return r, true, nil
		}
	}
	return evidencestore.Record{}, false, nil
}

const storeCommitWarning = "the record is stored but its log position was not confirmed; it is committed on the next write"

func storeCommit(committed evidencestore.Record, err error) (uint64, string, error) {
	switch {
	case err == nil:
		return committed.Seq, "", nil
	case committed.RecordID != "":
		return committed.Seq, storeCommitWarning, nil
	case errors.Is(err, evidencestore.ErrInvalid) || errors.Is(err, evidencestore.ErrNotFound):
		return 0, "", Hint(ErrInput, "the record was refused: "+err.Error())
	default:
		// Not reported as durably saved: this can be a write that never
		// reached the store. Publishing the same request again is safe.
		return 0, "", err
	}
}

// Publish seals the request as a capsule of the store, carrying its record
// header. That capsule's id depends on its position, so the id the request
// seals to elsewhere is its record's subject_ref, which makes a repeated
// publish return the record it already has.
func (s *storeLog) Publish(ctx context.Context, r Request, key ed25519.PrivateKey) (Publication, error) {
	plain, err := Seal(r, key)
	if err != nil {
		return Publication{}, err
	}
	if len(MissingBindings(plain)) != 0 {
		return Publication{}, ErrPartial
	}
	result := Publication{Namespace: s.profile.Namespace, LogID: s.profile.LogID, SealedID: plain.CapsuleID}
	existing, ok, err := s.published(ctx, plain.CapsuleID)
	if err != nil {
		return Publication{}, err
	}
	if ok {
		if existing.Header.CounterpartyRef != s.counterparty {
			return Publication{}, Hint(ErrConflict, "this request was published before with another counterparty, or none; its record keeps what it has")
		}
		result.CapsuleID = existing.RecordID
		if existing.Header.RecordType == recordPublishedCapsule && s.counterparty == "" {
			result.CapsuleID, result.SealedID = plain.CapsuleID, ""
		}
		held := result.CapsuleID
		if existing.Header.RecordType == recordPublishedCapsule {
			held = plain.CapsuleID
		}
		if err = s.sameOriginals(ctx, held, plain, key); err != nil {
			return Publication{}, err
		}
		result.Sequence, result.State = existing.Seq, "appended"
		return result, nil
	}
	if s.counterparty != "" {
		return s.publishFor(ctx, result, r, plain)
	}
	identity, err := emit.NewEd25519SigningIdentity(key)
	if err != nil {
		return Publication{}, err
	}
	seal := func(_ evidencestore.Header, header []byte) (emit.Result, error) {
		input := emit.SealInput{Capsule: r.Capsule, Model: r.Model, Runtime: r.Runtime, Identity: identity, Payload: r.Payload, AgentOutput: r.AgentOutput}
		input.Capsule.Extensions = append(append([]emit.Extension(nil), r.Capsule.Extensions...), emit.Extension{Name: evidencestore.RecordHeaderMember, Value: header})
		return emit.Seal(input)
	}
	committed, err := s.book.AppendCapsule(ctx, evidencestore.Entry{
		RecordType: recordOwnCapsule, EpistemicType: evidencestore.ProducerClaim, SubjectRef: plain.CapsuleID,
		Links: citedByRequest(r),
	}, plain.Artifacts, seal)
	return finishStorePublish(result, committed, err)
}

func finishStorePublish(result Publication, committed evidencestore.Record, err error) (Publication, error) {
	seq, warning, err := storeCommit(committed, err)
	if err != nil {
		return Publication{}, err
	}
	result.CapsuleID, result.Sequence, result.State, result.Warning = committed.RecordID, seq, "appended", warning
	return result, nil
}

// publishFor is Publish with a counterparty. A capsule the caller seals
// carries its header, so naming the counterparty there would keep the record
// from ever being disclosed (the store's disclosure scan refuses a body that
// names a counterparty). The request's capsule is kept in the artifact store
// as it is, and the store seals the record that names the counterparty in its
// header only and cites that capsule.
func (s *storeLog) publishFor(ctx context.Context, result Publication, r Request, plain artifact.Record) (Publication, error) {
	if err := s.originals.Put(ctx, plain); err != nil {
		return Publication{}, err
	}
	links := citedByRequest(r)
	links = append(links, evidencestore.Link{Type: evidencestore.Cites, Target: plain.CapsuleID})
	committed, err := s.book.Append(ctx, evidencestore.Entry{
		RecordType: recordPublishedCapsule, EpistemicType: evidencestore.ProducerClaim, SubjectRef: plain.CapsuleID,
		Payloads: [][]byte{plain.Capsule, plain.ProducerEnvelope}, Links: links, CounterpartyRef: s.counterparty,
	})
	return finishStorePublish(result, committed, err)
}

// citedByRequest is the capsules a request's capsule cites, as the record's
// cites links, so a bundle carries them or declares them missing.
func citedByRequest(r Request) []evidencestore.Link {
	var links []evidencestore.Link
	seen := map[string]bool{}
	add := func(digest string) {
		if Hex64.MatchString(digest) && !seen[digest] {
			seen[digest] = true
			links = append(links, evidencestore.Link{Type: evidencestore.Cites, Target: digest})
		}
	}
	for _, ref := range r.Capsule.References {
		if ref.Type == "agent-action-capsule" {
			add(ref.Digest)
		}
	}
	if r.Capsule.Chain != nil {
		add(r.Capsule.Chain.ParentCapsuleID)
	}
	return links
}

// sameOriginals refuses a repeated publish whose originals differ from the
// ones the first stored: the request seals to the same id either way.
func (s *storeLog) sameOriginals(ctx context.Context, capsuleID string, plain artifact.Record, key ed25519.PrivateKey) error {
	prepared, err := artifact.Prepare(plain)
	if err != nil {
		return err
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return InputError("the signing key is not an Ed25519 key")
	}
	if _, err = artifact.Verify(prepared, []ed25519.PublicKey{pub}); err != nil {
		return errors.Join(Hint(ErrInput, "the request's artifacts do not verify against its capsule; fix them in the request"), err)
	}
	held, err := s.originals.Get(ctx, capsuleID)
	if err != nil {
		return err
	}
	inventory := func(r artifact.Record) map[string]string {
		out := map[string]string{}
		for _, a := range r.Artifacts {
			digest, state := a.ContentSHA256, a.State
			switch state {
			case artifact.Present:
				digest = BytesDigest(a.Content)
			case artifact.Purged:
				state = artifact.Present
			}
			out[a.Name] = string(a.Binding) + "|" + string(state) + "|" + digest
		}
		return out
	}
	if !maps.Equal(inventory(held), inventory(prepared)) {
		return Hint(ErrConflict, "this request was published before with other originals; its record keeps the first ones")
	}
	return nil
}

// Append wraps a capsule sealed elsewhere in a record whose subject_ref names
// it and whose payloads are the capsule and its envelope.
func (s *storeLog) Append(ctx context.Context, record artifact.Record) (uint64, string, error) {
	// The core has put the capsule already; a byte-identical put through the
	// synced store makes it durable before the record that names it.
	if err := s.originals.Put(ctx, record); err != nil {
		return 0, "", err
	}
	if existing, ok, err := s.published(ctx, record.CapsuleID); err != nil {
		return 0, "", err
	} else if ok {
		return existing.Seq, "", nil
	}
	return storeCommit(s.book.Append(ctx, evidencestore.Entry{
		RecordType: recordPublishedCapsule, EpistemicType: evidencestore.ProducerClaim, SubjectRef: record.CapsuleID,
		Payloads: [][]byte{record.Capsule, record.ProducerEnvelope},
	}))
}

func (s *storeLog) Checkpoint(ctx context.Context, service string) (map[string]any, error) { //nolint:antislop // the exported OwnedLog interface sets the signature
	if service != "" {
		return nil, InputError("a --log store profile does not deliver checkpoints to a witness yet")
	}
	cp, err := s.book.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	record, err := VerifyCheckpoint(s.profile, cp.Statement)
	if err != nil {
		return nil, err
	}
	return map[string]any{"checkpoint": record.MMRSize, "indexed_sequence": cp.Entries, "statement": cp.Statement, "log_id": cp.LogID}, nil
}

// Bundle builds an Evidence Bundle from the store, which records every bundle
// it builds. A record there commits its own header, so member suppression and
// attached originals are refused rather than half applied.
func (s *storeLog) Bundle(ctx context.Context, req LogBundleRequest) ([]byte, error) {
	switch {
	case req.ClosureDepth < 1:
		return nil, InputError("--closure-depth must be at least 1 on a jsonl profile")
	case len(req.Suppress) != 0 || req.AttachOriginals:
		return nil, InputError("--suppress and --attach-input-originals are not available on a --log store profile; nothing was written or recorded")
	}
	request := evidencestore.BundleRequest{Root: req.Root, ClosureDepth: req.ClosureDepth, ProducerKey: req.ProducerKey, DiscloseRootOnly: req.DiscloseRootOnly}
	if record, ok, err := s.published(ctx, req.Root); err != nil {
		return nil, err
	} else if ok {
		request.Root = record.RecordID
	}
	switch {
	case !req.Disclose:
		request.Suppress, request.WithholdPayloads = []string{evidencestore.HeaderMember}, true
	case req.Payloads == "all":
		request.Payloads = evidencestore.PayloadsAll
	case req.Payloads == "selected":
		request.Payloads = evidencestore.PayloadsSelected
	default:
		return nil, InputError("--payloads must be all or selected")
	}
	bundle, err := s.book.Bundle(ctx, request)
	if errors.Is(err, evidencestore.ErrInvalid) || errors.Is(err, evidencestore.ErrNotFound) {
		return nil, Hint(ErrInput, "the bundle was refused: "+err.Error())
	}
	return bundle.JSON, err
}

type storeEntry struct {
	Sequence   uint64 `json:"sequence"`
	AppendedAt string `json:"appended_at"`
	RecordType string `json:"record_type"`
	RecordID   string `json:"record_id"`
	CapsuleID  string `json:"capsule_id,omitempty"`
}

// List is `cll list`. It reads the two journals without opening the store: no
// key, no lock and no repair, so it is safe beside a writer. It is a local
// listing, not a proof.
func (storeBackend) List(_ context.Context, p Profile, after, through uint64, limit int, all bool) (any, uint64, error) { //nolint:antislop // the exported LogBackend interface sets the signature; each backend lists its own entries
	logLines, err := journalLines(storeLogPath(p))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, errNoStore(p)
	}
	if err != nil {
		return nil, 0, err
	}
	recordLines, err := journalLines(filepath.Join(storeDir(p), "records", "records.jsonl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	headers := make(map[string]evidencestore.Header, len(recordLines))
	for _, line := range recordLines {
		var stored evidencestore.StoredRecord
		var header evidencestore.Header
		if err = json.Unmarshal(line, &stored); err == nil {
			err = json.Unmarshal(stored.Header, &header)
		}
		if err != nil {
			return nil, 0, errors.Join(cll.ErrCorrupt, err)
		}
		headers[stored.RecordID] = header
	}
	items, next, position := []storeEntry{}, after, uint64(0)
	for _, line := range logLines {
		var event struct {
			Type  string `json:"type"`
			Entry *struct {
				Seq   string `json:"seq"`
				Value string `json:"value"`
			} `json:"entry"`
		}
		if err = json.Unmarshal(line, &event); err != nil {
			return nil, 0, errors.Join(cll.ErrCorrupt, err)
		}
		if event.Type != "entry.append" || event.Entry == nil {
			continue
		}
		position++
		value, err := base64.StdEncoding.DecodeString(event.Entry.Value)
		id := hex.EncodeToString(value)
		header, ok := headers[id]
		if err != nil || event.Entry.Seq != strconv.FormatUint(position, 10) || !ok {
			return nil, 0, errors.Join(cll.ErrCorrupt, fmt.Errorf("the log commits a record at position %d which the store does not hold", position))
		}
		if position <= after || (through != 0 && position > through) || len(items) == limit {
			continue
		}
		next = position
		item := storeEntry{Sequence: position, AppendedAt: header.CommittedAt, RecordType: header.RecordType, RecordID: id}
		switch header.RecordType {
		case recordOwnCapsule:
			item.CapsuleID = id
		case recordPublishedCapsule:
			item.CapsuleID = header.SubjectRef
		default:
			if !all {
				continue
			}
		}
		items = append(items, item)
	}
	return items, next, nil
}

// journalLines returns a journal's newline-terminated lines; an incomplete
// final line is a write in progress.
func journalLines(path string) ([][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	i := bytes.LastIndexByte(raw, '\n')
	if i < 0 {
		return nil, nil
	}
	return bytes.Split(raw[:i], []byte("\n")), nil
}
