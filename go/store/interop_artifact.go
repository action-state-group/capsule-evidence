// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// The canonical Artifact (ER §4.1, §5; profile §6.2) is a deterministic
// function of (subject, resolved anchor, derivation) only. Its forms:
//
//   - record, no derivation: the record's own octets, the capsule preimage
//     whose SHA-256 is the record id, so subject.record equals
//     artifact_digest and the CLL material proves it (profile §6.2.1);
//   - full_history, range, correlation, exchange, no derivation: JCS of
//     {anchor, evidence_stream, records, subject}, each record as
//     {body, digest, leaf_index} with body the record octets in hex;
//   - checkpoints, no derivation: JCS of {anchor, checkpoints,
//     evidence_stream, subject}, each checkpoint its signed statement in hex;
//   - history_card/1: JCS of {anchor, derivation, evidence_stream, history,
//     subject}, each entry {checkpoint, consistency_from_previous} (ER §8.1);
//   - checkpoint_range [a, b], no derivation: JCS of {consistency_to_anchor,
//     history}, each entry {checkpoint, consistency_from_previous, position,
//     receipts} (ER -05 §8.1.3), the anchor's checkpoint as material;
//   - history_card/2: JCS of {anchor, derivation, evidence_stream, history,
//     subject, window}, each entry {checkpoint, consistency_from_previous,
//     position, receipts} (ER -05 §8.1.2);
//   - standard_history/1: JCS of the card (SH §4), counts only;
//   - record_payload/1: the one payload the record commits, as held;
//   - a registered derivation: JCS of {anchor, derivation, evidence_stream,
//     records, subject}, each record carrying only its digest, its position
//     and the definition's declared fields (profile §6.5).
//
// The member names are the stream binding's string identifiers (ruling 4).
// No member names a product, and nothing the responder asserts about its own
// checks is carried: a verifier checks the bytes.

// builtArtifact is a canonical Artifact and the material that proves it.
type builtArtifact struct {
	artifact     []byte
	verification []VerificationEntry
	material     [][]byte
	// declined: the answer failed the disclosure scan; it is refused
	// policy_declined.
	declined bool
	// overLimit: the answer would carry more items than the cost policy
	// allows; it is refused capacity_exceeded.
	overLimit bool
	// payloadRefusal: a record_payload/1 answer is refused (payloadClosed,
	// payloadNoAnswer, payloadNotHeld; payloadReason).
	payloadRefusal int
}

// declaredFields is the field set an artifact form may carry (NFR-2). The
// disclosure scan refuses an artifact with any member outside it.
type declaredFields struct {
	top   []string
	entry []string
	// paths, when set, are the declared field paths of a registered
	// derivation: an entry member that holds only part of a header member
	// must hold exactly the declared paths below it.
	paths [][]string
	// list is the member holding the entries; bodies are hex record octets
	// in body (records) or none.
	list string
}

var (
	recordSetFields     = declaredFields{top: []string{"anchor", "evidence_stream", "records", "subject"}, entry: []string{"body", "digest", "leaf_index"}, list: "records"}
	checkpointsFields   = declaredFields{top: []string{"anchor", "checkpoints", "evidence_stream", "subject"}, list: "checkpoints"}
	history2Fields      = declaredFields{top: []string{"anchor", "derivation", "evidence_stream", "history", "subject", "window"}, entry: []string{"checkpoint", "consistency_from_previous", "position", "receipts"}, list: "history"}
	history2RangeFields = declaredFields{top: []string{"consistency_to_anchor", "history"}, entry: []string{"checkpoint", "consistency_from_previous", "position", "receipts"}, list: "history"}
	historyFields       = declaredFields{top: []string{"anchor", "derivation", "evidence_stream", "history", "subject"}, entry: []string{"checkpoint", "consistency_from_previous"}, list: "history"}
)

// buildArtifact builds the canonical Artifact from view's snapshot. It
// reads the store and substrate, which lock themselves, and nothing else the
// book changes, so it runs without the book's lock.
func (b *Book) buildArtifact(ctx context.Context, view *bookView, req EvidenceRequest, anchor Checkpoint, leaves []uint64, def *derivationEntry) (builtArtifact, error) {
	if req.Derivation == DerivationStandardHistory {
		// A card of counts whatever the history's length: the item cap
		// bounds record lists, and the card lists none.
		return b.standardHistoryCard(ctx, view, anchor, leaves)
	}
	maxItems := b.responder.MaxAnswerItems
	if maxItems == 0 {
		maxItems = DefaultMaxAnswerItems
	}
	// history_card/2 lists a logarithmic sample and no record, so neither
	// the record cap nor the checkpoint cap applies to it.
	if req.Derivation != DerivationHistoryCard2 && len(leaves) > maxItems {
		return builtArtifact{overLimit: true}, nil
	}
	head := map[string]any{"anchor": anchorDigest(anchor), "evidence_stream": anchor.LogID, "subject": req.Subject.Value()}
	var built builtArtifact
	var declared declaredFields
	switch {
	case req.Derivation == DerivationRecordPayload:
		return b.recordPayload(ctx, view, leaves[0], anchor)
	case req.Derivation == "" && req.Subject.Kind == SubjectCheckpointRange:
		// The checkpoints at positions a through b (ER -05 §8.1.3): the
		// artifact is the entries alone, and the envelope's anchor is the
		// checkpoint the request's coverage resolved.
		first, last := req.Subject.Range[0], req.Subject.Range[1]
		chain := checkpointsThrough(view.checkpoints, anchor)
		if last >= uint64(len(chain)) {
			return builtArtifact{}, fmt.Errorf("%w: checkpoint position %d is past the anchor", ErrCorrupt, last)
		}
		if last-first+1 > uint64(maxItems) {
			return builtArtifact{overLimit: true}, nil
		}
		history, toAnchor, err := b.checkpointsRange(ctx, chain, anchor, first, last)
		if err != nil {
			return builtArtifact{}, err
		}
		var toAnchorVal any
		if toAnchor != nil {
			toAnchorVal = *toAnchor
		}
		head, declared = map[string]any{"history": history, "consistency_to_anchor": toAnchorVal}, history2RangeFields
		// The anchor's checkpoint is the material that lets a requester check
		// consistency_to_anchor; its digest is the envelope's anchor.
		built.verification = []VerificationEntry{{Kind: KindCLLCheckpoint, Digest: digestBytes(anchor.Statement)}}
		built.material = [][]byte{anchor.Statement}
	case req.Derivation == DerivationHistoryCard2:
		chain := checkpointsThrough(view.checkpoints, anchor)
		window := b.responder.historyWindow()
		history, err := b.historyCard2(ctx, chain, anchor, window)
		if err != nil {
			return builtArtifact{}, err
		}
		head["derivation"], head["history"], head["window"], declared = DerivationHistoryCard2, history, uint64(window), history2Fields
	case req.Derivation == DerivationHistoryCard || req.Subject.Kind == SubjectCheckpoints:
		chain := checkpointsThrough(view.checkpoints, anchor)
		if len(chain) > maxItems {
			return builtArtifact{overLimit: true}, nil
		}
		if req.Derivation == DerivationHistoryCard {
			history, err := b.historyCard(ctx, chain, anchor)
			if err != nil {
				return builtArtifact{}, err
			}
			head["derivation"], head["history"], declared = DerivationHistoryCard, history, historyFields
		} else {
			if repeatsSigned(chain) {
				return builtArtifact{}, fmt.Errorf("%w: one signed checkpoint would be listed twice", ErrCorrupt)
			}
			list := make([]any, len(chain))
			for i, cp := range chain {
				list[i] = hex.EncodeToString(cp.Statement)
			}
			head["checkpoints"], declared = list, checkpointsFields
		}
	case def != nil:
		records, err := b.project(ctx, view, leaves, def)
		if err != nil {
			return builtArtifact{}, err
		}
		head["derivation"], head["records"] = def.id, records
		entry, paths := []string{"digest", "leaf_index"}, make([][]string, len(def.def.Fields))
		for i, field := range def.def.Fields {
			paths[i], _ = fieldPath(field)
			if !slices.Contains(entry, paths[i][0]) {
				entry = append(entry, paths[i][0])
			}
		}
		declared = declaredFields{top: []string{"anchor", "derivation", "evidence_stream", "records", "subject"}, entry: entry, paths: paths, list: "records"}
		if def.def.Proofs && len(leaves)+1 > min(maxItems, MaxReplyItems) {
			// The checkpoint and a proof per record are verification
			// entries, which a requester caps at the same number it caps the
			// records (MaxReplyItems): refuse here, with the limit reason,
			// what it would record as failed.
			return builtArtifact{overLimit: true}, nil
		}
		if def.def.Proofs {
			// The requester checks the anchor and each record's place under
			// it from the material, not from the responder's word.
			prover, err := b.cllProver(ctx, anchor)
			if err != nil {
				return builtArtifact{}, err
			}
			if built.verification, built.material, err = cllSetMaterial(prover, leaves); err != nil {
				return builtArtifact{}, err
			}
		}
	case req.Subject.Kind == SubjectRecord:
		_, body, err := b.leafPreimageLocked(ctx, view, leaves[0])
		if err != nil {
			return builtArtifact{}, err
		}
		if !view.disclosureClean(body, nil) {
			return builtArtifact{declined: true}, nil
		}
		prover, err := b.cllProver(ctx, anchor)
		if err != nil {
			return builtArtifact{}, err
		}
		verification, material, err := cllSetMaterial(prover, []uint64{leaves[0]})
		if err != nil {
			return builtArtifact{}, err
		}
		return builtArtifact{artifact: body, verification: verification, material: material}, nil
	default:
		records := make([]any, len(leaves))
		for i, leaf := range leaves {
			_, body, err := b.leafPreimageLocked(ctx, view, leaf)
			if err != nil {
				return builtArtifact{}, err
			}
			records[i] = map[string]any{"leaf_index": leaf, "digest": view.log[leaf].RecordID, "body": hex.EncodeToString(body)}
		}
		head["records"], declared = records, recordSetFields
	}
	artifact, err := evidencerequest.EncodeJCS(head)
	if err != nil {
		return builtArtifact{}, err
	}
	if !view.disclosureClean(artifact, &declared) {
		return builtArtifact{declined: true}, nil
	}
	built.artifact = artifact
	return built, nil
}

func (b *Book) leafPreimageLocked(ctx context.Context, view *bookView, leaf uint64) (StoredRecord, []byte, error) {
	id := view.log[leaf].RecordID
	stored, err := b.storedLocked(ctx, id)
	if err != nil {
		return StoredRecord{}, nil, err
	}
	body, err := capsulePreimage(stored.Capsule, id)
	return stored, body, err
}

func (b *Book) cllSource() (cllMaterialSource, error) {
	src, ok := b.commitments.(cllMaterialSource)
	if !ok {
		return nil, fmt.Errorf("%w: commitments substrate does not provide CLL proofs", ErrInvalid)
	}
	return src, nil
}

func (b *Book) cllProver(ctx context.Context, anchor Checkpoint) (*cllProver, error) {
	src, err := b.cllSource()
	if err != nil {
		return nil, err
	}
	return src.cllProver(ctx, anchor)
}

// checkpointsThrough is the stored checkpoints from the first through the
// anchor, oldest first.
func checkpointsThrough(history []Checkpoint, anchor Checkpoint) []Checkpoint {
	var out []Checkpoint
	for _, cp := range history {
		if cp.Entries <= anchor.Entries && cp.TreeSize <= anchor.TreeSize {
			out = append(out, cp)
		}
		// Two statements over one state share an ID: the anchor is the
		// statement itself.
		if cp.ID == anchor.ID && bytes.Equal(cp.Statement, anchor.Statement) {
			break
		}
	}
	return out
}

// historyCard is history_card/1 (ER §8.1): for each checkpoint from
// the stream's first to the anchor, the checkpoint and the consistency proof
// from the previous one (cll-consistency-proof octets, hex). The card holds
// no record content. This responder holds no witness receipts for its
// checkpoints, so none are listed.
func (b *Book) historyCard(ctx context.Context, chain []Checkpoint, anchor Checkpoint) ([]any, error) {
	src, err := b.cllSource()
	if err != nil {
		return nil, err
	}
	return historyEntries(ctx, src, chain, anchor)
}

// historyEntries is the history of a card over chain, whose proofs src
// builds under anchor.
func historyEntries(ctx context.Context, src cllMaterialSource, chain []Checkpoint, anchor Checkpoint) ([]any, error) {
	return buildHistoryEntries(ctx, src, nil, chain, anchor)
}

// walkJSONObject calls fn for each top-level member of a JSON object and
// reports whether raw was a valid JSON object for which fn returned true on
// every member.
func walkJSONObject(raw jsontext.Value, fn func(name string, val jsontext.Value) bool) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return false
	}
	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil || key.Kind() != '"' {
			return false
		}
		name := key.String()
		val, err := dec.ReadValue()
		if err != nil {
			return false
		}
		if !fn(name, val) {
			return false
		}
	}
	end, err := dec.ReadToken()
	if err != nil || end.Kind() != '}' {
		return false
	}
	_, err = dec.ReadToken()
	return errors.Is(err, io.EOF)
}

// disclosureClean is the byte scan and linkage check run on every artifact
// before release (NFR-2). With declared set, the artifact is a JSON object
// and every member, and every member of each entry of its list, must be in
// the declared field set. Every record body it carries, and the artifact
// itself when it is a bare record, must contain no principal or
// counterparty reference this book holds, and no entry may be a record the
// responder keeps for its own bookkeeping.
func (v *bookView) disclosureClean(artifact []byte, declared *declaredFields) bool {
	identities := map[string]bool{}
	for _, record := range v.log {
		h := record.Header
		for _, ref := range []string{h.PrincipalRef, h.CounterpartyRef} {
			if ref != "" {
				identities[ref] = true
			}
		}
	}
	if declared == nil {
		return !mentionsAny(artifact, identities)
	}
	if _, err := evidencerequest.DecodeJSON(artifact); err != nil {
		return false
	}
	var listRaw jsontext.Value
	if !walkJSONObject(artifact, func(name string, val jsontext.Value) bool {
		if !slices.Contains(declared.top, name) {
			return false
		}
		if name == declared.list {
			listRaw = bytes.Clone(val)
		}
		return true
	}) {
		return false
	}
	if listRaw.Kind() != '[' {
		return true
	}
	var entries []jsontext.Value
	if err := jsonv2.Unmarshal(listRaw, &entries); err != nil {
		return false
	}
	for _, item := range entries {
		if item.Kind() != '{' {
			// checkpoints: a hex statement, nothing else.
			if item.Kind() != '"' || declared.entry != nil {
				return false
			}
			continue
		}
		var digestRaw, bodyRaw jsontext.Value
		if !walkJSONObject(item, func(name string, val jsontext.Value) bool {
			if !slices.Contains(declared.entry, name) {
				return false
			}
			switch name {
			case "digest":
				digestRaw = bytes.Clone(val)
			case "body":
				bodyRaw = bytes.Clone(val)
			}
			return true
		}) {
			return false
		}
		if declared.paths != nil && !withinPaths(item, declared.paths, true) {
			return false
		}
		if digest, ok := jsString(digestRaw); ok {
			if !v.servableDigest(digest) {
				return false
			}
		}
		if body, ok := jsString(bodyRaw); ok {
			raw, err := hex.DecodeString(body)
			if err != nil || mentionsAny(raw, identities) {
				return false
			}
		}
	}
	return true
}

// mentionsAny reports whether a JSON document carries any of the strings as
// a string value or member name.
func mentionsAny(document []byte, strs map[string]bool) bool {
	if len(strs) == 0 {
		return false
	}
	if _, err := evidencerequest.DecodeJSON(document); err != nil {
		// Not JSON: scan the raw bytes.
		for s := range strs {
			if strings.Contains(string(document), s) {
				return true
			}
		}
		return false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(document))
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		if tok.Kind() == '"' && strs[tok.String()] {
			return true
		}
	}
}

// project builds a registered derivation's records: each record's
// digest, its position, and the declared header fields it carries.
func (b *Book) project(ctx context.Context, view *bookView, leaves []uint64, def *derivationEntry) ([]any, error) {
	records := make([]any, len(leaves))
	for i, leaf := range leaves {
		id := view.log[leaf].RecordID
		stored, err := b.storedLocked(ctx, id)
		if err != nil {
			return nil, err
		}
		projected, err := projectJSONFields(stored.Header, def.def.Fields)
		if err != nil {
			return nil, fmt.Errorf("%w: header of %s", ErrCorrupt, id)
		}
		decoded, err := evidencerequest.DecodeJSON(projected)
		entry, ok := decoded.(map[string]any)
		if err != nil || !ok {
			return nil, fmt.Errorf("%w: header of %s", ErrCorrupt, id)
		}
		entry["digest"], entry["leaf_index"] = id, leaf
		records[i] = entry
	}
	return records, nil
}

// jsonObj is a JSON object decoded once into raw member slices; nested objects
// are decoded at most once, on demand, when a declared path descends into them.
type jsonObj struct {
	members map[string]jsontext.Value
	nested  map[string]*jsonObj
}

func decodeJSONObject(raw jsontext.Value) (*jsonObj, bool) {
	if raw.Kind() != '{' {
		return nil, false
	}
	var members map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &members); err != nil {
		return nil, false
	}
	return &jsonObj{members: members}, true
}

func (o *jsonObj) lookup(names []string) (jsontext.Value, bool) {
	cur := o
	for i, name := range names {
		val, ok := cur.members[name]
		if !ok {
			return nil, false
		}
		if i == len(names)-1 {
			return val, true
		}
		child, cached := cur.nested[name]
		if !cached {
			var isObj bool
			child, isObj = decodeJSONObject(val)
			if !isObj {
				return nil, false
			}
			if cur.nested == nil {
				cur.nested = map[string]*jsonObj{}
			}
			cur.nested[name] = child
		}
		cur = child
	}
	return nil, false
}

// projectedObj builds a nested JSON object from selected field paths.
type projectedObj struct {
	leaf     jsontext.Value
	children map[string]*projectedObj
}

// set puts value at names inside o, creating the objects between. The
// declared set holds no path that extends another, so no step meets a value
// another path put there.
func (o *projectedObj) set(names []string, value jsontext.Value) {
	cur := o
	for _, name := range names[:len(names)-1] {
		if cur.children == nil {
			cur.children = map[string]*projectedObj{}
		}
		next := cur.children[name]
		if next == nil || next.leaf != nil {
			next = &projectedObj{}
			cur.children[name] = next
		}
		cur = next
	}
	if cur.children == nil {
		cur.children = map[string]*projectedObj{}
	}
	cur.children[names[len(names)-1]] = &projectedObj{leaf: value}
}

func (o *projectedObj) appendJSON(dst []byte) ([]byte, error) {
	if o.leaf != nil {
		return append(dst, o.leaf...), nil
	}
	dst = append(dst, '{')
	if len(o.children) > 0 {
		keys := make([]string, 0, len(o.children))
		for k := range o.children {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			if dst, err = jsontext.AppendQuote(dst, k); err != nil {
				return nil, err
			}
			dst = append(dst, ':')
			if dst, err = o.children[k].appendJSON(dst); err != nil {
				return nil, err
			}
		}
	}
	return append(dst, '}'), nil
}

func projectJSONFields(raw []byte, fields []string) ([]byte, error) {
	root, ok := decodeJSONObject(raw)
	if !ok {
		return nil, fmt.Errorf("%w: header is not a JSON object", ErrCorrupt)
	}
	out := &projectedObj{}
	for _, field := range fields {
		names, _ := fieldPath(field)
		if value, present := root.lookup(names); present {
			out.set(names, value)
		}
	}
	return out.appendJSON(nil)
}

// withinPaths reports whether every member of a JSON object is declared: a
// member named by a whole declared path may hold anything, one named only as
// the start of longer paths must be an object whose members are, in turn,
// within the paths below it. At the top of an entry, digest and leaf_index
// are the responder's own members, not the record's.
func withinPaths(raw jsontext.Value, paths [][]string, top bool) bool {
	return walkJSONObject(raw, func(name string, value jsontext.Value) bool {
		if top && (name == "digest" || name == "leaf_index") {
			return true
		}
		var below [][]string
		whole := false
		for _, path := range paths {
			if path[0] != name {
				continue
			}
			if len(path) == 1 {
				whole = true
			} else {
				below = append(below, path[1:])
			}
		}
		switch {
		case whole:
			return true
		case len(below) == 0:
			return false
		default:
			return value.Kind() == '{' && withinPaths(value, below, false)
		}
	})
}
