// SPDX-License-Identifier: Apache-2.0

// Package proofs builds and reads the proof file of agent-action-capsule's
// docs/interop/ucp-extension.md section 13 (record-proofs/1).
//
// A proof file collects what other parties say about one record after it was
// made: witness stamps (13.2) and countersignatures (13.3). Its format names
// no commerce protocol. A Builder writes the file and adds each stamp or
// countersignature as it arrives, leaving the earlier entries as they were; a
// Verifier reads it against the record and reports each entry as verified,
// does not verify or not checked (13.4). The package fetches nothing: the
// caller passes the bytes, or says there was no link or the fetch failed.
package proofs

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/ed25519strict"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// Type is the proof file's type, and the profile its countersignatures carry
// (section 13.1, 13.3).
const Type = "record-proofs/1"

var (
	hex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex128 = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

// Stamp is one witness stamp (section 13.2) as the octets of its parts: a
// cll-checkpoint, a cll-inclusion-proof for the record, and one or more
// cll-witness-receipts over the checkpoint's anchor digest.
type Stamp struct {
	Checkpoint     []byte
	InclusionProof []byte
	Receipts       [][]byte
}

// Countersignature is one entry of section 13.3: the acceptance receipt form
// of interop-profile-v2 section 11.1.4 naming a record. It records that its
// signer saw the record, never agreement and never that it checked anything.
type Countersignature struct {
	Profile          string `json:"profile"`
	AcceptanceDigest string `json:"acceptance_digest"`
	ReceivedAt       string `json:"received_at"`
	Receiver         string `json:"receiver"`
	Sig              string `json:"sig"`
}

// Countersign makes a countersignature by key for the record whose
// capsule_id is capsuleID, stating that it saw the record at receivedAt (in
// the profile's time form, seconds precision, UTC).
func Countersign(key ed25519.PrivateKey, capsuleID string, receivedAt time.Time) (Countersignature, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Countersignature{}, errors.New("proofs: the countersigning key is not an Ed25519 private key")
	}
	if !hex64.MatchString(capsuleID) {
		return Countersignature{}, errors.New("proofs: capsule_id is not 64 lowercase hexadecimal digits")
	}
	c := Countersignature{
		Profile:          Type,
		AcceptanceDigest: capsuleID,
		ReceivedAt:       evidencerequest.ProfileTime(receivedAt),
		Receiver:         hex.EncodeToString(key[ed25519.SeedSize:]), // the public half
	}
	msg, err := c.signedBytes()
	if err != nil {
		return Countersignature{}, err
	}
	c.Sig = hex.EncodeToString(ed25519.Sign(key, msg))
	return c, nil
}

// signedBytes is UTF-8 of JCS of the four members the signature covers.
func (c Countersignature) signedBytes() ([]byte, error) {
	return canonical.JCS(map[string]interface{}{
		"profile":           c.Profile,
		"acceptance_digest": c.AcceptanceDigest,
		"received_at":       c.ReceivedAt,
		"receiver":          c.Receiver,
	})
}

// check is the form and signature rule of section 13.3 for the record
// capsuleID: it returns why the countersignature does not verify, or "".
func (c Countersignature) check(capsuleID string) string {
	switch {
	case c.Profile != Type:
		return fmt.Sprintf("profile %q is not %s", c.Profile, Type)
	case c.AcceptanceDigest != capsuleID:
		return "names another record"
	case !hex64.MatchString(c.Receiver) || !hex128.MatchString(c.Sig):
		return "receiver or sig is not hex of the right length"
	}
	if _, ok := evidencerequest.ParseProfileTime(c.ReceivedAt); !ok {
		return "received_at is not a time"
	}
	msg, err := c.signedBytes()
	if err != nil {
		return "the signed members cannot be canonicalized"
	}
	if !strictVerify(c.Receiver, msg, c.Sig) {
		return "signature does not verify"
	}
	return ""
}

func strictVerify(receiverHex string, msg []byte, sigHex string) bool {
	key, err1 := hex.DecodeString(receiverHex)
	sig, err2 := hex.DecodeString(sigHex)
	return err1 == nil && err2 == nil && ed25519strict.Verify(key, msg, sig)
}

// file is the section 13.1 document. Stamps are kept as the base64url text
// they were read or built with, so adding an entry never alters an earlier
// one.
type file struct {
	Type              string             `json:"type"`
	Record            recordRef          `json:"record"`
	Stamps            []stampJSON        `json:"stamps"`
	Countersignatures []Countersignature `json:"countersignatures"`
}

type recordRef struct {
	Type      string `json:"type"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

type stampJSON struct {
	Checkpoint     string   `json:"checkpoint"`
	InclusionProof string   `json:"inclusion_proof"`
	Receipts       []string `json:"receipts"`
}

func refOf(capsuleID string) recordRef {
	return recordRef{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: capsuleID}
}

var b64 = base64.RawURLEncoding.Strict()

// decodeB64 reads unpadded base64url (RFC 4648 section 5): its alphabet only
// and the canonical encoding. Go's Strict decoder alone still skips carriage
// returns and newlines.
func decodeB64(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, base64.CorruptInputError(i)
		}
	}
	return b64.DecodeString(s)
}

// Builder writes the proof file of one record.
type Builder struct{ f file }

// NewBuilder starts an empty proof file for the record whose capsule_id is
// capsuleID.
func NewBuilder(capsuleID string) (*Builder, error) {
	if !hex64.MatchString(capsuleID) {
		return nil, errors.New("proofs: capsule_id is not 64 lowercase hexadecimal digits")
	}
	return &Builder{f: file{Type: Type, Record: refOf(capsuleID), Stamps: []stampJSON{}, Countersignatures: []Countersignature{}}}, nil
}

// Continue reads an existing proof file of the record whose capsule_id is
// capsuleID so that entries can be added to it. The file must be usable
// (valid JSON with no repeated member name, of the section 13.1 form, about
// this record, every entry of its form); its entries are kept exactly as
// they are and are not verified.
func Continue(data []byte, capsuleID string) (*Builder, error) {
	b, err := NewBuilder(capsuleID)
	if err != nil {
		return nil, err
	}
	p, why := parse(data, capsuleID)
	if why != "" {
		return nil, errors.New("proofs: the file is not usable: " + why)
	}
	for i, s := range p.stamps {
		if s.malformed != "" {
			return nil, fmt.Errorf("proofs: stamp %d is not of its form: %s", i, s.malformed)
		}
		j := s.stampJSON
		for _, r := range s.receipts {
			text, ok := r.(string)
			if !ok {
				return nil, fmt.Errorf("proofs: stamp %d is not of its form: a Receipt is not a string", i)
			}
			j.Receipts = append(j.Receipts, text)
		}
		b.f.Stamps = append(b.f.Stamps, j)
	}
	for i, c := range p.countersignatures {
		if c.malformed != "" {
			return nil, fmt.Errorf("proofs: countersignature %d is not of its form: %s", i, c.malformed)
		}
		b.f.Countersignatures = append(b.f.Countersignatures, c.Countersignature)
	}
	return b, nil
}

// AddStamp appends a witness stamp. It refuses one that is not of the form of
// section 13.2 or is not a stamp of this record (its checkpoint does not
// decode or breaks the public-file restrictions, its inclusion proof does
// not reach the checkpoint's commitment from this record's capsule_id, or it
// has no receipt). The witnesses' receipts are not verified here: that needs
// the reader's witness policy.
func (b *Builder) AddStamp(s Stamp) error {
	id := b.f.Record.Digest
	if why := stampFormFailure(s, id); why != "" {
		return errors.New("proofs: " + why)
	}
	j := stampJSON{Checkpoint: b64.EncodeToString(s.Checkpoint), InclusionProof: b64.EncodeToString(s.InclusionProof), Receipts: make([]string, len(s.Receipts))}
	for i, r := range s.Receipts {
		j.Receipts[i] = b64.EncodeToString(r)
	}
	b.f.Stamps = append(b.f.Stamps, j)
	return nil
}

// AddCountersignature appends a countersignature. It refuses one that does
// not verify for this record (section 13.3).
func (b *Builder) AddCountersignature(c Countersignature) error {
	if why := c.check(b.f.Record.Digest); why != "" {
		return errors.New("proofs: countersignature: " + why)
	}
	b.f.Countersignatures = append(b.f.Countersignatures, c)
	return nil
}

// Marshal returns the proof file's JSON.
func (b *Builder) Marshal() ([]byte, error) { return json.Marshal(b.f) }
