// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// The asking book of the unverified-reply phase, and the request and reply
// every implementation uses: the reply claims a refusal and is signed by
// nobody.
const (
	asksBook   = "asks"
	asksStream = "evidencebook shelf vectors/unverified"
	askOctets  = `{"coverage":{"expected_pin":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"nonce":"unverified-reply","profile":"evidence-interop/3","subject":{"checkpoints":null}}`
	junkReply  = `{"reason":"no_records"}`
)

// junkKeys are keys no reply was signed with.
var junkKeys = store.ResponderKeys{Signer: strings.Repeat("ab", 32), Checkpoint: strings.Repeat("ab", 32)}

func withAsks(ctx context.Context, dir string, at time.Time, act func(*store.Book) error) (err error) {
	e, err := open(ctx, filepath.Join(dir, FileName), asksStream, at)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, e.release()) }()
	book, err := e.shelf.Open(ctx, asksBook)
	if err != nil {
		return err
	}
	return act(book)
}

// NoteUnverified starts a shelf in dir, records a sent request and a reply
// that does not verify, and returns the request's record id.
func NoteUnverified(ctx context.Context, dir string) (id string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	err = withAsks(ctx, dir, Start, func(book *store.Book) error {
		sent, err := book.RequestSent(ctx, store.Message{Octets: []byte(askOctets), MediaType: store.MediaTypeJSON}, "responder")
		if err != nil {
			return err
		}
		id = sent.RecordID
		if _, err := book.RecordResponse(ctx, id, store.Message{Octets: []byte(junkReply), MediaType: store.MediaTypeJSON}, junkKeys); !errors.Is(err, store.ErrInvalid) {
			return fmt.Errorf("the unverified reply was not refused: %v", err)
		}
		return nil
	})
	return id, err
}

// CloseNoted times out the noted request: it must close as
// reply_failed_verification, once.
func CloseNoted(ctx context.Context, dir, id string) error {
	end := Start.Add(time.Hour)
	return withAsks(ctx, dir, end, func(book *store.Book) error {
		record, err := book.RecordAbsence(ctx, id, end, "")
		if err != nil {
			return err
		}
		if record.Header.RecordType != store.RecordTypeReplyUnverifiedClose {
			return fmt.Errorf("the noted request closed as %s", record.Header.RecordType)
		}
		if _, err := book.RecordAbsence(ctx, id, end, ""); !errors.Is(err, store.ErrInvalid) {
			return fmt.Errorf("a second close was not refused: %v", err)
		}
		return nil
	})
}
