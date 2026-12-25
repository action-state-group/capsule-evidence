// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
)

// A signed request is the requester authentication of Evidence Request -04:
// `respond --request-head` verifies it and takes the signature's keyid as the
// requester. -04, "Retries and Replay": identical request bytes sent again
// get the stored reply; anything else that does not verify, is outside its
// time window or reuses a nonce gets a signed refusal, and nothing about the
// evidence.
const (
	// signedRequestWindow is how far a new request's created time may be from
	// this machine's clock, either way.
	signedRequestWindow = 5 * time.Minute
	// signedReplyKept is how long a reply is kept for a retry of the same
	// bytes.
	signedReplyKept = 24 * time.Hour
)

// signedNow is the clock a signed request is judged by.
var signedNow = time.Now

// receivedHead is the request line and header fields as received.
func receivedHead(raw []byte) (*http.Request, error) {
	// The blank line that ends a head may be missing from a saved file.
	head := append(bytes.TrimRight(raw, "\r\n"), "\r\n\r\n"...)
	r, err := http.ReadRequest(bufio.NewReader(io.LimitReader(bytes.NewReader(head), int64(len(head)))))
	if err != nil {
		return nil, InputError("--request-head is not an HTTP request line and headers: " + err.Error())
	}
	return r, nil
}

// storedReply is what a retry of the same signed request is given.
type storedReply struct {
	RequestDigest string                `json:"request_digest"`
	Reply         []byte                `json:"reply"`
	Result        EvidenceRespondResult `json:"result"`
	StoredAt      time.Time             `json:"stored_at"`
}

// replyPath is where the reply to one requester's named request is kept. The open
// store holds its log's writer lock, so one process at a time reads or writes
// it.
func replyPath(p Profile, keyID, name string) string {
	sum := sha256.Sum256([]byte(keyID + "\n" + name))
	return filepath.Join(storeDir(p), "replies", hex.EncodeToString(sum[:])+".json")
}

func readStoredReply(path string, now time.Time) (storedReply, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return storedReply{}, false, nil
	}
	if err != nil {
		return storedReply{}, false, err
	}
	var kept storedReply
	if err = json.Unmarshal(raw, &kept); err != nil {
		return storedReply{}, false, err
	}
	return kept, now.Sub(kept.StoredAt) < signedReplyKept, nil
}

// keepReply stores a reply for a retry and removes those past their time, so
// the directory holds at most the last day's requests.
func keepReply(path string, kept storedReply) error {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A file's modification time, set to when its reply was stored, picks the
	// candidates; only StoredAt decides.
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || kept.StoredAt.Sub(info.ModTime()) < signedReplyKept {
			continue
		}
		old := filepath.Join(dir, entry.Name())
		if _, current, err := readStoredReply(old, kept.StoredAt); err == nil && !current {
			if err = os.Remove(old); err != nil {
				return err
			}
		}
	}
	raw, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	// The entry at this path may be past its StoredAt, which alone decides
	// that, while its modification time says otherwise (a restored copy).
	_, err = os.Stat(path)
	if err = AtomicFile(path, raw, err == nil); err != nil {
		return err
	}
	return os.Chtimes(path, kept.StoredAt, kept.StoredAt)
}

// unauthenticatedRefusal is a refusal of traffic that did not authenticate. It is
// signed under the profile's key and recorded nowhere.
func unauthenticatedRefusal(ctx context.Context, p Profile, request []byte, reason string, now time.Time) (evidencestore.Reply, error) {
	key, err := PrivateKey(p.Signing)
	if err != nil {
		return evidencestore.Reply{}, err
	}
	signer, err := evidencestore.NewEd25519Signer(key)
	if err != nil {
		return evidencestore.Reply{}, err
	}
	sum := sha256.Sum256(request)
	refusal, err := evidencestore.Refusal{RequestDigest: hex.EncodeToString(sum[:]), Reason: reason,
		IssuedAt: evidencerequest.ProfileTime(now), KeyID: evidencestore.KeyID(signer)}.Sign(ctx, signer)
	if err != nil {
		return evidencestore.Reply{}, err
	}
	return evidencerequest.EncodeReply(evidencestore.MediaTypeJSON, nil, &refusal)
}
