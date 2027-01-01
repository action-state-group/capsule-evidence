// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runPinCLIDiscover executes the real CLI pipeline (runTo) with plugin
// discovery enabled, without mutating os.Args.
func runPinCLIDiscover(t *testing.T, ctx context.Context, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	outFile, err := os.CreateTemp(t.TempDir(), "stdout-*")
	require.NoError(t, err)
	root, _ := buildTreeFor(true, args, nil)
	root.SetArgs(args)
	var errBuf bytes.Buffer
	code = runTo(ctx, root, "capsulectl", outFile, &errBuf)
	require.NoError(t, outFile.Close())
	raw, err := os.ReadFile(outFile.Name())
	require.NoError(t, err)
	return string(raw), errBuf.String(), code
}

// newLiveMailboxPinFixture builds a mailbox fixture using the real wall clock
// (no monkeypatching of nostrNow).
func newLiveMailboxPinFixture(t *testing.T, deadlineOffset time.Duration) (dir, commitmentPath, nodeKey, mailboxKeyPath, mailboxPub, reqPath string, reqOctets []byte, seed ed25519.PrivateKey, relay *memoryRelay) {
	t.Helper()
	dir = t.TempDir()
	relay = newMemoryRelay(t)
	seed = fixedPinKey(0x55)
	nodeKey = hex.EncodeToString(seed.Public().(ed25519.PublicKey))
	mailboxKeyPath = filepath.Join(dir, "mailbox.key")
	_, _, code := runPinCLI(t, t.Context(), "mailbox", "key", "new", "--output", mailboxKeyPath)
	require.Equal(t, 0, code)
	key, err := readNostrKey(mailboxKeyPath)
	require.NoError(t, err)
	mailboxPub = nostrPublicKey(key)

	now := time.Now().UTC().Truncate(time.Second)
	commitment := resignWith(t, seed, func(doc map[string]any) {
		doc["ask"].(map[string]any)["nostr"] = map[string]any{"mailbox_key": mailboxPub, "relays": []any{relay.URL}}
		doc["issued_at"] = now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	})
	commitmentPath = filepath.Join(dir, "commitment.json")
	require.NoError(t, os.WriteFile(commitmentPath, commitment, 0o600))

	reqOctets = requestWith(t, "pin2-mb-1", now.Add(deadlineOffset))
	reqPath = filepath.Join(dir, "request.json")
	require.NoError(t, os.WriteFile(reqPath, reqOctets, 0o600))
	return dir, commitmentPath, nodeKey, mailboxKeyPath, mailboxPub, reqPath, reqOctets, seed, relay
}

func TestMonkeypatch2PinMailboxAndCommitmentPublish(t *testing.T) {
	t.Run("mailbox ask, poll pending, receive, reply, poll answered, and repeat reply refusal", func(t *testing.T) {
		dir, commitPath, nodeKey, mbKey, mbPub, reqPath, reqOctets, seed, relay := newLiveMailboxPinFixture(t, 10*time.Minute)
		var deadlineMap map[string]any
		require.NoError(t, json.Unmarshal(reqOctets, &deadlineMap))
		wantDeadline := deadlineMap["deadline"].(string)

		// 1. mailbox ask -> exit 0, empty stderr, exact stdout, event timestamped by live clock.
		beforeAsk := time.Now().UTC().Truncate(time.Second)
		askOut, askErr, askCode := runPinCLI(t, t.Context(),
			"mailbox", "ask", "--commitment", commitPath, "--node-key", nodeKey, "--request", reqPath, "--allow-private-network")
		afterAsk := time.Now().UTC().Add(time.Second)
		assert.Equal(t, 0, askCode)
		assert.Equal(t, "", askErr)

		var asked mailboxAskReport
		require.NoError(t, json.Unmarshal([]byte(askOut), &asked), askOut)
		require.NotEmpty(t, asked.RequestEventID)
		require.NotEmpty(t, asked.CarriagePubkey)
		wantRoute, err := nprofileURI(mbPub, []string{relay.URL})
		require.NoError(t, err)
		wantAskOut := fmt.Sprintf(
			`{"carriage_pubkey":%q,"deadline":%q,"mailbox_key":%q,"request_digest":%q,"request_event_id":%q,"route":%q,"spec_version":"capsule-cli-result/v1","took":[%q],"voice":"silent"}`+"\n",
			asked.CarriagePubkey, wantDeadline, mbPub, requestDigest(reqOctets), asked.RequestEventID, wantRoute, relay.URL,
		)
		assert.Equal(t, wantAskOut, askOut)
		events := relay.Events()
		require.Len(t, events, 1)
		assert.GreaterOrEqual(t, events[0].CreatedAt, beforeAsk.Unix())
		assert.LessOrEqual(t, events[0].CreatedAt, afterAsk.Unix())

		// 2. mailbox poll before answer -> pending, exit 3, exact stderr + stdout, no output file on disk.
		answerOutPath := filepath.Join(dir, "answer.json")
		pollOut, pollErr, pollCode := runPinCLI(t, t.Context(),
			"mailbox", "poll", "--commitment", commitPath, "--node-key", nodeKey, "--request", reqPath,
			"--request-event", asked.RequestEventID, "--output", answerOutPath, "--allow-private-network")
		assert.Equal(t, 3, pollCode)
		assert.Equal(t, "capsulectl: verification incomplete\n", pollErr)
		wantPendingOut := fmt.Sprintf(
			`{"deadline":%q,"events":{},"relays":{%q:"ok"},"request_digest":%q,"request_event_id":%q,"route":%q,"spec_version":"capsule-cli-result/v1","status":"pending","voice":"silent","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			wantDeadline, relay.URL, requestDigest(reqOctets), asked.RequestEventID, wantRoute,
		)
		assert.Equal(t, wantPendingOut, pollOut)
		assert.NoFileExists(t, answerOutPath)

		// 3. receive queued requests -> exit 0, empty stderr, exact stdout, request + event files on disk, expired=false.
		receivedDir := filepath.Join(dir, "received")
		recvOut, recvErr, recvCode := runPinCLI(t, t.Context(),
			"mailbox", "inbox", "--mailbox-key", mbKey, "--nostr-relay", relay.URL, "--out-dir", receivedDir, "--allow-private-network")
		assert.Equal(t, 0, recvCode)
		assert.Equal(t, "", recvErr)
		wantReqFile := filepath.Join(receivedDir, asked.RequestEventID+".request")
		wantEvFile := filepath.Join(receivedDir, asked.RequestEventID+".event.json")
		wantRecvOut := fmt.Sprintf(
			`{"mailbox_key":%q,"relays":{%q:"ok"},"requests":[{"event_id":%q,"media_type":"application/json","request_digest":%q,"request_file":%q,"event_file":%q,"relay":%q,"carriage_pubkey":%q,"deadline":%q,"replied":false}],"spec_version":"capsule-cli-result/v1","voice":"silent"}`+"\n",
			mbPub, relay.URL, asked.RequestEventID, requestDigest(reqOctets), wantReqFile, wantEvFile, relay.URL, asked.CarriagePubkey, wantDeadline,
		)
		assert.Equal(t, wantRecvOut, recvOut)
		diskReq, err := os.ReadFile(wantReqFile)
		require.NoError(t, err)
		assert.Equal(t, reqOctets, diskReq)
		assert.FileExists(t, wantEvFile)

		// 4. mailbox reply -> exit 0, empty stderr, exact stdout, .replied marker written on disk.
		answer := answerFor(t, seed, reqOctets)
		replyFile := filepath.Join(dir, "reply.json")
		require.NoError(t, os.WriteFile(replyFile, answer, 0o600))
		beforeReply := time.Now().UTC().Truncate(time.Second)
		repOut, repErr, repCode := runPinCLI(t, t.Context(),
			"mailbox", "reply", "--mailbox-key", mbKey, "--event", wantEvFile, "--reply", replyFile, "--allow-private-network")
		afterReply := time.Now().UTC().Add(time.Second)
		assert.Equal(t, 0, repCode)
		assert.Equal(t, "", repErr)
		var replied mailboxReplyReport
		require.NoError(t, json.Unmarshal([]byte(repOut), &replied), repOut)
		require.NotEmpty(t, replied.ReplyEventID)
		wantRepOut := fmt.Sprintf(
			`{"reply_event_id":%q,"request_event_id":%q,"spec_version":"capsule-cli-result/v1","took":[%q],"voice":"silent"}`+"\n",
			replied.ReplyEventID, asked.RequestEventID, relay.URL,
		)
		assert.Equal(t, wantRepOut, repOut)
		markerBytes, err := os.ReadFile(filepath.Join(receivedDir, asked.RequestEventID+".replied"))
		require.NoError(t, err)
		assert.Equal(t, replied.ReplyEventID+"\n", string(markerBytes))
		relayEvs := relay.Events()
		require.Len(t, relayEvs, 2)
		assert.GreaterOrEqual(t, relayEvs[1].CreatedAt, beforeReply.Unix())
		assert.LessOrEqual(t, relayEvs[1].CreatedAt, afterReply.Unix())

		// 5. Repeat mailbox reply without --again -> exit 2, exact stderr + stdout, marker untouched.
		dupOut, dupErr, dupCode := runPinCLI(t, t.Context(),
			"mailbox", "reply", "--mailbox-key", mbKey, "--event", wantEvFile, "--reply", replyFile, "--allow-private-network")
		assert.Equal(t, 2, dupCode)
		wantDupMsg := "this request event was already answered: a responder answers each request event once and does not answer a redelivery (--again to publish another reply)"
		assert.Equal(t, "capsulectl: "+wantDupMsg+"\n", dupErr)
		wantDupOut := fmt.Sprintf(
			`{"available_actions":[],"error":%q,"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}`+"\n",
			wantDupMsg,
		)
		assert.Equal(t, wantDupOut, dupOut)
		assert.Len(t, relay.Events(), 2)

		// 6. mailbox poll answered -> exit 0, empty stderr, exact stdout, answer bytes written to disk.
		ansOut, ansErr, ansCode := runPinCLI(t, t.Context(),
			"mailbox", "poll", "--commitment", commitPath, "--node-key", nodeKey, "--request", reqPath,
			"--request-event", asked.RequestEventID, "--output", answerOutPath, "--allow-private-network")
		assert.Equal(t, 0, ansCode)
		assert.Equal(t, "", ansErr)
		wantAnsOut := fmt.Sprintf(
			`{"deadline":%q,"events":{"reply":1},"outcome":"envelope","output":%q,"relays":{%q:"ok"},"reply_digest":%q,"reply_event_id":%q,"request_digest":%q,"request_event_id":%q,"route":%q,"spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}`+"\n",
			wantDeadline, answerOutPath, relay.URL, requestDigest(answer), replied.ReplyEventID, requestDigest(reqOctets), asked.RequestEventID, wantRoute,
		)
		assert.Equal(t, wantAnsOut, ansOut)
		writtenAns, err := os.ReadFile(answerOutPath)
		require.NoError(t, err)
		assert.Equal(t, answer, writtenAns)
	})

	t.Run("mailbox poll absent and received request expired when deadline is in the past", func(t *testing.T) {
		dir, commitPath, nodeKey, mbKey, mbPub, reqPath, reqOctets, _, relay := newLiveMailboxPinFixture(t, -10*time.Minute)
		var deadlineMap map[string]any
		require.NoError(t, json.Unmarshal(reqOctets, &deadlineMap))
		wantDeadline := deadlineMap["deadline"].(string)

		askOut, askErr, askCode := runPinCLI(t, t.Context(),
			"mailbox", "ask", "--commitment", commitPath, "--node-key", nodeKey, "--request", reqPath, "--allow-private-network")
		require.Equal(t, 0, askCode, askErr)
		var asked mailboxAskReport
		require.NoError(t, json.Unmarshal([]byte(askOut), &asked))

		wantRoute, err := nprofileURI(mbPub, []string{relay.URL})
		require.NoError(t, err)

		// Poll after deadline with no reply -> status "absent", exit 3, no output file on disk.
		outPath := filepath.Join(dir, "absent.json")
		pollOut, pollErr, pollCode := runPinCLI(t, t.Context(),
			"mailbox", "poll", "--commitment", commitPath, "--node-key", nodeKey, "--request", reqPath,
			"--request-event", asked.RequestEventID, "--output", outPath, "--allow-private-network")
		assert.Equal(t, 3, pollCode)
		assert.Equal(t, "capsulectl: verification incomplete\n", pollErr)
		wantPollOut := fmt.Sprintf(
			`{"deadline":%q,"events":{},"relays":{%q:"ok"},"request_digest":%q,"request_event_id":%q,"route":%q,"spec_version":"capsule-cli-result/v1","status":"absent","voice":"silent","available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial","retryable":false}`+"\n",
			wantDeadline, relay.URL, requestDigest(reqOctets), asked.RequestEventID, wantRoute,
		)
		assert.Equal(t, wantPollOut, pollOut)
		assert.NoFileExists(t, outPath)

		// Reading queued requests marks past-deadline request as expired: true.
		receivedDir := filepath.Join(dir, "received")
		recvOut, recvErr, recvCode := runPinCLI(t, t.Context(),
			"mailbox", "inbox", "--mailbox-key", mbKey, "--nostr-relay", relay.URL, "--out-dir", receivedDir, "--allow-private-network")
		assert.Equal(t, 0, recvCode)
		assert.Equal(t, "", recvErr)
		var received mailboxInboxReport
		require.NoError(t, json.Unmarshal([]byte(recvOut), &received), recvOut)
		require.Len(t, received.Requests, 1)
		assert.True(t, received.Requests[0].Expired)
	})

	t.Run("mailbox ask refuses commitment whose issued_at is in the future", func(t *testing.T) {
		dir, _, nodeKey, _, mbPub, reqPath, _, seed, relay := newLiveMailboxPinFixture(t, 10*time.Minute)
		futureCommit := resignWith(t, seed, func(doc map[string]any) {
			doc["ask"].(map[string]any)["nostr"] = map[string]any{"mailbox_key": mbPub, "relays": []any{relay.URL}}
			doc["issued_at"] = time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04:05Z")
		})
		futurePath := filepath.Join(dir, "future-commitment.json")
		require.NoError(t, os.WriteFile(futurePath, futureCommit, 0o600))

		stdout, stderr, code := runPinCLI(t, t.Context(),
			"mailbox", "ask", "--commitment", futurePath, "--node-key", nodeKey, "--request", reqPath, "--allow-private-network")
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "capsulectl: ")
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
		assert.Equal(t, "invalid_input", out["error_class"])
		assert.Empty(t, relay.Events())
	})

	t.Run("commitment publish draft uses live UTC clock and refuses --to without --yes", func(t *testing.T) {
		f := newPublishFixture(t)
		outDir := filepath.Join(f.dir, "draft-out")

		// Failure: --to without --yes exits 2 and writes nothing to disk.
		refOut, refErr, refCode := runPinCLI(t, t.Context(),
			"commitment", "publish", "--profile", f.profile, "--staple", f.staple, "--community", "acme-loop",
			"--binding", "acme/respond", "--out", outDir, "--to", "ard")
		assert.Equal(t, 2, refCode)
		wantRefMsg := "--to submits the commitment to the carriers it names, and only the seller's yes lets it: add --yes once the seller has agreed, or leave --to out for a draft"
		assert.Equal(t, "capsulectl: "+wantRefMsg+"\n", refErr)
		wantRefOut := fmt.Sprintf(
			`{"available_actions":[],"error":%q,"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}`+"\n",
			wantRefMsg,
		)
		assert.Equal(t, wantRefOut, refOut)
		assert.NoDirExists(t, outDir)

		// Success: draft written with issued_at in [before, after].
		before := time.Now().UTC().Truncate(time.Second)
		pubOut, pubErr, pubCode := runPinCLI(t, t.Context(),
			"commitment", "publish", "--profile", f.profile, "--staple", f.staple, "--community", "acme-loop",
			"--binding", "acme/respond", "--out", outDir)
		after := time.Now().UTC().Add(time.Second)
		assert.Equal(t, 0, pubCode)
		assert.Equal(t, "", pubErr)

		var rep publishReport
		require.NoError(t, json.Unmarshal([]byte(pubOut), &rep), pubOut)
		assert.True(t, rep.Draft)
		assert.Equal(t, f.public, rep.KeyID)
		require.NotEmpty(t, rep.NodeID)
		commitPath := filepath.Join(outDir, rep.NodeID+".json")
		policyPath := filepath.Join(outDir, "policies", rep.NodeID+".json")
		wantPubOut := fmt.Sprintf(
			`{"commitment_digest":%q,"draft":true,"key_id":%q,"node_id":%q,"spec_version":"capsule-cli-result/v1","stream":%q,"submitted":{},"voice":"silent","written":[%q,%q]}`+"\n",
			rep.Digest, f.public, rep.NodeID, rep.Stream, commitPath, policyPath,
		)
		assert.Equal(t, wantPubOut, pubOut)
		commitRaw, err := os.ReadFile(commitPath)
		require.NoError(t, err)
		var commitDoc map[string]any
		require.NoError(t, json.Unmarshal(commitRaw, &commitDoc))
		issuedStr, _ := commitDoc["issued_at"].(string)
		issuedAt, err := time.Parse(time.RFC3339, issuedStr)
		require.NoError(t, err)
		assert.False(t, issuedAt.Before(before))
		assert.False(t, issuedAt.After(after))
	})
}

func TestMonkeypatch2PinPluginInstallAndSwap(t *testing.T) {
	t.Run("plugin install local launcher success and bad-file failure", func(t *testing.T) {
		_, root := installHome(t)
		launcher := launcherFile(t, "acme", "1.0.0", "")
		wantBytes, err := os.ReadFile(launcher)
		require.NoError(t, err)

		stdout, stderr, code := runPinCLI(t, t.Context(), "plugin", "install", launcher)
		assert.Equal(t, 0, code)
		assert.Equal(t, "", stderr)
		dest := filepath.Join(root, "capsulectl-acme")
		realDest, err := filepath.EvalSymlinks(dest)
		require.NoError(t, err)
		wantOut := fmt.Sprintf(
			`{"checks":["handshake (cli-plugin-metadata)"],"name":"acme","path":%q,"spec_version":"capsule-cli-result/v1","version":"1.0.0","version_check":"not checked: this capsulectl is a development build (%s)","voice":"silent"}`+"\n",
			realDest, CLIVersion,
		)
		assert.Equal(t, wantOut, stdout)
		installed, err := os.ReadFile(dest)
		require.NoError(t, err)
		assert.Equal(t, wantBytes, installed)
		noLeftovers(t, root)

		// Failure: bad launcher fails handshake (exit 2), leaves existing plugin untouched, no leftovers.
		badPath := filepath.Join(t.TempDir(), "capsulectl-acme")
		require.NoError(t, os.WriteFile(badPath, []byte("#!/bin/sh\necho not-json\n"), 0o755))
		badOut, badErr, badCode := runPinCLI(t, t.Context(), "plugin", "install", badPath)
		assert.Equal(t, 2, badCode)
		assert.Contains(t, badErr, "capsulectl: ")
		var badRep map[string]any
		require.NoError(t, json.Unmarshal([]byte(badOut), &badRep), badOut)
		assert.Equal(t, "invalid_input", badRep["error_class"])
		stillInstalled, err := os.ReadFile(dest)
		require.NoError(t, err)
		assert.Equal(t, wantBytes, stillInstalled)
		noLeftovers(t, root)
	})

	t.Run("plugin install --release flag errors exit 2 and write nothing", func(t *testing.T) {
		_, root := installHome(t)
		stdout, stderr, code := runPinCLI(t, t.Context(), "plugin", "install", "--release", "")
		assert.Equal(t, 2, code)
		wantMsg := "--release needs a release tag such as actionstate/v0.44.0"
		assert.Equal(t, "capsulectl: "+wantMsg+"\n", stderr)
		wantOut := fmt.Sprintf(
			`{"available_actions":[],"error":%q,"error_class":"invalid_input","hold":true,"reason":"Something in the request was not right.","requirement":"input","retryable":false,"say":"I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.\nSomething in the request was not right.","spec_version":"capsule-cli-result/v1","voice":"error"}`+"\n",
			wantMsg,
		)
		assert.Equal(t, wantOut, stdout)
		assert.NoDirExists(t, root)
	})

	t.Run("swapStaged succeeds and rolls back both new and replaced files on mid-swap failure", func(t *testing.T) {
		rootDir := safeTempDir(t)
		r, err := os.OpenRoot(rootDir)
		require.NoError(t, err)
		defer r.Close()

		// Prepare existing file "existing" and stage "added" + "existing" plus a
		// 3rd name "missing" that has no staged file so checkDestination passes
		// and real (*os.Root).Rename fails on the 3rd step AFTER "added" (new)
		// and "existing" (replaced) have been swapped, triggering rollback.
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "existing"), []byte("old-bytes"), 0o644))

		stage := ".stage-fail"
		require.NoError(t, os.MkdirAll(filepath.Join(rootDir, stage), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, stage, "added"), []byte("new-added"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, stage, "existing"), []byte("new-existing"), 0o644))

		err = swapStaged(r, rootDir, stage, []string{"added", "existing", "missing"})
		require.Error(t, err)
		// Rollback removed the new file and restored the replaced file verbatim.
		assert.NoFileExists(t, filepath.Join(rootDir, "added"))
		restored, rerr := os.ReadFile(filepath.Join(rootDir, "existing"))
		require.NoError(t, rerr)
		assert.Equal(t, []byte("old-bytes"), restored)

		// Clean swap without the blocker succeeds.
		stageOK := ".stage-ok"
		require.NoError(t, os.MkdirAll(filepath.Join(rootDir, stageOK), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, stageOK, "added"), []byte("final-added"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, stageOK, "existing"), []byte("final-existing"), 0o644))
		require.NoError(t, swapStaged(r, rootDir, stageOK, []string{"added", "existing"}))
		gotAdded, err := os.ReadFile(filepath.Join(rootDir, "added"))
		require.NoError(t, err)
		assert.Equal(t, []byte("final-added"), gotAdded)
		gotExisting, err := os.ReadFile(filepath.Join(rootDir, "existing"))
		require.NoError(t, err)
		assert.Equal(t, []byte("final-existing"), gotExisting)
	})
}

func TestMonkeypatch2PinPluginExecAndInterrupt(t *testing.T) {
	t.Run("discovered plugin success and non-zero exit code", func(t *testing.T) {
		root := pluginRoot(t)
		writeLauncher(t, root, "capsulectl-acme",
			"#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then\n"+
				"  printf '%s\\n' '{\"name\":\"acme\",\"vendor\":\"t\",\"version\":\"1\",\"plugin_api\":\"cli-plugin/v1\",\"subcommands\":[\"ok\",\"fail\"]}'\n"+
				"  exit 0\nfi\nif [ \"$1\" = fail ]; then\n  echo boom >&2\n  exit 3\nfi\necho ok-out\n", 0o755)

		stdout, stderr, code := runPinCLIDiscover(t, t.Context(), "acme", "ok")
		assert.Equal(t, 0, code)
		assert.Equal(t, "ok-out\n", stdout)
		assert.Equal(t, "", stderr)

		failOut, failErr, failCode := runPinCLIDiscover(t, t.Context(), "acme", "fail")
		assert.Equal(t, 3, failCode)
		assert.Equal(t, `{"available_actions":[],"hold":true,"reason":"Part of it could not be checked.","requirement":"partial","retryable":false,"say":"That step didn't finish. I'll check what happened before I try it again.\nPart of it could not be checked.","spec_version":"capsule-cli-result/v1","status":"INSUFFICIENT","voice":"error"}`+"\n", failOut)
		assert.Equal(t, "boom\n", failErr)
	})

	t.Run("execPlugin refuses untrusted launcher without running it", func(t *testing.T) {
		dir := safeTempDir(t)
		marker := filepath.Join(dir, "ran")
		launcher := filepath.Join(dir, "capsulectl-bad")
		require.NoError(t, os.WriteFile(launcher, []byte("#!/bin/sh\n: > "+marker+"\n"), 0o755))
		require.NoError(t, os.Chmod(dir, 0o777))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

		c := &cobra.Command{}
		c.SetContext(t.Context())
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		err := execPlugin(c, pluginInfo{Name: "bad", path: launcher}, []string{"run"})
		require.ErrorIs(t, err, ErrInput)
		assert.Equal(t, "refusing to run plugin from an untrusted path", SafeError(err))
		assert.NoFileExists(t, marker)
	})

	t.Run("execPlugin handles cancelled context cleanly", func(t *testing.T) {
		root := pluginRoot(t)
		path := writeLauncher(t, root, "capsulectl-deal", "#!/bin/sh\nexit 0\n", 0o755)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c := &cobra.Command{}
		c.SetContext(ctx)
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		err := execPlugin(c, pluginInfo{Name: "deal", path: path}, []string{"serve"})
		require.Error(t, err)
		assert.Equal(t, "plugin stopped: interrupted before deal started", SafeError(err))
		assert.False(t, strings.Contains(SafeError(err), "could not be started"))
	})
}
