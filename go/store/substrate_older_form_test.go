// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"testing"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// A log in the older format writes -01 claims until it has a -04 checkpoint,
// and -04 claims from then on, over the same older leaves.
func TestAnOlderLogWithACurrentFormCheckpointKeepsThatForm(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "mixed", 62)
	first := f.openIn(t, logFormatOlder)
	checkpoint := func(book *Book) Checkpoint {
		mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
		cp, err := book.Checkpoint(ctx)
		require.NoError(t, err)
		return cp
	}
	_, err := evidencerequest.DecodeCLLCheckpoint(checkpoint(first).Statement)
	require.Error(t, err)

	// What a later release writes: -04 claims over these leaves.
	substrate := first.commitments.(*CLLSubstrate)
	substrate.format = logFormatNew
	_, err = evidencerequest.DecodeCLLCheckpoint(checkpoint(first).Statement)
	require.NoError(t, err)
	require.NoError(t, first.Release())

	book := f.open(t)
	record := mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	after, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeCLLCheckpoint(after.Statement)
	require.NoError(t, err)
	format, err := book.commitments.(*CLLSubstrate).logFormat(ctx)
	require.NoError(t, err)
	assert.Equal(t, logFormatOlder, format)
	bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.NoError(t, err)
	verified, err := VerifyBundle(bundle.JSON)
	require.NoError(t, err)
	require.NoError(t, verified.FullyVerified())
}

// olderWriter signs as a writer from before the claim form was read from the
// log: -01 whatever the latest checkpoint is.
type olderWriter struct{ *checkpoint.Ed25519Signer }

func (s olderWriter) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.SignCheckpointLegacy(ctx, payload, newPeaks, prevPeaks, proof)
}

func (s olderWriter) SignCheckpointWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.SignCheckpointLegacyWithCadence(ctx, payload, newPeaks, prevPeaks, proof, cadence)
}

// Going back to a release before the claim form was read from the log writes -01
// after -04. This records what the verifiers here say to it: a Bundle under that
// -01 checkpoint, carrying a parent-log witness whose earlier checkpoint is -04.
func TestAnOlderFormCheckpointAfterACurrentOne(t *testing.T) {
	ctx := context.Background()
	fixture := newShelfFixture(t)
	shelf := fixture.open(t)
	c, _ := newCadence(t, shelf)
	key, err := checkpoint.NewEd25519Signer(fixture.cfg.CheckpointKey)
	require.NoError(t, err)
	book := mustOpenBook(t, shelf, "deal/a")
	substrate := book.commitments.(*CLLSubstrate)
	require.NoError(t, substrate.run(key, logFormatOlder, nil))

	mustAppend(t, book, observation("s", "1"))
	substrate.format = logFormatNew // -04 claims, as after the move
	tick := mustTick(t, c, tickTime)
	mustWitness(t, c, tick.N)
	earlier, err := base64.RawURLEncoding.DecodeString(tick.Leaves.Deals["deal/a"].Statement)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeCLLCheckpoint(earlier)
	require.NoError(t, err)

	substrate.format = logFormatOlder
	config := checkpoint.DefaultRunnerConfig(substrate.logID)
	config.LeafFormat = logFormatOlder
	config.Cadence = checkpoint.Config{CadenceEntries: 1, CadenceAge: time.Hour}
	config.ScanLimit = cll.MaxScanLimit
	substrate.runner, err = checkpoint.NewRunner(config, substrate.log, olderWriter{key})
	require.NoError(t, err)
	record := mustAppend(t, book, observation("s", "2"))
	later, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeCLLCheckpoint(later.Statement)
	require.Error(t, err)

	chain, err := c.Chain(ctx, later.Statement)
	require.NoError(t, err)
	require.NotNil(t, chain["earlier"])
	block, err := json.Marshal(chain)
	require.NoError(t, err)
	made, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.NoError(t, err)

	var value any
	decoder := json.NewDecoder(bytes.NewReader(made.JSON))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&value))
	var parsed any
	decoder = json.NewDecoder(bytes.NewReader(block))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&parsed))
	top := value.(map[string]any)
	extensions, _ := top["extensions"].(map[string]any)
	if extensions == nil {
		extensions = map[string]any{}
		top["extensions"] = extensions
	}
	// Chain's "cadence" member is the Bundle block's "parent".
	members := parsed.(map[string]any)
	members["parent"] = members["cadence"]
	delete(members, "cadence")
	extensions["parent-log-witness/v1"] = parsed
	strict := aacbundle.VerifyStrict(value, aacbundle.StrictOptions{})
	require.NotNil(t, strict.ParentWitness)
	// The same as a log that never left the older form: valid and labelled, with the
	// block withheld only because no witness key is given here.
	assert.Equal(t, aacbundle.VerdictValid, strict.Verdict)
	assert.Equal(t, "withheld", strict.ParentWitness.Status)
	assert.Equal(t, []string{"witness_unverified:https://witness.test", "checkpoint_earlier_form"}, strict.ParentWitness.Findings)
}

// fullySpecifiedWriter signs -04 claims under the fully specified Ed25519
// identifier (-19), which the log library reads beside EdDSA (-8).
type fullySpecifiedWriter struct {
	*checkpoint.Ed25519Signer
	key ed25519.PrivateKey
}

func (s fullySpecifiedWriter) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.resign(s.Ed25519Signer.SignCheckpoint(ctx, payload, newPeaks, prevPeaks, proof))
}

func (s fullySpecifiedWriter) SignCheckpointWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.resign(s.Ed25519Signer.SignCheckpointWithCadence(ctx, payload, newPeaks, prevPeaks, proof, cadence))
}

func (s fullySpecifiedWriter) resign(statement []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil {
		return nil, err
	}
	message.Headers.RawProtected = nil
	message.Headers.Protected[cose.HeaderLabelAlgorithm] = cose.Algorithm(checkpoint.AlgEd25519)
	message.Signature = nil
	if err := message.Sign(rand.Reader, nil, ed25519Named{s.key}); err != nil {
		return nil, err
	}
	return message.MarshalCBOR()
}

type ed25519Named struct{ key ed25519.PrivateKey }

func (ed25519Named) Algorithm() cose.Algorithm { return cose.Algorithm(checkpoint.AlgEd25519) }

func (s ed25519Named) Sign(_ io.Reader, content []byte) ([]byte, error) {
	return ed25519.Sign(s.key, content), nil
}

// The claim form is read from the claims, not from the signature algorithm: an
// older log whose latest checkpoint is -04 under -19 stays in -04.
func TestAnOlderLogKeepsTheCurrentFormUnderEitherEd25519Identifier(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "mixed", 62)
	book := f.openIn(t, logFormatOlder)
	substrate := book.commitments.(*CLLSubstrate)
	mustAppend(t, book, observation("s", "1"))
	_, err := book.Checkpoint(ctx)
	require.NoError(t, err)

	substrate.format = logFormatNew
	private := seededKey(f.seed + 100)
	key, err := checkpoint.NewEd25519Signer(private)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(substrate.logID)
	config.LeafFormat = logFormatOlder
	config.Cadence = checkpoint.Config{CadenceEntries: 1, CadenceAge: time.Hour}
	config.ScanLimit = cll.MaxScanLimit
	substrate.runner, err = checkpoint.NewRunner(config, substrate.log, fullySpecifiedWriter{key, private})
	require.NoError(t, err)
	mustAppend(t, book, observation("s", "2"))
	written, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	record, err := checkpoint.ParseRecord(written.Statement)
	require.NoError(t, err)
	require.False(t, record.EarlierForm())
	require.Equal(t, int64(checkpoint.AlgEd25519), record.Alg)
	require.NoError(t, book.Release())

	reopened := f.open(t)
	mustAppend(t, reopened, observation("s", "3"))
	after, err := reopened.Checkpoint(ctx)
	require.NoError(t, err)
	record, err = checkpoint.ParseRecord(after.Statement)
	require.NoError(t, err)
	assert.False(t, record.EarlierForm())
}
