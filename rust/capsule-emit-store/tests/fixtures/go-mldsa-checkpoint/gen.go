//go:build ignore

// Writes checkpoints.json: the first checkpoint of a three-record log, signed
// by checkpointed-local-log's Go ML-DSA signer (checkpoint.NewMLDSASigner)
// with ML-DSA-65 and with ML-DSA-87, for capsule-emit-store tests/go_mldsa_checkpoint.rs.
//
// Run from the go/ directory of a checkpointed-local-log checkout at the tag
// named in checkpoints.json ("cll_go"), so the import resolves to that module:
//
//	git -C <cll> checkout go/v0.10.0
//	cd <cll>/go && go run <this repo>/rust/capsule-emit-store/tests/fixtures/go-mldsa-checkpoint/gen.go > <this repo>/rust/capsule-emit-store/tests/fixtures/go-mldsa-checkpoint/checkpoints.json
//
// The key seed is bytes 0..31, as CLL's own interop driver uses; it is a test
// key. ML-DSA signatures are hedged, so a rerun writes other signatures over
// the same claims.
package main

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

const (
	logID     = "go-mldsa-fixture"
	timestamp = "2026-12-21T12:00:00Z"
)

type fixture struct {
	Name       string `json:"name"`
	Alg        int64  `json:"alg"`
	PublicKey  string `json:"public_key_hex"`
	KeyID      string `json:"key_id"`
	MMRSize    uint64 `json:"mmr_size"`
	Root       string `json:"root"`
	Checkpoint string `json:"checkpoint_cose_hex"`
}

type output struct {
	CLLGo      string    `json:"cll_go"`
	LogID      string    `json:"log_id"`
	Timestamp  string    `json:"timestamp"`
	SeedHex    string    `json:"seed_hex"`
	CapsuleIDs []string  `json:"capsule_ids"`
	Fixtures   []fixture `json:"fixtures"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	out := output{CLLGo: "go/v0.10.0", LogID: logID, Timestamp: timestamp, SeedHex: hex.EncodeToString(seed)}
	tree, err := mmr.New(nil)
	if err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		id := sha256.Sum256([]byte(fmt.Sprintf("ce-1065 fixture record %d", i)))
		out.CapsuleIDs = append(out.CapsuleIDs, hex.EncodeToString(id[:]))
		// The -02 leaf, SHA-256(0x00 || capsule_id), as capsule-evidence commits a record.
		leaf := sha256.Sum256(append([]byte{0x00}, id[:]...))
		if _, err := tree.AppendLeafValue(leaf[:]); err != nil {
			return err
		}
	}
	peaks, err := tree.PeakHashesAt(tree.Size())
	if err != nil {
		return err
	}
	root, err := tree.Root()
	if err != nil {
		return err
	}
	issuedAt, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		return err
	}
	for _, p := range []struct {
		name   string
		params mldsa.Parameters
	}{{"mldsa65", mldsa.MLDSA65()}, {"mldsa87", mldsa.MLDSA87()}} {
		private, err := mldsa.NewPrivateKey(p.params, seed)
		if err != nil {
			return err
		}
		signer, err := checkpoint.NewMLDSASigner(private, checkpoint.ProfileDefault)
		if err != nil {
			return err
		}
		payload, err := checkpoint.Payload{
			LogID:     logID,
			KeyID:     signer.KeyID(),
			MMRSize:   tree.Size(),
			Root:      hex.EncodeToString(root),
			Timestamp: issuedAt,
		}.CanonicalJSON()
		if err != nil {
			return err
		}
		statement, err := signer.SignCheckpoint(context.Background(), payload, peaks, nil, nil)
		if err != nil {
			return err
		}
		out.Fixtures = append(out.Fixtures, fixture{
			Name:       p.name,
			Alg:        signer.Algorithm(),
			PublicKey:  hex.EncodeToString(private.PublicKey().Bytes()),
			KeyID:      signer.KeyID(),
			MMRSize:    tree.Size(),
			Root:       hex.EncodeToString(root),
			Checkpoint: hex.EncodeToString(statement),
		})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
