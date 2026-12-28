// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	artifactjsonl "github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
)

// storeVerifyCommand is `store verify`: the full check of a --log store
// profile's store that a normal write no longer makes. It changes nothing.
func storeVerifyCommand() *cobra.Command {
	return &cobra.Command{Use: "verify", Short: "Check every record, log position and original of a --log store profile; changes nothing", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, err := Selected(c)
		if err != nil {
			return err
		}
		if p.LogOwner() != LogStore {
			return InputError("store verify checks a --log store profile; profile " + p.Name + " is not one")
		}
		if err := verifyWholeStore(c, p, nil); err != nil {
			return err
		}
		return Output(c, map[string]string{"log_id": p.LogID, "status": "verified"})
	}}
}

// verifyWholeStore checks the store. checked, when set, then reads the log
// that was just checked, while it is still held: nothing can be added between.
func verifyWholeStore(c *cobra.Command, p Profile, checked func(evidencestore.Substrate) error) (result error) {
	if err := validateStoreProfile(p); err != nil {
		return err
	}
	recordKey, err := publisherKey(p)
	if err != nil {
		return err
	}
	checkpointKey, err := PrivateKey(p.Checkpoint.Signing)
	if err != nil {
		return err
	}
	signer, err := evidencestore.NewEd25519Signer(recordKey)
	if err != nil {
		return err
	}
	// Neither file is created here: a missing one is a failure.
	originals := filepath.Join(p.Connection.Database, JSONLArtifactFile)
	for _, path := range []string{storeLogPath(p), originals} {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return Hint(ErrConflict, "the store is missing "+path+": restore it from a backup")
		} else if err != nil {
			return err
		}
	}
	keys, cose, err := profileTrust(p)
	if err != nil {
		return err
	}
	held, err := artifactjsonl.New(originals, p.Namespace, keys, trustMLDSA(cose))
	if err != nil {
		return err
	}
	substrate, err := evidencestore.OpenCLL(storeLogPath(p), p.LogID, checkpointKey)
	if err != nil {
		return HintActions(ErrConflict, "the log "+storeLogPath(p)+" does not open: "+err.Error()+
			". If only its last line is incomplete, `capsulectl store init --profile "+p.Name+
			"` drops that line; then verify again. Otherwise restore the file from a backup", actionStoreInit)
	}
	defer func() { result = errors.Join(result, substrate.Release()) }()
	// A store that was initialized and never written has no record journals
	// yet; with an empty log there is nothing to check.
	records := filepath.Join(storeDir(p), "records")
	if unwritten, err := neverWritten(c.Context(), substrate, records); err != nil {
		return err
	} else if unwritten {
		if checked != nil {
			return checked(substrate)
		}
		return nil
	}
	err = evidencestore.Verify(c.Context(), records, evidencestore.Config{
		Developer: "capsulectl", BookID: p.LogID, Operator: p.Operator,
		Substrate: substrate, Originals: held, Signer: signer,
	})
	// These name the first record that fails; any of them is the store's failure.
	if errors.Is(err, evidencestore.ErrCorrupt) || errors.Is(err, evidencestore.ErrInvalid) ||
		errors.Is(err, artifact.ErrCorrupt) || errors.Is(err, artifact.ErrInvalid) {
		return Hint(ErrConflict, "the store failed verification; nothing was changed: "+err.Error())
	}
	if err == nil && checked != nil {
		return checked(substrate)
	}
	return err
}

func neverWritten(ctx context.Context, log evidencestore.Substrate, records string) (bool, error) {
	for _, name := range []string{"records.jsonl", "checkpoints.jsonl"} {
		if _, err := os.Stat(filepath.Join(records, name)); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	entries, err := log.Entries(ctx, 0, 0)
	return len(entries) == 0, err
}
