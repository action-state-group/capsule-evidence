// SPDX-License-Identifier: Apache-2.0

// Package store is a reference implementation of the Evidence Layer:
// a local evidence store that records evidence and the typed links between
// records, keeps payload digests committed while payload bytes are resolved
// separately, maintains three distinct classes of index, and answers requests
// for evidence with portable, independently verifiable bundles.
//
// A Book embeds a commitment substrate. The Checkpointed Local Log binding
// (OpenCLL) is the reference; a SCITT receipt-holding binding
// (NewSCITTReceiptSubstrate) shows that conformance does not depend on it.
// The substrate never appears in the Book's API: callers append records and
// ask for bundles, requests, reconciliations and closes, and the book
// composes every proof itself.
//
// Every record is sealed as an Agent Action Capsule whose agent input digest
// commits the record header, so a bundle this package produces is checked by
// the neutral Evidence Bundle verifier with nothing from this package:
// VerifyBundleWithOptions, or VerifyStrict for a result per record, in
// github.com/action-state-group/agent-action-capsule/go/bundle. Over the SCITT
// stub, which keeps no ordered log, that verifier reports interval coverage as
// withheld.
//
// Reading a bundle and its result:
//
//   - A bundle from a CLL book carries the capsule of every record from the
//     earliest selected one through the checkpoint it uses, selected or not,
//     so including an older record with BundleRequest.Include carries more.
//     Selected records' contents are disclosed unless the request withholds
//     them, the payload is no longer retained, or it is a held bundle not
//     asked for.
//   - A RecordID here is the record's Capsule ID, the verifier's
//     RecordResult.CapsuleID.
//   - RecordResult.Signature is "authored", "unclaimed", "invalid" or
//     "unchecked".
//   - A checkpoint's key ID is its Ed25519 public key in hex.
//   - A checkpoint's MMR size counts the nodes of the log's tree, not its
//     records; Checkpoint.Entries counts records.
//
// The SDK guide, https://github.com/action-state-group/actionstate/blob/main/docs/GUIDE.md
// (it stays in actionstate with the paths that use its company-side packages),
// walks this package as four paths; each has a runnable Example here on a
// corpus vector.
package store

// Compile-time checks that each reference implementation satisfies its seam.
var (
	_ Substrate          = (*CLLSubstrate)(nil)
	_ Substrate          = (*SCITTReceiptSubstrate)(nil)
	_ Store              = (*FileStore)(nil)
	_ OperationalIndex   = (*SQLiteIndex)(nil)
	_ AuthenticatedIndex = (*SortedMerkleIndex)(nil)
	_ DiscoveryIndex     = (*TokenIndex)(nil)
	_ Signer             = (*Ed25519Signer)(nil)
)
