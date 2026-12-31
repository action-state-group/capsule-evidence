// SPDX-License-Identifier: Apache-2.0

// Command bench is the Go side of bench/ (bench/README.md), and makes the book
// every language reads.
//
//	bench make DIR RECORDS    write a book of RECORDS records to DIR
//	bench DIR OP SECONDS      time OP over the whole book
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/store"
)

func key(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

// timeMarkers is how many records the checkpoint adds: its time markers, which
// the Bundle carries and discloses nothing of.
const timeMarkers = 2

// makeBook writes bundle.json, and one line for each record to payloads.jsonl
// (a payload to seal) and records.jsonl (its Capsule). envelopes.jsonl has the
// Capsule and the preimages the Bundle discloses, for each record but the time
// markers.
func makeBook(ctx context.Context, dir string, n int) error {
	if n <= timeMarkers {
		return fmt.Errorf("a book has at least %d records", timeMarkers+1)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "bench-book")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	records, err := store.OpenFileStore(filepath.Join(tmp, "records"))
	if err != nil {
		return err
	}
	substrate, err := store.OpenCLLSQLite(filepath.Join(tmp, "cll.db"), "bench-log", key(2))
	if err != nil {
		return err
	}
	signer, err := store.NewEd25519Signer(key(1))
	if err != nil {
		return err
	}
	originals, err := store.OpenOriginalsFile(ctx, filepath.Join(tmp, "originals.jsonl"), "bench", signer.PublicKey())
	if err != nil {
		return err
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	book, err := store.Open(ctx, store.Config{
		BookID: "bench", Operator: "bench-org", Store: records, Substrate: substrate, Originals: originals, Signer: signer,
		Now: func() time.Time { now = now.Add(time.Second); return now },
	})
	if err != nil {
		return err
	}
	var payloads, ids []string
	for i := range n {
		payload := fmt.Sprintf(`{"amount_minor":%d,"currency":"EUR","item":"sku-%05d","lines":[%d,%d,%d],"note":"%s","order":"order-%06d"}`,
			100+i, i%997, i, i+1, i+2, strings.Repeat("é ok ", 20), i)
		payloads = append(payloads, payload)
		if i >= n-timeMarkers {
			continue
		}
		record, err := book.Append(ctx, store.Entry{
			RecordType: "observation", EpistemicType: store.ObservedEvent, Payloads: [][]byte{[]byte(payload)},
		})
		if err != nil {
			return err
		}
		ids = append(ids, record.RecordID)
	}
	at, err := book.Checkpoint(ctx)
	if err != nil {
		return err
	}
	made, err := book.Bundle(ctx, store.BundleRequest{Root: ids[len(ids)-1], Include: ids, At: &at, DisclosureRecordedElsewhere: true})
	if err != nil {
		return err
	}
	var read struct {
		Records     []json.RawMessage          `json:"records"`
		Disclosures map[string]json.RawMessage `json:"disclosures"`
	}
	if err := json.Unmarshal(made.JSON, &read); err != nil {
		return err
	}
	if len(read.Records) != n {
		return fmt.Errorf("the bundle carries %d records, want %d", len(read.Records), n)
	}
	var capsules, envelopes []string
	for _, raw := range read.Records {
		var capsule struct {
			ID string `json:"capsule_id"`
		}
		if err := json.Unmarshal(raw, &capsule); err != nil {
			return err
		}
		capsules = append(capsules, string(raw))
		if read.Disclosures[capsule.ID] == nil {
			continue
		}
		envelopes = append(envelopes, fmt.Sprintf(`{"capsule":%s,"disclosures":%s}`, raw, read.Disclosures[capsule.ID]))
	}
	if len(envelopes) != n-timeMarkers {
		return fmt.Errorf("the bundle discloses %d records, want %d", len(envelopes), n-timeMarkers)
	}
	lines := func(values []string) []byte { return []byte(strings.Join(values, "\n") + "\n") }
	for name, data := range map[string][]byte{
		"bundle.json": made.JSON, "payloads.jsonl": lines(payloads), "records.jsonl": lines(capsules), "envelopes.jsonl": lines(envelopes),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return book.Release()
}

func readLines(dir, name string) ([][]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")), nil
}

// operation is an operation over a whole book: what is timed, and its answers,
// which every language must give. A verifier's answer starts with its verdict.
type operation struct {
	work    func() error
	answers func() ([]string, error)
}

// each is one on every one of items; answer, which is not timed, describes
// what one returned.
func each[T, R any](items []T, one func(T) (R, error), answer func(R) (string, error)) operation {
	return operation{
		work: func() error {
			for _, item := range items {
				if _, err := one(item); err != nil {
					return err
				}
			}
			return nil
		},
		answers: func() ([]string, error) {
			out := make([]string, 0, len(items))
			for _, item := range items {
				got, err := one(item)
				if err != nil {
					return nil, err
				}
				text, err := answer(got)
				if err != nil {
					return nil, err
				}
				out = append(out, text)
			}
			return out, nil
		},
	}
}

func verdict(ok bool) string {
	if ok {
		return "VALID"
	}
	return "INVALID"
}

func classOneAnswer(result verify.VerificationResult) (string, error) {
	if result.CapsuleID == nil {
		return "", errors.New("a Capsule has no ID")
	}
	return verdict(result.OK) + " " + *result.CapsuleID, nil
}

func envelopeAnswer(result disclosure.Result) (string, error) {
	text, err := classOneAnswer(result.CapsuleResult)
	if err != nil {
		return "", err
	}
	findings := make([]string, len(result.DisclosureFindings))
	for i, finding := range result.DisclosureFindings {
		findings[i] = finding.Member + "=" + finding.Code
	}
	slices.Sort(findings)
	return strings.Join(append([]string{verdict(result.OK()), text}, findings...), " "), nil
}

// decodeEnvelopes returns the Capsule and the preimages of every line.
func decodeEnvelopes(lines [][]byte) ([][2]map[string]any, error) {
	out := make([][2]map[string]any, len(lines))
	for i, line := range lines {
		value, err := verify.DecodeCapsuleJSON(line)
		if err != nil {
			return nil, err
		}
		envelope, _ := value.(map[string]any)
		capsule, hasCapsule := envelope["capsule"].(map[string]any)
		disclosures, hasDisclosures := envelope["disclosures"].(map[string]any)
		if !hasCapsule || !hasDisclosures {
			return nil, errors.New("a line of envelopes.jsonl is not a Disclosure Envelope")
		}
		out[i] = [2]map[string]any{capsule, disclosures}
	}
	return out, nil
}

// prepare reads what op needs of the book in dir. It returns false for an
// operation this program does not have.
func prepare(dir, op string) (operation, bool, error) {
	fail := func(err error) (operation, bool, error) { return operation{}, true, err }
	switch op {
	case "seal":
		lines, err := readLines(dir, "payloads.jsonl")
		if err != nil {
			return fail(err)
		}
		identity, err := emit.NewEd25519SigningIdentity(key(1))
		if err != nil {
			return fail(err)
		}
		payloads := make([]any, len(lines))
		for i, line := range lines {
			if payloads[i], err = emit.DecodePayload(line); err != nil {
				return fail(err)
			}
		}
		return each(payloads, func(payload any) (emit.Result, error) {
			return emit.Seal(emit.SealInput{
				Capsule: emit.Input{
					ActionID: "bench/1", ActionType: emit.ActionTypeFYI, Operator: "bench-org", Developer: "bench-agent@v1",
					Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
				},
				Payload: payload, Identity: identity,
			})
		}, func(sealed emit.Result) (string, error) { return sealed.CapsuleID, nil }), true, nil
	case "verify_records":
		lines, err := readLines(dir, "records.jsonl")
		return each(lines, emit.VerifyCapsule, classOneAnswer), true, err
	case "verify_bundle":
		data, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		return each([][]byte{data}, func(data []byte) (bundle.StrictResult, error) {
			value, err := bundle.DecodeFragment(base64.RawURLEncoding.EncodeToString(data))
			if err != nil {
				return bundle.StrictResult{}, err
			}
			return bundle.VerifyStrict(value, bundle.StrictOptions{}), nil
		}, func(result bundle.StrictResult) (string, error) { return result.Verdict, nil }), true, err
	case "verify_store_bundle":
		data, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		return each([][]byte{data}, store.VerifyBundle, func(result store.VerifiedBundle) (string, error) {
			return verdict(result.FullyVerified() == nil) + " " + result.Digest, nil
		}), true, err
	case "disclose":
		lines, err := readLines(dir, "envelopes.jsonl")
		if err != nil {
			return fail(err)
		}
		given, err := decodeEnvelopes(lines)
		return each(given, func(g [2]map[string]any) (map[string]any, error) { //nolint:antislop // benchmarks external disclosure.Build, which takes and returns map[string]any
			return disclosure.Build(g[0], g[1])
		}, func(envelope map[string]any) (string, error) { return canonical.JSONDigest(envelope) }), true, err //nolint:antislop // passes disclosure.Build's map[string]any result to canonical.JSONDigest
	case "verify_disclosures":
		lines, err := readLines(dir, "envelopes.jsonl")
		return each(lines, func(line []byte) (disclosure.Result, error) {
			envelope, err := verify.DecodeCapsuleJSON(line)
			if err != nil {
				return disclosure.Result{}, err
			}
			return disclosure.Verify(envelope, nil), nil
		}, envelopeAnswer), true, err
	}
	return operation{}, false, nil
}

func run(out io.Writer, dir, name string, seconds float64) error {
	op, known, err := prepare(dir, name)
	if err != nil {
		return err
	}
	if !known {
		_, err := fmt.Fprintln(out, `{"unsupported":true}`)
		return err
	}
	answers, err := op.answers() // also the warm-up
	if err != nil {
		return err
	}
	var samples []int64
	for began := time.Now(); len(samples) < 10 || time.Since(began).Seconds() < seconds; {
		start := time.Now()
		if err := op.work(); err != nil {
			return err
		}
		samples = append(samples, time.Since(start).Nanoseconds())
	}
	return json.NewEncoder(out).Encode(map[string]any{"samples_ns": samples, "answers": answers})
}

func main() {
	err := errors.New("usage: bench make DIR RECORDS | bench DIR OP SECONDS")
	if len(os.Args) == 4 {
		if os.Args[1] == "make" {
			var n int
			if n, err = strconv.Atoi(os.Args[3]); err == nil {
				err = makeBook(context.Background(), os.Args[2], n)
			}
		} else {
			var seconds float64
			if seconds, err = strconv.ParseFloat(os.Args[3], 64); err == nil {
				err = run(os.Stdout, os.Args[1], os.Args[2], seconds)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
