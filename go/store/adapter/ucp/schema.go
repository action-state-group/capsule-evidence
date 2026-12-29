// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// The UCP JSON schemas, vendored unchanged from
// github.com/Universal-Commerce-Protocol/ucp at tag v2026-08-25, commit
// cd78fb38e819de77d9b527d110476eccb876f1bd, path source/schemas/: the
// transitive $ref closure of common/payment_ap2_mandate.json and
// shopping/order.json (47 files, Apache-2.0, LICENSE alongside). SHA256SUMS
// lists every file, and its own SHA-256 is pinned here; the adapter refuses
// to validate against schemas that do not match it.
const (
	UCPVersion        = "v2026-08-25"
	UCPCommit         = "cd78fb38e819de77d9b527d110476eccb876f1bd"
	schemaDir         = "schema/v2026-08-25"
	schemaSumsSHA256  = "b794646cfd559aad036a9856ccaefd8e93eb291c565f18024de8309b2969a640"
	schemaBase        = "https://ucp.dev/schemas/"
	checkoutSchemaURL = schemaBase + "common/payment_ap2_mandate.json#/$defs/dev.ucp.shopping.checkout"
	orderSchemaURL    = schemaBase + "shopping/order.json"

	// Validator names the JSON Schema implementation and its settings.
	Validator = "github.com/santhosh-tekuri/jsonschema/v6 v6.0.3, draft 2020-12, format as annotation (the 2020-12 default), Go regexp, no network loader"
)

// The files SHA256SUMS lists and SHA256SUMS itself, not the directory: its
// LICENSE is notice text, which a binary that links this adapter does not hold
// (capsulectl's core carries none of its dependencies' either).
//
//go:embed schema/v2026-08-25/SHA256SUMS schema/v2026-08-25/*.json schema/v2026-08-25/*/*.json schema/v2026-08-25/*/*/*.json
var schemaFS embed.FS

var (
	schemaOnce     sync.Once
	checkoutSchema *jsonschema.Schema
	orderSchema    *jsonschema.Schema
	schemaErr      error
)

type noLoader struct{}

func (noLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("schema %s is not vendored; the adapter loads nothing from the network", url)
}

// verifySchemaSums checks every vendored file against SHA256SUMS, and
// SHA256SUMS against the pinned digest. It returns the listed files.
func verifySchemaSums() ([]string, error) {
	sums, err := schemaFS.ReadFile(schemaDir + "/SHA256SUMS")
	if err != nil {
		return nil, err
	}
	if s := sha256.Sum256(sums); hex.EncodeToString(s[:]) != schemaSumsSHA256 {
		return nil, fmt.Errorf("%s/SHA256SUMS does not match the pinned digest", schemaDir)
	}
	listed := map[string]bool{}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		want, name, ok := strings.Cut(line, "  ")
		if !ok {
			return nil, fmt.Errorf("SHA256SUMS: malformed line %q", line)
		}
		data, err := schemaFS.ReadFile(schemaDir + "/" + name)
		if err != nil {
			return nil, err
		}
		if s := sha256.Sum256(data); hex.EncodeToString(s[:]) != want {
			return nil, fmt.Errorf("vendored schema %s does not match SHA256SUMS", name)
		}
		listed[name] = true
		files = append(files, name)
	}
	err = fs.WalkDir(schemaFS, schemaDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		if name := strings.TrimPrefix(p, schemaDir+"/"); !listed[name] {
			return fmt.Errorf("vendored schema %s is not in SHA256SUMS", name)
		}
		return nil
	})
	return files, err
}

func loadSchemas() {
	files, err := verifySchemaSums()
	if err != nil {
		schemaErr = err
		return
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(noLoader{})
	for _, name := range files {
		data, _ := schemaFS.ReadFile(schemaDir + "/" + name)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			schemaErr = fmt.Errorf("%s: %w", name, err)
			return
		}
		if err := c.AddResource(schemaBase+name, doc); err != nil {
			schemaErr = err
			return
		}
	}
	if checkoutSchema, err = c.Compile(checkoutSchemaURL); err != nil {
		schemaErr = err
		return
	}
	orderSchema, schemaErr = c.Compile(orderSchemaURL)
}

// validate validates raw I-JSON octets against the checkout (AP2-extended) or
// order schema. It returns a one-line reason on an I-JSON or schema violation.
func validate(order bool, raw []byte) (ok bool, reason string, err error) {
	v, perr := ijson.Parse(raw)
	if perr != nil {
		return false, "not I-JSON: " + perr.Error(), nil
	}
	return validateValue(order, v)
}

func validateValue(order bool, v any) (ok bool, reason string, err error) {
	schemaOnce.Do(loadSchemas)
	if schemaErr != nil {
		return false, "", schemaErr
	}
	sch := checkoutSchema
	if order {
		sch = orderSchema
	}
	if verr := sch.Validate(v); verr != nil {
		var ve *jsonschema.ValidationError
		if errors.As(verr, &ve) {
			return false, firstLeaf(ve), nil
		}
		return false, verr.Error(), nil
	}
	return true, "", nil
}

// firstLeaf returns the lexicographically first leaf error by instance
// location and then localized message, sorting unknown property names within
// an additionalProperties leaf so schema failure text is deterministic.
func firstLeaf(ve *jsonschema.ValidationError) string {
	p := message.NewPrinter(language.English)
	var bestLoc, bestMsg string
	hasBest := false
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			loc := "/" + strings.Join(e.InstanceLocation, "/")
			ek := e.ErrorKind
			if ap, ok := ek.(*kind.AdditionalProperties); ok && len(ap.Properties) > 1 {
				sorted := slices.Clone(ap.Properties)
				slices.Sort(sorted)
				ek = &kind.AdditionalProperties{Properties: sorted}
			}
			msg := ek.LocalizedString(p)
			if !hasBest || loc < bestLoc || (loc == bestLoc && msg < bestMsg) {
				bestLoc, bestMsg, hasBest = loc, msg, true
			}
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	return bestLoc + ": " + bestMsg
}
