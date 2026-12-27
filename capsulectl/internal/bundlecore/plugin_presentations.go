// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"bytes"
	_ "embed"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed assets/presentation/presentation-manifest-v0.json
var PresentationManifestSchema []byte

var presentationSchemasOnce sync.Once

var presentationSchemas map[string]*jsonschema.Schema

var presentationSchemasErr error

func PresentationSchema(def string) (*jsonschema.Schema, error) {
	presentationSchemasOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(PresentationManifestSchema))
		if err != nil {
			presentationSchemasErr = err
			return
		}
		const url = "https://agentactioncapsule.org/schemas/presentation-manifest-v0.json"
		c := jsonschema.NewCompiler()
		if err = c.AddResource(url, doc); err != nil {
			presentationSchemasErr = err
			return
		}
		presentationSchemas = map[string]*jsonschema.Schema{}
		for name, ref := range map[string]string{"manifest": url, "wording": url + "#/$defs/WordingPack"} {
			if presentationSchemas[name], err = c.Compile(ref); err != nil {
				presentationSchemasErr = err
				return
			}
		}
	})
	return presentationSchemas[def], presentationSchemasErr
}
