// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	_ "embed"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"sync"
	"sync/atomic"
)

//go:embed assets/wording/capsulectl-en.json
var CoreBuiltinWordingBytes []byte

// Wording is a loaded wording pack: its entries, and where it came from
// ("built-in" or "pinned").
type Wording struct {
	ID      string
	Locale  string
	Entries map[string]string
	Source  string
}

// BuiltinWording is the built-in pack this process speaks with: the neutral
// pack that ships with the core, plus the pack a plugin registered
// (RegisterWording) when this process is that plugin.
func BuiltinWording() Wording { return builtinWording() }

var CoreWording = sync.OnceValue(func() Wording {
	w, err := ParseWording(CoreBuiltinWordingBytes)
	if err != nil {
		// The pack is embedded and tested: a broken one is a build defect.
		panic("built-in wording pack: " + err.Error())
	}
	w.Source = "built-in"
	return w
})

var builtinWording = sync.OnceValue(func() Wording {
	WordingFrozen.Store(true)
	w := CoreWording()
	if own := RegisteredWording; own != nil {
		w.Entries = maps.Clone(w.Entries)
		maps.Copy(w.Entries, own.Entries)
	}
	return w
})

var RegisteredWording *Wording

var WordingFrozen atomic.Bool

func ParseWording(raw []byte) (Wording, error) {
	schema, err := PresentationSchema("wording")
	if err != nil {
		return Wording{}, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Wording{}, errors.New("not JSON")
	}
	if err := schema.Validate(doc); err != nil {
		return Wording{}, errors.New("not a valid aac.wording-pack/v0: " + FirstSchemaError(err))
	}
	var pack struct {
		ID      string            `json:"id"`
		Locale  string            `json:"locale"`
		Entries map[string]string `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		return Wording{}, errors.New("not JSON")
	}
	return Wording{ID: pack.ID, Locale: pack.Locale, Entries: pack.Entries}, nil
}

var Placeholder = regexp.MustCompile(`\{([a-z_]+)\}`)

// Line is the entry at key with its {placeholders} filled from vals. A key
// the pack lacks, or a placeholder with no value, is a defect the tests
// catch; at run time the line is left out rather than spoken half-filled.
func (w Wording) Line(key string, vals map[string]string) string {
	text, ok := w.Entries[key]
	if !ok {
		return ""
	}
	missing := false
	filled := Placeholder.ReplaceAllStringFunc(text, func(m string) string {
		v, ok := vals[m[1:len(m)-1]]
		if !ok {
			missing = true
		}
		return v
	})
	if missing {
		return ""
	}
	return filled
}

// V is shorthand for a Line's values.
type V = map[string]string
