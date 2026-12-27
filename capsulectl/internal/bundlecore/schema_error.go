// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

var printer = message.NewPrinter(language.English)

// FirstSchemaError is the first leaf of a schema validation error, as a
// JSON pointer and what it requires, for the one-line input errors.
func FirstSchemaError(err error) string {
	if v, ok := errors.AsType[*jsonschema.ValidationError](err); ok {
		leaves := SchemaLeaves(v)
		if len(leaves) > 0 {
			l := leaves[0]
			return "/" + strings.Join(l.InstanceLocation, "/") + ": " + DescribeSchemaLeaf(l.ErrorKind)
		}
	}
	return "invalid record"
}

// SchemaLeaves is the irreducible violations under a validation error.
func SchemaLeaves(e *jsonschema.ValidationError) []*jsonschema.ValidationError {
	if len(e.Causes) == 0 {
		return []*jsonschema.ValidationError{e}
	}
	var out []*jsonschema.ValidationError
	for _, cause := range e.Causes {
		out = append(out, SchemaLeaves(cause)...)
	}
	return out
}

// DescribeSchemaLeaf says in words what one violation requires.
func DescribeSchemaLeaf(k jsonschema.ErrorKind) string {
	switch v := k.(type) {
	case *kind.Required:
		if len(v.Missing) == 1 {
			return fmt.Sprintf("missing required property %q", v.Missing[0])
		}
		return "missing required properties " + joinQuoted(v.Missing)
	case *kind.Const:
		return fmt.Sprintf("expected %s, got %s", jsonDisplay(v.Want), jsonDisplay(v.Got))
	case *kind.Enum:
		wants := make([]string, len(v.Want))
		for i, w := range v.Want {
			wants[i] = jsonDisplay(w)
		}
		return fmt.Sprintf("expected one of [%s], got %s", strings.Join(wants, ", "), jsonDisplay(v.Got))
	case *kind.Type:
		return fmt.Sprintf("expected type %s, got %s", strings.Join(v.Want, " or "), v.Got)
	case *kind.Pattern:
		return fmt.Sprintf("value %q does not match pattern %q", v.Got, v.Want)
	case *kind.FalseSchema:
		return "field is not permitted here"
	case *kind.AdditionalProperties:
		return "additional properties not allowed: " + joinQuoted(v.Properties)
	case *kind.MinItems:
		return fmt.Sprintf("expected at least %d item(s), got %d", v.Want, v.Got)
	case *kind.MaxItems:
		return fmt.Sprintf("expected at most %d item(s), got %d", v.Want, v.Got)
	case *kind.MinLength:
		return fmt.Sprintf("expected length at least %d, got %d", v.Want, v.Got)
	case *kind.MaxLength:
		return fmt.Sprintf("expected length at most %d, got %d", v.Want, v.Got)
	case *kind.MinProperties:
		return fmt.Sprintf("expected at least %d propertie(s), got %d", v.Want, v.Got)
	case *kind.MaxProperties:
		return fmt.Sprintf("expected at most %d propertie(s), got %d", v.Want, v.Got)
	default:
		return k.LocalizedString(printer)
	}
}

func joinQuoted(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = strconv.Quote(v)
	}
	return strings.Join(quoted, ", ")
}

func jsonDisplay(v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
