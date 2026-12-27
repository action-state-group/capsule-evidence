// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// FirstSchemaError is part of the bundle check.
func FirstSchemaError(err error) string {
	return bundlecore.FirstSchemaError(err)
}

// SchemaLeaves is part of the bundle check.
func SchemaLeaves(e *jsonschema.ValidationError) []*jsonschema.ValidationError {
	return bundlecore.SchemaLeaves(e)
}

// DescribeSchemaLeaf is part of the bundle check.
func DescribeSchemaLeaf(k jsonschema.ErrorKind) string {
	return bundlecore.DescribeSchemaLeaf(k)
}
