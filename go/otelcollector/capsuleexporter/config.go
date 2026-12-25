// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"errors"
	"fmt"
	"strings"
)

// Config is the `capsule` exporter's configuration. The keys mirror the
// Python CapsuleOTelSpanExporter's parameters.
type Config struct {
	// Operator and Developer are the Capsule's operator and developer.
	Operator  string `mapstructure:"operator"`
	Developer string `mapstructure:"developer"`
	// SigningKeyFile is a PEM PKCS #8 Ed25519 private key
	// (`openssl genpkey -algorithm ed25519`).
	SigningKeyFile string `mapstructure:"signing_key_file"`
	// OutputPath is the file records are appended to, one JSON object per line.
	// Exactly one of OutputPath and LedgerPath is set.
	OutputPath string `mapstructure:"output_path"`
	// LedgerPath is a directory holding a SQL ledger (docs/ledger.md), created
	// when absent. Each record is appended to it in one transaction with its log
	// entry, so a failed append leaves nothing, and the Python and Rust readers
	// read it as any other ledger. The exporter publishes no checkpoint.
	LedgerPath string `mapstructure:"ledger_path"`
	// ClearTraceContext carries ids and the span name in clear; see BlockOptions.
	ClearTraceContext bool `mapstructure:"clear_trace_context"`
	// AdmitConditional names the clear-safe-conditional rows to carry.
	AdmitConditional []string `mapstructure:"admit_conditional"`
}

// Validate refuses a config that would seal nothing useful or that names a
// conditional row the allow-list does not have (a typo would otherwise
// silently admit nothing).
func (c *Config) Validate() error {
	var errs []error
	for _, field := range []struct{ name, value string }{
		{"operator", c.Operator},
		{"developer", c.Developer},
		{"signing_key_file", c.SigningKeyFile},
	} {
		if strings.TrimSpace(field.value) == "" {
			errs = append(errs, fmt.Errorf("%s is required", field.name))
		}
	}
	// Both would leave a state where one sink holds a record the other lacks.
	switch hasOutput, hasLedger := strings.TrimSpace(c.OutputPath) != "", strings.TrimSpace(c.LedgerPath) != ""; {
	case hasOutput && hasLedger:
		errs = append(errs, errors.New("output_path and ledger_path are mutually exclusive: set exactly one"))
	case !hasOutput && !hasLedger:
		errs = append(errs, errors.New("output_path or ledger_path is required"))
	}
	for _, key := range c.AdmitConditional {
		if semconvAttributes[key] != ClearSafeConditional {
			errs = append(errs, fmt.Errorf("admit_conditional: %q is not a clear-safe-conditional row", key))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) blockOptions() BlockOptions {
	admit := make(map[string]bool, len(c.AdmitConditional))
	for _, key := range c.AdmitConditional {
		admit[key] = true
	}
	return BlockOptions{ClearTraceContext: c.ClearTraceContext, AdmitConditional: admit}
}
