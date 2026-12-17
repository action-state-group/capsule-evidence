// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"fmt"
	"io"

	"github.com/action-state-group/capsule-evidence/go/sqlledger"
)

// ledgerSink appends each record line to a SQL ledger. One Write is one line.
type ledgerSink struct{ ledger *sqlledger.Ledger }

func openLedgerSink(path string) (io.WriteCloser, error) {
	ledger, err := sqlledger.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ledger_path: %w", err)
	}
	return ledgerSink{ledger}, nil
}

func (s ledgerSink) Write(line []byte) (int, error) {
	record, err := sqlledger.RecordFromLine(line)
	if err != nil {
		return 0, err
	}
	if _, err := s.ledger.Append(context.Background(), record); err != nil {
		return 0, err
	}
	return len(line), nil
}

func (s ledgerSink) Close() error {
	if err := s.ledger.Close(); err != nil {
		return fmt.Errorf("close ledger_path: %w", err)
	}
	return nil
}
