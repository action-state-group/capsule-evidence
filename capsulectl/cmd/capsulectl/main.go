// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// The error line on stderr, and an error object on stdout when the
	// command printed nothing (capsule-cli#345).
	code := cli.Run(ctx, cli.NewCommandFor(os.Args[1:]), "capsulectl")
	cancel()
	os.Exit(code)
}
