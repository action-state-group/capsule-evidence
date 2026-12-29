// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writePEM(t *testing.T, path, kind string, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
	return path
}

// A profile pointing at a PEM file publishes, checkpoints and verifies as one
// pointing at the hex seed of the same key does (capsule-evidence#1486).
func TestAPEMKeyWorksAsItsHexSeed(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("request.json", []byte(`{"spec_version":"capsule-seal-request/v1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"My Org","Developer":"my-agent","Timestamp":"2026-01-02T03:04:05Z"},"payload":{"n":1}}`), 0o600))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cpPublic, cpPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("record.seed", []byte(hex.EncodeToString(private.Seed())), 0o600))
	require.NoError(t, os.WriteFile("cp.seed", []byte(hex.EncodeToString(cpPrivate.Seed())), 0o600))
	writePEM(t, "record.pem", "PRIVATE KEY", private)
	writePEM(t, "cp.pem", "PRIVATE KEY", cpPrivate)

	for _, kind := range []string{"cll", "store"} {
		for _, format := range []string{"seed", "pem"} {
			name := kind + "-" + format
			run := func(args ...string) string {
				out, err := invoke(t, "", args...)
				require.NoError(t, err, "%s %v: %s", name, args, out)
				return out
			}
			out := run("key", "show-public", "record."+format)
			assert.Contains(t, out, hex.EncodeToString(public))
			create := []string{"profile", "create", "--name", name, "--type", "jsonl", "--jsonl-path", filepath.Join(dir, name), "--log-id", "log-" + kind,
				"--signing-key-file", filepath.Join(dir, "record."+format), "--trusted-key", hex.EncodeToString(public),
				"--checkpoint-signing-key-file", filepath.Join(dir, "cp."+format), "--checkpoint-trusted-key", hex.EncodeToString(cpPublic)}
			create = append(create, "--log", kind)
			if kind == "store" {
				create = append(create, "--operator", "My Org")
			}
			run(create...)
			run("store", "init", "--profile", name)
			out = run("publish", "--profile", name, "--request", "request.json")
			id := jsonString(t, out, "capsule_id")
			run("cll", "checkpoint", "create", "--profile", name)
			run("bundle", "--profile", name, "--root", id, "--out", name+".json")
			assert.Contains(t, run("verify", "--bundle", name+".json"), "unchanged since it was locked")
		}
	}
}

func TestAPEMKeyThatCannotSignIsRefusedWithTheReason(t *testing.T) {
	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	legacy := filepath.Join(dir, "legacy.pem")
	require.NoError(t, os.WriteFile(legacy, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte("x")}), 0o600))
	two := writePEM(t, filepath.Join(dir, "two.pem"), "PRIVATE KEY", private)
	held, err := os.ReadFile(two)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(two, append(held, held...), 0o600))
	whole, err := os.ReadFile(writePEM(t, filepath.Join(dir, "whole.pem"), "PRIVATE KEY", private))
	require.NoError(t, err)
	truncated := filepath.Join(dir, "truncated.pem")
	require.NoError(t, os.WriteFile(truncated, append([]byte("-----BEGIN PRIVATE KEY-----\nMC4CAQ\n"), whole...), 0o600))
	for path, reason := range map[string]string{
		truncated: "exactly one PEM block",
		writePEM(t, filepath.Join(dir, "rsa.pem"), "PRIVATE KEY", rsaKey):            "not an Ed25519 key",
		writePEM(t, filepath.Join(dir, "enc.pem"), "ENCRYPTED PRIVATE KEY", private): "encrypted",
		writePEM(t, filepath.Join(dir, "ssh.pem"), "OPENSSH PRIVATE KEY", private):   `not a "PRIVATE KEY"`,
		legacy: "encrypted",
		two:    "exactly one PEM block",
	} {
		// The first full base64 line of this file's own key, which no message
		// may carry.
		held, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		material := ""
		for _, line := range strings.Split(string(held), "\n") {
			if len(line) >= 16 && !strings.Contains(line, "-----") && !strings.Contains(line, ":") {
				material = line
			}
		}
		if path != legacy {
			require.NotEmpty(t, material, path)
		} else {
			material = strings.Split(string(held), "\n")[3]
		}
		_, err := PrivateKey(Secret{File: path})
		require.ErrorIs(t, err, ErrInput, path)
		assert.Contains(t, SafeError(err), reason, path)
		assert.NotContains(t, err.Error()+SafeError(err), material, path)
		out, err := invoke(t, "", "key", "show-public", path)
		require.ErrorIs(t, err, ErrInput, path)
		assert.Contains(t, SafeError(err), reason, path)
		assert.NotContains(t, out+err.Error()+SafeError(err), material, path)
	}
}

func jsonString(t *testing.T, out, name string) string {
	t.Helper()
	var held map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &held), out)
	value, _ := held[name].(string)
	require.NotEmpty(t, value, out)
	return value
}
