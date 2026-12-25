// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forbiddenWords are the company and licence phrases the default build must
// not carry: "Action State plugin", "actionstate plugin", "licence" and
// "Action State" itself, all matched case-insensitively. The generic plugin
// subsystem (`plugin ls`, CAPSULECTL_PLUGIN_ROOTS, cli-plugin/v1) is not a
// company plugin and is deliberately not matched.
var forbiddenWords = regexp.MustCompile(`(?i)action state plugin|actionstate plugin|licence|action state`)

// americanLicense is checked over what this module writes, not over the
// binary: the Sigstore verifier's own protobuf and schema descriptions carry
// the word.
var americanLicense = regexp.MustCompile(`(?i)license`)

// noticeText is the running text of a third-party licence notice. The core
// binary holds none: the notices a page carries are the presentation plugin's.
var noticeText = regexp.MustCompile(`(?i)Apache License, Version 2|Licensed under the Apache License|Permission is hereby granted|Redistribution and use in source and binary forms|GNU (Lesser |Affero )?General Public License|Mozilla Public License`)

// dependencyRegistryLine is the one allowed "Action State" match, because this
// repository does not own it: the AAC Go library embeds the registry document,
// and its preamble names the registry's interim change controller. Any other
// match fails the test.
const dependencyRegistryLine = "Change controller: **Action State Group, Inc.** (interim)"

func TestDefaultBinaryCarriesNoCompanyOrLicenceWords(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	out := filepath.Join(t.TempDir(), "capsulectl")
	build := exec.Command(goTool, "build", "-trimpath", "-o", out, "../cmd/capsulectl")
	build.Env = append(os.Environ(), "GOFLAGS=")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("default build failed: %v\n%s", err, output)
	}
	binary, err := os.ReadFile(out)
	require.NoError(t, err)

	// The page runtime, and the third-party licence notice it carries, are
	// the presentation plugin's: the core binary holds neither.
	allowed := bytes.Index(binary, []byte(dependencyRegistryLine))
	for _, match := range forbiddenWords.FindAllIndex(binary, -1) {
		inside := allowed >= 0 && match[0] >= allowed && match[1] <= allowed+len(dependencyRegistryLine)
		if !inside {
			start, end := max(0, match[0]-60), min(len(binary), match[1]+60)
			t.Errorf("default build carries %q in %q", binary[match[0]:match[1]], binary[start:end])
		}
	}
	for _, match := range noticeText.FindAllIndex(binary, -1) {
		start, end := max(0, match[0]-60), min(len(binary), match[1]+60)
		t.Errorf("default build carries licence notice text: %q", binary[start:end])
	}
}

// outsideLicense is every package outside this module whose own names or
// strings carry the US spelling, which is why the binary is not searched for
// it. A package that starts to bring it in fails the test below until it is
// read and added here.
var outsideLicense = []string{
	// The OpenAPI description types and their protoc options, which the
	// Sigstore log clients are generated from: "license" is a field of them.
	"github.com/go-openapi/analysis",
	"github.com/go-openapi/spec",
	"github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-openapiv2/options",
	// The Sigstore log's protobuf descriptions name their Apache license.
	"github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf",
	// OpenTelemetry's attribute names include license ones.
	"go.opentelemetry.io/otel/semconv/v1.37.0",
	"go.opentelemetry.io/otel/semconv/v1.45.0",
}

// TestTheWordComesFromTheListedPackagesOnly keeps the exception from growing
// unseen.
func TestTheWordComesFromTheListedPackagesOnly(t *testing.T) {
	var found []string
	for _, p := range listBuild(t) {
		if p.Module == nil || p.Module.Path == thisModule {
			continue
		}
		for _, name := range p.GoFiles {
			data, err := os.ReadFile(filepath.Join(p.Dir, name))
			require.NoError(t, err)
			if carriesLicense(data) {
				found = append(found, p.ImportPath)
				break
			}
		}
		for _, name := range p.EmbedFiles {
			data, err := os.ReadFile(filepath.Join(p.Dir, name))
			require.NoError(t, err)
			if americanLicense.Match(data) && !slices.Contains(found, p.ImportPath) {
				found = append(found, p.ImportPath)
			}
		}
	}
	slices.Sort(found)
	assert.Equal(t, outsideLicense, found)
}

// carriesLicense scans a Go file's names and strings, comments left out,
// joining the string literals that are added together.
func carriesLicense(source []byte) bool {
	fset := token.NewFileSet()
	var scan scanner.Scanner
	scan.Init(fset.AddFile("", fset.Base(), len(source)), source, nil, 0)
	joined := ""
	for {
		_, tok, text := scan.Scan()
		switch tok {
		case token.STRING:
			value, err := strconv.Unquote(text)
			if err != nil {
				value = text
			}
			joined += value
			continue
		case token.ADD:
			continue
		}
		if americanLicense.MatchString(joined) {
			return true
		}
		joined = ""
		if tok == token.EOF {
			return false
		}
		if tok == token.IDENT && americanLicense.MatchString(text) {
			return true
		}
	}
}

const thisModule = "github.com/action-state-group/capsule-evidence/capsulectl"

// listBuild is every package of the default build.
func listBuild(t *testing.T) []listedPackage {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	list := exec.Command(goTool, "list", "-export", "-deps", "-json=ImportPath,Dir,Export,GoFiles,EmbedFiles,Module", "../cmd/capsulectl")
	list.Env = append(os.Environ(), "GOFLAGS=")
	output, err := list.Output()
	require.NoError(t, err)
	var out []listedPackage
	for decoder := json.NewDecoder(bytes.NewReader(output)); decoder.More(); {
		var p listedPackage
		require.NoError(t, decoder.Decode(&p))
		out = append(out, p)
	}
	return out
}

// listedPackage is what `go list -export -deps -json` says of one package.
type listedPackage struct {
	ImportPath, Dir, Export string
	GoFiles, EmbedFiles     []string
	Module                  *struct{ Path string }
}

func TestThisModuleWritesNoLicenceWordIntoTheBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("lists and type-checks the build")
	}
	exports := map[string]string{}
	var ours []listedPackage
	for _, p := range listBuild(t) {
		exports[p.ImportPath] = p.Export
		if p.Module != nil && p.Module.Path == thisModule {
			ours = append(ours, p)
		}
	}
	require.NotEmpty(t, ours)
	fset := token.NewFileSet()
	imports := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	for _, p := range ours {
		assert.Empty(t, licenseIn(constantStrings(t, fset, imports, p)), "%s: a constant string", p.ImportPath)
		for _, name := range p.EmbedFiles {
			data, err := os.ReadFile(filepath.Join(p.Dir, name))
			require.NoError(t, err)
			assert.NotRegexp(t, americanLicense, string(data), "%s embeds %s", p.ImportPath, name)
		}
	}
}

// licenseIn is the values that carry the US spelling.
func licenseIn(values []string) []string {
	var out []string
	for _, value := range values {
		if americanLicense.MatchString(value) {
			out = append(out, value)
		}
	}
	return out
}

// constantStrings is every constant string value in a package, concatenations
// folded as the compiler folds them.
func constantStrings(t *testing.T, fset *token.FileSet, imports types.Importer, p listedPackage) []string {
	t.Helper()
	var files []*ast.File
	for _, name := range p.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, 0)
		require.NoError(t, err)
		files = append(files, f)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	_, err := (&types.Config{Importer: imports}).Check(p.ImportPath, fset, files, info)
	require.NoError(t, err)
	var out []string
	for _, tv := range info.Types {
		if tv.Value != nil && tv.Value.Kind() == constant.String {
			out = append(out, constant.StringVal(tv.Value))
		}
	}
	return out
}

// The check above sees a word put together from parts, another package's
// constant among them.
func TestConstantStringsFoldsAcrossPackages(t *testing.T) {
	dir := t.TempDir()
	source := `package a

import "net/http"

const local = "lic" + "ense"

var across = http.MethodGet + "lic" + "ense"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.go"), []byte(source), 0o600))
	fset := token.NewFileSet()
	got := constantStrings(t, fset, importer.ForCompiler(fset, "source", nil), listedPackage{ImportPath: "a", Dir: dir, GoFiles: []string{"a.go"}})
	assert.Contains(t, got, "license")
	assert.NotEmpty(t, licenseIn(got), "a word in a constant of our own fails the check")
	assert.Contains(t, got, "GETlic", "another package's constant is folded")
}
