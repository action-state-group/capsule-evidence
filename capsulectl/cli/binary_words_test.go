package cli

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	list := exec.Command(goTool, "list", "-export", "-deps", "-json=ImportPath,Dir,Export,GoFiles,EmbedFiles,Module", "../cmd/capsulectl")
	list.Env = append(os.Environ(), "GOFLAGS=")
	output, err := list.Output()
	require.NoError(t, err)
	exports := map[string]string{}
	var ours []listedPackage
	for decoder := json.NewDecoder(bytes.NewReader(output)); decoder.More(); {
		var p listedPackage
		require.NoError(t, decoder.Decode(&p))
		exports[p.ImportPath] = p.Export
		if p.Module != nil && p.Module.Path == "github.com/action-state-group/capsule-evidence/capsulectl" {
			ours = append(ours, p)
		}
	}
	require.NotEmpty(t, ours)
	fset := token.NewFileSet()
	imports := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	for _, p := range ours {
		for _, value := range constantStrings(t, fset, imports, p) {
			assert.NotRegexp(t, americanLicense, value, "%s: a constant string", p.ImportPath)
		}
		for _, name := range p.EmbedFiles {
			data, err := os.ReadFile(filepath.Join(p.Dir, name))
			require.NoError(t, err)
			assert.NotRegexp(t, americanLicense, string(data), "%s embeds %s", p.ImportPath, name)
		}
	}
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
	assert.Contains(t, got, "GETlic", "another package's constant is folded")
}
