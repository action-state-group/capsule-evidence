// SPDX-License-Identifier: Apache-2.0

package emit_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/require"
)

// Example_readmeBuildSignAndVerify runs the "Build, sign, and verify" program
// from go/README.md so CI compiles and executes it continuously.
func Example_readmeBuildSignAndVerify() {
	if err := readmeBuildSignVerify(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("ok")
	// Output:
	// ok
}

func readmeBuildSignVerify() error {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	identity, err := emit.NewEd25519SigningIdentity(privateKey)
	if err != nil {
		return err
	}

	input := emit.Input{
		ActionID:   "send-018f6f4d",
		ActionType: emit.ActionTypeDecide,
		Operator:   "local-operator",
		Developer:  "example-agent@1.0.0",
		Timestamp:  time.Now(),
		Disposition: &emit.Disposition{
			Decision:      emit.DecisionAccept,
			Approver:      emit.ApproverPolicy,
			VerdictClass:  emit.VerdictExecuted,
			HumanDisposed: false,
		},
	}

	result, err := emit.Seal(emit.SealInput{
		Capsule: input,
		Payload: map[string]any{
			"channel": "C123",
			"text":    "hello",
		},
		AgentOutput: map[string]any{"message_id": "M456"},
		Model: &emit.Model{
			Provider: "anthropic",
			ModelID:  "claude-sonnet-4-6",
		},
		Runtime:  "example-runtime",
		Identity: identity,
	})
	if err != nil {
		return err
	}
	class1, err := emit.VerifyCapsule(result.Payload)
	if err != nil || !class1.OK {
		return err
	}
	authenticated, err := emit.VerifyEnvelope(result.CapsuleID, result.Envelope)
	if err != nil {
		return err
	}
	if !bytes.Equal(authenticated.PublicKey, publicKey) {
		return fmt.Errorf("Producer Envelope signer is not authorized")
	}
	return nil
}

// Example_readmeCrossRecordReferences runs the "Cross-record references"
// program from go/README.md so CI compiles and executes it continuously.
func Example_readmeCrossRecordReferences() {
	if err := readmeCrossRecordReferences(); err != nil {
		log.Fatal(err)
	}
	// Output:
	// def74b1e191f20c1e77a36f8181e9be4fec281bf152ccc519324ac8083d82a47 fe2ecb8b3565e58ab8269b273d1644d5d1f1ddf3ce2397006aa7f8aca1177395
}

func readmeCrossRecordReferences() error {
	input := emit.Input{
		ActionID: "request/1", ActionType: emit.ActionTypeFYI,
		Operator: "example-org", Developer: "example-agent@v1",
		Timestamp: time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC),
	}
	request, err := emit.Build(input)
	if err != nil {
		return err
	}
	input.ActionID = "response/1"
	input.References = []emit.Reference{{
		Type: "agent-action-capsule", DigestAlg: "SHA-256",
		Digest: request.CapsuleID, CitationPurpose: "responds_to",
	}}
	response, err := emit.Build(input)
	if err != nil {
		return err
	}
	if _, err := emit.VerifyCapsule(response.JSON); err != nil {
		return err
	}
	fmt.Println(request.CapsuleID, response.CapsuleID)
	return nil
}

// Example_frontDoorSeal runs the Go Seal snippet shown in the root front-door
// documentation and verifies both the Capsule and its ML-DSA-65 envelope.
func Example_frontDoorSeal() {
	identity, _, err := emit.GenerateSigningIdentity()
	if err != nil {
		log.Fatal(err)
	}
	result, err := sealAction(identity)
	if err != nil {
		log.Fatal(err)
	}
	class1, err := emit.VerifyCapsule(result.Payload)
	if err != nil {
		log.Fatal(err)
	}
	// Passing a key only resolves an ML-DSA thumbprint; compare the returned
	// PublicKey against a key obtained from a trusted source.
	trustedKey := identity.PublicKey()
	authenticated, err := emit.VerifyEnvelopeWithKeys(*class1.CapsuleID, result.Envelope, trustedKey)
	if err != nil {
		log.Fatal(err)
	}
	if !bytes.Equal(authenticated.PublicKey, trustedKey) {
		log.Fatal("unexpected signer")
	}
	fmt.Println("ok")
	// Output:
	// ok
}

func sealAction(identity emit.SigningIdentity) (emit.Result, error) {
	return emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "order-1",
			ActionType: emit.ActionTypeDecide,
			Operator:   "example-org",
			Developer:  "example-agent@1.0.0",
			Timestamp:  time.Now(),
			Disposition: &emit.Disposition{
				Decision:     emit.DecisionAccept,
				Approver:     emit.ApproverPolicy,
				VerdictClass: emit.VerdictExecuted,
			},
		},
		Payload:  map[string]any{"vendor": "example-supply", "total": "1240.19"},
		Identity: identity,
	})
}

func TestDocSnippetsCompileAndMatch(t *testing.T) {
	rawSelf, err := os.ReadFile("readme_examples_test.go")
	require.NoError(t, err)
	selfSrc := []byte(strings.ReplaceAll(string(rawSelf), "\r\n", "\n"))

	t.Run("go_readme/build_sign_and_verify", func(t *testing.T) {
		docCode := extractSectionCodeBlock(t, "README.md", "## Build, sign, and verify", "go")
		docMain := extractFuncBodyBytes(t, "go/README.md (Build, sign, and verify)", []byte(docCode), "main")
		require.Equal(t, "{\n\tif err := run(); err != nil {\n\t\tlog.Fatal(err)\n\t}\n}", docMain,
			"go/README.md Build, sign, and verify main() wrapper diverged")
		docBody := extractFuncBodyBytes(t, "go/README.md (Build, sign, and verify)", []byte(docCode), "run")
		compiledBody := extractFuncBodyBytes(t, "readme_examples_test.go", selfSrc, "readmeBuildSignVerify")
		require.Equal(t, compiledBody, docBody, "go/README.md Build, sign, and verify snippet diverged from compiled example")
		out := compileAndRunMainSnippet(t, "build-sign-verify", docCode)
		require.Empty(t, out)
	})

	t.Run("go_readme/cross_record_references", func(t *testing.T) {
		docCode := extractSectionCodeBlock(t, "README.md", "## Cross-record references", "go")
		docMain := extractFuncBodyBytes(t, "go/README.md (Cross-record references)", []byte(docCode), "main")
		require.Equal(t, "{\n\tif err := run(); err != nil {\n\t\tpanic(err)\n\t}\n}", docMain,
			"go/README.md Cross-record references main() wrapper diverged")
		docBody := extractFuncBodyBytes(t, "go/README.md (Cross-record references)", []byte(docCode), "run")
		compiledBody := extractFuncBodyBytes(t, "readme_examples_test.go", selfSrc, "readmeCrossRecordReferences")
		require.Equal(t, compiledBody, docBody, "go/README.md Cross-record references snippet diverged from compiled example")
		out := strings.TrimSpace(compileAndRunMainSnippet(t, "cross-record-references", docCode))
		require.Equal(t,
			"def74b1e191f20c1e77a36f8181e9be4fec281bf152ccc519324ac8083d82a47 fe2ecb8b3565e58ab8269b273d1644d5d1f1ddf3ce2397006aa7f8aca1177395",
			out,
		)
	})

	t.Run("agents_md/go_section", func(t *testing.T) {
		checkFrontDoorGoSection(t, "../AGENTS.md", selfSrc)
	})
}

func checkFrontDoorGoSection(t *testing.T, mdPath string, selfSrc []byte) {
	t.Helper()
	section := extractMarkdownSection(t, mdPath, "## Go")
	bashBlock := extractCodeBlockFromSection(t, mdPath, "## Go", section, "bash")
	require.Equal(t, "go get github.com/action-state-group/capsule-evidence/go", bashBlock)

	docGo := extractCodeBlockFromSection(t, mdPath, "## Go", section, "go")
	compiledGo := extractFuncDeclBytes(t, "readme_examples_test.go", selfSrc, "sealAction")
	require.Equal(t, compiledGo, docGo, "%s Go snippet diverged from compiled sealAction", mdPath)

	require.Contains(t, section, "CanonicalizeForDigest", "%s Go section must state the float rule", mdPath)
	require.Contains(t, section, "[go/README.md](go/README.md)", "%s Go section must link to go/README.md", mdPath)
}

func extractSectionCodeBlock(t *testing.T, mdPath, heading, lang string) string {
	t.Helper()
	section := extractMarkdownSection(t, mdPath, heading)
	return extractCodeBlockFromSection(t, mdPath, heading, section, lang)
}

func extractMarkdownSection(t *testing.T, mdPath, heading string) string {
	t.Helper()
	raw, err := os.ReadFile(mdPath)
	require.NoError(t, err)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inFence := false
	start := -1
	end := len(lines)
	for i, line := range lines {
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if start == -1 {
			if line == heading {
				start = i + 1
			}
			continue
		}
		if isMarkdownHeading(line) {
			end = i
			break
		}
	}
	require.NotEqual(t, -1, start, "heading %q not found in %s", heading, mdPath)
	return strings.Join(lines[start:end], "\n")
}

func isMarkdownHeading(line string) bool {
	if !strings.HasPrefix(line, "#") {
		return false
	}
	n := 0
	for n < len(line) && n < 6 && line[n] == '#' {
		n++
	}
	return n > 0 && n < len(line) && line[n] == ' '
}

func extractCodeBlockFromSection(t *testing.T, mdPath, heading, section, lang string) string {
	t.Helper()
	lines := strings.Split(section, "\n")
	var blocks []string
	inBlock := false
	blockLang := ""
	var cur []string
	for _, line := range lines {
		if !inBlock {
			if strings.HasPrefix(line, "```") {
				inBlock = true
				blockLang = strings.TrimSpace(strings.TrimPrefix(line, "```"))
				cur = nil
			}
			continue
		}
		if line == "```" {
			if blockLang == lang {
				blocks = append(blocks, strings.Join(cur, "\n"))
			}
			inBlock = false
			blockLang = ""
			cur = nil
			continue
		}
		cur = append(cur, line)
	}
	require.False(t, inBlock, "unclosed code fence in %s under %q", mdPath, heading)
	require.Len(t, blocks, 1, "expected exactly 1 %q code block in %s under %q", lang, mdPath, heading)
	return blocks[0]
}

func extractFuncBodyBytes(t *testing.T, filename string, src []byte, funcName string) string {
	t.Helper()
	fset, fn := findFuncDecl(t, filename, src, funcName)
	require.NotNil(t, fn.Body, "function %q in %s has no body", funcName, filename)
	file := fset.File(fn.Pos())
	start := file.Offset(fn.Body.Pos())
	end := file.Offset(fn.Body.End())
	return string(src[start:end])
}

func extractFuncDeclBytes(t *testing.T, filename string, src []byte, funcName string) string {
	t.Helper()
	fset, fn := findFuncDecl(t, filename, src, funcName)
	file := fset.File(fn.Pos())
	start := file.Offset(fn.Pos())
	end := file.Offset(fn.End())
	return string(src[start:end])
}

func findFuncDecl(t *testing.T, filename string, src []byte, funcName string) (*token.FileSet, *ast.FuncDecl) {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	require.NoError(t, err, "parse %s", filename)
	for _, decl := range parsed.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == funcName {
			return fset, fn
		}
	}
	t.Fatalf("function %q not found in %s", funcName, filename)
	return nil, nil
}

func readGoModDirectives(t *testing.T, modPath string) (goVersion, toolchain string) {
	t.Helper()
	raw, err := os.ReadFile(modPath)
	require.NoError(t, err)
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "go":
			goVersion = fields[1]
		case "toolchain":
			toolchain = fields[1]
		}
	}
	require.NotEmpty(t, goVersion, "no go directive found in %s", modPath)
	return goVersion, toolchain
}

func compileAndRunMainSnippet(t *testing.T, name, code string) string {
	t.Helper()
	modDir, err := os.Getwd()
	require.NoError(t, err)
	modDir, err = filepath.EvalSymlinks(modDir)
	require.NoError(t, err)
	goVersion, toolchain := readGoModDirectives(t, filepath.Join(modDir, "go.mod"))
	var toolchainLine string
	if toolchain != "" {
		toolchainLine = fmt.Sprintf("toolchain %s\n", toolchain)
	}

	tmp, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(fmt.Sprintf("module example/%s\n\ngo %s\n%s", name, goVersion, toolchainLine)), 0o600))
	workFile := filepath.Join(tmp, "go.work")
	workContent := fmt.Sprintf("go %s\n%s\nuse (\n\t%s\n\t.\n)\n", goVersion, toolchainLine, strconv.Quote(modDir))
	require.NoError(t, os.WriteFile(workFile, []byte(workContent), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "main.go"), []byte(code+"\n"), 0o600))

	bin := filepath.Join(tmp, name)
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "GOWORK=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "GOWORK="+workFile)

	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	buildCmd.Dir = tmp
	buildCmd.Env = env
	buildOut, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "go build %s failed:\n%s", name, string(buildOut))

	runCmd := exec.CommandContext(t.Context(), bin)
	runCmd.Dir = tmp
	runOut, err := runCmd.CombinedOutput()
	require.NoError(t, err, "run %s failed:\n%s", name, string(runOut))
	return string(runOut)
}
