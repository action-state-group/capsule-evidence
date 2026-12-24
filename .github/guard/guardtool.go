// SPDX-License-Identifier: Apache-2.0

// guardtool is the helper behind guard.sh. Standard library only.
//
//	guardtool api DIR    print the exported API of the Go module at DIR, one
//	                     identifier per line: package<TAB>kind<TAB>name<TAB>signature
//	guardtool mods       read `go mod edit -json` on stdin and print the go
//	                     directive, the requirements and the replacements
//
// The API listing is syntactic. It reads every non-test file whatever its build
// tags and skips directories named testdata or vendor and nested modules; package
// main and internal packages give their wire shapes only. A struct is listed with its exported fields and
// their tags, an interface with all its methods, a method with its kind of
// receiver, a constant with the expression that sets it (and its iota), and a
// variable with its type or what its value says of it. "wire" lines list tagged
// structs wherever they are declared and custom marshallers. It does not resolve types, so a change that keeps the
// same text but changes its meaning (a renamed alias target, a constant another one is
// built from) is not seen: the reviewer still reads the diff.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "api" {
		lines, err := apiSurface(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "guardtool:", err)
			os.Exit(2)
		}
		for _, l := range lines {
			fmt.Println(l)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "mods" {
		if err := mods(); err != nil {
			fmt.Fprintln(os.Stderr, "guardtool:", err)
			os.Exit(2)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "usage: guardtool api DIR | guardtool mods < go-mod-edit-json")
	os.Exit(2)
}

func apiSurface(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if path != root {
			n := d.Name()
			if n == "testdata" || n == "vendor" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		internal := strings.Contains("/"+rel+"/", "/internal/")
		fset := token.NewFileSet()
		var files []*ast.File
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(path, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return fmt.Errorf("parse %s: %w", filepath.Join(path, name), err)
			}
			files = append(files, f)
		}
		decls := packageDecls(files)
		for _, f := range files {
			// A command or an internal package has no API for callers, but what
			// it writes and reads is on the wire all the same.
			if f.Name.Name == "main" || internal {
				collectWire(fset, f, adder(rel, &out))
				continue
			}
			collect(fset, rel, f, decls, &out)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	uniq := out[:0]
	for i, l := range out {
		// Wire shapes are counted, not merged: two equal ones are two, and
		// changing one of them must show.
		if i == 0 || l != out[i-1] || strings.Contains(l, "\twire\t") {
			uniq = append(uniq, l)
		}
	}
	return uniq, nil
}

func adder(pkg string, out *[]string) func(kind, name, sig string) {
	return func(kind, name, sig string) {
		*out = append(*out, strings.Join([]string{pkg, kind, name, sig}, "\t"))
	}
}

// decl is what a package-level name is declared as: a function's signature, or
// a variable's written type, or else the value it takes its type from.
type decl struct {
	typ   ast.Node
	value ast.Expr
}

func packageDecls(files []*ast.File) map[string]decl {
	decls := map[string]decl{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					decls[d.Name.Name] = decl{typ: d.Type}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					s, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, n := range s.Names {
						x := decl{}
						if s.Type != nil {
							x.typ = s.Type
						} else if len(s.Values) > 0 {
							x.value = s.Values[min(i, len(s.Values)-1)]
						}
						decls[n.Name] = x
					}
				}
			}
		}
	}
	return decls
}

func collect(fset *token.FileSet, pkg string, f *ast.File, decls map[string]decl, out *[]string) {
	add := adder(pkg, out)
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !d.Name.IsExported() {
				continue
			}
			if d.Recv != nil && len(d.Recv.List) > 0 {
				base := baseName(d.Recv.List[0].Type)
				if !ast.IsExported(base) {
					continue
				}
				sig := render(fset, d.Type)
				if _, ptr := ast.Unparen(d.Recv.List[0].Type).(*ast.StarExpr); ptr {
					sig = "pointer receiver: " + sig
				}
				add("method", base+"."+d.Name.Name, sig)
				continue
			}
			add("func", d.Name.Name, render(fset, d.Type))
		case *ast.GenDecl:
			// A constant with no value repeats the previous expression, and
			// iota in it is the line's index in the block.
			var constType, constValues = "", []ast.Expr(nil)
			for index, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						add("type", s.Name.Name, typeSig(fset, s))
					}
				case *ast.ValueSpec:
					if d.Tok == token.CONST && len(s.Values) > 0 {
						constValues, constType = s.Values, ""
						if s.Type != nil {
							constType = render(fset, s.Type)
						}
					}
					kind := "var"
					if d.Tok == token.CONST {
						kind = "const"
					}
					for i, n := range s.Names {
						if !n.IsExported() {
							continue
						}
						sig := ""
						if s.Type != nil {
							sig = render(fset, s.Type)
						}
						if d.Tok == token.CONST {
							sig = constType
							if i < len(constValues) {
								sig += " = " + render(fset, constValues[i])
								if usesIota(constValues[i]) {
									sig += fmt.Sprintf(" (iota %d)", index)
								}
							}
						} else if s.Type == nil && len(s.Values) > 0 {
							v := s.Values[0]
							if i < len(s.Values) {
								v = s.Values[i]
							}
							if t := literalType(fset, v); t != "" && len(s.Values) == len(s.Names) {
								// The type as it would be written: adding it changes nothing.
								sig = t
							} else {
								sig = fmt.Sprintf("inferred %d %s", min(i, len(s.Names)-len(s.Values)), inferred(fset, v, decls, 0))
							}
						}
						add(kind, n.Name, strings.TrimSpace(sig))
					}
				}
			}
		}
	}
	collectWire(fset, f, add)
}

// literalType is the type of a value that says its own type, or "".
func literalType(fset *token.FileSet, e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		switch v.Kind {
		case token.STRING:
			return "string"
		case token.INT:
			return "int"
		case token.FLOAT:
			return "float64"
		case token.CHAR:
			return "rune"
		}
	case *ast.CompositeLit:
		// [...]T takes its length from the elements, which the type alone hides.
		if a, ok := v.Type.(*ast.ArrayType); ok {
			if _, ellipsis := a.Len.(*ast.Ellipsis); ellipsis {
				if n, ok := arrayLen(v.Elts); ok {
					return fmt.Sprintf("[%d]%s", n, render(fset, a.Elt))
				}
				return "" // a key that is not a number literal
			}
		}
		if v.Type != nil {
			return render(fset, v.Type)
		}
	case *ast.UnaryExpr:
		if c, ok := v.X.(*ast.CompositeLit); ok && v.Op == token.AND && c.Type != nil {
			return "*" + render(fset, c.Type)
		}
	case *ast.ParenExpr:
		return literalType(fset, v.X)
	}
	return ""
}

// arrayLen is the length of [...]T{elts}: one past the highest index, an element
// with no key following the one before it.
func arrayLen(elts []ast.Expr) (int64, bool) {
	var next, length int64
	for _, el := range elts {
		if kv, keyed := el.(*ast.KeyValueExpr); keyed {
			lit, ok := kv.Key.(*ast.BasicLit)
			if !ok || lit.Kind != token.INT {
				return 0, false
			}
			n, err := strconv.ParseInt(lit.Value, 0, 64)
			if err != nil {
				return 0, false
			}
			next = n
		}
		next++
		length = max(length, next)
	}
	return length, true
}

// argumentTyped says whether a call's result can take its type from an argument:
// a generic of this package, or one of slices and maps. errors.New cannot.
func argumentTyped(fun ast.Expr, decls map[string]decl) bool {
	switch f := fun.(type) {
	case *ast.Ident:
		t, ok := decls[f.Name].typ.(*ast.FuncType)
		return ok && t.TypeParams != nil
	case *ast.SelectorExpr:
		pkg, ok := f.X.(*ast.Ident)
		return ok && (pkg.Name == "slices" || pkg.Name == "maps")
	}
	return false
}

// callee is what a call's result type depends on in the function called: the
// results of a function of this package, not its parameters.
func callee(fset *token.FileSet, fun ast.Expr, decls map[string]decl, depth int) string {
	if id, ok := fun.(*ast.Ident); ok {
		if t, ok := decls[id.Name].typ.(*ast.FuncType); ok && t.Results != nil {
			results := []string{}
			for _, r := range t.Results.List {
				for range max(1, len(r.Names)) {
					results = append(results, render(fset, r.Type))
				}
			}
			return "result " + strings.Join(results, ", ")
		}
	}
	return inferred(fset, fun, decls, depth)
}

// inferred is what an expression says about the type of a variable declared
// without one: a literal's kind, a composite's type, a called function. A name
// declared in the same package is followed to its signature or type. A value
// changed inside the same shape (an error's text) is not a change of the API.
func inferred(fset *token.FileSet, e ast.Expr, decls map[string]decl, depth int) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind.String()
	case *ast.CompositeLit:
		if v.Type == nil {
			return render(fset, v)
		}
		return render(fset, v.Type)
	case *ast.UnaryExpr:
		return v.Op.String() + inferred(fset, v.X, decls, depth)
	case *ast.CallExpr:
		if id, ok := v.Fun.(*ast.Ident); ok && (id.Name == "make" || id.Name == "new") && len(v.Args) > 0 {
			return id.Name + "(" + render(fset, v.Args[0]) + ")"
		}
		// An argument's type can be the result's (a clone, a generic).
		args := []string{}
		for _, a := range v.Args {
			if id, ok := a.(*ast.Ident); ok && argumentTyped(v.Fun, decls) {
				if _, known := decls[id.Name]; known {
					args = append(args, inferred(fset, id, decls, depth+1))
				}
			}
		}
		return callee(fset, v.Fun, decls, depth) + "(" + strings.Join(args, ", ") + ")"
	case *ast.FuncLit:
		return render(fset, v.Type)
	case *ast.ParenExpr:
		return inferred(fset, v.X, decls, depth)
	case *ast.Ident:
		// The name is left out when it is followed: renaming it changes nothing.
		if d, ok := decls[v.Name]; ok && depth < 8 {
			if d.typ != nil {
				return render(fset, d.typ)
			}
			if d.value != nil {
				return inferred(fset, d.value, decls, depth+1)
			}
		}
	}
	return render(fset, e)
}

func usesIota(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "iota" {
			found = true
		}
		return !found
	})
	return found
}

// collectWire records what reaches the wire outside the exported API: every
// struct with a json or cbor tag wherever it is declared (unexported, local to a
// function or anonymous), and the body of every custom marshaller. A field a
// marshaller's helper writes is not seen.
func collectWire(fset *token.FileSet, f *ast.File, add func(kind, name, sig string)) {
	for _, decl := range f.Decls {
		name := ""
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name = d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				name = baseName(d.Recv.List[0].Type) + "." + name
				switch d.Name.Name {
				case "MarshalJSON", "MarshalCBOR", "MarshalText", "MarshalBinary",
					"UnmarshalJSON", "UnmarshalCBOR", "UnmarshalText", "UnmarshalBinary":
					if d.Body != nil {
						add("wire", publicName(name), render(fset, d.Body))
					}
				}
			}
		case *ast.GenDecl:
			if len(d.Specs) > 0 {
				switch s := d.Specs[0].(type) {
				case *ast.TypeSpec:
					name = s.Name.Name
				case *ast.ValueSpec:
					name = s.Names[0].Name
				}
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch t := n.(type) {
			case *ast.TypeSpec:
				name = t.Name.Name
			case *ast.StructType:
				if wireTagged(t) {
					add("wire", publicName(name), render(fset, wireStruct(t)))
				}
			}
			return true
		})
	}
}

// publicName is name when a caller can see it, else "": renaming a private
// declaration changes nothing on the wire.
func publicName(name string) string {
	for _, part := range strings.Split(name, ".") {
		if !ast.IsExported(part) {
			return ""
		}
	}
	return name
}

func wireTagged(st *ast.StructType) bool {
	if st.Fields == nil {
		return false
	}
	for _, f := range st.Fields.List {
		if f.Tag != nil && (strings.Contains(f.Tag.Value, `json:"`) || strings.Contains(f.Tag.Value, `cbor:"`)) {
			return true
		}
	}
	return false
}

// wireStruct keeps what an encoder reads: exported fields, embedded types and
// their tags.
func wireStruct(st *ast.StructType) *ast.StructType {
	fl := &ast.FieldList{}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			fl.List = append(fl.List, &ast.Field{Type: f.Type, Tag: f.Tag})
			continue
		}
		var names []*ast.Ident
		for _, n := range f.Names {
			if n.IsExported() {
				names = append(names, ast.NewIdent(n.Name))
			}
		}
		if len(names) > 0 {
			fl.List = append(fl.List, &ast.Field{Names: names, Type: f.Type, Tag: f.Tag})
		}
	}
	return &ast.StructType{Fields: fl}
}

func typeSig(fset *token.FileSet, s *ast.TypeSpec) string {
	var b strings.Builder
	if s.TypeParams != nil {
		b.WriteString(render(fset, &ast.FuncType{TypeParams: s.TypeParams, Params: &ast.FieldList{}}))
		b.WriteString(" ")
	}
	if s.Assign.IsValid() {
		b.WriteString("= ")
	}
	switch t := s.Type.(type) {
	case *ast.StructType:
		b.WriteString(render(fset, exportedStruct(t)))
	default:
		b.WriteString(render(fset, s.Type))
	}
	return b.String()
}

// exportedStruct keeps the exported fields, the embedded exported types and
// every tag: a JSON tag on an exported field is part of what callers and the
// wire see.
func exportedStruct(st *ast.StructType) *ast.StructType {
	fl := &ast.FieldList{}
	if st.Fields != nil {
		for _, f := range st.Fields.List {
			if len(f.Names) == 0 {
				if ast.IsExported(baseName(f.Type)) {
					fl.List = append(fl.List, &ast.Field{Type: f.Type, Tag: f.Tag})
				}
				continue
			}
			var names []*ast.Ident
			for _, n := range f.Names {
				if n.IsExported() {
					names = append(names, ast.NewIdent(n.Name))
				}
			}
			if len(names) > 0 {
				fl.List = append(fl.List, &ast.Field{Names: names, Type: f.Type, Tag: f.Tag})
			}
		}
	}
	return &ast.StructType{Fields: fl}
}

func baseName(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.IndexListExpr:
			e = t.X
		case *ast.SelectorExpr:
			return t.Sel.Name
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

func render(fset *token.FileSet, node any) string {
	var buf bytes.Buffer
	if err := (&printer.Config{Mode: printer.RawFormat}).Fprint(&buf, fset, node); err != nil {
		return "<unprintable: " + err.Error() + ">"
	}
	return oneLine(buf.String())
}

var spaceOrLiteral = regexp.MustCompile("\"(?:\\\\.|[^\"\\\\\n])*\"|'(?:\\\\.|[^'\\\\\n])*'|`[^`]*`|\\s+")

// oneLine puts printed code on one line, keeping the space inside a literal:
// "a  b" and "a b" are two values.
func oneLine(s string) string {
	return strings.TrimSpace(spaceOrLiteral.ReplaceAllStringFunc(s, func(m string) string {
		switch m[0] {
		case '"', '\'':
			return m
		case '`':
			return strings.NewReplacer("\n", `\n`, "\t", `\t`, "\r", `\r`).Replace(m)
		}
		return " "
	}))
}

type modVersion struct{ Path, Version string }

func mods() error {
	var m struct {
		Go        string
		Toolchain string
		Require   []struct {
			Path, Version string
			Indirect      bool
		}
		Replace []struct{ Old, New modVersion }
	}
	if err := json.NewDecoder(os.Stdin).Decode(&m); err != nil {
		return fmt.Errorf("read go mod edit -json: %w", err)
	}
	fmt.Printf("go\t%s\n", m.Go)
	fmt.Printf("toolchain\t%s\n", m.Toolchain)
	for _, r := range m.Require {
		kind := "direct"
		if r.Indirect {
			kind = "indirect"
		}
		fmt.Printf("require\t%s\t%s\t%s\n", kind, r.Path, r.Version)
	}
	for _, r := range m.Replace {
		fmt.Printf("replace\t%s %s => %s %s\n", r.Old.Path, r.Old.Version, r.New.Path, r.New.Version)
	}
	return nil
}
