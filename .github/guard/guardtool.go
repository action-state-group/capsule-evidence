// SPDX-License-Identifier: Apache-2.0

// guardtool is the helper behind guard.sh. Standard library only.
//
//	guardtool api DIR    print the exported API of the Go module at DIR, one
//	                     identifier per line: package<TAB>kind<TAB>name<TAB>signature
//	guardtool mods       read `go mod edit -json` on stdin and print the go
//	                     directive, the requirements and the replacements
//
// The API listing is syntactic. It reads every non-test file whatever its build
// tags, skips package main, and skips directories named internal, testdata or
// vendor and nested modules. A struct is listed with its exported fields and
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
	"sort"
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
			if n == "testdata" || n == "internal" || n == "vendor" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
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
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, filepath.Join(path, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return fmt.Errorf("parse %s: %w", filepath.Join(path, name), err)
			}
			if f.Name.Name == "main" {
				continue
			}
			collect(fset, rel, f, &out)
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

func collect(fset *token.FileSet, pkg string, f *ast.File, out *[]string) {
	add := func(kind, name, sig string) {
		*out = append(*out, strings.Join([]string{pkg, kind, name, sig}, "\t"))
	}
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
				if _, ptr := d.Recv.List[0].Type.(*ast.StarExpr); ptr {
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
								sig = fmt.Sprintf("inferred %d %s", min(i, len(s.Names)-len(s.Values)), inferred(fset, v))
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
				for _, el := range v.Elts {
					if _, keyed := el.(*ast.KeyValueExpr); keyed {
						return "" // the length is not the number of elements
					}
				}
				return fmt.Sprintf("[%d]%s", len(v.Elts), render(fset, a.Elt))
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

// inferred is what an expression says about the type of a variable declared
// without one: a literal's kind, a composite's type, a called function. A value
// changed inside the same shape (an error's text) is not a change of the API.
func inferred(fset *token.FileSet, e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind.String()
	case *ast.CompositeLit:
		if v.Type == nil {
			return render(fset, v)
		}
		return render(fset, v.Type)
	case *ast.UnaryExpr:
		return v.Op.String() + inferred(fset, v.X)
	case *ast.CallExpr:
		return render(fset, v.Fun) + "()"
	case *ast.FuncLit:
		return render(fset, v.Type)
	case *ast.ParenExpr:
		return inferred(fset, v.X)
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
				case "MarshalJSON", "MarshalCBOR", "MarshalText", "MarshalBinary":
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
	return strings.Join(strings.Fields(buf.String()), " ")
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
