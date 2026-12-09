package server_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tlsGuardExempt names the tls.Config literals that may omit the TLS 1.3 floor
// and the pinned curve list, keyed by file, enclosing function (or "package")
// and the literal's ordinal within it, so each entry matches one literal.
var tlsGuardExempt = map[string]string{
	"pkg/backend/upstream.go:tlsClient#1":       "external upstream resolver; TLS 1.3 deferred (mulga-qvg08)",
	"pkg/backend/upstream.go:resolveExchange#1": "external upstream resolver; TLS 1.3 deferred (mulga-qvg08)",
	"pkg/config/config.go:newS3Client#1":        "operator-configured S3 endpoint; TLS 1.3 deferred (mulga-qvg08)",
}

func TestTLSConfigsRequireTLS13(t *testing.T) {
	root := repoRoot(t)
	used := map[string]bool{}
	fset := token.NewFileSet()

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if rel != "." && skipGuardDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ordinals := map[string]int{}
		for _, decl := range file.Decls {
			scope := "package"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				scope = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || types.ExprString(lit.Type) != "tls.Config" {
					return true
				}
				ordinals[scope]++
				key := fmt.Sprintf("%s:%s#%d", filepath.ToSlash(rel), scope, ordinals[scope])
				if _, ok := tlsGuardExempt[key]; ok {
					used[key] = true
					return true
				}
				if field(lit, "MinVersion") != "tls.VersionTLS13" || field(lit, "CurvePreferences") != "tlsconfig.Curves" {
					t.Errorf("%s: tls.Config %s: set MinVersion: tls.VersionTLS13 and CurvePreferences: tlsconfig.Curves",
						fset.Position(lit.Pos()), key)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for key := range tlsGuardExempt {
		if !used[key] {
			t.Errorf("exemption %q matches no tls.Config literal; remove it", key)
		}
	}
}

func skipGuardDir(name string) bool {
	switch name {
	case "testdata", "tests", "testkit", "scripts", "vendor", ".git":
		return true
	}
	return strings.HasSuffix(name, "test")
}

func field(lit *ast.CompositeLit, name string) string {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == name {
			return types.ExprString(kv.Value)
		}
	}
	return ""
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}
