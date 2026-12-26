package tests

import (
	"bytes"
	"debug/buildinfo"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

func walkRepoFiles(t *testing.T, root string, fn func(relPath, absPath string)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "vendor", "bin", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fn(filepath.ToSlash(rel), path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
}

func TestNoForbidden256BitCurves(t *testing.T) {
	root := repoRoot(t)

	forbiddenImportSubstrings := []string{
		"crypto/ed25519",
		"filippo.io/edwards25519",
		"golang.org/x/crypto/ed25519",
		"golang.org/x/crypto/curve25519",
		"cloudflare/circl/dh/x25519",
		"cloudflare/circl/sign/ed25519",
		"dcrec/secp256k1",
		"btcd/btcec",
		"ethereum/go-ethereum/crypto/secp256k1",
	}

	forbiddenIdentSubstrings := []string{
		"x25519",
		"ed25519",
		"curve25519",
		"edwards25519",
		"secp256k1",
	}

	forbiddenP256Selectors := map[string]bool{
		"P256": true,
	}

	fset := token.NewFileSet()
	var violations []string

	walkRepoFiles(t, root, func(rel, abs string) {
		if !strings.HasSuffix(rel, ".go") {
			return
		}
		if rel == "tests/invariants_test.go" {
			return
		}
		src, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("read %s: %v", rel, err)
			return
		}
		file, err := parser.ParseFile(fset, abs, src, 0)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			return
		}

		// Track imports and check forbidden packages.
		aliases := make(map[string]string)
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbiddenImportSubstrings {
				if strings.Contains(strings.ToLower(path), strings.ToLower(bad)) {
					pos := fset.Position(imp.Pos())
					violations = append(violations, rel+":"+itoa(pos.Line)+": forbidden 256-bit curve import "+path)
				}
			}
			alias := filepath.Base(path)
			if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
				alias = imp.Name.Name
			}
			aliases[alias] = path
		}

		// Inspect AST identifiers and selector expressions.
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				selName := node.Sel.Name
				lowSel := strings.ToLower(selName)
				for _, bad := range forbiddenIdentSubstrings {
					if strings.Contains(lowSel, bad) {
						pos := fset.Position(node.Pos())
						violations = append(violations, rel+":"+itoa(pos.Line)+": forbidden curve symbol ."+selName)
					}
				}
				if forbiddenP256Selectors[selName] {
					if id, ok := node.X.(*ast.Ident); ok {
						pkgPath := aliases[id.Name]
						if pkgPath == "crypto/ecdh" || pkgPath == "crypto/elliptic" || id.Name == "ecdh" || id.Name == "elliptic" {
							pos := fset.Position(node.Pos())
							violations = append(violations, rel+":"+itoa(pos.Line)+": forbidden curve "+id.Name+"."+selName)
						}
					}
				}
			case *ast.Ident:
				low := strings.ToLower(node.Name)
				for _, bad := range forbiddenIdentSubstrings {
					if strings.Contains(low, bad) {
						// Ignore test function names that explicitly assert rejection of legacy names.
						if strings.HasSuffix(rel, "_test.go") && (strings.HasPrefix(node.Name, "Test") || strings.HasPrefix(node.Name, "test")) {
							continue
						}
						pos := fset.Position(node.Pos())
						violations = append(violations, rel+":"+itoa(pos.Line)+": forbidden curve identifier "+node.Name)
					}
				}
			}
			return true
		})
	})

	if len(violations) > 0 {
		t.Fatalf("found %d forbidden 256-bit curve references:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestNoProtoMapFields(t *testing.T) {
	root := repoRoot(t)
	mapRe := regexp.MustCompile(`\bmap\s*<`)
	blockCommentRe := regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineCommentRe := regexp.MustCompile(`//.*`)

	protoCount := 0
	var violations []string

	walkRepoFiles(t, root, func(rel, abs string) {
		if !strings.HasSuffix(rel, ".proto") {
			return
		}
		protoCount++
		raw, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("read %s: %v", rel, err)
			return
		}
		cleaned := blockCommentRe.ReplaceAllString(string(raw), "")
		lines := strings.Split(cleaned, "\n")
		for i, line := range lines {
			noComment := lineCommentRe.ReplaceAllString(line, "")
			if mapRe.MatchString(noComment) {
				violations = append(violations, rel+":"+itoa(i+1)+": forbidden protobuf map<K,V> field: "+strings.TrimSpace(noComment))
			}
		}
	})

	if protoCount == 0 {
		t.Fatal("expected at least one .proto file under repository")
	}
	if len(violations) > 0 {
		t.Fatalf("found %d forbidden protobuf map fields:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestNoEmDashes(t *testing.T) {
	root := repoRoot(t)
	emDash := []byte("\u2014")
	var violations []string

	walkRepoFiles(t, root, func(rel, abs string) {
		if rel == "tests/invariants_test.go" {
			return
		}
		ext := strings.ToLower(filepath.Ext(rel))
		switch ext {
		case ".go", ".proto", ".yaml", ".yml", ".md", ".js", ".ts", ".html", ".css", ".sh", ".json", ".toml", ".txt":
		default:
			if filepath.Base(rel) != "Makefile" && filepath.Base(rel) != "LICENSE" {
				return
			}
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("read %s: %v", rel, err)
			return
		}
		if bytes.Contains(raw, emDash) {
			lines := bytes.Split(raw, []byte("\n"))
			for i, line := range lines {
				if bytes.Contains(line, emDash) {
					violations = append(violations, rel+":"+itoa(i+1)+": contains prohibited em-dash (U+2014)")
				}
			}
		}
	})

	if len(violations) > 0 {
		t.Fatalf("found %d em-dash violations:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestNoLocalPathsOrEnvLeaks(t *testing.T) {
	root := repoRoot(t)
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`/Users/[A-Za-z0-9._-]+`),
		regexp.MustCompile(`/home/[A-Za-z0-9._-]+`),
		regexp.MustCompile(`C:\\Users\\[A-Za-z0-9._-]+`),
		regexp.MustCompile(`antigravity-cli`),
		regexp.MustCompile(`\.gemini/antigravity`),
	}
	var violations []string

	walkRepoFiles(t, root, func(rel, abs string) {
		if rel == "tests/invariants_test.go" {
			return
		}
		ext := strings.ToLower(filepath.Ext(rel))
		switch ext {
		case ".go", ".proto", ".yaml", ".yml", ".js", ".ts", ".html", ".css", ".sh", ".toml":
		default:
			if filepath.Base(rel) != "Makefile" {
				return
			}
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("read %s: %v", rel, err)
			return
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			for _, re := range patterns {
				if m := re.FindString(line); m != "" {
					violations = append(violations, rel+":"+itoa(i+1)+": local path/env leak pattern: "+m)
				}
			}
		}
	})

	if len(violations) > 0 {
		t.Fatalf("found %d local path/env leaks:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestPrivacyBuildFlagsInCIAndMakefile(t *testing.T) {
	root := repoRoot(t)
	required := []string{"-trimpath", "-buildvcs=false", "-buildid="}

	for _, rel := range []string{".github/workflows/ci.yml", "Makefile"} {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		raw, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("missing required file %s: %v", rel, err)
			continue
		}
		content := string(raw)
		for _, tok := range required {
			if !strings.Contains(content, tok) {
				t.Errorf("%s missing required privacy build flag %q", rel, tok)
			}
		}
		if !strings.Contains(content, "CGO_ENABLED=0") {
			t.Errorf("%s missing CGO_ENABLED=0", rel)
		}
	}
}

func TestPrivacyBuildAllBinaries(t *testing.T) {
	root := repoRoot(t)
	tmpDir := t.TempDir()

	targets := []struct {
		name string
		pkg  string
	}{
		{"ivmeshd", "./cmd/ivmeshd"},
		{"ivmesh", "./cmd/ivmesh"},
		{"ivmesh-control", "./cmd/ivmesh-control"},
		{"ivmesh-tray", "./cmd/ivmesh-tray"},
	}

	for _, tgt := range targets {
		tgt := tgt
		t.Run(tgt.name, func(t *testing.T) {
			pkgDir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(tgt.pkg, "./")))
			if _, err := os.Stat(pkgDir); err != nil {
				t.Fatalf("binary package %s missing: %v", tgt.pkg, err)
			}
			out := filepath.Join(tmpDir, tgt.name)
			cmd := exec.Command("go", "build",
				"-trimpath",
				"-buildvcs=false",
				"-ldflags=-buildid=",
				"-o", out,
				tgt.pkg,
			)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build %s failed: %v\n%s", tgt.pkg, err, string(output))
			}

			info, err := buildinfo.ReadFile(out)
			if err != nil {
				t.Fatalf("read buildinfo for %s: %v", tgt.name, err)
			}
			for _, s := range info.Settings {
				if strings.HasPrefix(s.Key, "vcs.") {
					t.Errorf("%s embeds VCS metadata %s=%s (expected -buildvcs=false)", tgt.name, s.Key, s.Value)
				}
				if s.Key == "-ldflags" && !strings.Contains(s.Value, "-buildid=") {
					t.Errorf("%s ldflags missing -buildid=: %s", tgt.name, s.Value)
				}
			}
			if !strings.Contains(rawSetting(info, "-trimpath"), "true") {
				t.Errorf("%s missing -trimpath=true in buildinfo", tgt.name)
			}
		})
	}
}

func rawSetting(info *buildinfo.BuildInfo, key string) string {
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
