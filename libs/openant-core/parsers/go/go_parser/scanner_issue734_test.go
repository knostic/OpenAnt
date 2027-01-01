package main

import (
	"os"
	"path/filepath"
	"testing"
)

// #734: Yarn's release cache is vendored input, never application source. The
// scanner's hidden-directory rule pruned it before the name list named it;
// this pins the behaviour at the scanner itself, at any depth.
func TestScan_ExcludesYarnReleaseCache(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "a.go"),
		[]byte("package main\nfunc a() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	yarnDir := filepath.Join(repo, ".yarn", "releases")
	if err := os.MkdirAll(yarnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(yarnDir, "b.go"),
		[]byte("package yarn\nfunc b() int { return 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "ui", ".yarn"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ui", ".yarn", "c.go"),
		[]byte("package ui\nfunc c() int { return 3 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !NewScanner(repo, false).excludeDirs[".yarn"] {
		t.Fatal("the exclusion map does not name .yarn")
	}
	result, err := NewScanner(repo, false).Scan()
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range result.Files {
		paths = append(paths, f.Path)
	}
	for _, p := range paths {
		if filepath.Base(filepath.Dir(p)) == ".yarn" || filepath.Base(filepath.Dir(filepath.Dir(p))) == ".yarn" {
			t.Fatalf("a .yarn file was scanned: %v", paths)
		}
	}
	if len(paths) != 1 || paths[0] != "a.go" {
		t.Fatalf("expected only a.go, got %v", paths)
	}
}
