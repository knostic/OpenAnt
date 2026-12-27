package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// #721: the Go generator's assembly stops at the per-unit code-point budget with an
// explicit truncation marker (the same contract as the Python generators).
func depFunc(file, code string) FunctionInfo {
	return FunctionInfo{FilePath: file, Code: code, Name: "dep", UnitType: "function"}
}

func TestIssue721AssemblyStopsAtBudgetWithMarker(t *testing.T) {
	g := NewGenerator("/repo", &AnalyzerOutput{}, &CallGraph{}, 3, DefaultMaxEnhancedCodeChars)
	primary := FunctionInfo{FilePath: "a.go", Code: "func f() int { return 0 }", Name: "f", UnitType: "function"}
	ids := make([]string, 0, 400)
	for i := 0; i < 400; i++ {
		id := "d.go:dep"
		ids = append(ids, id)
	}
	// 400 distinct dependencies of ~320 chars each: the assembly cannot fit 60000 chars.
	g.analyzer.Functions = map[string]FunctionInfo{}
	for i, id := range ids {
		g.analyzer.Functions[id+strings.Repeat("x", i+1)] = depFunc("d.go", "func dep"+strings.Repeat("y", 300)+"() int { return 1 }")
		ids[i] = id + strings.Repeat("x", i+1)
	}
	text, files, _ := g.assembleEnhancedCode(primary, ids)
	if !strings.HasPrefix(text, primary.Code) {
		t.Fatalf("the primary code must come first")
	}
	if len(text) > DefaultMaxEnhancedCodeChars+len(FileBoundary)+len(enhancedCodeTruncationMarker(400, DefaultMaxEnhancedCodeChars, false)) {
		t.Fatalf("assembly exceeded the budget + marker room: %d", len(text))
	}
	if !strings.Contains(text, "(#721)]") {
		t.Fatalf("no truncation marker in a budgeted assembly")
	}
	if len(files) != 2 {
		t.Fatalf("files included should be the primary + the one dependency file, got %v", files)
	}
}

func TestIssue721SmallAssemblyIsUnchangedAndUnmarked(t *testing.T) {
	g := &Generator{maxEnhancedChars: DefaultMaxEnhancedCodeChars, analyzer: &AnalyzerOutput{Functions: map[string]FunctionInfo{
		"d.go:dep": depFunc("d.go", "func dep() int { return 1 }"),
	}}}
	primary := FunctionInfo{FilePath: "a.go", Code: "func f() int { return dep() }", Name: "f", UnitType: "function"}
	text, files, _ := g.assembleEnhancedCode(primary, []string{"d.go:dep"})
	want := primary.Code + FileBoundary + "func dep() int { return 1 }"
	if text != want {
		t.Fatalf("small assembly changed:\n got %q\nwant %q", text, want)
	}
	if strings.Contains(text, "#721") {
		t.Fatalf("a fitting assembly must carry no marker")
	}
	if len(files) != 2 {
		t.Fatalf("files included: %v", files)
	}
}

func TestIssue721OversizedPrimaryIsTruncatedWithMarker(t *testing.T) {
	g := &Generator{maxEnhancedChars: 1000, analyzer: &AnalyzerOutput{Functions: map[string]FunctionInfo{
		"d.go:dep": depFunc("d.go", "func dep() int { return 1 }"),
	}}}
	primary := FunctionInfo{FilePath: "a.go", Code: strings.Repeat("x", 5000), Name: "f", UnitType: "function"}
	text, files, _ := g.assembleEnhancedCode(primary, []string{"d.go:dep"})
	if len(text) > 1000 {
		t.Fatalf("oversized primary not truncated to the budget: %d", len(text))
	}
	if !strings.Contains(text, "the primary code was truncated") {
		t.Fatalf("missing the primary-truncation marker")
	}
	if len(files) != 1 {
		t.Fatalf("an oversized primary admits no dependency files: %v", files)
	}
}

func TestIssue721ZeroBudgetDisables(t *testing.T) {
	g := &Generator{maxEnhancedChars: 0, analyzer: &AnalyzerOutput{Functions: map[string]FunctionInfo{
		"d.go:dep": depFunc("d.go", "func dep() int { return 1 }"),
	}}}
	primary := FunctionInfo{FilePath: "a.go", Code: strings.Repeat("x", 5000), Name: "f", UnitType: "function"}
	text, _, _ := g.assembleEnhancedCode(primary, []string{"d.go:dep"})
	if len(text) <= 5000 || strings.Contains(text, "#721") {
		t.Fatalf("a zero budget must disable the cap")
	}
}

// #721 r1-F3: the primary truncation must not split a multi-byte UTF-8 rune.
func TestIssue721RuneBoundary(t *testing.T) {
	primary := FunctionInfo{FilePath: "a.go", Code: strings.Repeat("é", 300), Name: "f", UnitType: "function"} // 2 bytes per rune
	g := &Generator{maxEnhancedChars: 101, analyzer: &AnalyzerOutput{}}                                        // room for the marker leaves ~0 bytes for code
	text, _, _ := g.assembleEnhancedCode(primary, nil)
	if !utf8.ValidString(text) {
		t.Fatalf("truncated primary is not valid UTF-8: %q", text)
	}
	if got := truncateRunes("ééé", 1); got != "é" {
		t.Fatalf("truncateRunes measures code points: got %q", got)
	}
	if got := truncateRunes("ééé", 3); got != "ééé" {
		t.Fatalf("truncateRunes keeps a fitting prefix: got %q", got)
	}
	if got := truncateRunesBytes("ééé", 3); got != "é" {
		t.Fatalf("the byte form must end on a rune boundary: got %q", got)
	}
	if got := truncateRunesBytes("ééé", 4); got != "éé" {
		t.Fatalf("the byte form at an exact boundary: got %q", got)
	}
}

// #721 r2-F4: the budget is measured in code points on every side — the same
// input keeps the same number of code points in Go as in Python.
func TestIssue721BudgetMeasuresCodePoints(t *testing.T) {
	g := &Generator{maxEnhancedChars: 40000, analyzer: &AnalyzerOutput{}}
	primary := FunctionInfo{FilePath: "a.go", Code: strings.Repeat("😀", 39000), Name: "f", UnitType: "function"} // 4 bytes per rune
	text, _, included := g.assembleEnhancedCode(primary, nil)
	if included != 1 || strings.Contains(text, "(#721)") || utf8.RuneCountInString(text) != 39000 {
		t.Fatalf("a fitting primary (39000 code points under a 40000 budget) must be kept whole: runes=%d included=%d", utf8.RuneCountInString(text), included)
	}
}

// #721 r3-F4: the prefix cut is a single counting pass (the first draft
// recounted the prefix per rune — quadratic on a multi-megabyte primary).
func TestIssue721TruncateRunesLinear(t *testing.T) {
	s := strings.Repeat("x", 2_000_000)
	start := time.Now()
	got := truncateRunes(s, 200_000)
	if len(got) != 200_000 {
		t.Fatalf("wrong prefix length: %d", len(got))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("truncateRunes is not linear: %v for a 2 MB prefix cut", elapsed)
	}
}

// #721: the binary's plumbing end to end — the flag reaches the generator
// through runFullPipeline (the `all` command's path) and the budget is applied
// to the emitted dataset.
func TestIssue721FullPipelineHonorsTheBudget(t *testing.T) {
	dir := t.TempDir()
	module := dir + "/mod"
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	body := ""
	for i := 0; i < 10; i++ {
		body += fmt.Sprintf("func Dep%d() int {\n\treturn %d // %s\n}\n\n", i, i, strings.Repeat("x", 300))
	}
	calls := ""
	for i := 0; i < 10; i++ {
		calls += fmt.Sprintf("\tsum += pkg.Dep%d()\n", i)
	}
	if err := os.MkdirAll(filepath.Join(module, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":      "module example.com/budget\n\ngo 1.21\n",
		"pkg/deps.go": "package pkg\n\n" + body,
	}
	if err := os.WriteFile(filepath.Join(module, "pkg", "deps.go"), []byte(files["pkg/deps.go"]), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(module, "go.mod"), []byte(files["go.mod"]), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := "package main\n\nimport \"example.com/budget/pkg\"\n\nfunc f() int {\n\tsum := 0\n" + calls + "\treturn sum\n}\n\nfunc main() { _ = f() }\n"
	if err := os.WriteFile(filepath.Join(module, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	dataset, err := runFullPipeline(module, false, 3, 600)
	if err != nil {
		t.Fatalf("pipeline failed: %v", err)
	}
	budgeted := 0
	for _, unit := range dataset.Units {
		if strings.Contains(unit.Code.PrimaryCode, "(#721)]") {
			budgeted++
			if len(unit.Code.PrimaryCode) > 600+len(FileBoundary)+160 {
				t.Fatalf("a budgeted unit exceeded the bound: %d", len(unit.Code.PrimaryCode))
			}
		}
	}
	if budgeted == 0 {
		t.Fatalf("no unit was budgeted under a 600-char budget - the flag does not reach the generator")
	}
	// #721: deps_inlined describes the assembled code exactly - true iff at
	// least one dependency part is present (a file boundary in the assembly)
	for _, unit := range dataset.Units {
		// the marker, when present, is itself one boundary-separated part
		parts := strings.Count(unit.Code.PrimaryCode, FileBoundary)
		if strings.Contains(unit.Code.PrimaryCode, "(#721)]") {
			parts--
		}
		want := parts >= 1
		if unit.Code.PrimaryOrigin.DepsInlined != want {
			t.Fatalf("deps_inlined=%v but the assembly carries %d dependency parts", unit.Code.PrimaryOrigin.DepsInlined, parts)
		}
	}
	// and an assembly that fits the budget is kept whole and unmarked (the
	// marker's reserve must not shrink it): a 100-rune primary + a 300-rune dep
	// under a 500-rune budget
	g500 := NewGenerator("/repo", &AnalyzerOutput{Functions: map[string]FunctionInfo{
		"d.go:dep": {FilePath: "d.go", Code: strings.Repeat("d", 300), Name: "dep", UnitType: "function"},
	}}, &CallGraph{}, 3, 500)
	text500, _, _ := g500.assembleEnhancedCode(FunctionInfo{FilePath: "a.go", Code: strings.Repeat("p", 100), Name: "f", UnitType: "function"}, []string{"d.go:dep"})
	if strings.Contains(text500, "#721") || utf8.RuneCountInString(text500) != 100+300+utf8.RuneCountInString(FileBoundary) {
		t.Fatalf("a fitting assembly was cut: %d runes, marked=%v", utf8.RuneCountInString(text500), strings.Contains(text500, "#721"))
	}
	// and with the budget disabled the same module assembles everything
	full, err := runFullPipeline(module, false, 3, 0)
	if err != nil {
		t.Fatalf("pipeline (unbudgeted) failed: %v", err)
	}
	for _, unit := range full.Units {
		if strings.Contains(unit.Code.PrimaryCode, "#721") {
			t.Fatalf("a zero budget must disable the cap")
		}
	}
}
