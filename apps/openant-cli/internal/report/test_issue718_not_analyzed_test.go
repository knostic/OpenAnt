package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// #718: the not-analyzed census on the Go surfaces. The Python projection
// threads the census PRESENT-ONLY into the step row; the row renders the
// reason counts (NotAnalyzedDetails — the HTML Details line) and the SARIF
// invocations block warns with them (a skipped-units scan must never read
// identical to a fully-analyzed one on ANY surface).
func TestStepReportNotAnalyzedDetails(t *testing.T) {
	s := StepReport{
		Step: "analyze",
		NotAnalyzed: map[string]any{
			"diff_filter":        float64(3),
			"exploitable_filter": map[string]any{"count": float64(5), "unclassified": float64(2)},
			"limit":              float64(1),
			"errors": map[string]any{
				"quota":      float64(4),
				"rate_limit": float64(1),
			},
			"incomplete": float64(2),
		},
	}
	d := s.NotAnalyzedDetails()
	for _, want := range []string{
		"not analyzed:",
		"diff_filter 3",
		"exploitable_filter 5 (2 unclassified)",
		"limit 1",
		"errors: quota 4, rate_limit 1",
		"incomplete 2",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("NotAnalyzedDetails missing %q in %q", want, d)
		}
	}
	// the composed details line carries it (the HTML row's channel)
	if got := s.DiagnosticDetails(); !strings.Contains(got, "not analyzed:") {
		t.Errorf("DiagnosticDetails dropped the census: %q", got)
	}
	// a clean step: empty, both channels
	if got := (StepReport{Step: "parse"}).NotAnalyzedDetails(); got != "" {
		t.Errorf("a clean step's census line = %q, want empty", got)
	}
	if got := (StepReport{Step: "parse"}).DiagnosticDetails(); got != "" {
		t.Errorf("a clean step's details = %q, want empty", got)
	}
}

func TestStepReportNotAnalyzedHostileShape(t *testing.T) {
	// every non-conforming value is skipped — a hostile row never
	// fabricates a count (strings, bools-as-float-shapes, negatives,
	// unknown classes)
	s := StepReport{
		Step: "analyze",
		NotAnalyzed: map[string]any{
			"diff_filter": "3",
			"limit":       float64(-1),
			"errors":      map[string]any{"quota": "x"},
			"made_up":     float64(9),
		},
	}
	if got := s.NotAnalyzedDetails(); got != "" {
		t.Errorf("a hostile census rendered %q, want empty", got)
	}
	// the unclassified sub-key alone (no count) renders nothing
	s2 := StepReport{NotAnalyzed: map[string]any{
		"exploitable_filter": map[string]any{"unclassified": float64(2)},
	}}
	if got := s2.NotAnalyzedDetails(); got != "" {
		t.Errorf("a count-less class rendered %q, want empty", got)
	}
}

func TestSarifCarriesTheNotAnalyzedCensus(t *testing.T) {
	// the invocations block: a step with a census gets the warning-level
	// notification naming the reasons (the falsifier's SARIF surface).
	// The #420 drive shape: the minimal ReportData with the step rows.
	data := ReportData{
		Title: "t",
		StepReports: []StepReport{{
			Step:   "analyze",
			Status: "success",
			NotAnalyzed: map[string]any{
				"diff_filter": float64(3),
				"errors":      map[string]any{"quota": float64(4)},
			},
		}},
	}
	sarif := BuildSARIF(data, SARIFOptions{ToolVersion: "test"})
	raw, err := json.Marshal(sarif)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		"step analyze: not analyzed:",
		"diff_filter 3",
		"errors: quota 4",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the SARIF invocation text missing %q", want)
		}
	}
	// the census does NOT gate executionSuccessful by itself (the error
	// classes already gate through the status channel; a --limit scan IS
	// successful at its asked scope — the census adds reasons, never a
	// second gate): the success-status step above must leave it true.
	if !strings.Contains(got, `"executionSuccessful":true`) {
		t.Errorf("the census alone must not flip executionSuccessful")
	}
}
