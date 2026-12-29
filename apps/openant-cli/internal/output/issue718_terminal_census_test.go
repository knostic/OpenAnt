package output

import (
	"strings"
	"testing"
)

// scanEnvelopeWithCensus builds the `data` payload the Python backend
// returns for `openant scan` (ScanResult.to_dict()): metrics + the raw
// step_reports list, whose analyze row carries summary.not_analyzed.
// json.Unmarshal yields float64 for every number, so the fixture does too.
func scanEnvelopeWithCensus(census map[string]any) map[string]any {
	analyze := map[string]any{"step": "analyze", "summary": map[string]any{
		"total_units": float64(3),
		"analyzed":    float64(1),
	}}
	if census != nil {
		analyze["summary"].(map[string]any)["not_analyzed"] = census
	}
	return map[string]any{
		"metrics": map[string]any{
			"total": float64(3), "vulnerable": float64(0),
			"bypassable": float64(0), "protected": float64(0),
			"safe": float64(1), "inconclusive": float64(0),
			"errors": float64(2), "verified": float64(0),
		},
		"step_reports": []any{
			map[string]any{"step": "parse", "summary": map[string]any{}},
			analyze,
		},
	}
}

// TestPrintScanSummaryV2_718Census — B1 (the PR#890 review catch): the Go
// `openant scan` terminal is the surface #718 names first ("the scan
// status"). Before this it printed only "Total units analyzed: 3", which
// read IDENTICAL to a 3-unit repo analyzed in full while 4 + 1 + 1 units
// were dropped and 3 errored.
func TestPrintScanSummaryV2_718Census(t *testing.T) {
	data := scanEnvelopeWithCensus(map[string]any{
		"diff_filter": float64(4),
		"exploitable_filter": map[string]any{
			"count": float64(1), "unclassified": float64(1)},
		"limit": float64(1),
		"errors": map[string]any{
			"quota": float64(2), "context_overflow": float64(1)},
		"incomplete": float64(1),
	})
	out := captureAll(t, func() { PrintScanSummaryV2(data) })
	// the same wording the HTML rows and the SARIF notifications carry
	// (one renderer: report.StepReport.NotAnalyzedDetails)
	want := "not analyzed: diff_filter 4 · exploitable_filter 1 (1 unclassified) · " +
		"limit 1 · errors: context_overflow 1, quota 2 · incomplete 1"
	if !strings.Contains(out, want) {
		t.Fatalf("terminal summary lost the census\nwant: %s\ngot:\n%s", want, out)
	}
}

// TestPrintScanSummaryV2_718CleanScanGainsNothing — the present-only
// counterpart (#602): a fully-analyzed scan's terminal gains no line and
// no fabricated zero.
func TestPrintScanSummaryV2_718CleanScanGainsNothing(t *testing.T) {
	out := captureAll(t, func() { PrintScanSummaryV2(scanEnvelopeWithCensus(nil)) })
	if strings.Contains(strings.ToLower(out), "not analyzed") {
		t.Fatalf("a clean scan printed a census line:\n%s", out)
	}
}

// TestPrintScanSummaryV2_718HostileEnvelope — every layer is asserted: a
// missing, wrongly-typed or hand-edited envelope prints NOTHING, never a
// fabricated count, and never panics.
func TestPrintScanSummaryV2_718HostileEnvelope(t *testing.T) {
	cases := []struct {
		name string
		data map[string]any
	}{
		{"no step_reports", map[string]any{"metrics": map[string]any{"total": float64(3)}}},
		{"step_reports not a list", map[string]any{
			"metrics": map[string]any{"total": float64(3)}, "step_reports": "nope"}},
		{"row not a map", map[string]any{
			"metrics": map[string]any{"total": float64(3)}, "step_reports": []any{"nope"}}},
		{"summary not a map", map[string]any{
			"metrics":      map[string]any{"total": float64(3)},
			"step_reports": []any{map[string]any{"step": "analyze", "summary": 7}}}},
		{"census not a map", scanEnvelopeWithCensusRaw("nope")},
		{"negatives and bools never land", scanEnvelopeWithCensus(map[string]any{
			"diff_filter": float64(-3), "limit": true,
			"errors": map[string]any{"quota": float64(-1)}, "made_up": float64(9)})},
		{"census present but empty", scanEnvelopeWithCensus(map[string]any{})},
		{"only an analyze-less pipeline", map[string]any{
			"metrics": map[string]any{"total": float64(3)},
			"step_reports": []any{map[string]any{"step": "enhance",
				"summary": map[string]any{"not_analyzed": map[string]any{
					"diff_filter": float64(9)}}}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureAll(t, func() { PrintScanSummaryV2(tc.data) })
			if strings.Contains(strings.ToLower(out), "not analyzed") {
				t.Fatalf("%s fabricated a census line:\n%s", tc.name, out)
			}
			if strings.Contains(out, "9") && tc.name == "only an analyze-less pipeline" {
				t.Fatalf("a non-analyze step's census reached the terminal:\n%s", out)
			}
		})
	}
}

func scanEnvelopeWithCensusRaw(v any) map[string]any {
	d := scanEnvelopeWithCensus(nil)
	rows := d["step_reports"].([]any)
	rows[1].(map[string]any)["summary"].(map[string]any)["not_analyzed"] = v
	return d
}
