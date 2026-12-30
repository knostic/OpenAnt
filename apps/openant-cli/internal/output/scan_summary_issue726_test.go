package output

import (
	"strings"
	"testing"
)

// #726: the Go-rendered scan summary mirrors the Python one — a step that
// FAILED and was continued past is labelled with its reason, the steps
// without a readable report are named, and the scan status prints when it
// is not a clean success.
func TestPrintScanSummaryV2_Issue726Statuses(t *testing.T) {
	data := map[string]any{
		"metrics":              map[string]any{"total": float64(3), "vulnerable": float64(1), "safe": float64(2)},
		"scan_status":          "error",
		"skipped_steps":        []any{"enhance", "report"},
		"skipped_step_reasons": map[string]any{"enhance": "failed", "report": "not_requested"},
		"steps_unknown":        []any{"verify"},
	}
	out := captureAll(t, func() { PrintScanSummaryV2(data) })
	for _, want := range []string{"Skipped: enhance (failed), report", "Unknown: verify (no readable step report)", "Scan status: error"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary must contain %q, got:\n%q", want, out)
		}
	}
}

func TestPrintScanSummaryV2_Issue726CleanScanHasNoStatusLines(t *testing.T) {
	data := map[string]any{
		"metrics":              map[string]any{"total": float64(3), "vulnerable": float64(0), "safe": float64(3)},
		"scan_status":          "success",
		"skipped_steps":        []any{"report"},
		"skipped_step_reasons": map[string]any{"report": "not_requested"},
	}
	out := captureAll(t, func() { PrintScanSummaryV2(data) })
	if strings.Contains(out, "Scan status") || strings.Contains(out, "Unknown:") || strings.Contains(out, "(not_requested)") || strings.Contains(out, "report (") {
		t.Fatalf("a clean scan prints no status/unknown line and no opt-out label, got:\n%q", out)
	}
	if !strings.Contains(out, "Skipped: report") {
		t.Fatalf("the bare opt-out skip still lists the step, got:\n%q", out)
	}
}
