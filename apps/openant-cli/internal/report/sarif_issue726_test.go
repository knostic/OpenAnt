package report

import "testing"

// #726: a step that raised and whose failure the scan survived projects as
// ONE row carrying status "error", the failure in Errors and the "failed"
// skip reason. The SARIF gate must report that failure exactly once (the
// error notification), never twice (error + "skipped: failed").
func TestSarifSurvivedStepFailureNotifiesOnce(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "app-context", Status: "error", ErrorCount: 1,
			Errors: []string{"unsupported: no build system"}, SkippedReason: "failed"},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != false {
		t.Fatalf("a survived step failure must gate executionSuccessful=false, got %#v", inv["executionSuccessful"])
	}
	notes, _ := inv["toolExecutionNotifications"].([]map[string]any)
	if len(notes) != 1 {
		t.Fatalf("expected exactly one notification for the failed step, got %d: %#v", len(notes), inv["toolExecutionNotifications"])
	}
	if noteText(t, notes[0]) != "step app-context: 1 unit error(s) — unsupported: no build system" {
		t.Fatalf("the notification must name the failure, got %#v", notes[0])
	}
}

// A skip with a failure-class reason on a row that reported no error (the
// pre-#726 shape, or a module that failed to load) still notifies on its
// own — the dedup only applies when the same row already reported an error.
func TestSarifFailureSkipWithoutErrorStillNotifies(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "enhance", Status: "skipped", SkippedReason: "failed"},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != false {
		t.Fatalf("a failure-class skip must gate executionSuccessful=false")
	}
	notes, _ := inv["toolExecutionNotifications"].([]map[string]any)
	if len(notes) != 1 || noteText(t, notes[0]) != "step enhance skipped: failed" {
		t.Fatalf("the failure-class skip must still notify once, got %#v", inv["toolExecutionNotifications"])
	}
}

func noteText(t *testing.T, note map[string]any) string {
	t.Helper()
	msg, _ := note["message"].(map[string]any)
	text, _ := msg["text"].(string)
	return text
}

func invocationOf(t *testing.T, sarif map[string]any) map[string]any {
	t.Helper()
	runs, _ := sarif["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("expected one run, got %#v", sarif["runs"])
	}
	run, _ := runs[0].(map[string]any)
	invocations, _ := run["invocations"].([]any)
	if len(invocations) != 1 {
		t.Fatalf("expected one invocation, got %#v", run["invocations"])
	}
	inv, _ := invocations[0].(map[string]any)
	return inv
}

// #726 (r4-F2): a scan degraded to error by a MISSING step report (no step
// row exists for it) must still gate the run — the aggregate row's status is
// honoured even though its errors are kept silent.
func TestSarifScanRowErrorGatesWithoutStepRows(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "scan", Status: "error", Errors: []string{}},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != false {
		t.Fatalf("a scan row with status error must gate executionSuccessful=false, got %#v", inv["executionSuccessful"])
	}
	notes, _ := inv["toolExecutionNotifications"].([]map[string]any)
	if len(notes) != 1 || noteText(t, notes[0]) != "scan status: error" {
		t.Fatalf("expected one scan-status notification, got %#v", inv["toolExecutionNotifications"])
	}
}

// A clean scan row stays silent (no fabricated notification).
func TestSarifCleanScanRowIsSilent(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "scan", Status: "success"},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != true {
		t.Fatalf("a clean scan must stay executionSuccessful=true")
	}
	if _, present := inv["toolExecutionNotifications"]; present {
		t.Fatalf("a clean scan must emit no notifications, got %#v", inv["toolExecutionNotifications"])
	}
}

// #726 (r5-F1): the ordinary failed-and-continued scan — the step's own
// error row AND the aggregate mirror row (status error) — notifies ONCE.
// The scan-row gate exists only for the missing-report class, which
// produces no step row at all.
func TestSarifFailedStepWithMirrorScanRowNotifiesOnce(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "enhance", Status: "error", ErrorCount: 1, Errors: []string{"enhance blew up"}, SkippedReason: "failed"},
		{Step: "scan", Status: "error", ErrorCount: 1, Errors: []string{"enhance blew up"}},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != false {
		t.Fatalf("a failed step must gate executionSuccessful=false")
	}
	notes, _ := inv["toolExecutionNotifications"].([]map[string]any)
	if len(notes) != 1 || noteText(t, notes[0]) != "step enhance: 1 unit error(s) — enhance blew up" {
		t.Fatalf("exactly the step's own notification, got %#v", inv["toolExecutionNotifications"])
	}
}

// A partial aggregate row alone (its partial step's file is gone) gates too.
func TestSarifPartialScanRowAloneGates(t *testing.T) {
	sarif := BuildSARIF(ReportData{StepReports: []StepReport{
		{Step: "parse", Status: "success"},
		{Step: "scan", Status: "partial"},
	}}, SARIFOptions{})
	inv := invocationOf(t, sarif)
	if inv["executionSuccessful"] != false {
		t.Fatalf("a partial scan row must gate executionSuccessful=false")
	}
	notes, _ := inv["toolExecutionNotifications"].([]map[string]any)
	if len(notes) != 1 || noteText(t, notes[0]) != "scan status: partial" {
		t.Fatalf("expected one scan-status notification, got %#v", inv["toolExecutionNotifications"])
	}
}
