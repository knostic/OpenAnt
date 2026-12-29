// Package output handles terminal output formatting.
package output

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/fatih/color"
	"github.com/knostic/open-ant-cli/internal/report"
	"github.com/knostic/open-ant-cli/internal/types"
)

var (
	bold   = color.New(color.Bold)
	green  = color.New(color.FgGreen, color.Bold)
	red    = color.New(color.FgRed, color.Bold)
	yellow = color.New(color.FgYellow, color.Bold)
	cyan   = color.New(color.FgCyan)
	dim    = color.New(color.Faint)
)

// PrintJSON outputs the raw JSON envelope to stdout.
func PrintJSON(envelope types.Envelope) {
	data, _ := json.MarshalIndent(envelope, "", "  ")
	fmt.Println(string(data))
}

// PrintError outputs an error message to stderr.
func PrintError(msg string) {
	red.Fprintf(os.Stderr, "Error: ")
	fmt.Fprintln(os.Stderr, msg)
}

// PrintErrors outputs multiple error messages to stderr.
func PrintErrors(errors []string) {
	for _, e := range errors {
		PrintError(e)
	}
}

// PrintSuccess outputs a success message.
func PrintSuccess(msg string) {
	green.Print("✓ ")
	fmt.Println(msg)
}

// PrintWarning outputs a warning message to stderr.
func PrintWarning(msg string) {
	yellow.Fprintf(os.Stderr, "Warning: ")
	fmt.Fprintln(os.Stderr, msg)
}

// PrintHeader outputs a section header.
func PrintHeader(msg string) {
	fmt.Println()
	bold.Println(msg)
	fmt.Println(strings.Repeat("─", len(msg)))
}

// PrintKeyValue outputs a key-value pair.
func PrintKeyValue(key, value string) {
	cyan.Printf("  %s: ", key)
	fmt.Println(value)
}

// stringIDs extracts the string ids from a decoded JSON list, skipping any
// non-string element (the usage envelope arrives as map[string]any).
func stringIDs(raw []any) []string {
	ids := make([]string, 0, len(raw))
	for _, u := range raw {
		if id, ok := u.(string); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// renderCostBlock prints the Cost line and the incompleteness detail lines —
// the one home for all three summary renderers. #598: an incomplete figure
// must never read as complete, and a $0 incomplete figure must not vanish
// the cost line entirely (the report renderer's old cost>0 gate did exactly
// that).
//
// There are TWO kinds of incompleteness and they are NOT interchangeable, so
// they get two labels and two lines — never one merged list:
//
//	unpriced_models        the model has NO pricing record. Its spend is
//	                       attributed $0, so the figure is a LOWER bound
//	                       (#216/#598). That direction IS knowable here.
//	unpriced_cache_models  the model IS priced; only its cache multipliers
//	                       are absent (#626). Its error DIRECTION depends on
//	                       the provider's field shape and is OPPOSITE for the
//	                       two shapes, so it is NOT knowable from this
//	                       envelope — see below.
//
// Merging them (the F661-2 shape) told the operator a priced model such as
// gpt-4o (input $2.50 / output $10.00) was "unpriced", and made a bounded
// over-estimate indistinguishable from an altogether missing figure.
//
// PR#661 hunt F1 — why the cache kind carries NO direction claim. The
// round-1 wording said "upper bound". That is true only for the INCLUSIVE
// provider field shapes (openai cached_tokens, google
// cached_content_token_count): those cached tokens are already inside the
// reported input count, so an absent multiplier bills them at the full input
// rate — an over-estimate. For the EXCLUSIVE shapes (anthropic/bedrock
// cache_read_input_tokens / cache_creation_input_tokens) the cached tokens
// are DISJOINT from input_tokens, so an absent multiplier contributes $0 and
// the figure is a LOWER bound. Executed against the shipped registry:
//
//	us.anthropic.claude-sonnet-4-6, 10k in / 1k out / 90k cache-read
//	formula $0.049500   real bill $0.079200   ratio 0.625
//
// All 11 bedrock records ship priced with no cache block and the bedrock
// adapter does emit the exclusive fields (it reuses anthropic.py's
// _response_to_unified), so "upper bound" was false for the whole bedrock
// census — an operator read "the bill is at most $0.0495" against a real
// $0.0792. The usage envelope carries no inclusion-shape discriminator, so
// this renderer states the CONDITION and that the figure may be under- or
// over-stated, and never a direction it cannot derive. (Surfacing the
// derived direction is a named follow-up: it needs a tri-state that survives
// the step-report, scan-report and resume hops.)
func renderCostBlock(usage map[string]any) {
	cost := floatFromAny(usage["total_cost_usd"])
	incomplete, _ := usage["cost_incomplete"].(bool)
	rawUnpriced, _ := usage["unpriced_models"].([]any)
	rawCacheUnpriced, _ := usage["unpriced_cache_models"].([]any)
	unpriced := stringIDs(rawUnpriced)
	cacheUnpriced := stringIDs(rawCacheUnpriced)

	// The cost label names the condition(s) that actually hold. The
	// pricing-absent wording is unchanged from #598 so that case renders
	// byte-identically to before.
	costLabel := "Cost"
	switch {
	case len(unpriced) > 0 && len(cacheUnpriced) > 0:
		costLabel = "Cost (incomplete — at least one model unpriced; " +
			"cache rates not configured)"
	case len(unpriced) > 0:
		costLabel = "Cost (incomplete — at least one model unpriced)"
	case len(cacheUnpriced) > 0:
		costLabel = "Cost (incomplete — cache rates not configured)"
	case incomplete:
		// cost_incomplete without either id list: keep the #598 promise
		// that an incomplete figure never reads as complete.
		costLabel = "Cost (incomplete — at least one model unpriced)"
	}
	PrintKeyValue(costLabel, fmt.Sprintf("$%.4f", cost))

	if len(unpriced) > 0 {
		PrintKeyValue("Unpriced models", strings.Join(unpriced, ", "))
	}
	if len(cacheUnpriced) > 0 {
		PrintKeyValue("Cache rates not configured",
			strings.Join(cacheUnpriced, ", ")+
				" (these models ARE priced; their cached traffic was not "+
				"priced at a cache rate, so this figure may be under- or "+
				"over-stated)")
	}
}

// renderTokensLine prints the token line for all three summary renderers —
// the one home, the renderCostBlock pattern.
//
// PR#661 hunt L1: the two summary renderers printed "N input / M output"
// only. On the EXCLUSIVE provider shapes (anthropic/bedrock) the cached
// tokens are a SEPARATE line item that is deliberately never folded into
// total_input_tokens — the uncached/cached split is the
// billing-reconciliation shape — so an anthropic run displayed "10000
// input" beside a cost covering 100000 tokens of real traffic, with the
// 90000 invisible. The typed UsageInfo and every JSON artifact carried the
// counts; nothing rendered them.
//
// Present-only PER FIELD, mirroring the Python envelope (core/schemas.py
// UsageInfo.to_dict) and the Go struct's omitempty: a run with no cache
// traffic prints the pre-#626 line byte-for-byte, and a READ-ONLY cache run
// does not assert a cache-write zero it never measured (the FIX-1 rule).
func renderTokensLine(usage map[string]any) {
	segments := []string{
		fmt.Sprintf("%d input", intFromAny(usage["total_input_tokens"])),
		fmt.Sprintf("%d output", intFromAny(usage["total_output_tokens"])),
	}
	if _, present := usage["total_cache_read_tokens"]; present {
		segments = append(segments, fmt.Sprintf("%d cache read",
			intFromAny(usage["total_cache_read_tokens"])))
	}
	if _, present := usage["total_cache_write_tokens"]; present {
		segments = append(segments, fmt.Sprintf("%d cache write",
			intFromAny(usage["total_cache_write_tokens"])))
	}
	PrintKeyValue("Tokens", strings.Join(segments, " / "))
}

// PrintScanSummary outputs a formatted summary of scan results.
func PrintScanSummary(data map[string]any) {
	metrics, ok := data["metrics"].(map[string]any)
	if !ok {
		return
	}

	PrintHeader("Scan Results")

	total := intFromAny(metrics["total"])
	vulnerable := intFromAny(metrics["vulnerable"])
	safe := intFromAny(metrics["safe"])
	unclear := intFromAny(metrics["inconclusive"])
	verified := intFromAny(metrics["verified"])
	falsePos := intFromAny(metrics["stage2_disagreed"])
	// #622: the protected split of the disagreed count — a correction to
	// protected-by-controls is NOT a false positive; without the companion
	// line the "eliminated" number silently shrinks when they split out.
	reclassifiedProtected := intFromAny(metrics["stage2_disagreed_protected"])

	PrintKeyValue("Total units analyzed", fmt.Sprintf("%d", total))

	if vulnerable > 0 {
		red.Printf("  Vulnerable: ")
		fmt.Printf("%d", vulnerable)
		if verified > 0 {
			fmt.Printf(" (%d verified)", verified)
		}
		fmt.Println()
	} else {
		green.Printf("  Vulnerable: ")
		fmt.Println("0")
	}

	PrintKeyValue("Safe", fmt.Sprintf("%d", safe))

	if unclear > 0 {
		yellow.Printf("  Unclear: ")
		fmt.Printf("%d\n", unclear)
	}

	if falsePos > 0 {
		PrintKeyValue("False positives eliminated", fmt.Sprintf("%d", falsePos))
	}
	if reclassifiedProtected > 0 {
		PrintKeyValue("Reclassified protected (verified protected-by-controls)",
			fmt.Sprintf("%d", reclassifiedProtected))
	}

	// Usage info
	if usage, ok := data["usage"].(map[string]any); ok {
		PrintHeader("Usage")
		renderCostBlock(usage)
		renderTokensLine(usage)
	}

	// Report paths
	if reports, ok := data["reports"].(map[string]any); ok {
		PrintHeader("Reports")
		if html, ok := reports["html_path"].(string); ok && html != "" {
			PrintKeyValue("HTML", html)
		}
		if csv, ok := reports["csv_path"].(string); ok && csv != "" {
			PrintKeyValue("CSV", csv)
		}
		if summary, ok := reports["summary_path"].(string); ok && summary != "" {
			PrintKeyValue("Summary", summary)
		}
	}

	fmt.Println()

	// Final verdict
	if vulnerable > 0 {
		red.Printf("⚠ Found %d vulnerabilit", vulnerable)
		if vulnerable == 1 {
			red.Println("y")
		} else {
			red.Println("ies")
		}
	} else {
		green.Println("✓ No vulnerabilities found")
	}
}

// PrintParseSummary outputs a formatted summary of parse results.
func PrintParseSummary(data map[string]any) {
	PrintHeader("Parse Results")
	if lang, ok := data["language"].(string); ok {
		PrintKeyValue("Language", lang)
	}
	if level, ok := data["processing_level"].(string); ok {
		PrintKeyValue("Processing level", level)
	}
	if units := intFromAny(data["units_count"]); units > 0 {
		PrintKeyValue("Units extracted", fmt.Sprintf("%d", units))
	}
	if path, ok := data["dataset_path"].(string); ok {
		PrintKeyValue("Output", path)
	}
	fmt.Println()
}

// PrintAnalyzeSummary outputs a formatted summary of analysis results.
func PrintAnalyzeSummary(data map[string]any) {
	metrics, ok := data["metrics"].(map[string]any)
	if !ok {
		return
	}

	PrintHeader("Analysis Results")
	total := intFromAny(metrics["total"])
	vulnerable := intFromAny(metrics["vulnerable"])
	bypassable := intFromAny(metrics["bypassable"])
	protected := intFromAny(metrics["protected"])
	safe := intFromAny(metrics["safe"])
	inconclusive := intFromAny(metrics["inconclusive"])
	errors := intFromAny(metrics["errors"])

	PrintKeyValue("Total units", fmt.Sprintf("%d", total))

	combined := vulnerable + bypassable
	if combined > 0 {
		red.Printf("  Vulnerable: %d\n", combined)
	} else {
		green.Printf("  Vulnerable: 0\n")
	}
	PrintKeyValue("Protected", fmt.Sprintf("%d", protected))
	PrintKeyValue("Safe", fmt.Sprintf("%d", safe))
	if inconclusive > 0 {
		yellow.Printf("  Inconclusive: %d\n", inconclusive)
	}
	if errors > 0 {
		yellow.Printf("  Errors: %d\n", errors)
	}

	if path, ok := data["results_path"].(string); ok {
		PrintKeyValue("Output", path)
	}
	fmt.Println()
}

// PrintAnalyzeResult renders the summary for the `analyze` command's envelope
// data. When --verify chained into Stage 2, the Python backend returns a
// VerifyResult (which has no "metrics" key) instead of the AnalysisResult, so
// route to the verify summary — otherwise PrintAnalyzeSummary's missing-metrics
// early-return silently drops the entire Stage-2 outcome. If verification was
// requested but skipped (e.g. no --analyzer-output), the backend still returns
// an AnalysisResult with "metrics", so fall back to the analyze summary.
func PrintAnalyzeResult(data map[string]any, verify bool) {
	if _, hasMetrics := data["metrics"]; verify && !hasMetrics {
		PrintVerifySummary(data)
		return
	}
	PrintAnalyzeSummary(data)
}

// PrintReportSummary outputs a formatted summary of report generation.
func PrintReportSummary(data map[string]any) {
	PrintHeader("Report Generated")
	if format, ok := data["format"].(string); ok && format != "" {
		PrintKeyValue("Format", format)
	}
	if path, ok := data["output_path"].(string); ok && path != "" {
		PrintKeyValue("Output", path)
	}
	if path, ok := data["reskin_path"].(string); ok && path != "" {
		PrintKeyValue("Reskin", path)
	}
	if usage, ok := data["usage"].(map[string]any); ok {
		// #598: the report envelope's usage carries the incompleteness
		// metadata — render it (the old cost>0 gate vanished an
		// incomplete $0 entirely).
		renderCostBlock(usage)
	}
	fmt.Println()
}

// PrintEnhanceSummary outputs a formatted summary of enhancement results.
func PrintEnhanceSummary(data map[string]any) {
	PrintHeader("Enhancement Results")

	units := intFromAny(data["units_enhanced"])
	errors := intFromAny(data["error_count"])
	PrintKeyValue("Units enhanced", fmt.Sprintf("%d", units))
	if errors > 0 {
		yellow.Printf("  Errors: %d\n", errors)
	}

	if classifications, ok := data["classifications"].(map[string]any); ok {
		PrintHeader("Classifications")
		for cls, count := range classifications {
			PrintKeyValue(cls, fmt.Sprintf("%d", intFromAny(count)))
		}
	}

	if path, ok := data["enhanced_dataset_path"].(string); ok {
		PrintKeyValue("Output", path)
	}
	fmt.Println()
}

// PrintVerifySummary outputs a formatted summary of verification results.
func PrintVerifySummary(data map[string]any) {
	PrintHeader("Verification Results (Stage 2)")

	input := intFromAny(data["findings_input"])
	verified := intFromAny(data["findings_verified"])
	agreed := intFromAny(data["agreed"])
	disagreed := intFromAny(data["disagreed"])
	confirmed := intFromAny(data["confirmed_vulnerabilities"])
	// #622: the reclassification siblings ride the VerifyResult.to_dict
	// envelope — the companion lines keep "Disagreed (eliminated)" honest
	// (a protected-by-controls correction is not an eliminated false
	// positive, and an explicitly-unconfirmable one is not either).
	reclassifiedProtected := intFromAny(data["disagreed_protected"])
	reclassifiedInconclusive := intFromAny(data["disagreed_inconclusive"])

	PrintKeyValue("Findings input", fmt.Sprintf("%d", input))
	PrintKeyValue("Findings verified", fmt.Sprintf("%d", verified))

	if agreed > 0 {
		red.Printf("  Agreed (confirmed): %d\n", agreed)
	}
	if disagreed > 0 {
		green.Printf("  Disagreed (eliminated): %d\n", disagreed)
	}
	if reclassifiedProtected > 0 {
		green.Printf("  Reclassified protected (verified protected-by-controls): %d\n",
			reclassifiedProtected)
	}
	if reclassifiedInconclusive > 0 {
		yellow.Printf("  Reclassified inconclusive (explicitly unconfirmable): %d\n",
			reclassifiedInconclusive)
	}

	fmt.Println()
	if confirmed > 0 {
		red.Printf("⚠ %d confirmed vulnerabilit", confirmed)
		if confirmed == 1 {
			red.Println("y")
		} else {
			red.Println("ies")
		}
	} else {
		green.Println("✓ No confirmed vulnerabilities")
	}

	if path, ok := data["verified_results_path"].(string); ok {
		PrintKeyValue("Output", path)
	}
	fmt.Println()
}

// PrintDynamicTestSummary outputs a formatted summary of dynamic test results.
func PrintDynamicTestSummary(data map[string]any) {
	PrintHeader("Dynamic Test Results")

	tested := intFromAny(data["findings_tested"])
	confirmed := intFromAny(data["confirmed"])
	notReproduced := intFromAny(data["not_reproduced"])
	blocked := intFromAny(data["blocked"])
	inconclusive := intFromAny(data["inconclusive"])
	errors := intFromAny(data["errors"])

	PrintKeyValue("Findings tested", fmt.Sprintf("%d", tested))

	if confirmed > 0 {
		red.Printf("  Confirmed: %d\n", confirmed)
	}
	if notReproduced > 0 {
		green.Printf("  Not reproduced: %d\n", notReproduced)
	}
	if blocked > 0 {
		yellow.Printf("  Blocked: %d\n", blocked)
	}
	if inconclusive > 0 {
		yellow.Printf("  Inconclusive: %d\n", inconclusive)
	}
	if errors > 0 {
		red.Printf("  Errors: %d\n", errors)
	}

	if path, ok := data["results_json_path"].(string); ok {
		PrintKeyValue("Results", path)
	}
	fmt.Println()
}

// PrintPatchSummary outputs a formatted summary of a patch-trust run.
func PrintPatchSummary(data map[string]any) {
	PrintHeader("Patch Trust Report")

	// finding_id holds either a Finding id or a CVE id (backward-compatible
	// field reuse -- see core/patch.py's PatchStepResult); input_type
	// discriminates which, so the label printed here matches what's
	// actually in it instead of always saying "Finding".
	label := "Finding"
	if inputType, ok := data["input_type"].(string); ok && inputType == "cve" {
		label = "CVE"
	}
	if id, ok := data["finding_id"].(string); ok {
		PrintKeyValue(label, id)
	}
	if path, ok := data["trust_report_path"].(string); ok {
		PrintKeyValue("Report", path)
	}
	fmt.Println()
}

// PrintBuildOutputSummary outputs a formatted summary of pipeline output generation.
func PrintBuildOutputSummary(data map[string]any) {
	PrintHeader("Pipeline Output")

	findings := intFromAny(data["findings_count"])
	PrintKeyValue("Findings included", fmt.Sprintf("%d", findings))

	if path, ok := data["pipeline_output_path"].(string); ok {
		PrintKeyValue("Output", path)
	}
	fmt.Println()
}

// notAnalyzedFromEnvelope reads the ANALYZE step's not-analyzed census out
// of the scan envelope (`data.step_reports[].summary.not_analyzed`, the
// shape `ScanResult.to_dict()` already ships) and renders it with the one
// renderer every other Go surface uses — report.StepReport.
// NotAnalyzedDetails. Every layer is type-asserted: a missing, hand-edited
// or wrongly-shaped envelope yields "" and prints nothing, never a
// fabricated count. The analyze row is the authority (the Python side
// copies that census onto the synthetic `scan` row too; taking the analyze
// row keeps the terminal to ONE statement of the figure).
func notAnalyzedFromEnvelope(data map[string]any) string {
	steps, ok := data["step_reports"].([]any)
	if !ok {
		return ""
	}
	for _, raw := range steps {
		sr, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := sr["step"].(string); name != "analyze" {
			continue
		}
		summary, ok := sr["summary"].(map[string]any)
		if !ok {
			continue
		}
		census, ok := summary["not_analyzed"].(map[string]any)
		if !ok {
			continue
		}
		return report.StepReport{NotAnalyzed: census}.NotAnalyzedDetails()
	}
	return ""
}

// PrintScanSummaryV2 outputs a formatted summary of scan results using the
// updated pipeline output schema (Phase 9+).
func PrintScanSummaryV2(data map[string]any) {
	metrics, ok := data["metrics"].(map[string]any)
	if !ok {
		// Fall back to legacy format
		PrintScanSummary(data)
		return
	}

	PrintHeader("Scan Results")

	// Mode line: surfaces incremental-scan range so the user sees
	// "what was compared" without diving into pipeline_output.json.
	if diff, ok := data["diff"].(map[string]any); ok && diff != nil {
		if mode, _ := diff["mode"].(string); mode == "incremental" {
			base := shortSHA8(diff["base_sha"])
			head := shortSHA8(diff["head_sha"])
			unitsIn := intFromAny(diff["units_in_diff"])
			unitsTotal := intFromAny(diff["units_total_parsed"])
			modeLine := fmt.Sprintf("Incremental (%s..%s, %d/%d units)", base, head, unitsIn, unitsTotal)
			PrintKeyValue("Mode", modeLine)
		} else {
			PrintKeyValue("Mode", "Full")
		}
	}

	total := intFromAny(metrics["total"])
	vulnerable := intFromAny(metrics["vulnerable"])
	bypassable := intFromAny(metrics["bypassable"])
	protected := intFromAny(metrics["protected"])
	safe := intFromAny(metrics["safe"])
	inconclusive := intFromAny(metrics["inconclusive"])
	errors := intFromAny(metrics["errors"])
	verified := intFromAny(metrics["verified"])

	PrintKeyValue("Total units analyzed", fmt.Sprintf("%d", total))

	// #718 B1 (the PR#890 review catch): the not-analyzed census, beside
	// the coverage number it qualifies. "Total units analyzed: N" alone
	// made a scan that dropped units (the diff filter, --limit truncation,
	// the per-reason error buckets) read IDENTICAL to a scan of N units
	// analyzed in full — the issue's own falsifier, on the terminal the
	// operator actually watches. The counts already ride the envelope
	// (ScanResult.to_dict carries step_reports, whose analyze row carries
	// summary.not_analyzed), so this is a RENDERER line, not new plumbing,
	// and it reuses the SAME renderer the HTML rows and the SARIF
	// notifications use so the three can never disagree. Present-only: a
	// fully-analyzed scan prints nothing (the #602 contract).
	if d := notAnalyzedFromEnvelope(data); d != "" {
		yellow.Printf("  ⚠ %s\n", d)
	}

	// #323: the reachability advisory, in the Scan Results section (wave r1:
	// it landed under Output Files before — a coverage number beside the
	// report paths, not beside the unit counts). The blackout warning
	// previously reached only an artifact field + an LLM instruction; the
	// terminal never said anything, so a blacked-out scan looked like a
	// small clean run. Deterministic (printed from the envelope's block).
	// The reduction uses the envelope's OWN float — the integer recompute
	// truncated (wave r1: 2/3 printed 34%, the artifacts said 33.3%).
	if reach, ok := data["reachability"].(map[string]any); ok && reach != nil {
		reachable := intFromAny(reach["reachable_units"])
		original := intFromAny(reach["original_units"])
		if original > 0 {
			// the envelope's OWN float when present (the exact figure the
			// artifacts print); the recompute is only the fallback for a
			// hand-built map without it.
			pct := float64(100*original-100*reachable) / float64(original)
			if f, ok := reach["reachability_reduction_percentage"].(float64); ok {
				pct = f
			}
			PrintKeyValue("Reachability", fmt.Sprintf(
				"%d of %d units in scope (%.1f%% reduction)", reachable, original, pct))
		} else {
			PrintKeyValue("Reachability", fmt.Sprintf("%d units in scope", reachable))
		}
		if warns, ok := reach["reachability_warnings"].([]any); ok {
			for _, wn := range warns {
				if s, ok := wn.(string); ok && s != "" {
					yellow.Printf("  ⚠ %s\n", s)
				}
			}
		}
	}

	combined := vulnerable + bypassable
	if combined > 0 {
		red.Printf("  Vulnerable: %d\n", combined)
	} else {
		green.Printf("  Vulnerable: 0\n")
	}
	PrintKeyValue("Protected", fmt.Sprintf("%d", protected))
	PrintKeyValue("Safe", fmt.Sprintf("%d", safe))
	if inconclusive > 0 {
		yellow.Printf("  Inconclusive: %d\n", inconclusive)
	}
	if errors > 0 {
		yellow.Printf("  Errors: %d\n", errors)
	}
	if verified > 0 {
		agreed := intFromAny(metrics["stage2_agreed"])
		disagreed := intFromAny(metrics["stage2_disagreed"])
		PrintKeyValue("Verified (Stage 2)", fmt.Sprintf("%d (%d agreed, %d disagreed)",
			verified, agreed, disagreed))
		// #622: the companion line states the split DISJOINTLY — the
		// reclassified figure is carved OUT of the disagreed count above,
		// so "of which" would wrongly imply a subset.
		if reclassifiedProtected := intFromAny(metrics["stage2_disagreed_protected"]); reclassifiedProtected > 0 {
			PrintKeyValue("Reclassified protected",
				fmt.Sprintf("%d (verified protected-by-controls; not counted in disagreed)",
					reclassifiedProtected))
		}
	}

	// Usage info
	if usage, ok := data["usage"].(map[string]any); ok {
		PrintHeader("Usage")
		renderCostBlock(usage)
		renderTokensLine(usage)
	}

	// Output paths
	PrintHeader("Output Files")
	if dir, ok := data["output_dir"].(string); ok {
		PrintKeyValue("Directory", dir)
	}
	if path, ok := data["pipeline_output_path"].(string); ok && path != "" {
		PrintKeyValue("Pipeline output", path)
	}
	if path, ok := data["summary_path"].(string); ok && path != "" {
		PrintKeyValue("Summary report", path)
	}

	// Skipped steps. #726: the reason rides every entry but an opt-out
	// (not_requested) — a step that FAILED and was continued past must not
	// read as a skip here any more than on the Python summary; and the
	// steps with no readable report are named, never silent.
	if skipped, ok := data["skipped_steps"].([]any); ok && len(skipped) > 0 {
		reasons, _ := data["skipped_step_reasons"].(map[string]any)
		names := make([]string, 0, len(skipped))
		for _, s := range skipped {
			name, ok := s.(string)
			if !ok {
				continue
			}
			reason, ok := reasons[name].(string)
			if !ok || reason == "" {
				reason = "skipped" // the Python summary's default (byte parity)
			}
			if reason == "not_requested" {
				names = append(names, name)
			} else {
				names = append(names, name+" ("+reason+")")
			}
		}
		if len(names) > 0 {
			dim.Printf("  Skipped: %s\n", strings.Join(names, ", "))
		}
	}
	if unknown, ok := data["steps_unknown"].([]any); ok && len(unknown) > 0 {
		names := make([]string, 0, len(unknown))
		for _, s := range unknown {
			if name, ok := s.(string); ok {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			yellow.Printf("  Unknown: %s (no readable step report)\n", strings.Join(names, ", "))
		}
	}
	// #726: the scan status is the worst step outcome — printed whenever it
	// is not a clean success, so a failed-and-continued step is visible
	// on this summary too (the Python summary prints the same line).
	if status, ok := data["scan_status"].(string); ok && status != "" && status != "success" {
		yellow.Printf("  Scan status: %s\n", status)
	}

	fmt.Println()

	// Final verdict
	if combined > 0 {
		red.Printf("⚠ Found %d vulnerabilit", combined)
		if combined == 1 {
			red.Println("y")
		} else {
			red.Println("ies")
		}
	} else {
		green.Println("✓ No vulnerabilities found")
	}
}

// PrintVersion outputs version info.
func PrintVersion(version, goVersion, pythonVersion string) {
	bold.Printf("openant ")
	fmt.Println(version)
	dim.Printf("  Go:     %s\n", goVersion)
	if pythonVersion != "" {
		dim.Printf("  Python: %s\n", pythonVersion)
	}
}

// intFromAny extracts an int from a JSON-decoded any value (which is float64).
func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

// shortSHA8 returns the first 8 characters of a SHA from a JSON-decoded
// string field. Returns "?" for missing/empty input so the rendered Mode
// line never looks malformed.
func shortSHA8(v any) string {
	s, _ := v.(string)
	if len(s) >= 8 {
		return s[:8]
	}
	if s == "" {
		return "?"
	}
	return s
}

// floatFromAny extracts a float64 from a JSON-decoded any value.
func floatFromAny(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	default:
		return 0
	}
}
