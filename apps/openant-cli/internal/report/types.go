// Package report provides HTML report generation from pre-computed data.
package report

import (
	"fmt"
	"github.com/knostic/open-ant-cli/internal/remoteurl"
	"html/template"
	"sort"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"regexp"
)

// ReportData holds all pre-computed data needed to render the HTML overview report.
// This struct maps 1:1 to the JSON output of the Python `report-data` subcommand.
type ReportData struct {
	Title             string         `json:"title"`
	Timestamp         string         `json:"timestamp"`
	RepoName          string         `json:"repo_name"`
	CommitSHA         string         `json:"commit_sha"`
	Language          string         `json:"language"`
	RepoURL           string         `json:"repo_url"`
	TotalDurationS    float64        `json:"total_duration_seconds"`
	TotalCostUSD      float64        `json:"total_cost_usd"`
	Stats             Stats          `json:"stats"`
	UnitChart         ChartData      `json:"unit_chart"`
	FileChart         ChartData      `json:"file_chart"`
	RemediationHTML   string         `json:"remediation_html"`
	Findings          []Finding      `json:"findings"`
	FindingsByVerdict []FindingGroup `json:"findings_by_verdict"`
	StepReports       []StepReport   `json:"step_reports"`
	// #305: excluded languages reach the SARIF notifications.
	ExcludedLanguages []string   `json:"excluded_languages"`
	Categories        []Category `json:"categories"`
	Diff              *DiffInfo  `json:"diff,omitempty"`
}

// DiffInfo carries the incremental-scan range info to the report templates.
// Nil for full scans. Mirrors the "diff" block on pipeline_output.json,
// trimmed to the fields the templates actually render.
type DiffInfo struct {
	Mode             string `json:"mode"` // "incremental"
	BaseSHA          string `json:"base_sha"`
	HeadSHA          string `json:"head_sha"`
	Scope            string `json:"scope"`
	UnitsInDiff      int    `json:"units_in_diff"`
	UnitsTotalParsed int    `json:"units_total_parsed"`
	ChangedFiles     int    `json:"changed_files"`
	PRNumber         int    `json:"pr_number,omitempty"`
}

// IsIncremental reports whether this report is for an incremental scan.
// Templates check this to decide between the "full" and "incremental"
// header renderings.
func (d ReportData) IsIncremental() bool {
	return d.Diff != nil && d.Diff.Mode == "incremental"
}

// ShortBaseSHA returns the first 8 characters of the diff base SHA, or "".
func (d ReportData) ShortBaseSHA() string {
	if d.Diff == nil {
		return ""
	}
	if len(d.Diff.BaseSHA) > 8 {
		return d.Diff.BaseSHA[:8]
	}
	return d.Diff.BaseSHA
}

// ShortHeadSHA returns the first 8 characters of the diff head SHA, or "".
func (d ReportData) ShortHeadSHA() string {
	if d.Diff == nil {
		return ""
	}
	if len(d.Diff.HeadSHA) > 8 {
		return d.Diff.HeadSHA[:8]
	}
	return d.Diff.HeadSHA
}

// DiffRange returns the git-style "<base8>..<head8>" string, or "".
func (d ReportData) DiffRange() string {
	if d.Diff == nil {
		return ""
	}
	return d.ShortBaseSHA() + ".." + d.ShortHeadSHA()
}

// remediationPolicy is a strict allowlist for the LLM-authored remediation
// HTML. That text is generated from untrusted scanned-repo findings, so it is
// treated as hostile: only inert formatting tags survive — no scripts, event
// handlers, styles, images, SVG, forms, or embeds — and links may only be
// http(s). Without this, a malicious repo could inject <script>/onerror into
// the rendered report (served live by `openant serve` and by `report -f html`).
var remediationPolicy = func() *bluemonday.Policy {
	p := bluemonday.NewPolicy()
	p.AllowElements(
		"p", "br", "hr", "span", "blockquote",
		"ul", "ol", "li",
		"strong", "em", "b", "i", "u", "code", "pre", "kbd", "samp",
		"h1", "h2", "h3", "h4", "h5", "h6",
		"table", "thead", "tbody", "tr", "th", "td",
	)
	// #711: the finding cross-reference contract — the Python CLI
	// linkifies the model's #N finding references into
	// <a href="#finding-N" class="finding-ref">#N</a> (cli.py) and both
	// templates render the matching id="finding-N" anchors on the finding
	// <details>, but this policy allowed neither the class attribute nor
	// any fragment href, so bluemonday dropped the WHOLE anchor and the
	// .finding-ref rules styled nothing (PR #579's noted dead channel).
	// The agreed producer/consumer contract, allowed now — as narrowly as
	// the old surface: the class attribute on <a> accepts EXACTLY the
	// finding-ref value (any other class dies), and the href pattern
	// accepts the finding fragments ONLY as the new non-absolute surface.
	// The http(s) HALF of the pattern is deliberately prefix-shaped and
	// case-insensitive so bluemonday's own validURL — UNCHANGED from the
	// pre-#711 policy — keeps owning the http(s) value as before: its
	// TrimSpace + url.Parse (which lowercases the scheme) + the
	// entity-escaping serializer tolerated uppercase schemes,
	// whitespace-padded values, and apostrophe/quote-bearing URLs, and an
	// earlier fully-anchored pattern here silently demoted exactly those
	// legitimate links to plain text (the r1-B1 executed regression).
	// The whitespace class matches validURL's TrimSpace (strings.TrimSpace
	// strips every unicode.IsSpace rune — the r2-F1 residual: the earlier
	// ASCII-only `\s` class demoted NBSP/\v/U+0085/U+2028/U+3000-led
	// hrefs the old policy accepted). The FRAGMENT half is strictly
	// anchored (#finding-N, digits only, end-of-value) — the narrowing
	// that keeps AllowRelativeURLs from admitting any other non-absolute URL:
	// page2.html, ../x, //evil.com, #top, and every off-shaped fragment
	// fail the pattern and die, and javascript: and every other scheme
	// still die at validURL's scheme allowlist.
	p.AllowAttrs("class").Matching(regexp.MustCompile(
		"^finding-ref$")).OnElements("a")
	p.AllowAttrs("href").Matching(regexp.MustCompile(
		`^(?i:[\s\v\x{85}\p{Z}]*https?:)|^#finding-[0-9]+$`)).OnElements("a")
	p.AllowURLSchemes("http", "https")
	p.AllowRelativeURLs(true)
	p.RequireNoReferrerOnLinks(true)
	p.AddTargetBlankToFullyQualifiedLinks(true)
	return p
}()

// SafeRemediation sanitizes the LLM-authored remediation HTML against a strict
// allowlist, then returns it as template.HTML so html/template does not
// re-escape the now-safe markup.
func (d ReportData) SafeRemediation() template.HTML {
	return template.HTML(remediationPolicy.Sanitize(d.RemediationHTML))
}

// FormatDuration returns TotalDurationS as a human-readable string
// like "1d 2h 3m 4s", omitting leading zero components.
func (d ReportData) FormatDuration() string {
	total := int(d.TotalDurationS)
	if total <= 0 {
		return ""
	}
	days := total / 86400
	hours := (total % 86400) / 3600
	mins := (total % 3600) / 60
	secs := total % 60

	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if mins > 0 {
		parts = append(parts, fmt.Sprintf("%dm", mins))
	}
	if secs > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%ds", secs))
	}
	return strings.Join(parts, " ")
}

// FormatTotalCost returns TotalCostUSD as "$X.XX", or "-" if zero.
func (d ReportData) FormatTotalCost() string {
	if d.TotalCostUSD <= 0 {
		return "-"
	}
	return fmt.Sprintf("$%.2f", d.TotalCostUSD)
}

// ShortCommit returns the first 10 characters of CommitSHA, or empty.
func (d ReportData) ShortCommit() string {
	if len(d.CommitSHA) > 10 {
		return d.CommitSHA[:10]
	}
	return d.CommitSHA
}

// FileURL constructs a browseable URL for a file path in the repo.
// Returns empty string if repo URL or commit SHA is missing.
func (d ReportData) FileURL(filePath string) string {
	if d.RepoURL == "" || d.CommitSHA == "" {
		return ""
	}
	// #568: normalize defensively — an artifact (or a caller) may carry a
	// raw remote form (scp/credential-bearing); the render boundary never
	// persists or leaks it.
	base := remoteurl.Normalize(d.RepoURL)
	base = strings.TrimSuffix(base, ".git")
	if base == "" {
		return ""
	}
	return base + "/blob/" + d.CommitSHA + "/" + filePath
}

// BrowseURL returns the normalized browse form of the repo URL — the #568
// render-boundary contract: a raw remote (scp-form, credential-bearing)
// never reaches a rendered link. Returns "" when the URL cannot be
// normalized safely (the honest absence).
func (d ReportData) BrowseURL() string {
	return remoteurl.Normalize(d.RepoURL)
}

// HasStepReports returns true if there are step reports to display.
func (d ReportData) HasStepReports() bool {
	return len(d.StepReports) > 0
}

// HasFindings returns true if there are findings to display.
func (d ReportData) HasFindings() bool {
	return len(d.Findings) > 0
}

// HasFindingGroups returns true if there are grouped findings to display.
func (d ReportData) HasFindingGroups() bool {
	return len(d.FindingsByVerdict) > 0
}

// Stats holds the summary statistics for the report header cards.
type Stats struct {
	TotalUnits int `json:"total_units"`
	TotalFiles int `json:"total_files"`
	Vulnerable int `json:"vulnerable"`
	Bypassable int `json:"bypassable"`
	Secure     int `json:"secure"`
}

// ChartData holds the data for a Chart.js pie chart.
type ChartData struct {
	Labels []string `json:"labels"`
	Data   []int    `json:"data"`
	Colors []string `json:"colors"`
}

// FindingGroup holds findings grouped by verdict for collapsible sections.
type FindingGroup struct {
	Verdict       string            `json:"verdict"`
	VerdictColor  string            `json:"verdict_color"`
	Count         int               `json:"count"`
	OpenByDefault bool              `json:"open_by_default"`
	Findings      []Finding         `json:"findings"`
	Subgroups     []FindingSubgroup `json:"subgroups"`
	HasSubgroups  bool              `json:"has_subgroups"`
}

// FindingSubgroup holds findings within a verdict group, sub-grouped by
// dynamic test outcome (e.g. "Confirmed", "Test error", "Not tested").
type FindingSubgroup struct {
	Label    string    `json:"label"`
	Findings []Finding `json:"findings"`
}

// Finding represents a single finding row in the report table.
type Finding struct {
	Number             int    `json:"number"`
	Verdict            string `json:"verdict"`
	VerdictColor       string `json:"verdict_color"`
	File               string `json:"file"`
	Function           string `json:"function"`
	AttackVector       string `json:"attack_vector"`
	Analysis           string `json:"analysis"`
	DynamicTestStatus  string `json:"dynamic_test_status"`
	DynamicTestDetails string `json:"dynamic_test_details"`
	// #305: the parsers emit start_line in primary_origin and it survived
	// enhancement — it was dropped at the report boundary. Threaded so the
	// SARIF region can anchor the alert to the real row (0 = unknown: emit
	// no region, never a synthetic line).
	StartLine int `json:"start_line"`
	// #215: a rankable severity (critical/high/medium/low; empty = unknown
	// — old artifacts) + its provenance (model | derived).
	Severity       string `json:"severity"`
	SeveritySource string `json:"severity_source"`
	// #745: the delegation-dismissed SAFE row's followable edge. The
	// concern went elsewhere: Scope names the analysis scoping
	// (function_local — the pipeline assembles each unit as "ANALYZE THIS
	// FUNCTION ONLY"), DeferredTo carries the unit's dataset call edges in
	// BOTH directions (the corpus's delegations go UP — "the risk exists at
	// the callers" — and DOWN — "the dangerous operation lives in a
	// helper this unit calls"), the same ids the result rows key on), and
	// DeferredRowless names the deferred units with NO result row (pruned
	// by the reachability pass or never analyzed — the evaporation case,
	// distinguishable from an examined-and-safe one). Empty on non-safe
	// verdicts: the concern is in the row's own function.
	Scope           string   `json:"scope"`
	DeferredTo      []string `json:"deferred_to"`
	DeferredRowless []string `json:"deferred_rowless"`
}

// SeverityColor returns the badge color for the severity. Unknown values
// fall back to the neutral gray (the badge itself is conditional on
// Severity being one of the canonical labels).
func (f Finding) SeverityColor() string {
	switch f.Severity {
	case "critical":
		return "#721c24"
	case "high":
		return "#dc3545"
	case "medium":
		return "#fd7e14"
	case "low":
		return "#6c757d"
	}
	return "#6c757d"
}

// HasDynamicTest returns true if this finding has dynamic test results.
func (f Finding) HasDynamicTest() bool {
	return f.DynamicTestStatus != ""
}

// DynamicTestColor returns a color for the dynamic test status badge.
func (f Finding) DynamicTestColor() string {
	switch f.DynamicTestStatus {
	case "CONFIRMED":
		return "#dc3545"
	case "NOT_REPRODUCED":
		return "#28a745"
	case "BLOCKED":
		return "#28a745"
	case "ERROR":
		return "#6c757d"
	case "INCONCLUSIVE":
		return "#fd7e14"
	default:
		return "#6c757d"
	}
}

// IsHighSeverity returns true for vulnerable/bypassable findings,
// used to auto-open their <details> accordion in the HTML report.
func (f Finding) IsHighSeverity() bool {
	switch f.Verdict {
	case "vulnerable", "bypassable":
		return true
	default:
		return false
	}
}

// StepReport holds display-ready data for a pipeline step.
type StepReport struct {
	Step      string `json:"step"`
	Duration  string `json:"duration"`
	Cost      string `json:"cost"`
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
	// #305: the degradation channel — per-step failures and the
	// disambiguated skip reason, threaded by the report-data projection so
	// the SARIF invocations block (and any honest CI gate) can see them.
	ErrorCount    int      `json:"error_count"`
	Errors        []string `json:"errors"`
	SkippedReason string   `json:"skipped_reason"`
	// #700: the diagnostic channel — the cost-incompleteness marker (the
	// #216/#605 keys from the step report's token_usage, so an incomplete
	// mixed-cost step never renders as a plain "$0.25 / success") and the
	// discovery/skip counters. All threaded PRESENT-ONLY by the Python
	// projection (a clean step's JSON stays byte-identical) — the omitempty
	// tags keep the Go re-marshal honest for absent keys.
	CostIncomplete            bool     `json:"cost_incomplete,omitempty"`
	UnpricedModels            []string `json:"unpriced_models,omitempty"`
	UnpricedCacheModels       []string `json:"unpriced_cache_models,omitempty"`
	AccountingError           bool     `json:"accounting_error,omitempty"`
	SignalsSkippedUnknownUnit int      `json:"signals_skipped_unknown_unit,omitempty"`
	UnitsNewlyReachable       int      `json:"units_newly_reachable,omitempty"`
	// #600: the display-ready per-language segments, composed and SORTED
	// by the Python projection (the row's own convention) — Go joins in
	// order and sorts nothing.
	ExcludedDirectories []string `json:"excluded_directories,omitempty"`
	// #718: the not-analyzed census — the per-reason counts of the units
	// the analyze phase did NOT analyze (the diff/exploitable/limit drops,
	// the per-reason error breakdown, the no-verdict bucket). Threaded
	// PRESENT-ONLY by the Python projection; a fully-analyzed scan's row
	// stays byte-identical. The map shape carries the census's own
	// classes: the flat counts (diff_filter/limit/incomplete), the
	// exploitable_filter {count, unclassified} object, and the errors
	// breakdown — rendered as the reason line, never summed into a
	// verdict.
	NotAnalyzed map[string]any `json:"not_analyzed,omitempty"`
}

// StatusColor returns a Tailwind text color class based on step status.
func (s StepReport) StatusColor() string {
	switch s.Status {
	case "success":
		return "text-green-400"
	case "error":
		return "text-red-400"
	case "partial":
		// #700 (the orphaned #376/#285 follow-up, landed): the Python
		// writer degrades a step to "partial" (step_report.py — errors,
		// a positive error_count, or incomplete units), and the default
		// arm rendered it GRAY beside genuinely skipped steps.
		// text-orange-500 — the class IS in the vendored report.css (a
		// yellow arm would NOT be; the class-coverage test enforces the
		// pairing). NOTE: the tailwind recipe scans this file — a class
		// token in a COMMENT lands in the regenerated CSS (the #700 CI
		// catch: name the absent class in prose, never as the literal
		// token).
		return "text-orange-500"
	default:
		return "text-gray-400"
	}
}

// UnpricedModelsTitle builds the tooltip attribution for the
// incompleteness label — the WHICH-MODEL disclosure (#216's
// name-the-model, extended to both kinds, F1 of the #700 r1 review):
// a cache-only incompleteness names its model under the cache kind, the
// #605 sentinel names its CAUSE (the accounting error), and the two RIDE
// TOGETHER on the production combo shapes (PR#661 F5: a healthy END
// snapshot's unpriced ids SURVIVE the sentinel — step_report.py:178-184
// writes accounting_error + the ids; the reader needs BOTH facts, fable
// r2's F-A). Only a model-less, sentinel-less shape degrades to the
// honest unattributable marker — never an empty "unpriced: " tail.
func (s StepReport) UnpricedModelsTitle() string {
	var parts []string
	if len(s.UnpricedModels) > 0 {
		parts = append(parts, "unpriced: "+strings.Join(s.UnpricedModels, ", "))
	}
	if len(s.UnpricedCacheModels) > 0 {
		parts = append(parts, "cache-unpriced: "+strings.Join(s.UnpricedCacheModels, ", "))
	}
	if s.AccountingError {
		parts = append(parts, "accounting error (the cost delta is unavailable)")
	}
	if len(parts) > 0 {
		return "cost incomplete — " + strings.Join(parts, "; ")
	}
	return "cost incomplete: unattributable (no model ids)"
}

// DiagnosticDetails composes the step row's detail line: the #602/#798
// skip counter, the #602 newly-reachable decomposition, and the #600
// discovery exclusions PER LANGUAGE (never a cross-language total — the
// flat count measures prune observations). Every segment is present-only;
// a clean step composes the empty string and the template renders an
// empty cell.
func (s StepReport) DiagnosticDetails() string {
	var parts []string
	if s.SignalsSkippedUnknownUnit > 0 {
		parts = append(parts, fmt.Sprintf("%d signals skipped (unknown unit)", s.SignalsSkippedUnknownUnit))
	}
	if s.UnitsNewlyReachable > 0 {
		parts = append(parts, fmt.Sprintf("%d newly reachable", s.UnitsNewlyReachable))
	}
	if len(s.ExcludedDirectories) > 0 {
		parts = append(parts, "excluded dirs: "+strings.Join(s.ExcludedDirectories, ", "))
	}
	// #718: the not-analyzed census — the reason counts render on the row
	// (a skipped-units scan must never read identical to a fully-analyzed
	// one on ANY surface)
	if d := s.NotAnalyzedDetails(); d != "" {
		parts = append(parts, d)
	}
	return strings.Join(parts, " · ")
}

// NotAnalyzedDetails composes the census line: "not analyzed: diff_filter
// 3 · exploitable_filter 5 (2 unclassified) · limit 2 · errors: quota 4,
// rate_limit 1 · incomplete 2". The classes render in the census's own
// order; the map[string]any shape carries flat ints, the
// exploitable_filter {count, unclassified} object, and the errors
// breakdown — every non-conforming value is skipped (a hostile row never
// fabricates a count). Deterministic: the errors breakdown renders
// SORTED (the projection's own convention — Go joins, sorts nothing
// except this one map whose Python-side order is not guaranteed).
func (s StepReport) NotAnalyzedDetails() string {
	if len(s.NotAnalyzed) == 0 {
		return ""
	}
	var parts []string
	if v, ok := s.NotAnalyzed["diff_filter"].(float64); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("diff_filter %d", int(v)))
	}
	if cls, ok := s.NotAnalyzed["exploitable_filter"].(map[string]any); ok {
		if c, ok := cls["count"].(float64); ok && c > 0 {
			detail := fmt.Sprintf("exploitable_filter %d", int(c))
			if u, ok := cls["unclassified"].(float64); ok && u > 0 {
				detail += fmt.Sprintf(" (%d unclassified)", int(u))
			}
			parts = append(parts, detail)
		}
	}
	if v, ok := s.NotAnalyzed["limit"].(float64); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("limit %d", int(v)))
	}
	if errs, ok := s.NotAnalyzed["errors"].(map[string]any); ok && len(errs) > 0 {
		keys := make([]string, 0, len(errs))
		for k, v := range errs {
			if c, ok := v.(float64); ok && c > 0 {
				keys = append(keys, fmt.Sprintf("%s %d", k, int(c)))
			}
		}
		if len(keys) > 0 {
			sort.Strings(keys)
			parts = append(parts, "errors: "+strings.Join(keys, ", "))
		}
	}
	if v, ok := s.NotAnalyzed["incomplete"].(float64); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("incomplete %d", int(v)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "not analyzed: " + strings.Join(parts, " · ")
}

// Category holds a verdict category description for the legend table.
type Category struct {
	Verdict     string `json:"verdict"`
	Color       string `json:"color"`
	Description string `json:"description"`
}
