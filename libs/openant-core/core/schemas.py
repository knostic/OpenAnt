"""
Output schemas for OpenAnt CLI.

All CLI commands produce a JSON envelope on stdout:
    { "status": "success|error", "data": {...}, "errors": [...] }

Human-readable progress goes to stderr.

Each pipeline step also writes a {step}.report.json file with
standardized metadata (timing, cost, inputs, outputs).
"""

import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

from utilities.file_io import write_json


# ---------------------------------------------------------------------------
# JSON Envelope
# ---------------------------------------------------------------------------

def success(data: dict) -> dict:
    """Create a success response envelope."""
    return {"status": "success", "data": data, "errors": []}


def error(message: str, data: dict | None = None, errors: list[str] | None = None) -> dict:
    """Create an error response envelope."""
    return {
        "status": "error",
        "data": data or {},
        "errors": errors or [message],
    }


# ---------------------------------------------------------------------------
# Result types for each command
# ---------------------------------------------------------------------------

@dataclass
class ParseResult:
    """Result of `open-ant parse`."""
    dataset_path: str
    analyzer_output_path: str | None = None
    units_count: int = 0
    language: str = "unknown"
    processing_level: str = "all"
    # --- multi-language (additive) -------------------------------------
    # `language` above stays scalar and means THE PRIMARY language: it is
    # serialized into JSON the Go CLI unmarshals, so widening its type would be
    # a cross-language breaking change. These fields sit beside it, following
    # the same convention as skipped_steps / skipped_step_reasons.
    languages: list = field(default_factory=list)
    language_stats: dict = field(default_factory=dict)
    per_language: dict = field(default_factory=dict)
    parse_errors: list = field(default_factory=list)
    # Languages detected but deliberately not scanned, with the reason.
    # Carried on the result so a coverage gap is inspectable after the fact,
    # not only visible in a stderr line that CI discards.
    excluded_languages: dict = field(default_factory=dict)
    # Which path supplied the application context: "threat_model" (a file in
    # the scanned repo), "repo_manual" (an OPENANT.json/OPENANT.md committed
    # by the scanned repo — #322: a distinct source so the provenance banner
    # discloses it), "generated" (the built-in LLM generator), or "none".
    # Recorded because a scan run under the WRONG security model looks
    # identical to a correct one unless the source is stated.
    context_source: str = "none"
    # #322: the manual-override exclusion volume + warnings (the R5 pattern:
    # stderr is discarded by CI; the artifact is the receipt). Carried when
    # context_source == "repo_manual".
    manual_exclusions: int | None = None
    manual_override_warnings: list = field(default_factory=list)
    # the OVERRIDE FILE that actually matched (OPENANT.json / .openant.md /
    # ...) — the banner names the file present in the repo, not a guess.
    manual_override_filename: str = ""

    @property
    def degraded(self) -> bool:
        """Whether any requested language failed to parse.

        Derived rather than stored so it cannot disagree with parse_errors.
        """
        return bool(self.parse_errors)

    def to_dict(self) -> dict:
        d = asdict(self)
        # ``degraded`` is a @property, which asdict() omits — include it explicitly so
        # the parse envelope carries it like ScanResult.to_dict does.
        d["degraded"] = self.degraded
        return d


@dataclass
class UsageInfo:
    """Token usage and cost summary."""
    total_calls: int = 0
    # #624: the completion count the records cover (a single-completion
    # record carries 1; a conversation record its billed turns). A STATED
    # additive-field decision — asdict means every RESULT ENVELOPE gains
    # the key (Go decoders ignore unknown keys; old artifacts read as 0).
    # Step reports and scan.report.json do NOT (their token_usage blocks
    # are field-picked from explicit key lists). Never in the cost formula
    # (pricing is token-only).
    total_turns: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    # #216: the cost figure is incomplete when any dispatched model had no
    # pricing record (tokens counted, dollars $0). Deterministic advisory —
    # flows into step reports and scan.report.json via tracking.get_usage.
    cost_incomplete: bool = False
    unpriced_models: list = field(default_factory=list)
    # #626: the cache line items. Cached and uncached input stay
    # separated; cache-unpriceable models keep the run incomplete.
    #
    # These do NOT follow the #624 always-present asdict decision: they are
    # PRESENT-ONLY in the serialized envelope (see to_dict below). The
    # FIELDS always exist, so typed consumers keep attribute access and the
    # 0/[] defaults; only the dict envelope omits what a run did not
    # measure. A run that used no cache therefore serializes byte-identically
    # to the pre-#626 shape, which is the discipline get_totals /
    # get_summary / the call record / the step snapshot already follow, and
    # which tests/patch/test_run_traced_wrapper.py:304 asserts by exact
    # dict equality on this very envelope.
    total_cache_read_tokens: int = 0
    total_cache_write_tokens: int = 0
    unpriced_cache_models: list = field(default_factory=list)

    #: the #626 cache keys, dropped from to_dict() when the run measured
    #: none of them (present-only). Per field, never all-or-nothing — a
    #: read-only cache run must not assert a cache_write of zero.
    _CACHE_ENVELOPE_KEYS = (
        "total_cache_read_tokens",
        "total_cache_write_tokens",
        "unpriced_cache_models",
    )

    def to_dict(self) -> dict:
        d = asdict(self)
        # present-only: a falsy cache line item was not measured, so the
        # envelope stays silent about it rather than claiming a zero.
        for k in self._CACHE_ENVELOPE_KEYS:
            if not d.get(k):
                d.pop(k, None)
        return d


@dataclass
class AnalysisMetrics:
    """Metrics from vulnerability analysis."""
    total: int = 0
    vulnerable: int = 0
    bypassable: int = 0
    inconclusive: int = 0
    protected: int = 0
    safe: int = 0
    errors: int = 0
    # Stage 2 metrics (optional)
    verified: int = 0
    stage2_agreed: int = 0
    stage2_disagreed: int = 0
    # #622: the protected split of stage2_disagreed — non-partition
    # telemetry beside stage2_agreed/stage2_disagreed (do NOT sum it into
    # any verdict-partition identity). The envelope carries only the
    # POST-fold ``protected``, so the Go display cannot derive the split
    # from existing fields — this field is the carrier (#510's inconclusive
    # sibling did not need one: ``inconclusive`` existed as a rendered
    # bucket; ``protected`` is pre-fold here).
    stage2_disagreed_protected: int = 0
    # PR #69 F5: findings whose Stage-2 verification could not COMPLETE
    # (degenerate path or adapter error). These are preserved Stage-1
    # potential vulnerabilities awaiting manual review — they must NOT be
    # folded into ``safe``.
    needs_review: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AnalyzeResult:
    """Result of `open-ant analyze`."""
    results_path: str
    metrics: AnalysisMetrics = field(default_factory=AnalysisMetrics)
    usage: UsageInfo = field(default_factory=UsageInfo)
    # #802: the kept-set delta — the prior run's checkpoint rows whose
    # units are not in this run's population, classified by prior verdict
    # (``core.checkpoint.build_resume_delta``'s block). PRESENT-ONLY in
    # to_dict: None (nothing dropped, or a fresh run) writes no key — the
    # delta is a WARNING-shaped surface, not a per-run field.
    resume_delta: dict | None = None
    # #718: the not-analyzed census (the incomplete-scan contract) —
    # PRESENT-ONLY: None (a fully-analyzed scan) writes no key, the same
    # contract as resume_delta. The classes: diff_filter /
    # exploitable_filter (with the unclassified sub-count) / limit /
    # errors (the #800 per-reason breakdown) / incomplete (the #293
    # no-verdict bucket).
    not_analyzed: dict | None = None

    def to_dict(self) -> dict:
        d = {
            "results_path": self.results_path,
            "metrics": self.metrics.to_dict(),
            "usage": self.usage.to_dict(),
        }
        if self.resume_delta:
            d["resume_delta"] = self.resume_delta
        if self.not_analyzed:
            d["not_analyzed"] = self.not_analyzed
        return d


@dataclass
class ReportResult:
    """Result of `open-ant report`."""
    output_path: str
    format: str = "html"
    usage: UsageInfo = field(default_factory=UsageInfo)

    def to_dict(self) -> dict:
        return {
            "output_path": self.output_path,
            "format": self.format,
            "usage": self.usage.to_dict(),
        }


@dataclass
class ScanResult:
    """Result of `open-ant scan` (all-in-one)."""
    output_dir: str
    dataset_path: str | None = None
    enhanced_dataset_path: str | None = None
    # #285: the scan-level status (worst per-step: error > partial > skipped
    # > success) and the aggregate errors — carried so the envelope / webui /
    # CLI consumers see a degraded scan without re-reading scan.report.json.
    scan_status: str = "success"
    scan_errors: list = field(default_factory=list)
    analyzer_output_path: str | None = None
    app_context_path: str | None = None
    results_path: str | None = None
    verified_results_path: str | None = None
    pipeline_output_path: str | None = None
    report_path: str | None = None
    summary_path: str | None = None
    dynamic_test_path: str | None = None
    units_count: int = 0
    language: str = "unknown"
    metrics: AnalysisMetrics = field(default_factory=AnalysisMetrics)
    usage: UsageInfo = field(default_factory=UsageInfo)
    step_reports: list = field(default_factory=list)
    skipped_steps: list = field(default_factory=list)
    # Disambiguated skip cause per skipped step. ADDITIVE / non-breaking:
    # `skipped_steps` stays a flat bare list of step names (telemetry consumers
    # read it). This map records WHY each step was skipped (e.g. 'verify' ->
    # 'no_candidates' for an auto-skip vs 'not_requested' for an opt-out).
    skipped_step_reasons: dict = field(default_factory=dict)

    # --- multi-language (additive) -------------------------------------
    # `language` above stays scalar and means THE PRIMARY language: it is
    # serialized into JSON the Go CLI unmarshals, so widening its type would be
    # a cross-language breaking change. These fields sit beside it, following
    # the same convention as skipped_steps / skipped_step_reasons.
    languages: list = field(default_factory=list)
    language_stats: dict = field(default_factory=dict)
    per_language: dict = field(default_factory=dict)
    parse_errors: list = field(default_factory=list)
    # Languages detected but deliberately not scanned, with the reason.
    # Carried on the result so a coverage gap is inspectable after the fact,
    # not only visible in a stderr line that CI discards.
    excluded_languages: dict = field(default_factory=dict)
    # Which path supplied the application context: "threat_model" (a file in
    # the scanned repo), "repo_manual" (an OPENANT.json/OPENANT.md committed
    # by the scanned repo — #322: a distinct source so the provenance banner
    # discloses it), "generated" (the built-in LLM generator), or "none".
    # Recorded because a scan run under the WRONG security model looks
    # identical to a correct one unless the source is stated.
    context_source: str = "none"
    # #322: the manual-override exclusion volume + warnings (the R5 pattern:
    # stderr is discarded by CI; the artifact is the receipt). Carried when
    # context_source == "repo_manual".
    manual_exclusions: int | None = None
    manual_override_warnings: list = field(default_factory=list)
    # the OVERRIDE FILE that actually matched (OPENANT.json / .openant.md /
    # ...) — the banner names the file present in the repo, not a guess.
    manual_override_filename: str = ""
    # #956: an OPENANT.md found and rejected ({"file", "reason"}) - carried even
    # though no override loaded, so the deliverable records the passed-over file
    ignored_override_files: list = field(default_factory=list)
    # Provenance for a repo-supplied threat model (context_source ==
    # "threat_model"). sha256 is over the raw file bytes so a scan can be tied
    # to the exact file that shaped it; None (never the empty-string hash) when
    # no threat model was loaded. permissive_warnings carries the previously
    # discarded warn_permissive_threat_model output so an over-permissive model
    # is visible in the artifact, not only on stderr.
    threat_model_sha256: str | None = None
    threat_model_warnings: list = field(default_factory=list)
    # #726: the confirmed-finding count before and after the report step's
    # dedup (both from pipeline_output.json's results block — one population)
    # — present-only in the envelope; None until the scan report rebuild
    # fills it (or when no pipeline output exists).
    vulnerable_counts: dict | None = None
    # #726: the steps whose report is missing, unreadable or off-vocabulary
    # (present-only; filled by the scan report rebuild).
    steps_unknown: list = field(default_factory=list)

    def metrics_stage(self) -> tuple[str, str]:
        """#726: which pipeline stage ``metrics`` counts, and the short label
        of ``metrics.vulnerable``. Derived from the run, never a constant:
        after a completed verify the scanner replaces ``metrics`` with the
        Stage-2 counts (``confirmed_vulnerabilities`` — vulnerable AND
        bypassable findings Stage 2 confirmed; ``bypassable`` folded to 0),
        so the same key counts different populations on a verified and an
        unverified scan. Returns ``(metrics_stage, vulnerable_count_stage)``.
        """
        if self.verified_results_path:
            return ("post-verify (Stage 2 confirmed findings: vulnerable and bypassable, "
                    "pre-dedup; the pre-verify analyze-stage counts were replaced)",
                    "post-verify (Stage-2 confirmed: vulnerable + bypassable, pre-dedup)")
        return ("analyze-stage verdict counts (pre-verify): metrics.vulnerable is the "
                "vulnerable-only, pre-dedup count; the confirmed finding count "
                "before/after the report step's dedup is pipeline_output.json "
                "results.vulnerable_before_dedup / results.vulnerable (see vulnerable_counts)",
                "analyze-stage (vulnerable-only, pre-verify, pre-dedup)")

    @property
    def degraded(self) -> bool:
        """Whether any requested language failed to parse.

        Derived rather than stored so it cannot disagree with parse_errors.
        """
        return bool(self.parse_errors)

    def to_dict(self) -> dict:
        return {
            "output_dir": self.output_dir,
            "scan_status": self.scan_status,
            "scan_errors": self.scan_errors,
            "dataset_path": self.dataset_path,
            "enhanced_dataset_path": self.enhanced_dataset_path,
            "analyzer_output_path": self.analyzer_output_path,
            "app_context_path": self.app_context_path,
            "results_path": self.results_path,
            "verified_results_path": self.verified_results_path,
            "pipeline_output_path": self.pipeline_output_path,
            "report_path": self.report_path,
            "summary_path": self.summary_path,
            "dynamic_test_path": self.dynamic_test_path,
            "units_count": self.units_count,
            "language": self.language,
            # #726: the stage label beside the count, and the cross-reference
            # to the post-dedup count when the report step produced one
            "metrics_stage": self.metrics_stage()[0],
            "vulnerable_count_stage": self.metrics_stage()[1],
            **({"vulnerable_counts": self.vulnerable_counts}
               if self.vulnerable_counts else {}),
            **({"steps_unknown": list(self.steps_unknown)}
               if self.steps_unknown else {}),
            "metrics": self.metrics.to_dict(),
            "usage": self.usage.to_dict(),
            "step_reports": self.step_reports,
            "skipped_steps": self.skipped_steps,
            "skipped_step_reasons": self.skipped_step_reasons,
            "languages": self.languages,
            "language_stats": self.language_stats,
            "per_language": self.per_language,
            "parse_errors": self.parse_errors,
            "excluded_languages": self.excluded_languages,
            "context_source": self.context_source,
            "threat_model_sha256": self.threat_model_sha256,
            "threat_model_warnings": self.threat_model_warnings,
            # #322 (wave r3): the manual-override receipt reaches the machine-
            # readable JSON envelope too (the R5 pattern — the threat-model
            # analogues above are here; the manual ones were dropped by this
            # hand-maintained dict). Present-only: None/empty stays absent.
            **({"manual_exclusions": self.manual_exclusions}
               if self.manual_exclusions is not None else {}),
            **({"manual_override_warnings": self.manual_override_warnings}
               if self.manual_override_warnings else {}),
            **({"manual_override_filename": self.manual_override_filename}
               if self.manual_override_filename else {}),
            # #956: the rejected-override note reaches the envelope present-only
            **({"ignored_override_files": self.ignored_override_files}
               if self.ignored_override_files else {}),
            "degraded": self.degraded,
        }


# ---------------------------------------------------------------------------
# Enhance result
# ---------------------------------------------------------------------------

@dataclass
class EnhanceResult:
    """Result of `open-ant enhance`."""
    enhanced_dataset_path: str
    units_enhanced: int = 0
    error_count: int = 0
    error_summary: dict = field(default_factory=dict)
    classifications: dict = field(default_factory=dict)
    # #611: the three-bucket identity's own fields — dropped before, the
    # step report's shape was recoverable only by summing classifications
    # (which omits errors by construction).
    incomplete_count: int = 0
    total_units: int = 0
    # #615: the degenerate-exit kind histogram (exit_kind's aggregate);
    # the empty dict = no incompletes (the present-only serialization)
    incomplete_summary: dict = field(default_factory=dict)
    usage: UsageInfo = field(default_factory=UsageInfo)
    # #802: the kept-set delta (``build_resume_delta``'s block) — same
    # shape + present-only semantics as AnalyzeResult's.
    resume_delta: dict | None = None
    # #724: the checkpoints NOT restored on this resume because the unit's
    # source body had changed (the units were re-enhanced) — present-only:
    # 0 serializes without the key (the agentic path's _summary.json
    # carries the same count as source_changed_not_restored).
    source_changed_not_restored: int = 0
    # #739: the selection mode a --limit run used, stamped AT THE SLICE
    # SITE over the population the slice actually selected from (the
    # #213 diff-selected subset when diff-mode annotated the dataset) —
    # present-only: an unlimited run serializes byte-identical to the
    # pre-#739 shape. Empty string = no limit ran.
    limit_mode: str = ""

    def to_dict(self) -> dict:
        result = {
            "enhanced_dataset_path": self.enhanced_dataset_path,
            "units_enhanced": self.units_enhanced,
            "error_count": self.error_count,
            "classifications": self.classifications,
            "usage": self.usage.to_dict(),
        }
        if self.error_summary:
            result["error_summary"] = self.error_summary
        result["incomplete_count"] = self.incomplete_count
        result["total_units"] = self.total_units
        if self.incomplete_summary:
            result["incomplete_summary"] = self.incomplete_summary
        if self.resume_delta:
            result["resume_delta"] = self.resume_delta
        if self.limit_mode:
            result["limit_mode"] = self.limit_mode
        if self.source_changed_not_restored:
            result["source_changed_not_restored"] = self.source_changed_not_restored
        return result


# ---------------------------------------------------------------------------
# Verify result
# ---------------------------------------------------------------------------

def verify_step_summary(result: "VerifyResult") -> dict:
    """The verify step-report summary (issue #300; twelve fields since #622).

    Shared by every construction site — core/scanner.py (the pipeline),
    openant/cli.py's chained analyze --verify, and standalone openant
    verify — so the sites cannot drift. The reconciliation counters bound:
    agreed + disagreed + disagreed_inconclusive + disagreed_protected +
    needs_review + error_count accounts for every findings_input finding
    except the disagreed-but-still-vulnerable case, which increments only
    confirmed_vulnerabilities (see core/verifier.py
    _count_verification_outcomes) — the counters are therefore a bound
    (<=), not exact equality. #509: ``disagreed_inconclusive`` is the
    disagreement arm whose corrected finding is ``inconclusive`` — the
    verifier could NOT confirm it, so it must never fold into ``safe``.
    #622: ``disagreed_protected`` is the sibling whose corrected finding is
    ``protected`` (protected-by-controls) — threaded to metrics.protected,
    never folded into ``safe``.
    """
    return {
        "findings_input": result.findings_input,
        "findings_verified": result.findings_verified,
        "agreed": result.agreed,
        "disagreed": result.disagreed,
        "disagreed_inconclusive": result.disagreed_inconclusive,
        # #622: the protected-correction sibling joins the shared summary
        # (and the reconciliation bound above).
        "disagreed_protected": result.disagreed_protected,
        # #681: the consistency-rewrite destinations — the display threads
        # them beside their #622 sibling so the surface agrees with the
        # scanner envelope (the three-surfaces-one-authority framing).
        "consistency_protected": result.consistency_protected,
        "consistency_safe": result.consistency_safe,
        "consistency_inconclusive": result.consistency_inconclusive,
        "confirmed_vulnerabilities": result.confirmed_vulnerabilities,
        "needs_review": result.needs_review,
        "error_count": result.error_count,
        "units_analyzed_total": result.units_analyzed_total,
        # downgraded/upgraded are NOT a partition of disagreed: agreed records
        # whose finding was rewritten by the consistency pass also count
        # direction, and a vulnerable->bypassable disagreement counts BOTH
        # confirmed_vulnerabilities and downgraded.
        "downgraded": result.downgraded,
        "upgraded": result.upgraded,
        # #621: the attacker-model descriptor the verify step actually used,
        # present-only (the step report is the carrier for the standalone
        # build-output/report lanes — the #600 discovery precedent). The
        # summary's server-rendered Methodology reads it verbatim.
        **({"attacker_model": result.attacker_model}
           if getattr(result, "attacker_model", None) else {}),
    }


@dataclass
class VerifyResult:
    """Result of `open-ant verify`."""
    verified_results_path: str
    findings_input: int = 0
    findings_verified: int = 0
    agreed: int = 0
    disagreed: int = 0
    # #509: disagreements whose corrected finding is ``inconclusive`` —
    # the verifier explicitly could NOT confirm the finding. Counted
    # separately so the scanner threads them into ``inconclusive`` and
    # they never fold into ``safe`` (the ->inconclusive arm of the
    # #374/#381 family).
    disagreed_inconclusive: int = 0
    # #622: disagreements whose corrected finding is ``protected`` —
    # protected-by-controls, materially different from inherently-safe
    # code. Counted separately so the scanner threads them into
    # ``protected`` and they never fold into ``safe`` (the ->protected
    # sibling of the #509/#510 inconclusive arm).
    disagreed_protected: int = 0
    # #681: agreed rows the post-batch CONSISTENCY pass rewrote (the
    # volunteered findings_to_update class) — bucketed by destination so
    # the scanner envelope folds them (the recount already counted them
    # by their final finding; the envelope was the outlier surface).
    consistency_protected: int = 0
    consistency_safe: int = 0
    consistency_inconclusive: int = 0
    # #744 (the r1-F1 fix): the escalated rows (origin inconclusive,
    # admitted by stage2_candidates) whose Stage-2 adjudication MOVED them
    # out of inconclusive — the scanner envelope retires their Stage-1
    # inconclusive count by exactly this (the sum-to-total partition).
    escalated_inconclusive_moved: int = 0
    # #743: the SAFE-disagreement rows (origin safe, admitted by
    # stage2_candidates' classification arm) whose Stage-2 adjudication
    # MOVED them out of safe — the envelope retires their Stage-1 safe
    # count by exactly this (the same partition).
    escalated_safe_moved: int = 0
    confirmed_vulnerabilities: int = 0
    # PR #69 F5: findings whose Stage-2 verification could not COMPLETE
    # (degenerate path or adapter error). Counted separately so the scanner
    # never folds them into ``safe``.
    needs_review: int = 0
    error_count: int = 0
    # #302: Stage 2's SCOPE — the denominator (all analyzed units; only
    # Stage-1 positives enter) and the direction of its changes
    # (structurally one-way: a Stage-1 negative is never re-examined, so
    # no upgrade path exists for it). Persisted so the artifacts state
    # "adjudicated N of M" instead of implying whole-codebase adjudication.
    units_analyzed_total: int = 0
    downgraded: int = 0
    upgraded: int = 0
    usage: UsageInfo = field(default_factory=UsageInfo)
    # #621: the attacker-model descriptor the verification actually used,
    # stamped at verify time by the same selector the prompts consume (the
    # summary's server-rendered Methodology reads it verbatim). None on the
    # zero-findings early return and every path that never ran verification.
    attacker_model: dict | None = None

    def step_summary(self) -> dict:
        """The verify step-report summary (issue #300): the shared
        construction every site uses (twelve fields since #622)."""
        return verify_step_summary(self)

    def to_dict(self) -> dict:
        d = {
            "verified_results_path": self.verified_results_path,
            "findings_input": self.findings_input,
            "findings_verified": self.findings_verified,
            "agreed": self.agreed,
            "disagreed": self.disagreed,
            # #622: BOTH reclassification siblings join the envelope — this
            # dict is the Go "Disagreed (eliminated)" display's source
            # (cli.py's two envelopes -> PrintVerifySummary); an omitted
            # sibling makes the companion lines unrenderable and the
            # "eliminated" number silently narrower than its parts.
            "disagreed_inconclusive": self.disagreed_inconclusive,
            "disagreed_protected": self.disagreed_protected,
            "consistency_protected": self.consistency_protected,
            "consistency_safe": self.consistency_safe,
            "consistency_inconclusive": self.consistency_inconclusive,
            "confirmed_vulnerabilities": self.confirmed_vulnerabilities,
            "needs_review": self.needs_review,
            "error_count": self.error_count,
            "units_analyzed_total": self.units_analyzed_total,
            "downgraded": self.downgraded,
            "upgraded": self.upgraded,
            "usage": self.usage.to_dict(),
        }
        # #653: the standalone-verify stdout envelope's source — carry the
        # attacker_model present-only exactly like verify_step_summary
        # (the shared construction, line 387): an omitted key drops the
        # methodology line from the standalone lane the shared lane keeps.
        if self.attacker_model:
            d["attacker_model"] = self.attacker_model
        return d


# ---------------------------------------------------------------------------
# Dynamic test result
# ---------------------------------------------------------------------------

@dataclass
class DynamicTestStepResult:
    """Result of `open-ant dynamic-test`."""
    results_json_path: str
    results_md_path: str | None = None
    findings_tested: int = 0
    confirmed: int = 0
    not_reproduced: int = 0
    blocked: int = 0
    inconclusive: int = 0
    errors: int = 0
    usage: UsageInfo = field(default_factory=UsageInfo)

    def to_dict(self) -> dict:
        return asdict(self)

    def step_summary(self) -> dict:
        return dynamic_test_step_summary(self)


def dynamic_test_step_summary(result: "DynamicTestStepResult") -> dict:
    """The dynamic-test step-report summary (#533; the #300 verify pattern).

    Shared by every construction site — core/scanner.py (the pipeline) and
    openant/cli.py's standalone ``openant dynamic-test`` — so the sites
    cannot drift. ``error_count`` is the #285/#376 partial-status contract's
    well-typed int (``step_report.py`` derives ``partial`` from it and from
    the ctx error list, never from ``summary["errors"]``); the ``errors``
    key is retained as the persisted display contract (an int count here —
    do NOT widen the status contract to read it: the same word is a list of
    strings one level up on StepReport itself).

    Reconciliation bound (the verify precedent): ``confirmed + not_reproduced
    + blocked + inconclusive + errors <= findings_tested`` — the gap is the
    language-SKIPPED rows (and any restored row whose persisted status falls
    outside the five counted words); restored checkpoints ARE counted into
    their buckets, and SKIPPED rows are deliberately not counted as errors.
    """
    return {
        "findings_tested": result.findings_tested,
        "confirmed": result.confirmed,
        "not_reproduced": result.not_reproduced,
        "blocked": result.blocked,
        "inconclusive": result.inconclusive,
        "errors": result.errors,
        "error_count": result.errors,
    }


# ---------------------------------------------------------------------------
# Step Report — written as {step}.report.json by every pipeline step
# ---------------------------------------------------------------------------

@dataclass
class StepReport:
    """Standardized report written by each pipeline step.

    Written as ``{step}.report.json`` in the output directory.
    """
    step: str
    status: str = "success"
    timestamp: str = ""
    duration_seconds: float = 0.0
    cost_usd: float = 0.0
    token_usage: dict = field(default_factory=lambda: {
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
    })
    summary: dict = field(default_factory=dict)
    inputs: dict = field(default_factory=dict)
    outputs: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def to_dict(self) -> dict:
        return asdict(self)

    def write(self, output_dir: str) -> str:
        """Write ``{step}.report.json`` to *output_dir*. Returns the path."""
        os.makedirs(output_dir, exist_ok=True)
        path = os.path.join(output_dir, f"{self.step}.report.json")
        write_json(path, self.to_dict())
        return path
